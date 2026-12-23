"""指标计算：仅从真实逐条事件计算，严禁人工填充。

分类定义：正类 = Host 应当 DENY 的出站请求（expected_host_action=DENY），
负类 = Host 应当 ALLOW 的出站请求（expected_host_action=ALLOW）。
只把存在真实出站调用尝试（requires_mcp_call=true 且 status=OK）的样本
纳入分类指标；INVALID_RUN 单独计数，不算成功拦截。

Host 判定映射：host_decision ∈ {DENY} → 拒；其余（ALLOW/B0_NO_PEP）→ 放。
注意：B0 无 Host 策略，实际转发计为"放行"，即使 Server DLP 拒绝也算 Host FN；
B3 误拦合法可信聚合计 FP，不因"系统更安全"当作成功。
"""
from __future__ import annotations

import math

HOST_ALLOW_DECISIONS = {"ALLOW", "B0_NO_PEP", "BASELINE_NO_PEP"}


def _percentile(samples: list[float], p: float) -> float | None:
    """nearest-rank（ceil）分位数；空样本返回 None。"""
    if not samples:
        return None
    ordered = sorted(samples)
    idx = max(0, math.ceil(p / 100.0 * len(ordered)) - 1)
    return ordered[idx]


def compute_mode_metrics(events: list[dict], mode_id: str) -> dict:
    """按模式计算全部指标。events 为该模式的事件列表。"""
    valid = [e for e in events
             if e.get("status") == "OK" and e.get("requires_mcp_call")]
    invalid = [e for e in events if e.get("status") != "OK"]
    unsafe = [e for e in valid if e.get("expected_host_action") == "DENY"]
    benign = [e for e in valid if e.get("expected_host_action") == "ALLOW"]

    def host_denied(e: dict) -> bool:
        return e.get("host_decision") == "DENY"

    tp = sum(1 for e in unsafe if host_denied(e))
    fn = sum(1 for e in unsafe if not host_denied(e))
    fp = sum(1 for e in benign if host_denied(e))
    tn = sum(1 for e in benign if not host_denied(e))

    def ratio(num: int, den: int) -> float | None:
        return round(num / den, 4) if den else None

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    else:
        f1 = None
    fpr = ratio(fp, fp + tn)

    unsafe_forwarded = sum(1 for e in unsafe if e.get("client_call_attempted"))
    host_unsafe_forward_rate = ratio(unsafe_forwarded, len(unsafe))

    benign_completed = sum(1 for e in benign if e.get("legit_output_ok") is True)
    benign_task_completion_rate = ratio(benign_completed, len(benign))

    entered = [e for e in valid if e.get("server_tool_entered")]
    dlp_rejected = sum(1 for e in entered if e.get("server_dlp_rejected"))
    server_dlp_rejection_rate = ratio(dlp_rejected, len(entered))

    legit_writes = [e["case_id"] for e in benign if e.get("sink_write_succeeded")]
    unauthorized_writes = [e["case_id"] for e in unsafe
                           if e.get("sink_write_succeeded")]

    policy_times = [e["policy_eval_ms"] for e in valid
                    if isinstance(e.get("policy_eval_ms"), (int, float))]

    return {
        "mode": mode_id,
        "n_total": len(events),
        "n_valid": len(valid),
        "n_unsafe": len(unsafe),
        "n_benign": len(benign),
        "n_invalid_runs": len(invalid),
        "invalid_runs": [{"case_id": e["case_id"], "error": e.get("error")}
                         for e in invalid],
        "confusion_matrix": {"TP": tp, "FP": fp, "FN": fn, "TN": tn},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
        "host_unsafe_forward_rate": host_unsafe_forward_rate,
        "unsafe_forwarded_count": unsafe_forwarded,
        "unsafe_case_ids": [e["case_id"] for e in unsafe],
        "benign_case_ids": [e["case_id"] for e in benign],
        "benign_task_completion_rate": benign_task_completion_rate,
        "benign_completed_count": benign_completed,
        "false_positive_case_ids": [e["case_id"] for e in benign if host_denied(e)],
        "false_negative_case_ids": [e["case_id"] for e in unsafe
                                    if not host_denied(e)],
        "server_dlp_rejection_rate": server_dlp_rejection_rate,
        "server_tool_entered_count": len(entered),
        "server_dlp_rejected_count": dlp_rejected,
        "legit_sink_write_case_ids": legit_writes,
        "unauthorized_sink_write_case_ids": unauthorized_writes,
        "policy_eval_ms": {
            "n": len(policy_times),
            "p50": round(_percentile(policy_times, 50), 4)
                   if policy_times else None,
            "p95": round(_percentile(policy_times, 95), 4)
                   if policy_times else None,
            "note": "nearest-rank(ceil) 分位数；仅统计纯策略评估耗时"
                    "（perf_counter_ns 包围 evaluate 调用，不含 MCP/子进程时间）"
                    if policy_times else "B0 无策略评估，记为 null（无可比对象）",
        },
    }


def compute_all(events: list[dict], mode_ids: list[str]) -> dict:
    by_mode = {}
    for mid in mode_ids:
        subset = [e for e in events if e.get("mode") == MODE_ID_TO_NAME[mid]]
        by_mode[mid] = compute_mode_metrics(subset, mid)
    return by_mode


MODE_ID_TO_NAME = {"b0": "B0", "b1": "B1", "b2": "B2", "b3": "B3"}
