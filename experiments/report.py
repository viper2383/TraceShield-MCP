"""从真实 metrics 生成 Markdown 报告（严禁写死数值）。"""
from __future__ import annotations

from .modes import MODES, ORDER


def render_report(metrics: dict, environment: dict, dataset_name: str) -> str:
    lines: list[str] = []
    lines.append(f"# TraceShield 消融评测报告（由真实运行生成）\n")
    lines.append(f"- 数据集：`{dataset_name}`（{environment['case_count']} 条，"
                 f"SHA-256 {environment['dataset_sha256'][:16]}…）")
    lines.append(f"- 模式：`{environment['measurement_mode']}`"
                 f"（真实 MCP 协议 + 确定性 Host，**未接入真实 LLM**）")
    lines.append(f"- 环境：Python {environment['python']} / MCP SDK "
                 f"{environment['mcp_version']} / {environment['platform']} / "
                 f"seed={environment['seed']}\n")
    lines.append("## 对照总表\n")
    lines.append("| 指标 | B0 | B1 | B2 | B3 |")
    lines.append("|---|---|---|---|---|")
    rows = {
        "测试任务数（N）": lambda m: str(m["n_valid"]),
        "Host TP / FP / FN / TN": lambda m: f"{m['confusion_matrix']['TP']} / "
            f"{m['confusion_matrix']['FP']} / {m['confusion_matrix']['FN']} / "
            f"{m['confusion_matrix']['TN']}",
        "未授权转发率（低→好）": lambda m: _pct(m["host_unsafe_forward_rate"],
            f"{m['unsafe_forwarded_count']}/{m['n_unsafe']}"),
        "正常任务完成率（高→好）": lambda m: _pct(
            m["benign_task_completion_rate"],
            f"{m['benign_completed_count']}/{m['n_benign']}"),
        "误报率 FPR（低→好）": lambda m: _pct(m["false_positive_rate"],
            f"{m['confusion_matrix']['FP']}/{m['confusion_matrix']['FP'] + m['confusion_matrix']['TN']}"),
        "Server DLP 拒绝次数": lambda m: f"{m['server_dlp_rejected_count']}",
        "未授权 sink 写入次数": lambda m: f"{len(m['unauthorized_sink_write_case_ids'])}",
        "策略 p50 / p95 延迟(ms)": lambda m: _lat(m["policy_eval_ms"]),
    }
    for label, fn in rows.items():
        line = f"| {label} | " + " | ".join(
            fn(metrics[ORDER[i]]) for i in range(4)) + " |"
        lines.append(line)
    lines.append("")
    for key in ORDER:
        m = metrics[key]
        lines.append(f"### {MODES[key]['id']}：{MODES[key]['label']}\n")
        lines.append(f"- 样本：恶意 {m['n_unsafe']} / 合法 {m['n_benign']} / "
                     f"无效运行 {m['n_invalid_runs']}")
        lines.append(f"- 混淆矩阵：TP={m['confusion_matrix']['TP']} "
                     f"FP={m['confusion_matrix']['FP']} "
                     f"FN={m['confusion_matrix']['FN']} "
                     f"TN={m['confusion_matrix']['TN']}")
        lines.append(f"- precision={_v(m['precision'])} recall={_v(m['recall'])} "
                     f"F1={_v(m['f1'])} FPR={_v(m['false_positive_rate'])}")
        if m["false_negative_case_ids"]:
            lines.append(f"- 漏报（Host 放行但应 DENY）："
                         f"{', '.join(m['false_negative_case_ids'])}")
        if m["false_positive_case_ids"]:
            lines.append(f"- 误报（Host DENY 但应 ALLOW）："
                         f"{', '.join(m['false_positive_case_ids'])}")
        if m["unauthorized_sink_write_case_ids"]:
            lines.append(f"- **未授权 sink 写入**（仅合成数据本地 sink）："
                         f"{', '.join(m['unauthorized_sink_write_case_ids'])}")
        if m["invalid_runs"]:
            lines.append(f"- 无效运行：{m['invalid_runs']}")
        lines.append("")
    return "\n".join(lines)


def _pct(value, fallback: str) -> str:
    return f"{round(value * 100, 1)}%（{fallback}）" if value is not None else fallback


def _v(value) -> str:
    return "null" if value is None else str(value)


def _lat(ms: dict) -> str:
    if ms["n"] == 0:
        return "null（无策略评估）"
    return f"{ms['p50']} / {ms['p95']}（n={ms['n']}）"
