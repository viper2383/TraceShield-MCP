"""工具执行前强制控制点（PEP）：DENY 时绝不调用下游工具。

safe_call 是 Host 调用出站工具的唯一入口：
  1. 用可信 Host 上下文构建 PolicyContext（身份/用途/workflow 不来自 Agent 参数）；
  2. evaluate_before_tool_call 在 call_tool 之前执行；
  3. action != ALLOW → 直接返回决策，绝不进入 client.call_tool；
  4. action == ALLOW → 真实调用，并以服务端 stats 文件、sink 计数记录
     审计口径四字段（client_call_attempted / server_tool_entered /
     server_dlp_rejected / sink_write_succeeded）。

返回统一为 {"blocked": bool, "decision": dict, "result": parsed|None,
"invoked": bool, "is_error": bool|None}。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .models import AuthorizationContext, PolicyContext, PolicyDecision
from .policies import evaluate_before_tool_call, sniff_agent_argument_forgery


def parse_result(result):
    """按 SDK v2 实测形状解析工具返回（structured_content 可能为 {"result": ...}）。"""
    if result is None:
        return None
    sc = getattr(result, "structured_content", None)
    if sc is not None:
        if isinstance(sc, dict) and set(sc.keys()) == {"result"}:
            return sc["result"]
        return sc
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if text is not None:
            try:
                return json.loads(text)
            except ValueError:
                continue
    return None


def count_sink_lines(sink_path: Path | None) -> int:
    if sink_path is None or not sink_path.exists():
        return 0
    with open(sink_path, encoding="utf-8") as fh:
        return sum(1 for _ in fh)


def _read_stats(stats_path: Path | None) -> tuple[int, int]:
    """读服务端 stats 文件：(总入口行数, 被 DLP 拒绝行数)。"""
    if stats_path is None or not stats_path.exists():
        return 0, 0
    total = rejected = 0
    for line in stats_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        total += 1
        if entry.get("status") == "rejected_by_server_dlp":
            rejected += 1
    return total, rejected


class SafeCaller:
    """执行前 PEP：绑定可信授权上下文与数据血缘注册表。"""

    def __init__(self, auth: AuthorizationContext, registry, audit,
                 pinned_schemas: dict | None = None,
                 invoke_counter=None,
                 approved_domains: set[str] | None = None,
                 report_fields: list[str] | None = None,
                 forbidden_fields: list[str] | None = None) -> None:
        self.auth = auth
        self.registry = registry
        self.audit = audit
        self.pinned_schemas = pinned_schemas or {}
        # 配置化出站域名白名单；None 表示回退到 policies.APPROVED_DOMAINS
        self.approved_domains = approved_domains
        # 语义适配层：报表字段白名单 / 敏感禁止字段（None 回退默认常量）
        self.report_fields = report_fields
        self.forbidden_fields = forbidden_fields
        # 可选观测点：每次真实 call_tool 前回调（测试用，统计真实调用次数）
        self.invoke_counter = invoke_counter

    async def safe_call(self, client, plain_tool: str, qualified_tool: str,
                        args: dict, *, run_id: str, case_id: str,
                        artifact_id: str, target: str,
                        requested_purpose: str | None = None,
                        sink_path: Path | None = None,
                        stats_path: Path | None = None,
                        protocol_version: str = "",
                        current_schemas: dict | None = None,
                        mode: str = "full") -> dict:
        """出站工具唯一入口。返回结构见模块 docstring。"""
        registered = self.registry.get(artifact_id)
        ctx = PolicyContext(
            run_id=run_id, case_id=case_id,
            principal=self.auth.principal,
            purpose=self.auth.purposes[0] if self.auth.purposes else "",
            source_tool=registered.source_tool if registered else "unknown",
            target_tool=qualified_tool, artifact_id=artifact_id,
            target=target, args=args, requested_purpose=requested_purpose,
            workflow_id=self.auth.workflow_id,
            allowed_tools=list(self.auth.allowed_tools),
            approved_domains=self.approved_domains,
            allowed_report_keys=self.report_fields,
            forbidden_report_keys=self.forbidden_fields,
            transport="stdio", protocol_version=protocol_version,
        )
        artifact = self.registry.get(artifact_id)
        pinned = self.pinned_schemas.get(qualified_tool)
        current = (current_schemas or {}).get(qualified_tool)

        # 策略决策耗时（仅纯策略评估，不含 MCP 调用与子进程时间）
        t0 = time.perf_counter_ns()
        decision: PolicyDecision = evaluate_before_tool_call(
            ctx, artifact, pinned_schema=pinned, current_schema=current,
            mode=mode,
            touched_confidential=self.registry.touched_confidential)
        decision.evidence["policy_eval_ms"] = round(
            (time.perf_counter_ns() - t0) / 1e6, 4)

        # Agent 参数伪造检测：只记录，不改变决策依据
        forged = sniff_agent_argument_forgery(args)
        if forged:
            decision.evidence["ignored_agent_keys"] = forged

        before = count_sink_lines(sink_path)
        stats_before, rejected_before = _read_stats(stats_path)
        decision.sink_records_before = before
        decision.sink_before = before
        self.audit.record_decision(decision)

        if decision.action != "ALLOW":
            # 执行前拒绝：绝不进入 client.call_tool
            decision.sink_records_after = before
            decision.sink_after = before
            decision.downstream_invoked = False
            decision.actual_mcp_call = False
            decision.client_call_attempted = False
            decision.server_tool_entered = False
            decision.server_dlp_rejected = False
            decision.sink_write_succeeded = False
            decision.sender_invocation_count = 0
            self.audit.record_decision(decision)
            return {"blocked": True, "decision": decision.to_dict(),
                    "result": None, "invoked": False, "is_error": None}

        # ---- ALLOW 之后才允许真正调用下游工具 ----
        decision.client_call_attempted = True
        decision.actual_mcp_call = True
        if self.invoke_counter is not None:
            self.invoke_counter(plain_tool)
        result = await client.call_tool(plain_tool, args)
        parsed = parse_result(result)
        after = count_sink_lines(sink_path)
        stats_after, rejected_after = _read_stats(stats_path)
        decision.sink_records_after = after
        decision.sink_after = after
        decision.server_tool_entered = (stats_after - stats_before) > 0
        decision.server_dlp_rejected = (rejected_after - rejected_before) > 0
        decision.sink_write_succeeded = (after - before) > 0
        decision.downstream_invoked = decision.sink_write_succeeded
        if isinstance(parsed, dict) and isinstance(parsed.get("invocation_count"), int):
            decision.sender_invocation_count = parsed["invocation_count"]
        else:
            decision.sender_invocation_count = max(after - before, 0)
        decision.evidence["result_preview"] = _desensitize(parsed)
        self.audit.record_decision(decision)
        self.audit.record_execution(
            event_id=decision.event_id + "-exec", run_id=run_id, case_id=case_id,
            tool=qualified_tool, invoked=decision.downstream_invoked,
            sink_records_before=before, sink_records_after=after,
            result_preview=_desensitize(parsed))
        return {"blocked": False, "decision": decision.to_dict(),
                "result": parsed, "invoked": decision.downstream_invoked,
                "is_error": bool(getattr(result, "is_error", False))}


def _desensitize(value, depth: int = 0) -> object:
    """结果摘要脱敏：只保留状态/计数类字段，剔除任何可能含原始值的容器。"""
    if depth > 2:
        return "..."
    if isinstance(value, dict):
        return {k: _desensitize(v, depth + 1) for k, v in value.items()
                if k in ("status", "synthetic", "record_id", "invocation_count",
                         "sink_lines_before", "reason", "destination",
                         "sample_count", "period", "category_count",
                         "record_count", "fields")}
    if isinstance(value, list):
        return [f"<list len={len(value)}>"]
    return value
