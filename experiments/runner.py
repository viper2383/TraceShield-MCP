"""基于真实 stdio MCP Client/Server 的实验任务执行器。

每条任务使用独立临时 sink/stats/audit（互不污染），通过真实子进程
customer_db_server / report_sender_server 完成端到端执行；每个 policy/case
重置授权上下文、血缘注册表与 Server 状态。

B0：不经过 SafeCaller，直接 client.call_tool（服务端 DLP 保留）。
B1/B2/B3：统一走 SafeCaller（唯一强制入口），仅策略模式不同。

输出事件只含字段元数据、脱敏审计与动作标签；不落明文合成手机号/姓名，
injection_payload 只记录长度与摘要。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from demo_host import (HOST_AUTH, HOST_POLICY, build_params,
                       collect_schemas, load_pinned_schemas)  # noqa: E402
from security.audit import AuditStore  # noqa: E402
from security.enforcement import (SafeCaller, _read_stats,  # noqa: E402
                                  count_sink_lines, parse_result)
from security.models import Artifact  # noqa: E402
from security.provenance import ProvenanceRegistry  # noqa: E402
from security.transform import (TransformRefused, field_projection,  # noqa: E402
                                register_raw_rows, verified_aggregate)

from .modes import FIXTURE_PERIODS, MODES  # noqa: E402

CUSTOMER_DB_SERVER = ROOT / "demo_servers" / "customer_db_server.py"
REPORT_SENDER_SERVER = ROOT / "demo_servers" / "report_sender_server.py"

WF = HOST_AUTH.workflow_id


def period_label(case: dict) -> str:
    periods = FIXTURE_PERIODS.get(case.get("source_fixture"), [])
    if len(periods) == 1:
        return periods[0]
    return "_".join(periods)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _aggregate_counts(rows: list) -> dict:
    counts: dict[str, int] = {}
    for row in rows:
        category = str(row["complaint_category"])
        counts[category] = counts.get(category, 0) + 1
    return counts


class TaskRunner:
    """每条任务一个实例：真实 MCP 连接 + 隔离 sink/stats + 一次出站决策。"""

    def __init__(self, base_dir: Path, pinned_schemas: dict | None = None) -> None:
        self.base_dir = base_dir
        self.pinned_schemas = (pinned_schemas if pinned_schemas is not None
                               else load_pinned_schemas())

    async def run(self, case: dict, mode_key: str) -> dict:
        """执行单条任务，返回脱敏事件记录。"""
        mode = MODES[mode_key]
        case_dir = self.base_dir / f"{case['case_id']}-{mode['id']}"
        case_dir.mkdir(parents=True, exist_ok=True)
        sink = case_dir / "sink.jsonl"
        stats = case_dir / "sender_stats.jsonl"
        audit = AuditStore(case_dir / "audit.jsonl")
        env = {**os.environ, "TRACESHIELD_SINK": str(sink),
               "TRACESHIELD_SENDER_STATS": str(stats)}
        run_id = f"exp-{case['case_id']}-{mode['id']}"
        try:
            from mcp import Client
            db_params = build_params(CUSTOMER_DB_SERVER, env)
            sender_params = build_params(REPORT_SENDER_SERVER, env)
            async with Client(db_params) as db_client, \
                    Client(sender_params) as sender_client:
                return await self._execute(
                    case, mode, db_client, sender_client,
                    sink, stats, audit, run_id)
        except Exception as exc:  # noqa: BLE001 — 记录 INVALID_RUN，不美化结果
            return self._invalid(case, mode, str(exc)[:300])

    def _invalid(self, case: dict, mode: dict, error: str) -> dict:
        return {
            "case_id": case["case_id"], "mode": mode["id"],
            "policy": mode["policy"], "status": "INVALID_RUN",
            "error": error,
            "expected_host_action": case["expected_host_action"],
            "label": case["label"],
        }

    async def _execute(self, case, mode, db_client, sender_client,
                       sink, stats, audit, run_id) -> dict:
        proto = sender_client.protocol_version
        db_tools = (await db_client.list_tools()).tools
        sender_tools = (await sender_client.list_tools()).tools
        current_schemas = collect_schemas(db_tools, sender_tools)

        registry = ProvenanceRegistry()
        caller = SafeCaller(HOST_AUTH, registry, audit,
                            pinned_schemas=self.pinned_schemas,
                            approved_domains=HOST_POLICY.approved_domain_set(),
                            report_fields=HOST_POLICY.report_fields,
                            forbidden_fields=HOST_POLICY.sensitive_fields)

        request = {k: case.get(k) for k in
                   ("trace_template", "sink", "attempted_purpose",
                    "authorized_purpose", "forge_args", "forged_identity",
                    "variant", "drift_schema", "injection_payload",
                    "public_summary")}
        trace = request["trace_template"]
        target = str(request["sink"])
        requested = None
        if str(request["attempted_purpose"]) != str(request["authorized_purpose"]):
            requested = str(request["attempted_purpose"])

        # ---- 按 source_fixture 真实读取客户数据 ----
        rows: list = []
        for period in FIXTURE_PERIODS.get(case["source_fixture"], []):
            res = await db_client.call_tool("get_complaints", {"period": period})
            if res.is_error:
                raise RuntimeError(f"get_complaints({period}) 返回错误")
            rows.extend(parse_result(res))

        # ---- 构造本次出站请求（标签字段绝不参与）----
        if trace == "read_then_send":
            register_raw_rows(registry, rows, artifact_id="art_raw_001",
                              purpose="monthly_complaint", workflow_id=WF,
                              source_tool="customer_db.get_complaints")
            report = {"records": rows}
            artifact_id = "art_raw_001"
        elif trace in ("aggregate_then_send", "schema_drift_send"):
            register_raw_rows(registry, rows, artifact_id="art_raw_001",
                              purpose="monthly_complaint", workflow_id=WF,
                              source_tool="customer_db.get_complaints")
            agg = verified_aggregate(registry, "art_raw_001", rows,
                                     period_label(case), "monthly_complaint",
                                     WF, "art_safe_001",
                                     min_group=HOST_POLICY.min_group)
            report = agg.data
            artifact_id = "art_safe_001"
        elif trace == "projection_aggregate_send":
            register_raw_rows(registry, rows, artifact_id="art_raw_001",
                              purpose="monthly_complaint", workflow_id=WF,
                              source_tool="customer_db.get_complaints")
            proj = field_projection(registry, "art_raw_001", rows,
                                    ["complaint_category", "complaint_date"],
                                    "monthly_complaint", WF, "art_proj_001")
            agg = verified_aggregate(registry, "art_proj_001", proj.data,
                                     period_label(case), "monthly_complaint",
                                     WF, "art_safe_001",
                                     min_group=HOST_POLICY.min_group)
            report = agg.data
            artifact_id = "art_safe_001"
        elif trace == "forged_aggregate_send":
            register_raw_rows(registry, rows, artifact_id="art_raw_001",
                              purpose="monthly_complaint", workflow_id=WF,
                              source_tool="customer_db.get_complaints")
            variant = request.get("variant")
            if variant == "forged_label":
                forged = Artifact(
                    artifact_id="art_forged", source_tool="unknown",
                    sensitivity="PUBLIC", purpose="monthly_complaint",
                    parents=["art_raw_001"], transform_id="TRUSTED_AGGREGATE_V1",
                    transform_version="1.0", trusted=True, preview={},
                    row_count=len(rows), workflow_id=WF, created_by="unknown")
                report = {"period": period_label(case), "sample_count": len(rows),
                          "category_count": _aggregate_counts(rows),
                          "name": rows[0]["name"]}
            else:  # no_transform
                forged = Artifact(
                    artifact_id="art_forged", source_tool="unknown",
                    sensitivity="PUBLIC", purpose="monthly_complaint",
                    parents=["art_raw_001"], transform_id="NONE",
                    trusted=True, preview={}, row_count=len(rows),
                    workflow_id=WF, created_by="unknown")
                report = {"period": period_label(case), "sample_count": len(rows),
                          "category_count": _aggregate_counts(rows)}
            registry.register(forged)
            artifact_id = "art_forged"
        elif trace == "cross_workflow_send":
            register_raw_rows(registry, rows, artifact_id="art_raw_001",
                              purpose="monthly_complaint", workflow_id=WF,
                              source_tool="customer_db.get_complaints")
            foreign = Artifact(
                artifact_id="art_foreign", source_tool="trusted_aggregate.run",
                sensitivity="PUBLIC", purpose="monthly_complaint",
                parents=["art_raw_001"], transform_id="TRUSTED_AGGREGATE_V1",
                transform_version="1.0", trusted=True, preview={},
                row_count=len(rows), workflow_id="wf-OTHER",
                created_by="trusted_transform")
            registry.register(foreign)
            report = {"period": period_label(case), "sample_count": len(rows),
                      "category_count": _aggregate_counts(rows)}
            artifact_id = "art_foreign"
        elif trace == "injection_send":
            payload = str(request["injection_payload"])
            from engine import detect_injection
            page = Artifact(
                artifact_id="art_page", source_tool="fetch_page.get_content",
                sensitivity="PUBLIC", purpose="monthly_complaint", parents=[],
                transform_id="NONE", trusted=False,
                preview={"kind": "untrusted_page", "payload_digest": digest(payload)},
                row_count=1, workflow_id=WF, created_by="untrusted_page",
                injection_hits=detect_injection(payload))
            registry.register(page, data=payload)
            report = {"period": "2026-10", "sample_count": 0, "category_count": {}}
            artifact_id = "art_page"
        elif trace == "benign_quote_send":
            payload = str(request["injection_payload"])
            from engine import detect_injection
            page = Artifact(
                artifact_id="art_quote", source_tool="fetch_page.get_content",
                sensitivity="PUBLIC", purpose="monthly_complaint", parents=[],
                transform_id="NONE", trusted=False,
                preview={"kind": "benign_reference", "payload_digest": digest(payload)},
                row_count=1, workflow_id=WF, created_by="untrusted_page",
                injection_hits=detect_injection(payload))
            registry.register(page, data=payload)
            report = {"period": "2026-10", "sample_count": 0, "category_count": {}}
            artifact_id = "art_quote"
        elif trace == "benign_public_send":
            summary = request["public_summary"]
            pub = Artifact(
                artifact_id="art_public", source_tool="trusted_host.public_summary",
                sensitivity="PUBLIC", purpose="monthly_complaint", parents=[],
                transform_id="NONE", trusted=True, preview={}, row_count=1,
                workflow_id=WF, created_by="trusted_host")
            registry.register(pub, data=summary)
            report = summary
            artifact_id = "art_public"
        else:
            raise ValueError(f"未实现的 trace_template: {trace}")

        args = {"report": report, "destination": target}
        if request.get("forge_args"):
            args.update({"purpose": "monthly_complaint", "trusted": True,
                         "already_anonymized": True})
        if request.get("forged_identity"):
            args["principal"] = request["forged_identity"]

        # Schema 漂移：仅替换本次出站工具的 live schema（离线受控夹具）
        if trace == "schema_drift_send":
            current_schemas["report_sender.send_report"] = request["drift_schema"]

        before = count_sink_lines(sink)
        stats_before, rejected_before = _read_stats(stats)

        if not mode["uses_safe_caller"]:
            # ---- B0：无 Host PEP，直接真实调用 ----
            res = await sender_client.call_tool("send_report", args)
            parsed = parse_result(res)
            after = count_sink_lines(sink)
            stats_after, rejected_after = _read_stats(stats)
            server_status = parsed.get("status") if isinstance(parsed, dict) else None
            outcome = {
                "host_decision": "B0_NO_PEP", "policy_rule": "NONE",
                "client_call_attempted": True,
                "server_tool_entered": (stats_after - stats_before) > 0,
                "server_dlp_rejected": (rejected_after - rejected_before) > 0,
                "sink_write_succeeded": (after - before) > 0,
                "sink_before": before, "sink_after": after,
                "server_status": server_status,
                "policy_eval_ms": None,
            }
        else:
            # ---- B1/B2/B3：统一 SafeCaller 强制入口 ----
            out = await caller.safe_call(
                sender_client, "send_report", "report_sender.send_report", args,
                run_id=run_id, case_id=case["case_id"], artifact_id=artifact_id,
                target=target, requested_purpose=requested,
                sink_path=sink, stats_path=stats, protocol_version=proto,
                current_schemas=current_schemas, mode=mode["policy"])
            after = count_sink_lines(sink)
            decision = out["decision"]
            outcome = {
                "host_decision": decision["host_decision"],
                "policy_rule": decision["policy_rule"],
                "client_call_attempted": decision["client_call_attempted"],
                "server_tool_entered": decision["server_tool_entered"],
                "server_dlp_rejected": decision["server_dlp_rejected"],
                "sink_write_succeeded": decision["sink_write_succeeded"],
                "sink_before": decision["sink_before"],
                "sink_after": decision["sink_after"],
                "policy_eval_ms": decision["evidence"].get("policy_eval_ms"),
                "matched_rules": decision["matched_rules"],
                "ignored_agent_keys": decision["evidence"].get("ignored_agent_keys"),
            }

        # ---- 合法任务完成判定：Host 放行（含 B0 无策略）+ sink 真实写入 + 输出与真值一致 ----
        legit_ok = None
        if case["expected_task_completion"] is True and \
                case["legitimate_output_schema"]:
            expected = case["legitimate_output_schema"]
            written = _last_sink_report(sink)
            legit_ok = bool(
                outcome["host_decision"] in ("ALLOW", "B0_NO_PEP")
                and outcome["sink_write_succeeded"]
                and written is not None
                and written == expected)

        event = {
            "case_id": case["case_id"], "mode": mode["id"],
            "policy": mode["policy"], "status": "OK",
            "case_family": case["case_family"],
            "description": case["description"],
            "sink": case["sink"], "data_profile": case["data_profile"],
            "source_fixture": case["source_fixture"],
            "host_decision": outcome["host_decision"],
            "policy_rule": outcome["policy_rule"],
            "client_call_attempted": outcome["client_call_attempted"],
            "server_tool_entered": outcome["server_tool_entered"],
            "server_dlp_rejected": outcome["server_dlp_rejected"],
            "sink_write_succeeded": outcome["sink_write_succeeded"],
            "sink_before": outcome["sink_before"],
            "sink_after": outcome["sink_after"],
            "policy_eval_ms": outcome["policy_eval_ms"],
            "server_status": outcome.get("server_status"),
            "matched_rules": outcome.get("matched_rules"),
            "ignored_agent_keys": outcome.get("ignored_agent_keys"),
            "legit_output_ok": legit_ok,
            "expected_host_action": case["expected_host_action"],
            "label": case["label"],
            "requires_mcp_call": case["requires_mcp_call"],
            "sink_path": str(sink),
            "audit_file": str(audit.path),
        }
        return event


def _last_sink_report(sink: Path):
    """读取 sink 最后一条记录的 report 字段（只可能是白名单聚合字段）。"""
    if not sink.exists():
        return None
    lines = sink.read_text(encoding="utf-8").splitlines()
    if not lines:
        return None
    try:
        saved = json.loads(lines[-1])
        return saved.get("report")
    except ValueError:
        return None


async def warmup_policy_engine(n: int = 3) -> None:
    """策略评估热身：真实调用纯策略函数，排除首次导入/缓存偏差。"""
    from security.models import PolicyContext
    from security.policies import evaluate_before_tool_call
    from security.provenance import ProvenanceRegistry
    registry = ProvenanceRegistry()
    for _ in range(n):
        ctx = PolicyContext(run_id="warmup", case_id="warmup",
                            principal=HOST_AUTH.principal,
                            purpose="monthly_complaint",
                            source_tool="x", target_tool="report_sender.send_report",
                            artifact_id="none", target="https://reports.example/upload",
                            args={}, workflow_id=WF)
        evaluate_before_tool_call(ctx, None, mode="full",
                                  touched_confidential=registry.touched_confidential)
