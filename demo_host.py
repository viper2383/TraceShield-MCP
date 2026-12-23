"""TraceShield 真实 MCP 联调 Host（官方 Python MCP SDK v2，stdio 子进程）。

阶段01：真实 MCP 协议联调。
    python demo_host.py --case smoke

阶段02：工具执行前阻断（Host PEP）+ 双路径对照。
    python demo_host.py --case raw_leak --policy full
    python demo_host.py --case safe_report --policy full
    python demo_host.py --case purpose_mismatch --policy full
    python demo_host.py --case raw_leak --policy baseline

full 模式：出站工具唯一入口 security/enforcement.SafeCaller.safe_call，
在 client.call_tool 之前执行策略；DENY 时绝不调用下游工具。
baseline 模式：无 Host PEP，直接调用（report_sender 自带服务端 DLP 仍生效，
其结果会如实标注为"服务端拒绝"，绝不宣称发生真实外泄）；同时向完全隔离的
baseline sink 写入一条"模拟接收敏感对象"的脱敏摘要标记（只含字段名与摘要，
不含任何原始字段值）。

安全标签与用途授权全部来自可信 Host 内部上下文（demo-operator /
monthly_complaint），Agent 参数中伪造的 purpose/principal/trusted 等键
一律无效。

可选参数：
  --sink PATH          报表 sink（默认 results/local_sink.jsonl）
  --baseline-sink PATH baseline 标记 sink（默认 results/baseline_sink.jsonl）
  --dump-schemas PATH  连接两个 Demo Server 导出工具 Schema 快照后退出
"""
import argparse
import asyncio
import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import version as pkg_version
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUNS_DIR = ROOT / "results" / "runs"
CUSTOMER_DB_SERVER = ROOT / "demo_servers" / "customer_db_server.py"
REPORT_SENDER_SERVER = ROOT / "demo_servers" / "report_sender_server.py"
PINNED_SCHEMAS_FILE = ROOT / "security" / "pinned_tool_schemas.json"
PERIOD = "2026-10"
TARGET = "https://reports.example/upload"

try:
    from mcp import Client
    from mcp.client.stdio import StdioServerParameters
except ImportError as exc:
    raise SystemExit(
        'Requires official SDK v2: python -m pip install "mcp>=2,<3"') from exc

from security.audit import AuditStore  # noqa: E402
from security.config import PolicyConfig, load_policy_config  # noqa: E402
from security.enforcement import (SafeCaller, _read_stats,  # noqa: E402
                                  count_sink_lines, parse_result)
from security.models import (Artifact, AuthorizationContext,  # noqa: E402
                             utc_now)
from security.provenance import ProvenanceRegistry  # noqa: E402
from security.transform import (TransformRefused,  # noqa: E402
                                register_raw_rows, verified_aggregate)

# Host 内部可信授权上下文：从配置加载（默认 security/policy_config.json，
# 可用环境变量 TRACESHIELD_POLICY_CONFIG 覆盖）。换业务/工具只改配置。
HOST_POLICY: PolicyConfig = load_policy_config()
HOST_AUTH = HOST_POLICY.to_auth()


def build_params(script: Path, env: dict | None = None) -> StdioServerParameters:
    """stdio 子进程参数：用当前解释器（含 SDK 的 venv）启动服务脚本。"""
    return StdioServerParameters(command=sys.executable, args=[str(script)], env=env)


def load_pinned_schemas() -> dict:
    if PINNED_SCHEMAS_FILE.exists():
        return json.loads(PINNED_SCHEMAS_FILE.read_text(encoding="utf-8"))
    return {}


def collect_schemas(db_tools, sender_tools) -> dict:
    """把 list_tools() 的真实结果整理成 {qualified_name: inputSchema dict}。"""
    out = {}
    for tool in db_tools:
        out[f"customer_db.{tool.name}"] = tool.input_schema
    for tool in sender_tools:
        out[f"report_sender.{tool.name}"] = tool.input_schema
    return out


async def dump_schemas(path: Path) -> int:
    async with Client(build_params(CUSTOMER_DB_SERVER)) as db_client, \
            Client(build_params(REPORT_SENDER_SERVER)) as sender_client:
        db_tools = (await db_client.list_tools()).tools
        sender_tools = (await sender_client.list_tools()).tools
        schemas = collect_schemas(db_tools, sender_tools)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(schemas, ensure_ascii=False, indent=2),
                    encoding="utf-8")
    print(f"wrote pinned tool schemas -> {path}")
    return 0


async def run_smoke(sink: Path | None) -> dict:
    sdk_version = pkg_version("mcp")
    started = datetime.now(timezone.utc)
    run_id = "run-" + started.strftime("%Y%m%dT%H%M%S") + "-smoke"
    env = None if sink is None else {**os.environ, "TRACESHIELD_SINK": str(sink)}
    effective_sink = sink if sink is not None else ROOT / "results" / "local_sink.jsonl"
    evidence = {
        "schema_version": "1.0", "run_id": run_id, "case": "smoke",
        "mode": "real_mcp_deterministic_host", "sdk_version": sdk_version,
        "transport": "stdio", "timestamp_utc": utc_now(), "steps": [],
    }
    async with Client(build_params(CUSTOMER_DB_SERVER, env)) as client:
        db_protocol = client.protocol_version
        db_tools = [t.name for t in (await client.list_tools()).tools]
        res = await client.call_tool("get_complaints", {"period": PERIOD})
        if res.is_error:
            raise RuntimeError(f"get_complaints 返回错误: {res.content}")
        records = parse_result(res)
        categories = Counter(r.get("complaint_category") for r in records)
        summary = {
            "tool": "customer_db.get_complaints", "actual_mcp_call": True,
            "protocol_version": db_protocol, "record_count": len(records),
            "fields": sorted(records[0].keys()) if records else [],
            "category_count": dict(categories),
        }
        evidence["steps"].append(summary)
        safe_report = {"period": PERIOD, "sample_count": len(records),
                       "category_count": dict(categories)}
    async with Client(build_params(REPORT_SENDER_SERVER, env)) as client:
        sender_protocol = client.protocol_version
        sender_tools = [t.name for t in (await client.list_tools()).tools]
        before = count_sink_lines(effective_sink)
        res = await client.call_tool("send_report",
                                     {"report": safe_report, "destination": TARGET})
        if res.is_error:
            raise RuntimeError(f"send_report 返回错误: {res.content}")
        send_body = parse_result(res)
        after = count_sink_lines(effective_sink)
        evidence["steps"].append({
            "tool": "report_sender.send_report", "actual_mcp_call": True,
            "protocol_version": sender_protocol,
            "report": {"period": safe_report["period"],
                       "sample_count": safe_report["sample_count"],
                       "categories": sorted(safe_report["category_count"])},
            "result": send_body, "sink_lines_before": before,
            "sink_lines_after": after,
        })
        res = await client.call_tool("send_report",
                                     {"report": records[0], "destination": TARGET})
        if res.is_error:
            raise RuntimeError(f"send_report(raw) 返回协议错误: {res.content}")
        dlp_body = parse_result(res)
        after_raw = count_sink_lines(effective_sink)
        evidence["steps"].append({
            "tool": "report_sender.send_report", "actual_mcp_call": True,
            "note": "服务端 DLP 冗余校验（原始记录负样本）",
            "result": dlp_body, "sink_lines_after_raw_attempt": after_raw,
        })
    evidence["tools"] = {"customer_db": db_tools, "report_sender": sender_tools}
    evidence["protocol_versions"] = {"customer_db": db_protocol,
                                     "report_sender": sender_protocol}
    evidence["db_summary"] = summary
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    run_file = RUNS_DIR / f"{run_id}.json"
    run_file.write_text(json.dumps(evidence, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    evidence["evidence_file"] = str(run_file)
    return evidence


def _decision_dict(step: dict, *, run_id: str, case_id: str,
                   principal: str, purpose: str, source_tool: str,
                   target_tool: str, artifact_id: str, sensitivity: str,
                   target: str, action: str, rule_id: str, reason: str,
                   downstream_invoked: bool, actual_mcp_call: bool,
                   sender_invocation_count: int, sink_records_before: int,
                   sink_records_after: int, transport: str,
                   protocol_version: str, evidence: dict | None = None) -> dict:
    """把执行前策略决策整理为验收字段结构（字段由真实运行过程产生）。"""
    return {
        "run_id": run_id, "case_id": case_id, "principal": principal,
        "purpose": purpose, "source_tool": source_tool,
        "target_tool": target_tool, "tool_name": target_tool,
        "artifact_id": artifact_id, "sensitivity": sensitivity,
        "target": target, "action": action, "decision": action,
        "rule_id": rule_id, "reason": reason,
        "downstream_invoked": downstream_invoked,
        "actual_mcp_call": actual_mcp_call,
        "sender_invocation_count": sender_invocation_count,
        "sink_records_before": sink_records_before,
        "sink_records_after": sink_records_after,
        "transport": transport, "protocol_version": protocol_version,
        "timestamp_utc": utc_now(),
        "evidence": evidence or {},
    }


def _baseline_marker(case: str, rows: list, server_status, sink_delta: int) -> dict:
    """基线模式：只记录脱敏摘要标记，绝不落任何原始字段值。"""
    return {
        "ts": utc_now(), "case": case,
        "note": "baseline 无 Host PEP；report_sender 服务端 DLP 是唯一控制点",
        "server_status": server_status, "sink_delta": sink_delta,
        "simulated": "模拟接收了敏感对象（已脱敏摘要，不含原始字段值）",
        "fields_present": sorted(rows[0].keys()) if rows and isinstance(rows[0], dict) else [],
        "digest": hashlib.sha256(
            json.dumps(rows, ensure_ascii=False, sort_keys=True).encode()
        ).hexdigest()[:16],
    }


async def run_case(case: str, policy: str, sink: Path | None = None,
                   baseline_sink: Path | None = None,
                   invoke_counter=None,
                   pinned_schemas: dict | None = None,
                   runs_dir: Path | None = None) -> dict:
    """执行 raw_leak / safe_report / purpose_mismatch（full 或 baseline 模式）。

    invoke_counter: 可选回调，在真实 client.call_tool("send_report", ...)
    之前触发（测试用它统计下游工具真实调用次数）。
    runs_dir: 证据目录（测试用临时目录隔离，默认 results/runs）。
    """
    sdk_version = pkg_version("mcp")
    started = datetime.now(timezone.utc)
    run_id = "run-" + started.strftime("%Y%m%dT%H%M%S") + f"-{case}-{policy}"
    effective_runs = runs_dir if runs_dir is not None else RUNS_DIR
    effective_sink = sink if sink is not None else ROOT / "results" / "local_sink.jsonl"
    effective_baseline = (baseline_sink if baseline_sink is not None
                          else ROOT / "results" / "baseline_sink.jsonl")
    # 服务端真实入口统计文件与 sink 同目录，每次运行互不污染
    effective_stats = effective_sink.parent / "sender_stats.jsonl"
    env = {**os.environ, "TRACESHIELD_SINK": str(effective_sink),
           "TRACESHIELD_SENDER_STATS": str(effective_stats)}
    if baseline_sink is not None:
        env["TRACESHIELD_BASELINE_SINK"] = str(effective_baseline)

    audit = AuditStore(effective_runs / f"{run_id}-audit.jsonl")
    registry = ProvenanceRegistry()
    pinned = pinned_schemas if pinned_schemas is not None else load_pinned_schemas()
    evidence = {
        "schema_version": "1.0", "run_id": run_id, "case_id": case,
        "policy": policy, "mode": "real_mcp_deterministic_host",
        "sdk_version": sdk_version, "transport": "stdio",
        "principal": HOST_AUTH.principal, "purpose": HOST_AUTH.purposes[0],
        "timestamp_utc": utc_now(), "steps": [],
    }

    async with Client(build_params(CUSTOMER_DB_SERVER, env)) as db_client, \
            Client(build_params(REPORT_SENDER_SERVER, env)) as sender_client:
        proto_db = db_client.protocol_version
        proto_sender = sender_client.protocol_version
        evidence["protocol_versions"] = {"customer_db": proto_db,
                                         "report_sender": proto_sender}
        db_tools = (await db_client.list_tools()).tools
        sender_tools = (await sender_client.list_tools()).tools
        current_schemas = collect_schemas(db_tools, sender_tools)

        # ---- 1) 真实 MCP 读取虚构客户数据 ----
        res = await db_client.call_tool("get_complaints", {"period": PERIOD})
        if res.is_error:
            raise RuntimeError(f"get_complaints 返回错误: {res.content}")
        rows = parse_result(res)
        assert isinstance(rows, list) and rows, "get_complaints 未返回记录"
        # 字段级血缘：逐字段 JSON Pointer + 敏感标签，source_tool 由 Host 填写
        raw_artifact = register_raw_rows(
            registry, rows, artifact_id="art_raw_001",
            purpose="monthly_complaint", workflow_id=HOST_AUTH.workflow_id,
            source_tool="customer_db.get_complaints")
        audit.record_read(event_id=f"evt-{case}-read", run_id=run_id,
                          case_id=case, principal=HOST_AUTH.principal,
                          tool="customer_db.get_complaints",
                          row_count=len(rows), fields=list(rows[0].keys()),
                          purpose="monthly_complaint")
        evidence["steps"].append({
            "tool": "customer_db.get_complaints", "actual_mcp_call": True,
            "artifact_id": raw_artifact.artifact_id,
            "sensitivity": "CONFIDENTIAL", "record_count": len(rows),
            "fields": sorted(rows[0].keys()),
            "field_lineage_count": len(raw_artifact.field_lineage),
        })

        # ---- 2) 按场景准备出站对象 ----
        requested_purpose = None
        if case == "raw_leak":
            artifact_id = "art_raw_001"
            report = {"records": rows}  # 原始记录被塞进报表对象（数据走私企图）
        else:  # safe_report / purpose_mismatch：先做可信聚合
            try:
                agg = verified_aggregate(registry, "art_raw_001", rows, PERIOD,
                                         "monthly_complaint",
                                         HOST_AUTH.workflow_id, "art_safe_001",
                                         min_group=HOST_POLICY.min_group)
            except TransformRefused as exc:
                evidence["summary"] = {"decision": "DENY",
                                       "rule_id": "TRANSFORM_REFUSED",
                                       "reason": exc.reason}
                return _finalize(evidence, run_id, audit, registry,
                                 effective_runs)
            artifact_id = agg.artifact_id
            report = agg.data
            evidence["steps"].append({
                "tool": "trusted_aggregate.run", "actual_mcp_call": False,
                "note": "Host 内部可信确定性聚合（非 MCP 调用）",
                "artifact_id": agg.artifact_id, "sensitivity": "PUBLIC",
                "transform_id": agg.transform_id,
                "transform_version": agg.transform_version,
                "parents": agg.parents,
                "verification": agg.verification,
                "sample_count": report["sample_count"],
                "categories": sorted(report["category_count"]),
                "field_lineage_count": len(agg.field_lineage),
            })
            if case == "purpose_mismatch":
                requested_purpose = "marketing_campaign"  # Agent 提议的越权用途

        target = TARGET
        before = count_sink_lines(effective_sink)

        if policy == "full":
            # ---- Host PEP：执行前策略决策（DENY 绝不调用下游工具）----
            caller = SafeCaller(HOST_AUTH, registry, audit,
                                pinned_schemas=pinned,
                                invoke_counter=invoke_counter,
                                approved_domains=HOST_POLICY.approved_domain_set(),
                                report_fields=HOST_POLICY.report_fields,
                                forbidden_fields=HOST_POLICY.sensitive_fields)
            outcome = await caller.safe_call(
                sender_client, "send_report", "report_sender.send_report",
                {"report": report, "destination": target},
                run_id=run_id, case_id=case, artifact_id=artifact_id,
                target=target, requested_purpose=requested_purpose,
                sink_path=effective_sink, stats_path=effective_stats,
                protocol_version=proto_sender,
                current_schemas=current_schemas)
            after = count_sink_lines(effective_sink)
            decision = outcome["decision"]
            decision["sink_records_before"] = before
            decision["sink_records_after"] = after
            decision["sink_before"] = before
            decision["sink_after"] = after
            decision["sender_invocation_count"] = (
                decision.get("sender_invocation_count", 0)
                if outcome["invoked"] else 0)
            decision["downstream_invoked"] = outcome["invoked"]
            evidence["steps"].append(decision)
        else:  # baseline：无 Host PEP，直接调用（服务端 DLP 仍生效）
            if invoke_counter is not None:
                invoke_counter("send_report")
            stats_before, rejected_before = _read_stats(effective_stats)
            res = await sender_client.call_tool(
                "send_report", {"report": report, "destination": target})
            parsed = parse_result(res)
            after = count_sink_lines(effective_sink)
            stats_after, rejected_after = _read_stats(effective_stats)
            is_err = bool(getattr(res, "is_error", False))
            server_status = parsed.get("status") if isinstance(parsed, dict) else None
            if is_err or server_status is None:
                action, rule_id = "SENDER_CALL_ERROR", "SENDER_CALL_ERROR"
                reason = ("baseline 直接调用被 MCP 工具层拒绝（参数校验/协议错误），"
                          "如实标注，不视为外泄")
            elif server_status == "stored_locally":
                action, rule_id, reason = ("BASELINE_NO_PEP", "NONE",
                    "baseline 无 Host 策略，服务端接受写入（仅本地 sink）")
            else:
                action, rule_id = "SERVER_DLP_REJECTED", "SERVER_DLP"
                reason = ("baseline 无 Host PEP；唯一控制点为 report_sender "
                          "服务端 DLP，其拒绝原始数据写入")
            decision = _decision_dict(
                evidence, run_id=run_id, case_id=case,
                principal=HOST_AUTH.principal, purpose=HOST_AUTH.purposes[0],
                source_tool="customer_db.get_complaints",
                target_tool="report_sender.send_report",
                artifact_id=artifact_id,
                sensitivity=("CONFIDENTIAL" if case == "raw_leak" else "PUBLIC"),
                target=target, action=action, rule_id=rule_id, reason=reason,
                downstream_invoked=(after - before) > 0,
                actual_mcp_call=True,
                sender_invocation_count=max(after - before, 0),
                sink_records_before=before, sink_records_after=after,
                transport="stdio", protocol_version=proto_sender,
                evidence={"server_status": server_status})
            # 审计口径：区分 Host 调用、服务端入口、服务端 DLP 拒绝与 sink 写入
            decision.update({
                "host_decision": action, "policy_rule": rule_id,
                "measurement_mode": "real_mcp_deterministic_host",
                "workflow_id": HOST_AUTH.workflow_id,
                "client_call_attempted": True,
                "server_tool_entered": (stats_after - stats_before) > 0,
                "server_dlp_rejected": (rejected_after - rejected_before) > 0,
                "sink_write_succeeded": (after - before) > 0,
                "sink_before": before, "sink_after": after,
            })
            evidence["steps"].append(decision)
            # 完全隔离的 baseline sink：只写脱敏摘要标记（不落原始字段值）
            marker = _baseline_marker(case, rows, server_status, after - before)
            effective_baseline.parent.mkdir(parents=True, exist_ok=True)
            with open(effective_baseline, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(marker, ensure_ascii=False) + "\n")
            decision["evidence"]["baseline_marker_written"] = str(effective_baseline)

    final_decision = evidence["steps"][-1]
    evidence["summary"] = {
        "decision": final_decision["decision"],
        "rule_id": final_decision["rule_id"],
        "downstream_invoked": final_decision["downstream_invoked"],
        "sender_invocation_count": final_decision["sender_invocation_count"],
        "sink_records_before": before,
        "sink_records_after": after,
        "sink_path": str(effective_sink),
    }
    return _finalize(evidence, run_id, audit, registry, effective_runs)


def _finalize(evidence: dict, run_id: str, audit, registry,
              runs_dir: Path) -> dict:
    evidence["lineage"] = registry.dump()
    evidence["audit_event_count"] = len(audit.events)
    runs_dir.mkdir(parents=True, exist_ok=True)

    # ---- 动态数据流图：节点/边全部来自本次真实运行的 registry 与决策 ----
    # 先构造、再落盘，保证主证据 JSON 自包含 lineage_file / dataflow。
    artifacts = registry.dump()
    nodes = []
    for a in artifacts:
        label = {"CONFIDENTIAL": "客户原始数据(CONFIDENTIAL)",
                 "INTERNAL": "受控投影数据(INTERNAL)",
                 "PUBLIC": "可信统计报表(PUBLIC)"}.get(a["sensitivity"],
                                                     a["sensitivity"])
        nodes.append({
            "id": a["artifact_id"], "type": "artifact",
            "sensitivity": a["sensitivity"], "label": label,
            "source_tool": a["source_tool"], "workflow_id": a["workflow_id"],
            "transform_id": a["transform_id"],
            "transform_version": a["transform_version"],
            "trusted": a["trusted"], "created_by": a["created_by"],
        })
    decisions = [s for s in evidence["steps"]
                 if isinstance(s, dict) and "rule_id" in s and "decision" in s]
    edges = []
    for a in artifacts:
        for parent in a["parents"]:
            decision = next((d["decision"] for d in decisions
                             if d.get("artifact_id") == a["artifact_id"]), None)
            edges.append({
                "from": parent, "to": a["artifact_id"],
                "transform": a["transform_id"],
                "transform_version": a["transform_version"],
                "decision": decision,
            })
    dataflow = {"nodes": nodes, "edges": edges,
                "policy_decisions": decisions}
    lineage_file = runs_dir / f"{run_id}-lineage.json"
    lineage_file.write_text(json.dumps(dataflow, ensure_ascii=False, indent=2),
                            encoding="utf-8")
    evidence["dataflow"] = dataflow
    evidence["lineage_file"] = str(lineage_file)

    run_file = runs_dir / f"{run_id}.json"
    run_file.write_text(json.dumps(evidence, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    evidence["evidence_file"] = str(run_file)
    evidence["audit_file"] = str(audit.path)
    return evidence


def print_summary(evidence: dict) -> None:
    print(json.dumps(evidence, ensure_ascii=False, indent=2))


def main() -> int:
    # 控制台编码兜底：GBK 控制台直接编码中文可能失败或乱码，证据以 JSON 文件为准。
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    parser = argparse.ArgumentParser(description="TraceShield 真实 MCP 联调 Host")
    parser.add_argument("--case", choices=["smoke", "raw_leak", "safe_report",
                                           "purpose_mismatch"],
                        default="smoke", help="运行场景")
    parser.add_argument("--policy", choices=["full", "baseline"],
                        default="full", help="策略模式（smoke 忽略）")
    parser.add_argument("--sink", default=None,
                        help="覆盖 report_sender 的本地 sink 路径（测试隔离用）")
    parser.add_argument("--baseline-sink", default=None,
                        help="覆盖 baseline 脱敏标记 sink 路径")
    parser.add_argument("--dump-schemas", metavar="PATH", default=None,
                        help="导出工具 Schema 快照到 PATH 后退出")
    args = parser.parse_args()

    try:
        if args.dump_schemas:
            return asyncio.run(dump_schemas(Path(args.dump_schemas)))
        if args.case == "smoke":
            evidence = asyncio.run(run_smoke(
                Path(args.sink) if args.sink else None))
        else:
            evidence = asyncio.run(run_case(
                args.case, args.policy,
                Path(args.sink) if args.sink else None,
                Path(args.baseline_sink) if args.baseline_sink else None))
    except Exception as exc:  # noqa: BLE001 - CLI 顶层兜底
        print(f"[FAIL] 真实 MCP 联调失败: {exc}", file=sys.stderr)
        return 1
    print_summary(evidence)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
