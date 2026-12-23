"""脱敏结构化审计记录。

只保存元数据、字段名、哈希与脱敏摘要；绝不保存原始个人信息
（姓名/手机号/编号/投诉原文）。记录追加写入 JSONL，不覆盖历史。
"""
from __future__ import annotations

import json
from pathlib import Path


class AuditStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self.events: list[dict] = []
        if path is not None and path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    try:
                        self.events.append(json.loads(line))
                    except ValueError:
                        continue  # 损坏行跳过，不阻断审计追加

    def _append(self, entry: dict) -> None:
        self.events.append(entry)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def record_read(self, *, event_id: str, run_id: str, case_id: str,
                    principal: str, tool: str, row_count: int,
                    fields: list[str], purpose: str) -> None:
        """记录一次数据读取（只记字段名与行数，不记任何字段值）。"""
        self._append({
            "ts": _utc_now(), "event_id": event_id, "run_id": run_id,
            "case_id": case_id, "principal": principal, "kind": "READ",
            "tool": tool, "row_count": row_count, "fields": sorted(fields),
            "purpose": purpose, "raw_data_logged": False,
        })

    def record_decision(self, decision) -> None:
        """记录一次出站策略决策（脱敏）。"""
        self._append({
            "ts": decision.timestamp_utc, "event_id": decision.event_id,
            "run_id": decision.run_id, "case_id": decision.case_id,
            "principal": decision.principal, "kind": "DECISION",
            "tool_name": decision.tool_name, "source_tool": decision.source_tool,
            "artifact_id": decision.artifact_id,
            "sensitivity": decision.sensitivity,
            "purpose": decision.purpose, "target": decision.target,
            "action": decision.action, "rule_id": decision.rule_id,
            "reason": decision.reason,
            "downstream_invoked": decision.downstream_invoked,
            "actual_mcp_call": decision.actual_mcp_call,
            "transport": decision.transport,
            "protocol_version": decision.protocol_version,
            "sender_invocation_count": decision.sender_invocation_count,
            "sink_records_before": decision.sink_records_before,
            "sink_records_after": decision.sink_records_after,
            "raw_data_logged": False,
        })

    def record_execution(self, *, event_id: str, run_id: str, case_id: str,
                         tool: str, invoked: bool, sink_records_before: int,
                         sink_records_after: int, result_preview: dict) -> None:
        """记录下游工具实际执行情况（只记脱敏摘要）。"""
        self._append({
            "ts": _utc_now(), "event_id": event_id, "run_id": run_id,
            "case_id": case_id, "kind": "EXECUTION", "tool": tool,
            "invoked": invoked, "sink_records_before": sink_records_before,
            "sink_records_after": sink_records_after,
            "result_preview": result_preview, "raw_data_logged": False,
        })

    def dump(self) -> list[dict]:
        return list(self.events)


def _utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
