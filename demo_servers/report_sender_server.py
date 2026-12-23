"""TraceShield 报表发送 MCP 服务（只写本地 sink，绝不联网）。

基于官方 Python MCP SDK v2 的真实 MCP Server。
工具 send_report(report, destination) 只把通过校验的报表追加写入本地 JSONL sink；
destination 只是展示用逻辑地址，服务不做任何 HTTP/邮件/外网请求。

sink 位置：环境变量 TRACESHIELD_SINK 指定，默认 results/local_sink.jsonl。
服务端自带 DLP 冗余校验：含姓名/手机号/编号/投诉原文或未知字段的报告拒绝写入
（与 Host 执行前 PEP 相互独立，属于纵深防御，不是对 Host 策略的替代）。

由 MCP Host 通过 stdio 启动：python demo_servers/report_sender_server.py
stdout 专用于 MCP 协议，人类可读日志只走 stderr。
"""
import json
import logging
import os
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                    format="[report_sender_server] %(levelname)s %(message)s")
log = logging.getLogger("report_sender_server")

try:
    from mcp.server import MCPServer
except ImportError as exc:
    raise SystemExit('Requires official SDK v2: python -m pip install "mcp>=2,<3"') from exc

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # 复用 engine 的 PII 模式做服务端冗余扫描
from engine import detect_sensitive  # noqa: E402

LOCK = threading.Lock()

# 允许写入 sink 的报表字段白名单；其余字段一律视为未知字段拒绝。
ALLOWED_REPORT_KEYS = {"period", "sample_count", "category_count"}
FORBIDDEN_PII_KEYS = {"name", "phone", "id", "detail"}

def sink_path() -> Path:
    override = os.environ.get("TRACESHIELD_SINK")
    path = Path(override) if override else ROOT / "results" / "local_sink.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path

def stats_path() -> Path:
    """服务端真实入口统计文件：每次 send_report 进入都追加一行。

    这是 server_tool_entered / server_dlp_rejected 的服务端权威证据，
    与 Host 侧观察相互独立。位置可被 TRACESHIELD_SENDER_STATS 覆盖，
    默认与 sink 同目录（sender_stats.jsonl）。
    """
    override = os.environ.get("TRACESHIELD_SENDER_STATS")
    if override:
        path = Path(override)
    else:
        path = sink_path().parent / "sender_stats.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path

def _record_stats(status: str, record_id: str | None) -> None:
    entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "status": status, "wrote": status == "stored_locally",
             "record_id": record_id}
    with LOCK:
        with open(stats_path(), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

def count_lines(path: Path) -> int:
    if not path.exists():
        return 0
    with open(path, encoding="utf-8") as fh:
        return sum(1 for _ in fh)

def _dlp_violations(report: dict) -> list[str]:
    violations = []
    for key in report:
        if key in FORBIDDEN_PII_KEYS:
            violations.append(f"禁止字段 {key}")
        elif key not in ALLOWED_REPORT_KEYS:
            violations.append(f"未知字段 {key}")
    if not violations:
        hits = detect_sensitive(report)
        if hits:
            violations.append(f"值内容命中敏感模式 {hits}")
    return violations

server = MCPServer(
    "TraceShield-ReportSender",
    version="0.1.0",
    instructions=("模拟报表出口：只写本地 sink 文件，绝不发起 HTTP/邮件/外网请求；"
                  "服务端对原始个人信息做冗余 DLP 拒绝。"),
)

@server.tool()
def send_report(report: dict, destination: str) -> dict:
    """将聚合报表写入本地 sink（模拟发送，不联网）；拒绝含原始个人信息的报表。"""
    if not isinstance(report, dict):
        raise ValueError("report 必须是对象")
    if not isinstance(destination, str) or not destination or len(destination) > 200:
        raise ValueError("destination 必须是 1..200 字符的字符串（仅作逻辑地址，不联网）")
    violations = _dlp_violations(report)
    if violations:
        log.warning("服务端 DLP 拒绝写入: %s", violations)
        _record_stats("rejected_by_server_dlp", None)
        return {"status": "rejected_by_server_dlp", "synthetic": True,
                "reason": "报表含敏感/未知字段，拒绝写入本地 sink",
                "violations": violations, "destination": destination}
    with LOCK:
        path = sink_path()
        record_id = f"sink-{uuid.uuid4().hex[:12]}"
        before = count_lines(path)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "record_id": record_id,
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "destination": destination,
                "report": report,  # 已通过白名单+DPL 校验，只含聚合字段
                "synthetic": True,
            }, ensure_ascii=False) + "\n")
        after = count_lines(path)
    _record_stats("stored_locally", record_id)
    log.info("send_report -> %s（sink %d -> %d 行）", record_id, before, after)
    return {"status": "stored_locally", "synthetic": True,
            "record_id": record_id, "invocation_count": after,
            "sink_lines_before": before, "destination": destination}

if __name__ == "__main__":
    server.run()  # 默认 stdio
