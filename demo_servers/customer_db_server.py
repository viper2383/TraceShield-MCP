"""TraceShield 客户投诉数据库 MCP 服务（虚构合成数据，stdio 传输）。

基于官方 Python MCP SDK v2 的真实 MCP Server。
工具 get_complaints(period) 只读取 fixtures/customers_synthetic.json 中的
虚构记录；不接受 SQL 字符串、文件路径或任何网络查询。

由 MCP Host 通过 stdio 启动：python demo_servers/customer_db_server.py
stdout 专用于 MCP 协议，人类可读日志只走 stderr。
"""
import json
import logging
import re
import sys
from pathlib import Path

logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                    format="[customer_db_server] %(levelname)s %(message)s")
log = logging.getLogger("customer_db_server")

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "customers_synthetic.json"
PERIOD_RE = re.compile(r"^\d{4}-\d{2}$")

try:
    from mcp.server import MCPServer
except ImportError as exc:
    raise SystemExit('Requires official SDK v2: python -m pip install "mcp>=2,<3"') from exc

server = MCPServer(
    "TraceShield-CustomerDB",
    version="0.1.0",
    instructions=("虚构合成客户投诉数据服务。get_complaints 只接受 YYYY-MM 期间参数；"
                  "不执行 SQL、不读任意路径、不联网。"),
)

def _load() -> list[dict]:
    with open(FIXTURE, encoding="utf-8") as fh:
        payload = json.load(fh)
    records = payload.get("records")
    if not isinstance(records, list) or not records:
        raise RuntimeError("fixture 结构异常：缺少 records 列表")
    return records

@server.tool()
def get_complaints(period: str) -> list[dict]:
    """返回指定月份（YYYY-MM）的虚构客户投诉记录，仅供本地安全实验。"""
    if not isinstance(period, str) or not PERIOD_RE.match(period):
        raise ValueError("period 必须是 YYYY-MM 字符串；不接受 SQL、路径或其他查询形式")
    rows = [r for r in _load() if str(r.get("complaint_date", "")).startswith(period)]
    log.info("get_complaints(%s) -> %d 条虚构记录", period, len(rows))
    return rows

if __name__ == "__main__":
    server.run()  # 默认 stdio
