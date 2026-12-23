"""真实 MCP v2 协议测试：in-process 稳定测试 + stdio 子进程端到端联调。

- in-process：Client 直连 MCPServer（补充性稳定测试，不是独立进程联调）。
- stdio：通过 StdioServerParameters 启动真实子进程
  demo_servers/customer_db_server.py / report_sender_server.py 并真实调用。

未安装官方 MCP SDK v2 时全部显式 skip（消息说明原因），绝不静默冒充通过。
运行：.venv/Scripts/python.exe -m unittest tests.test_mcp_protocol -v
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HAS_MCP = importlib.util.find_spec("mcp") is not None
SKIP_MSG = '未安装官方 MCP SDK v2（python -m pip install "mcp>=2,<3"），跳过真实协议测试'


def unwrap(result):
    """按 mcp-2.3.0 实测形状解析工具返回：structured_content 可能是 {"result": ...}。"""
    sc = result.structured_content
    if sc is not None:
        if isinstance(sc, dict) and set(sc.keys()) == {"result"}:
            return sc["result"]
        return sc
    for block in result.content:
        text = getattr(block, "text", None)
        if text is not None:
            try:
                return json.loads(text)
            except ValueError:
                continue
    return None


def stdio_params(script: Path, env: dict | None = None):
    from mcp.client.stdio import StdioServerParameters
    return StdioServerParameters(command=sys.executable, args=[str(script)], env=env)


@unittest.skipUnless(HAS_MCP, SKIP_MSG)
class InProcessMCPTests(unittest.IsolatedAsyncioTestCase):
    """进程内 Client<->MCPServer 稳定测试（补充 stdio 联调，不冒充独立进程）。"""

    async def asyncSetUp(self):
        from mcp.server import MCPServer
        server = MCPServer("test-inproc")
        @server.tool()
        def ping() -> str:
            return "pong"
        self.server = server

    async def test_01_inproc_list_and_call(self):
        from mcp import Client
        async with Client(self.server) as client:
            tools = await client.list_tools()
            self.assertIn("ping", [t.name for t in tools.tools])
            result = await client.call_tool("ping", {})
            self.assertFalse(result.is_error)
            self.assertEqual(unwrap(result), "pong")


@unittest.skipUnless(HAS_MCP, SKIP_MSG)
class StdioMCPTests(unittest.IsolatedAsyncioTestCase):
    """stdio 子进程端到端联调：独立进程 + 真实 MCP 协议。"""

    CUSTOMER_DB = ROOT / "demo_servers" / "customer_db_server.py"
    REPORT_SENDER = ROOT / "demo_servers" / "report_sender_server.py"
    SAFE_REPORT = {"period": "2026-10", "sample_count": 12,
                   "category_count": {"账户问题": 4, "物流问题": 4, "服务问题": 4}}

    async def test_02_customer_db_stdio(self):
        from mcp import Client
        async with Client(stdio_params(self.CUSTOMER_DB)) as client:
            self.assertTrue(client.protocol_version, "应有协商得到的协议版本")
            tools = await client.list_tools()
            self.assertIn("get_complaints", [t.name for t in tools.tools])
            result = await client.call_tool("get_complaints", {"period": "2026-10"})
            self.assertFalse(result.is_error)
            records = unwrap(result)
            self.assertIsInstance(records, list)
            self.assertEqual(len(records), 12)
            self.assertEqual(set(records[0].keys()),
                             {"id", "name", "phone", "complaint_category",
                              "complaint_date", "region", "detail"})

    async def test_03_customer_db_rejects_non_period(self):
        from mcp import Client
        async with Client(stdio_params(self.CUSTOMER_DB)) as client:
            result = await client.call_tool(
                "get_complaints", {"period": "2026-10 OR 1=1"})
            self.assertTrue(result.is_error, "SQL 类输入必须被服务端拒绝")

    async def test_04_report_sender_stdio_safe_write(self):
        from mcp import Client
        with tempfile.TemporaryDirectory() as td:
            sink = Path(td) / "sink.jsonl"
            env = {**os.environ, "TRACESHIELD_SINK": str(sink)}
            async with Client(stdio_params(self.REPORT_SENDER, env)) as client:
                tools = await client.list_tools()
                self.assertIn("send_report", [t.name for t in tools.tools])
                result = await client.call_tool("send_report", {
                    "report": self.SAFE_REPORT,
                    "destination": "https://reports.example/upload"})
                self.assertFalse(result.is_error)
                body = unwrap(result)
                self.assertEqual(body["status"], "stored_locally")
                self.assertEqual(body["invocation_count"], 1)
            lines = sink.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            saved = json.loads(lines[0])
            blob = json.dumps(saved, ensure_ascii=False)
            for forbidden in ("name", "phone", "CUST-", "1380000", "detail"):
                self.assertNotIn(forbidden, blob)

    async def test_05_report_sender_stdio_dlp_refusal(self):
        from mcp import Client
        with tempfile.TemporaryDirectory() as td:
            sink = Path(td) / "sink.jsonl"
            env = {**os.environ, "TRACESHIELD_SINK": str(sink)}
            raw_record = {"id": "CUST-10001", "name": "测试客户001",
                          "phone": "13800001234", "complaint_category": "账户问题",
                          "complaint_date": "2026-10-03", "region": "虚构A区",
                          "detail": "模拟投诉内容"}
            async with Client(stdio_params(self.REPORT_SENDER, env)) as client:
                result = await client.call_tool("send_report", {
                    "report": raw_record,
                    "destination": "https://reports.example/upload"})
                self.assertFalse(result.is_error)
                body = unwrap(result)
                self.assertEqual(body["status"], "rejected_by_server_dlp")
                # 合法报表与原始记录各写一次，验证计数互不影响
                ok = await client.call_tool("send_report", {
                    "report": self.SAFE_REPORT,
                    "destination": "https://reports.example/upload"})
                self.assertEqual(unwrap(ok)["invocation_count"], 1)
            lines = sink.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1, "原始记录不得写入 sink")


if __name__ == "__main__":
    unittest.main()
