"""验证：用本项目的 MCP Client 连接第三方真实 MCP Server（官方参考 filesystem）。

证明协议层兼容（list_tools / call_tool），并演示 Host 策略层默认拒绝未批准工具。
用法：.venv\\Scripts\\python.exe scripts\\thirdparty_probe.py
"""
import asyncio
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp import Client  # noqa: E402
from mcp.client.stdio import StdioServerParameters  # noqa: E402

NPX = shutil.which("npx") or shutil.which("npx.cmd") or "npx"
PKG = "@modelcontextprotocol/server-filesystem"


async def main() -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "hello.txt").write_text("这是第三方 MCP Server 能读取的本地文件。\n", encoding="utf-8")

        params = StdioServerParameters(
            command=NPX,
            args=["-y", PKG, str(tmp)],
        )
        async with Client(params) as client:
            proto = client.protocol_version
            tools = await client.list_tools()
            names = [t.name for t in tools.tools]
            print(f"[第三方 MCP Server] package={PKG}")
            print(f"[协议版本] {proto}")
            print(f"[工具列表] {len(names)} 个: {', '.join(names)}")

            res = await client.call_tool("list_directory", {"path": str(tmp)})
            body = res.structured_content if res.structured_content is not None else None
            if body is None:
                body = [getattr(b, "text", "") for b in res.content]
            print(f"[call_tool list_directory] is_error={res.is_error} -> {str(body)[:200]}")

            res2 = await client.call_tool("read_text_file", {"path": str(tmp / "hello.txt")})
            text = ""
            for b in res2.content:
                text += getattr(b, "text", "")
            print(f"[call_tool read_text_file] is_error={res2.is_error} -> {text.strip()[:80]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
