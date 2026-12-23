# 阶段 01｜工程体检 + 官方 MCP SDK v2 真正联调

**本阶段只做这件事，完成后停止，先不要做 UI 重构或完整实验系统。**

## 本阶段为什么重要

赛事把“完成程度”列为初赛评审重点。当前项目能在 Web 上模拟防护，但还缺少 MCP v2 客户端真实调用 MCP Server 的证据。目标是把“HTTP 页面演示”与“真实 stdio MCP 协议”分清楚。

## 输入与准备

先读 `ZCODE_MASTER_v3.md`、`specs/接口与数据契约.md`、`README.md`、`engine.py`、`mcp_server.py`、`tests/`。确认现有程序能运行。

执行并保存输出：

```bash
python --version
python -m unittest discover -s tests -v
python -c "import importlib.util; print(importlib.util.find_spec('mcp'))"
```

如 SDK 未安装，按官方文档在隔离 venv 中安装：
```bash
python -m venv .venv
# macOS/Linux: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install "mcp>=2,<3"
python -m pip show mcp
```
若安装失败：给出 stderr、能运行的模拟 Web 版本，不准虚构协议联调成功。

## 新增的最小功能

1. 用官方 v2 `MCPServer` 构造两个 Demo Server：
   - `demo_servers/customer_db_server.py`
   - `demo_servers/report_sender_server.py`
2. `customer_db_server.py` 使用合成 `fixtures/customers_synthetic.json`，至少注册 `get_complaints(period: str)`，只能返回本地虚构客户数据，不接受 SQL 字符串与真实网络查询。
3. `report_sender_server.py` 注册 `send_report(report: dict, destination: str)`，只写入隔离的本地 `results/local_sink.jsonl` 或测试临时目录，不允许 `requests`/`httpx`/`urllib`/socket 发送出站请求。保存计数/结果供测试读取，避免每次运行被覆盖。
4. 新增 `demo_host.py`：先以官方 `Client` 真正连接 SDK Server，`await client.list_tools()`、`await client.call_tool(...)`。至少进行一次 stdio 子进程真实调用；可以另加 in-process 单元测试用于稳定测试。
5. `demo_host.py --case smoke` 输出：
   - MCP SDK 包版本
   - 协商得到的协议版本
   - 客户数据库工具名
   - 报表发送工具名
   - 至少一次工具返回结果的数据结构概要（不打印原始个人字段）
   - 当前的执行模式：`real_mcp_deterministic_host`。
6. 根据真实 SDK 的 return 类型检查 `result.is_error`，可选 `result.structured_content`，不要假设每条 `content` 都是 TextContent。
7. 现有 `python app.py` 必须继续可用。保持原 Web 是 `deterministic_demo`。

## SDK 常见坑（不要乱猜）

官方 v2 文档：
- https://py.sdk.modelcontextprotocol.io/
- https://py.sdk.modelcontextprotocol.io/client/
- https://py.sdk.modelcontextprotocol.io/client/transports/
- https://py.sdk.modelcontextprotocol.io/protocol-versions/

- 推荐 `from mcp.server import MCPServer`；`from mcp import Client`。
- MCPServer `run()` 默认是 stdio；不能在 stdout 打人类调试日志以免破坏协议。用 logging 写到 stderr。
- v2 Client 默认自动协商版本，较新的 `2026-07-28` 无旧式 `initialize` 握手；不要按旧博客盲目调用过时 API。
- 如果想用 `StdioServerParameters`，先按官方 API 文档确认 import 和构造参数，再实际运行验证。
- 不要把 `Client(mcp)` 的进程内测试叫作“外部进程联调成功”；必须有真实 stdio 子进程测试。
- 如果要用 HTTP，可作为后续选项，但 P0 先选 stdio，减少网络配置复杂度。

## 测试和验收

增加 `tests/test_mcp_protocol.py`（有 SDK 时测试；无 SDK 时仅明确 skip，不得偷偷声明 pass）。

**必须给出以下证据**：
- `python -m unittest discover -s tests -v` 原有 38 项仍通过；
- Python SDK v2 依赖版本可查询；
- `python demo_host.py --case smoke` 实际调用成功并显示工具列表；
- 报表 Server 在独立 MCP 客户端中能响应一条只有虚构内容的安全报表请求；
- `docs/真实MCP联调记录.md` 包含命令、stdout/stderr 摘要、工具列表和协商版本（不得写入真实 PII）；
- no API Key 依旧可以演示。

## 本阶段结束反馈

输出：
1. PASS/PARTIAL/FAIL；
2. 新增和修改的文件列表；
3. 实际运行命令与真实输出；
4. 是“stdio 真实调用”还是“in-process 测试”；
5. 发现的兼容问题；
6. 不要提前进入第02阶段，等待下一条指令。
