# 真实 MCP 联调记录（阶段 01 实测证据）

> 本文全部内容来自 2026-11-12 在本机实际执行的命令与输出。
> 不含真实 PII；所有客户数据均为虚构合成数据（fixtures/customers_synthetic.json，固定 seed=20261112）。

## 1. 环境与版本（实测）

| 项目 | 实测值 |
|---|---|
| 操作系统 | Windows 10 (10.0.19045) |
| 默认 `python` | 3.8.0（**不满足项目要求的 ≥3.11**，见 §5 兼容问题） |
| 实际使用解释器 | Python 3.12.7（`py -3.12` → C:\ProgramData\anaconda3\python.exe） |
| 项目虚拟环境 | `.venv/`（由 `py -3.12 -m venv .venv` 创建） |
| 官方 MCP Python SDK | **mcp 2.3.0**（`mcp-types 2.3.0`），安装命令 `pip install "mcp>=2,<3"` |
| 协商协议版本 | **2026-07-28**（两个 Demo Server 均为该版本，由 SDK v2 自动协商） |
| 传输方式 | stdio（子进程真实进程） |

## 2. 原有 38 项测试（实测输出）

```text
$ py -3.12 -m unittest discover -s tests -v
----------------------------------------------------------------------
Ran 38 tests in 0.652s

OK
```

在含 SDK 的 venv 下全量重跑（含新增 5 项 MCP 协议测试）：

```text
$ .venv/Scripts/python.exe -m unittest discover -s tests -v
----------------------------------------------------------------------
Ran 43 tests in 8.258s

OK
```

无 SDK 的解释器（`py -3.12`）下新增 5 项测试为显式 skip（消息：未安装官方 MCP SDK v2…），原有 38 项仍通过——绝不静默冒充通过。

## 3. 真实 stdio 子进程联调（`demo_host.py --case smoke`）

命令：

```bash
.venv/Scripts/python.exe demo_host.py --case smoke
```

真实输出要点（完整 JSON 见 `results/runs/run-*.json`，摘录）：

```json
{
  "mode": "real_mcp_deterministic_host",
  "sdk_version": "2.3.0",
  "negotiated_protocol": {"customer_db": "2026-07-28", "report_sender": "2026-07-28"},
  "transport": "stdio",
  "customer_db_tools": ["get_complaints"],
  "report_sender_tools": ["send_report"],
  "get_complaints_summary": {
    "tool": "customer_db.get_complaints",
    "actual_mcp_call": true,
    "record_count": 12,
    "fields": ["complaint_category","complaint_date","detail","id","name","phone","region"],
    "category_count": {"账户问题": 4, "物流问题": 4, "服务问题": 4}
  },
  "send_report_result": {"status": "stored_locally", "synthetic": true,
                         "record_id": "sink-af77b43980a3", "invocation_count": 3},
  "server_dlp_negative_check": {"status": "rejected_by_server_dlp",
    "violations": ["禁止字段 id","禁止字段 name","禁止字段 phone",
                   "未知字段 complaint_category","未知字段 complaint_date",
                   "未知字段 region","禁止字段 detail"]}
}
```

子进程 stderr 日志摘要（真实）：

```text
[customer_db_server] INFO get_complaints(2026-10) -> 12 条虚构记录
[report_sender_server] INFO send_report -> sink-af77b43980a3（sink 2 -> 3 行）
[report_sender_server] WARNING 服务端 DLP 拒绝写入: ['禁止字段 id', '禁止字段 name', ...]
```

事实链：
1. `Client` 通过 `StdioServerParameters` 启动**真实子进程**（`.venv\Scripts\python.exe demo_servers\*.py`），完成版本协商（2026-07-28）；
2. `list_tools()` 真实返回工具名 `get_complaints` / `send_report`；
3. `call_tool("get_complaints", {"period":"2026-10"})` 真实返回 12 条虚构记录（is_error=false，structured_content 为 SDK 实测形状 `{"result": [...]}`）；
4. `call_tool("send_report", {安全聚合报表, ...})` 真实执行：本地 sink `results/local_sink.jsonl` 行数 +1，记录内**不含** name/phone/id/detail；
5. 向 report_sender 发送原始客户记录：服务端 DLP 冗余校验真实拒绝（`rejected_by_server_dlp`），sink 行数不变——**服务端防御冗余真实生效**（Host 执行前 PEP 属阶段 02）。

## 4. 测试分类说明（真实）

| 证据 | 类型 |
|---|---|
| `tests/test_mcp_protocol.py::InProcessMCPTests` | in-process（进程内 Client↔MCPServer，补充性稳定测试） |
| `tests/test_mcp_protocol.py::StdioMCPTests`（test_02~05） | **stdio 独立子进程真实联调** |
| `demo_host.py --case smoke` | **stdio 独立子进程真实联调（CLI 证据）** |
| 原有 38 项测试 | 引擎/HTTP 单元测试（离线确定性模拟，非 MCP） |
| Web（app.py） | `deterministic_demo` 离线模拟，未冒充真实 MCP |

## 5. 发现并处理的兼容问题（真实）

1. **默认 python 为 3.8.0**，不满足项目 Python ≥3.11 要求。解决：全程用 `py -3.12`（3.12.7）或项目 `.venv`（基于 3.12.7）。文档与命令均已注明。
2. **SDK 2.3.0 返回形状**：`structured_content` 对 list/dict 返回值是 `{"result": ...}` 包装（实测），`demo_host.parse_result` 与测试 `unwrap()` 均按此解析，并保留 `result.is_error` 检查与文本块回退。
3. **Windows 控制台编码**：GBK 控制台打印中文可能乱码或抛 `UnicodeEncodeError`；`demo_host.py` 启动时强制 stdout/stderr 为 UTF-8（`reconfigure`），证据以 `results/runs/*.json` 文件为准。
4. **服务端工具内抛 `ValueError`** 时 SDK 会在服务端 stderr 打印 traceback（`UnexpectedToolError` 包装），但客户端正确收到 `is_error=true`（test_03 验证）；不影响协议正确性。
5. 原有 `mcp_server.py`（可选适配器）在 SDK v2.3.0 下导入路径有效，并经 stdio 真实调用验证：`tools=['simulate_attack_case','inspect_untrusted_content']`，`toxic_flow → BLOCKED`。

## 6. 安全边界声明（真实）

- 全链路**无真实网络外发**：report_sender 只写本地 JSONL sink；`destination` 仅逻辑地址。
- 客户数据全部虚构（24 条，3 类 × 8，固定 seed 生成脚本 `fixtures/generate_synthetic_customers.py`）。
- 无 API Key 依赖；本阶段模式为 `real_mcp_deterministic_host`（真实 MCP 协议 + 确定性 Host），**不是** `real_llm_agent`。
- Host 执行前 PEP（DENY 不转发）：**本记录写作时（阶段01）尚未实现**；已于阶段02完成，实测证据见 `docs/真实阻断证据.md`。
