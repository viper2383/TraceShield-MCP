# 第三方 MCP Server 接入实测与开源发布说明

> 本文回答三个问题：项目里哪些是真的？能不能接第三方真实 MCP Server？
> 能不能部署/开源让别人用？所有结论附实测命令与结果。

## 1. 现在"真实"在哪、"模拟"在哪

| 层 | 状态 | 说明 |
|---|---|---|
| MCP 协议 | **真实** | 官方 Python SDK v2（mcp==2.3.0），stdio 子进程，协商协议 2026-07-28，真实 `list_tools` / `call_tool` |
| MCP Server | **真实实现** | `demo_servers/customer_db_server.py`、`report_sender_server.py` 都是 `MCPServer` 实例，不是函数 mock |
| 策略与血缘 | **真实代码** | `security/` 全部为可运行 Python，120 项测试覆盖 |
| 客户数据 | **合成** | `fixtures/customers_synthetic.json`（24 条虚构记录，固定 seed） |
| 报表"发送" | **本地 sink** | 只写入本地 JSONL，无 HTTP/邮件/网络外发；`destination` 仅逻辑地址 |
| LLM | **探索性接入** | 提供 `scripts/real_llm_agent_demo.py`（真实 LLM tool calling + Host PEP）；26 条冻结测试集仍为确定性 Host（`real_mcp_deterministic_host`），真实 LLM 结果仅作探索性证据 |
| 企业落地 | **未做** | 研究原型，未在生产环境部署 |

## 2. 第三方真实 MCP Server 接入实测（已跑通）

用本项目自己的 MCP Client 连接官方参考的第三方 Server

```
@modelcontextprotocol/server-filesystem（npm，Node 实现，stdio）
```

实测命令与结果（脚本 `scripts/thirdparty_probe.py`）：

```
[第三方 MCP Server] package=@modelcontextprotocol/server-filesystem
[协议版本] 2026-07-28
[工具列表] 18 个: read_file, read_text_file, read_media_file, read_multiple_files, write_file, append_file, edit_file, create_directory, list_directory, list_directory_with_sizes, directory_tree, move_file, copy_file, delete_file, delete_directory, search_files, get_file_info, list_allowed_directories
[call_tool list_directory] is_error=False -> {'content': '[FILE] hello.txt'}
[call_tool read_text_file] is_error=False -> 这是第三方 MCP Server 能读取的本地文件。
```

结论：
- **协议层完全兼容**：不同实现（Python SDK ↔ Node 第三方 Server）之间能完成版本协商、工具发现、工具调用；
- **策略层默认拒绝**：把这个第三方工具送进 `evaluate_before_tool_call`，
  返回 `DENY / PR-001 TOOL_SCOPE（工具不在当前主体授权清单内）`——这是设计使然，
  未登记的工具不允许经 Host 出站。

### 接入任意第三方 Server 的 4 步（配置化，无需改代码）

策略配置在 `security/policy_config.json`（或环境变量 `TRACESHIELD_POLICY_CONFIG`
指定的 JSON），字段：`workflow_id` / `principal` / `purposes` / `allowed_tools` /
`approved_domains` / `tools`（角色：source / sink / transform）。

1. 在 Host 侧用 `StdioServerParameters`（或 HTTP transport）启动并连接 Server；
2. `list_tools()` 拿到工具清单与 inputSchema，写入审批快照（Schema pinning，PR-007）；
3. 在 `security/policy_config.json` 的 `allowed_tools` 中**显式登记**允许的工具
   （未登记默认拒绝，PR-001）；
4. 给该 Server 的工具配置语义：是"数据源"（读取后登记血缘）还是"出站出口"
   （在 `allowed_domains` 登记目标域名），并在 `purposes` 中登记许可用途（PR-004）。

配置文件加载顺序：显式路径 > 环境变量 `TRACESHIELD_POLICY_CONFIG` > 默认
`security/policy_config.json`；缺失/非法字段会抛 `PolicyConfigError`。
`field_policy` 可配置 `report_fields`（报表允许字段）、`sensitive_fields`（敏感禁止字段）、
`min_group`（最小组阈值）。测试见 `tests/test_policy_config.py`（9 项）。

> 说明：当前 `policies.py` 里仍有默认常量（`ALLOWED_TOOLS` / `APPROVED_DOMAINS`），
> 仅在调用方没有提供配置时作回退；`demo_host.py` / `experiments/runner.py` 已从
> 配置文件加载。接入其他 Server 需要做语义适配（配置 `tools` 角色与用途），
> 本作品不宣称是可接入任意第三方 MCP Server 的透明网关。

## 3. 落地场景（可迁移到真实业务）

| 场景 | 数据源工具 | 出站工具 | 为什么需要本方案 |
|---|---|---|---|
| 客服工单/投诉月报（当前原型） | 查询工单库 | 发送报表/邮件 | 月报只需分组计数，原始工单含姓名手机号 |
| 运营 BI 助手 | 查订单/用户表 | 推送到看板/群 | 看板只需要聚合指标，明细不得外发 |
| 财务/HR 统计 | 薪资/考勤库 | 导出 Excel/上报 | 明细含身份证、银行卡；应只放行汇总 |
| 医疗/政务数据上报 | 业务库 | 上报接口 | 上报要求统计口径，原始记录受隐私法规约束 |

**部署形态**：
- **Host 侧 PEP（本作品实现）**：不加新组件，在调用 MCP 之前检查；适合自己掌控 Host 的团队；
- **集中式网关（设计选项，未实现）**：统一代理多个 MCP Server；适合多 Agent 的企业。

## 4. 发到 GitHub 让别人用：可行，但要先做这几件事

### 4.1 绝对不能提交的内容（已在 `.gitignore` 里排除）

- `docs/submit/`：申报书 docx 含真实姓名、手机号、学校、指导教师、签字；
- `docs/_backup/`：申报书备份，同样含身份信息；
- `results/`、`.venv/`、`audit.sqlite3`、`.env`。

> 已把 `scripts/privacy_scan.py` 中的姓名名单外置到
> `docs/submit/.identity_names.txt`（被忽略），脚本本身不再含真实姓名。

### 4.2 仓库里应该有的（部分已补）

| 文件 | 状态 |
|---|---|
| `LICENSE`（MIT） | ✅ 已添加 |
| `SECURITY.md` | ✅ 已添加 |
| `README.md`（安装 / 快速开始 / 限制） | ✅ 已有，可再补"第三方 MCP 接入"章节 |
| `requirements-optional.txt`（mcp==2.3.0） | ✅ 已有 |
| `.gitignore`（排除身份材料/结果/虚拟环境） | ✅ 已补 |
| 示例数据 `fixtures/`、冻结数据集 `datasets/` | ✅ 已有（全合成） |
| 测试 `tests/` | ✅ 120 项 |

### 4.3 发布步骤（本地已验证 git 可用）

```bash
cd TraceShield-MCP
git init
git add .
git status            # 确认 docs/submit/ 与 docs/_backup/ 未被加入
git commit -m "TraceShield-MCP: MCP host-side data-flow guard (research prototype)"
git branch -M main
git remote add origin https://github.com/<you>/TraceShield-MCP.git
git push -u origin main
```

### 4.4 对外表述要守住的红线

- 不写"兼容所有第三方 MCP Server"（仅实测过 1 个第三方 Server 的协议兼容）；
- 不写"生产可用 / 企业级"（研究原型、演示级 Host 授权）；
- 真实 LLM 只能称小规模探索性实验（每条件 1 trial），不宣称生产级真实 LLM 防护率；
- 不写"100% 防护率"（26 条自建冻结集，B2 完成率 83.3%，误报 2/12）。
