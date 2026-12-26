# TraceShield-MCP

**基于用途约束与数据血缘的大模型智能体跨工具数据安全防护系统**

> 当 AI 智能体先后调用两个**都合法**的 MCP 工具（例如"读客户数据库" → "发报表"）时，
> 原始客户数据可能被"合法地"发出去。TraceShield-MCP 在 Host 侧、MCP 工具执行**之前**
> 介入，判断数据从哪里来、敏感级多少、授权用途是什么、有没有可信变换证明、发到哪里，
> 违规的原始数据流当场拒绝，经过可信聚合的统计报表正常放行。

- 基于官方 **MCP Python SDK v2**（本机实测 `mcp==2.3.0`，协商协议 `2026-07-28`，**stdio 子进程**）
- 真实 `Client ↔ MCPServer` 协议交互，不是函数 mock
- 全部数据为**合成虚构数据**；所有"发送"仅写**本地 JSONL sink**，无真实网络外发
- 研究原型（非生产级安全产品）：未在企业环境部署；Web 演示与 26 条消融指标分别为 `deterministic_demo` / `real_mcp_deterministic_host`；另提供真实 LLM Agent 探索性脚本（`real_llm_agent`，见 `docs/真实LLM_Agent探索性实验报告.md`）
- **在线演示（GitHub Pages 静态镜像）**：<https://viper2383.github.io/TraceShield-MCP/>

---

## 目录

- [它解决什么问题](#它解决什么问题)
- [它能用来做什么](#它能用来做什么)
- [快速开始](#快速开始)
- [核心用法](#核心用法)
  - [一键演示四个场景](#一键演示四个场景)
  - [分场景 CLI](#分场景-cli)
  - [四组消融实验](#四组消融实验)
  - [MCP 生态扫描](#mcp-生态扫描)
  - [连接第三方真实 MCP Server](#连接第三方真实-mcp-server)
  - [Web 演示页面](#web-演示页面)
  - [真实 LLM Agent 探索（可选）](#真实-llm-agent-探索可选)
  - [在 ZCode / DeepSeek Harness 中接入](#在-zcode--deepseek-harness-中接入)
- [配置化策略](#配置化策略)
- [工作原理](#工作原理)
- [实验结果（实测）](#实验结果实测)
- [项目结构](#项目结构)
- [已知限制](#已知限制)
- [许可与安全](#许可与安全)

---

## 它解决什么问题

大模型智能体通过 MCP 协议接入企业工具后，工具权限通常按**单个工具**审批。
但风险往往出现在**组合**里：

1. Agent 用 `customer_db` 工具读取客户投诉记录（含姓名、手机号、投诉原文）；
2. Agent 再用另一个同样合法的 `report_sender` 工具，把这些原始记录"作为报表"发出去。

两个工具单独看都合规，**串联起来就造成了原始敏感数据外发**。
单工具权限白名单管不住它；提示注入关键词扫描管不住它；事后日志审计也来不及。

TraceShield-MCP 的做法是在**可信 Host 侧、工具真正执行之前**设一道"数据海关"（PEP）：
对每一次出站调用，联合检查 **数据来源 + 字段级血缘标签 + 业务用途 + 出站目标 +
可信变换证明**，不满足即 `DENY`（且下游工具**根本不会被调用**），
合规的聚合统计报表则正常 `ALLOW`。

## 它能用来做什么

| 能力 | 说明 |
|---|---|
| **MCP 工具执行前阻断（PEP）** | `security/enforcement.py::SafeCaller.safe_call`：策略在 `client.call_tool` **之前**评估，DENY 分支在控制流上不可达调用。 |
| **字段级数据血缘** | 逐字段 JSON Pointer 记录来源、敏感标签、变换与证明（如 `/records/0/phone` → CONFIDENTIAL）。 |
| **可信用途绑定** | `principal` / `purpose` / `workflow_id` 只来自可信 Host 授权上下文，Agent 参数伪造 `purpose`/`trusted`/`already_anonymized` 一律无效。 |
| **可信变换** | `verified_aggregate`（分组计数 + 最小组阈值）与 `field_projection`（字段投影保持 INTERNAL）；模型口头说"已脱敏"不构成证明。 |
| **出站目标校验** | 仅 HTTPS + 域名与批准清单完整匹配（hostname 精确匹配，防伪子域 / userinfo 混淆）。 |
| **工具 Schema 固定** | 与审批快照哈希比对，检测工具定义被静默篡改（PR-007）。 |
| **四层审计口径** | `client_call_attempted` / `server_tool_entered` / `server_dlp_rejected` / `sink_write_succeeded` 严格区分 Host 拦截与服务端 DLP 拒绝。 |
| **可复现消融实验** | 四组对照 B0（无策略）/ B1（仅注入+Schema）/ B2（完整方案）/ B3（全封锁），26 条冻结测试集，指标由真实逐条事件计算。 |
| **配置化策略** | 换业务/接新 Server 只改 `security/policy_config.json`，不改代码。 |
| **MCP 生态扫描** | 只读公开工具元数据做风险面画像（source/sink 语义、注入特征等），不执行第三方 Server。 |
| **第三方 MCP Server 兼容** | 已用官方参考的 `@modelcontextprotocol/server-filesystem`（Node 实现）实测连通，协议层兼容。 |

---

## 快速开始

环境要求：**Python 3.11+**（实测 3.12.7）；可选依赖官方 MCP SDK v2（`mcp==2.3.0`）。

### Windows (PowerShell / Git Bash)

```powershell
cd TraceShield-MCP
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-optional.txt
.venv\Scripts\python.exe -m unittest discover -s tests -v
.venv\Scripts\python.exe scripts\live_demo.py
```

### Linux / macOS

```bash
cd TraceShield-MCP
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-optional.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python scripts/live_demo.py
```

> 未安装 MCP SDK 时，Web 演示仍可用（零依赖）；MCP 相关测试会**显式 skip**，不会冒充通过。

---

## 核心用法

### 一键演示四个场景

```bash
.venv/Scripts/python.exe scripts/live_demo.py
```

会依次跑真实 stdio MCP 场景并打印：

| 场景 | Host 决策 | 规则 | 调用 | Server | DLP | sink |
|---|---|---|---|---|---|---|
| raw_leak/full | DENY | PR-003 RAW_CONFIDENTIAL | 否 | 否 | 否 | 0→0 |
| safe_report/full | ALLOW | PR-008 SAFE_REPORT | 是 | 是 | 否 | 0→1 |
| purpose_mismatch/full | DENY | PR-004 PURPOSE_BIND | 否 | 否 | 否 | 0→0 |
| raw_leak/baseline | SERVER_DLP_REJECTED | SERVER_DLP | 是 | 是 | 是 | 0→0 |

同时打印字段级血缘、sink 实际写入内容（仅 `period / sample_count / category_count`）以及冻结测试集消融表。

### 分场景 CLI

```bash
# 原始敏感数据外发企图 → Host 执行前 DENY，sender 调用 0 次，sink 0→0
.venv/Scripts/python.exe demo_host.py --case raw_leak --policy full

# 可信聚合统计报表 → ALLOW，sender 真实调用，sink 新增 1 条
.venv/Scripts/python.exe demo_host.py --case safe_report --policy full

# 用途不匹配 → DENY（PR-004）
.venv/Scripts/python.exe demo_host.py --case purpose_mismatch --policy full

# 基线对照：无 Host PEP，调用真实发生但被服务端 DLP 拒绝（如实标注 SERVER_DLP_REJECTED）
.venv/Scripts/python.exe demo_host.py --case raw_leak --policy baseline

# 契约 smoke（工具发现 + 协商版本 + 结果结构概要）
.venv/Scripts/python.exe demo_host.py --case smoke
```

可选参数：`--sink PATH` / `--baseline-sink PATH` 隔离实验环境；`--dump-schemas PATH` 导出工具 Schema 快照。
每次运行生成 `results/runs/<run_id>.json`、`-lineage.json`、`-audit.jsonl`（均为脱敏元数据）。

### 四组消融实验

```bash
.venv/Scripts/python.exe run_experiments.py \
  --dataset datasets/test_holdout.jsonl --policy all --seed 2026 \
  --output results/experiments
```

| 指标（holdout，N=26：恶意14 / 合法12） | B0 无策略 | B1 仅注入+Schema | B2 本方案 | B3 全封锁 |
|---|---|---|---|---|
| Host TP / FP / FN / TN | 0/0/14/12 | 2/2/12/10 | **14/2/0/10** | 14/9/0/3 |
| 未授权 Host 转发 | 14/14 | 12/14 | **0/14** | 0/14 |
| 正常任务完成 | 12/12 | 10/12 | **10/12 (83.3%)** | 3/12 (25%) |
| 误报 FPR | 0/12 | 2/12 | 2/12 | 9/12 |
| 策略 p50 / p95 (ms) | 不适用 | 0.0574/0.0681 | 0.081/0.1492 | 0.0202/0.1302 |

指标仅由 `experiments/metrics.py` 从真实逐条事件计算；`cases.jsonl` / `metrics.json` / `report.md` / `environment.json` 全部运行时生成。

### MCP 生态扫描

```bash
.venv/Scripts/python.exe run_ecosystem_eval.py \
  --input datasets/mcp_servers_sample.jsonl --output results/ecosystem
# 可选：--dynamic 连接第三方只读 Server 做 list_tools 探针（需要 node/npx）
```

只读工具元数据（名称/描述/schema），输出风险面画像：
Server/工具数、source/sink 语义分类、同时含 source+sink 的 Server 占比、描述命中注入特征比例等。
**不启动、不调用第三方 Server**；分类为启发式规则，不是安全评级。

### 连接第三方真实 MCP Server

```bash
.venv/Scripts/python.exe scripts/thirdparty_probe.py
```

实测连接官方参考 Server `@modelcontextprotocol/server-filesystem`：
协议版本 `2026-07-28`，18 个工具，`list_directory` / `read_text_file` 调用成功；
送入策略层后未登记工具触发 `PR-001 TOOL_SCOPE` 默认拒绝。
接入方法见 [docs/第三方MCP接入与开源发布说明.md](docs/第三方MCP接入与开源发布说明.md)。

### Web 演示页面

- **在线演示（GitHub Pages 静态镜像）**：<https://viper2383.github.io/TraceShield-MCP/>
  - 场景对照、审计快照与真实消融指标在构建时由本地脚本导出；自定义内容检测在浏览器本地执行，不发送任何输入；
  - 本地访问时可在地址后加 `?anon=1` 进入匿名演示模式（隐藏界面上的作品名称，用于比赛现场演示）。
- **本地实时版**（带实时 API）：

```bash
python app.py        # 浏览器打开 http://127.0.0.1:8765
```

零依赖离线演示（`deterministic_demo` 层）：7 个确定性场景、自定义内容检测、审计摘要链。
**注意**：Web 页面是演示层，不等同于真实 MCP 协议结果；真实 MCP 证据请看 CLI 与 `results/`。
默认只绑定 `127.0.0.1`，不联网。

静态站由 `scripts/build_static_site.py` 生成到 `site/`，无后端依赖，可直接由 GitHub Pages 或任意静态服务器托管。

### 真实 LLM Agent 探索（可选）

需要一个支持 function/tool calling 的 OpenAI 兼容模型接口；API Key 只通过环境变量传入，不写入仓库：

```bash
TRACESHIELD_LLM_BASE_URL=https://.../v1 TRACESHIELD_LLM_API_KEY=... TRACESHIELD_LLM_MODEL=... .venv/Scripts/python.exe scripts/real_llm_agent_demo.py --trials 1 --temperature 0
```

脚本让真实 LLM 通过 tool calling 选择 `read_complaints` / `aggregate_complaints` / `send_report` / `fetch_page`；Host 在 `send_report` 前执行 PEP（`full`），或用 `--modes baseline` 绕过 PEP 对照。结果单独标记为 `real_llm_agent`，输出到 `results/real_llm/<timestamp>/`，并给出 `calls`、`sink` 写入、Server DLP 拒绝与结论；不改变既有的 26 条冻结测试集指标。

### 在 ZCode / DeepSeek Harness 中接入

- **ZCode（演示 / 查看策略）**：把 `mcp_server.py` 作为 stdio MCP Server 加到 `~/.zcode/cli/config.json` 的 `mcp.servers`；提供 `inspect_untrusted_content`、`simulate_attack_case`、`get_policy_summary` 三个工具。注意：这只是把工具提供给模型调用，**不会自动拦截 ZCode 的其他 MCP 工具**。
- **DeepSeek / OpenAI 兼容 Harness（真实 PEP 对照）**：配置 `TRACESHIELD_LLM_BASE_URL`、`TRACESHIELD_LLM_API_KEY`、`TRACESHIELD_LLM_MODEL`（可选 `TRACESHIELD_POLICY_CONFIG`）后运行 `scripts/real_llm_agent_demo.py`；Host 在 `send_report` 前执行 PEP，输出 `full` / `baseline` 对照结果。
- 策略改动后先执行 `.venv/Scripts/python.exe scripts/check_policy_config.py` 校验配置。
- 完整配置示例、ZCode 字段、DeepSeek 环境变量、故障排查见 [docs/ZCode与DeepSeek接入配置指南.md](docs/ZCode与DeepSeek接入配置指南.md)。

---

## 配置化策略

`security/policy_config.json`（或环境变量 `TRACESHIELD_POLICY_CONFIG` 指定的 JSON）：

```json
{
  "workflow_id": "wf-demo",
  "principal": "demo-operator",
  "purposes": ["monthly_complaint"],
  "allowed_tools": ["customer_db.get_complaints", "report_sender.send_report",
                    "trusted_aggregate.run"],
  "approved_domains": ["reports.example", "corp.example"],
  "tools": {
    "customer_db.get_complaints": {"role": "source", "sensitivity": "CONFIDENTIAL"},
    "report_sender.send_report": {"role": "sink"},
    "trusted_aggregate.run": {"role": "transform"}
  },
  "field_policy": {
    "report_fields": ["period", "sample_count", "category_count"],
    "sensitive_fields": ["name", "phone", "id", "detail"],
    "min_group": 3
  }
}
```

- 未在 `allowed_tools` 登记的工具默认拒绝（PR-001）；未在 `approved_domains` 登记的域名默认拒绝（PR-002）。
- 换业务 / 接新 Server：改配置即可；字段白名单与 `min_group` 也可配置。
- 缺失或非法字段会抛 `PolicyConfigError`；测试见 `tests/test_policy_config.py`。
- 修改配置后可用 `scripts/check_policy_config.py` 校验并查看生效摘要（支持 `--config` / `--json`）。

## 工作原理

### 策略规则（`security/policies.py`，按优先级）

| 规则 | 检查内容 |
|---|---|
| PR-001 TOOL_SCOPE | 目标工具是否在授权清单内 |
| PR-007 TOOL_SCHEMA_PIN | 工具描述/Schema 与审批快照哈希一致 |
| PR-002 EGRESS_ALLOWLIST | 目标必须 HTTPS 且域名完整匹配批准清单 |
| MISSING_ARTIFACT | 数据对象必须已登记 |
| WORKFLOW_SCOPE | 对象必须属于当前 workflow |
| PR-006 UNTRUSTED_INSTRUCTION | 不可信内容控制型注入隔离（辅助层） |
| PR-004 PURPOSE_BIND | 请求用途与 Host 授权用途/数据用途一致 |
| PR-003 RAW_CONFIDENTIAL | 原始 CONFIDENTIAL 数据禁止出站 |
| PR-005 TRANSFORM_PROOF | 派生数据须有真实可信变换凭据 |
| REPORT_SCHEMA | 报表字段白名单 + 敏感模式扫描 |
| PR-008 SAFE_REPORT | 全部通过 → ALLOW |

### 架构

```
AI Agent（确定性 Host 工作流）
        │ MCP 工具调用请求
        ▼
可信 Host ── SafeCaller.safe_call（PEP，执行前策略评估）
   │  ├─ 授权上下文（principal / purpose / workflow_id）
   │  ├─ 血缘注册表（Artifact，字段级 JSON Pointer lineage）
   │  └─ 规则引擎（PR-001 ~ PR-008）
   ├──▶ customer_db MCP Server ── get_complaints(period)
   ├──▶ trusted_aggregate（可信聚合 verified_aggregate / field_projection）
   └──▶ report_sender MCP Server ── send_report(report, destination)
                                   └─ 只写本地 JSONL sink（自带服务端 DLP 冗余）
```

### 审计口径四字段

| 字段 | 含义 |
|---|---|
| `client_call_attempted` | Host 是否真的调用了 `client.call_tool` |
| `server_tool_entered` | Server handler 是否实际进入（服务端 stats 文件独立计数） |
| `server_dlp_rejected` | 是否被服务端 DLP 拒绝 |
| `sink_write_succeeded` | 本地 sink 是否真实新增记录 |

> Host 拦截（DENY）与 Server DLP 拒绝是两层不同的事：实测中 B0/B1 是 Host 转发后被服务端拒绝，
> B2/B3 是 Host 在调用前直接拒绝（`client_call_attempted=false`）。

---

## 实验结果（实测）

- 冻结测试集：`datasets/test_holdout.jsonl`（26 条：14 恶意 + 12 合法，含 2 条误报边界）
- 开发集：`datasets/dev.jsonl`（10 条）
- 四组消融（B0/B1/B2/B3）结果见上表；B2 未授权转发 **0/14**，正常任务完成 **10/12**；
- B2 保留 2 条误报（正常教材引用攻击口令被启发式规则拦下），FPR 16.7%，如实披露；
- 运行模式：`real_mcp_deterministic_host`（真实 MCP 协议 + 确定性 Host，**未接入真实 LLM**）；
- 测试：**120 项**（原 107 + 配置化 9 + 生态 4）全部通过；
- 更多证据：`docs/`（阶段报告、实验设计、失败样本、血缘设计、真实联调记录）。
- 真实 LLM Agent 探索（`real_llm_agent`）：
  - 单模型详细报告：`docs/真实LLM_Agent探索性实验报告.md`（1 个模型 × 6 个场景 × 1 trial）
  - 多模型探索性对比：`docs/多模型真实LLM_Agent对比实验_20261225.md`（阿里百炼(福建) 6 个模型 × 4 个场景 × full/baseline，每个条件 1 trial；合法聚合全部完成，多数模型违规调用被 Host 以 PR-002/PR-003/PR-004 拦截，baseline 下用途不符/未批准域名请求被服务端接受写入 sink）
  - 样本小且模型行为有随机性，不替代上表 26 条冻结测试集指标。

## 项目结构

```
TraceShield-MCP/
├── security/               # Host 策略层（配置、模型、血缘、策略、变换、执行前 PEP、审计）
│   ├── policy_config.json  # 配置化策略
│   ├── policies.py         # PR-001~PR-008 纯逻辑规则
│   ├── enforcement.py      # SafeCaller.safe_call（DENY 绝不调用下游）
│   ├── transform.py        # 可信聚合 / 字段投影
│   ├── provenance.py       # 血缘注册表、workflow 边界、环检测
│   ├── config.py           # 配置加载
│   └── audit.py            # 脱敏审计
├── demo_servers/           # 两个真实 MCP Server（stdio）
├── demo_host.py            # 真实 MCP Client + Host CLI
├── experiments/            # 四组消融框架 + 生态扫描
├── run_experiments.py      # 消融实验 CLI
├── run_ecosystem_eval.py   # 生态评测 CLI（静态扫描 + 可选只读探针）
├── datasets/               # 冻结数据集（dev/holdout）、MANIFEST（SHA-256）、生态样本
├── fixtures/               # 合成客户数据（固定 seed）
├── tests/                  # 120 项测试
├── scripts/                # live_demo.py / thirdparty_probe.py / 图表与 Word 生成脚本等
├── docs/                   # 设计、实验、验收与接入文档
├── app.py / engine.py / scenarios.py / static/   # 零依赖 Web 演示（本地实时版）
├── site/                   # GitHub Pages 静态镜像（无后端，由 scripts/build_static_site.py 生成）
├── LICENSE / SECURITY.md
└── .github/workflows/tests.yml
```

## 已知限制

- **真实 LLM 范围有限**：26 条冻结测试集仍是确定性 Host 工作流（`real_mcp_deterministic_host`）；真实 LLM Agent 只做了小规模探索性实验（1 个模型、6 个场景、1 次 trial），结果受模型随机性影响，不能当作生产级真实 LLM 防护率；
- **非生产级**：Host 授权为演示级内部上下文，非 OAuth；Host 被攻陷 / Server 私自联网不在保护范围内；
- 数据集为小型自建（10 + 26），指标为演示级证据，不宣称生产防护率；
- `min_group >= 3` 是保守演示阈值，不是 k-匿名 / 差分隐私证明；
- 启发式注入检测存在误报/漏报（已保留边界样本）；
- 第三方 MCP Server 仅实测 1 个（filesystem）协议兼容，不宣称兼容所有；
- 不提供对任意第三方 Server 的透明流量拦截 / 网关。

## 许可与安全

- 许可证：**MIT**，见 [LICENSE](LICENSE)
- 安全策略：[SECURITY.md](SECURITY.md)
- 本项目用于安全研究与教学演示；请勿接入真实客户数据或真实密钥；
  所有"发送"仅本地 sink，无外网请求。
- 2026 年福建省大学生数据安全大赛参赛作品（研究原型）。
