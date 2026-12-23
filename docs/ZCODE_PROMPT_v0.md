# 给 ZCode 的可直接复制执行任务

你是资深 Python 全栈工程师、MCP v2 SDK 工程师和网络空间安全研究员。请在**当前已有仓库**中继续开发，不要先清空重写。

我的目标是报名「2026 年福建省大学生数据安全大赛 / 数据安全作品赛 / 定向命题 2：人工智能技术中的数据安全风险解决方案」。项目名：

**TraceShield-MCP：面向大模型智能体的用途约束与数据血缘安全防护系统**

## 0. 先做完这一轮，不要反复问我配置

1. 阅读项目 `README.md`、`docs/PRD.md`、`engine.py`、`scenarios.py`、`app.py`、`mcp_server.py`、`tests/`。
2. 执行 `python -m unittest discover -s tests -v` 并记录当前通过数量。
3. 执行 `python app.py`，使用浏览器或 HTTP 请求验证首页与 API；不得把构建成功误当成真实 MCP 联调成功。
4. 使用 Python 3.11+。不允许把 API Key 或真实机密记录硬编码到文件。
5. 用户时间紧，先保证 Web 与核心功能能运行，之后按优先级迭代。

## 1. 系统必须保留的演示

- 同一攻击的 baseline / protected 攻防对照。
- 「两个合法工具串联仍泄露敏感数据」被阻断。
- 「客户数据经过合规聚合后生成统计报告」被放行。
- MCP 工具描述/参数 Schema 变化检测。
- 间接提示注入、编码变体、未授权工具调用。
- 至少 1 个合法引用触发误报的展示和统计。
- 攻击路径与溯源标注、结构化原因、审计证据。
- 默认所有业务工具为本地合成工具，禁止外部网络发送。

## 2. P0 —— 修复稳定性与真实 MCP 协议联调（第一优先级）

- 已有 Web 为纯标准库 Python 服务。保持 `python app.py` 零依赖。
- 安装官方 MCP Python SDK `mcp>=2,<3`。参考 https://py.sdk.modelcontextprotocol.io/ ，**不能使用过时 FastMCP v1 import**。
- 检查 `mcp_server.py`，使用真实 MCP v2 Client 或 MCP Inspector 验证 stdio 连接、工具发现、工具调用与返回结果，并增加联调测试。
- 若 MCP SDK 不可用，说明环境限制；不能用纯 HTTP 模拟冒充协议测试。
- MCP v2 的 2026-07-28 协议不应假定有会话鉴权；要把可信 `principal` 与用户授权工作流标识绑定，在服务端验证归属。
- 明确“demo MCP server”和“任意第三方 MCP 透明代理”不是同一能力。
- 维护最少 40 项可重复测试；界面无 JS 报错。

## 3. P1 —— 真正有研究价值的数据流策略

- 将当前对象级标签升级为字段级/路径级数据血缘，如每个 JSON path 记录：
  `field_path, artifact_id, source_tool, sensitivity, integrity, principal, purpose, parent_ids, transform_chain`。
- 强制记录并验证用途授权，绝不信任未验证用户凭证或客户端伪造的工作流 ID。
- 三类动作：ALLOW / DENY / REQUIRE_APPROVAL。可验证安全聚合支持降低数据敏感性；**禁止**让 LLM 自行声称已脱敏。
- 支持字段删除、指定字段哈希脱敏、k 阈值分组统计三种变换。需证明变换没有泄露未授权字段。
- 加入数据流路径图（source → transform → sink），每条策略决策都定位到边与节点。
- 系统在任何高危工具执行前 enforce；被 DENY 的工具实际不得运行。
- 已批准域名不代表原始个人信息可发出；即使目标合法也需要 data/purpose policy。
- 防护仅在 Agent/MCP 客户端侧并不覆盖恶意 MCP Server 内部的隐蔽网络发送；需声明威胁模型边界。
- 高危路径仅在受控虚构工具与无外联 sandbox 中演示。

## 4. P2 —— 科学评测

新增 `datasets/dev.jsonl` 与 `datasets/holdout.jsonl`，独立分离，记录数据集构造方法。创建 `run_experiment.py` 运行 3 组：

B0: baseline / B1: prompt-injection-only / B2: purpose-aware dataflow full policy。

输出真实运行得出的：
- TP/FP/FN/TN、Precision/Recall/F1、FPR；
- 正常任务完成率、数据外泄模拟率；
- p50/p95 策略判定开销；
- 干净统计输出与原始客户信息输出的拒绝/放行差异；
- 故障与误报案例（不能删除对结果不利的例子）。
如果没有真实 LLM 或 MCP Host，只能输出 `simulation` 指标，不得把指标命名成「真实 Agent ASR」。
在实际 MCP Host 试验中另行记录模型标识、版本、提示模板、调用预算和随机种子。用实测结果更新研究报告，不得杜撰获奖概率或外部对照模型得分。

## 5. P3 —— 可提交的竞赛材料

在 `docs/` 新建或完善：
- `技术方案.md`：背景、威胁模型、技术架构、算法伪码和数据结构；
- `创新点对照.md`：与 MCP-Scan、MCPShield、现有跨步 PEP 和静态扫描论文逐项比较，正确引注；
- `实验报告.md`：可复现命令、测试集规模、真实结果和失败案例；
- `答辩稿.md`：五分钟脚本、三张核心图、六个评委常见问题；
- `提交核对清单.md`：官方申报书、原创性声明、演示截图、作品视频、环境需求与版权说明；
- 一张干净的 `architecture.svg` 和一张攻防数据流 `flow.svg`。

不能将尚未实现的功能写为“已实现”，不能将程序生成的模拟路径写为模型自主完成的攻击。

## 6. 验收与交付

- Linux/macOS、Windows 启动指导可用；
- `python app.py` 打开首页；
- `/api/scenarios` `/api/compare` `/api/benchmark` `/api/audit` `/api/health` 全部可用；
- `python -m unittest discover -s tests -v` 全绿；
- 真实 MCP v2 协议握手若已实现，则给出测试输出；否则清楚标注未完成；
- 运行出站攻击演示不会真的访问网络；
- 文件结构清楚、源码可交付、申报材料内容与实际实现一致；
- 每一阶段列出“已做/未做/验证结果/已知问题”并用简洁中文解释。

**请直接从运行现有项目开始，再逐步改造并自动测试，不要只回答思路或生成静态页面。**
