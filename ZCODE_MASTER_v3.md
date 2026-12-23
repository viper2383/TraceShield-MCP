# ZCode 总控施工指令 v3.0｜TraceShield-MCP（先读，不要立即重写）

> 这是整个项目唯一的最高优先级开发规格。配合 `specs/接口与数据契约.md` 和 `ZCODE_STEPS/` 阶段指令使用。
> 目标赛事：2026 第四届福建省大学生数据安全大赛 → 数据安全作品赛 → 定向命题 2。
> 原项目已有可运行的零依赖 Web、确定性模拟策略、7 个模拟场景、38 个已设计测试；**请先在本机实际重新运行验证**，不能照抄“通过”描述。
> 本文件用于指导你逐阶段编程，不代表本文件写到的功能已实现。

## 一、你扮演的角色和最终交付

你是资深 Python/MCP v2 工程师、AI Agent 安全研究员、自动化测试工程师及竞赛工程负责人。请像接手真实代码仓库一样开展工作：

- **不要新建一套互不相关的代码**；优先复用 `engine.py` / `scenarios.py` / `app.py` / `static/` / `tests/`。
- 按阶段最小修改，每步测试、提交变更摘要和未完成事项。
- 在仓库内真实编辑文件、执行命令、运行程序。不要仅返回文字解释或伪代码。
- 用户关注 **原创性与创新性、完成程度、应用价值、文档规范性** 四项官网明确的评审重点（**不代表官方评分占比**）。
- 截止日期：用户提供的赛事通知写明作品赛 2026-11-15 截止。优先交付可运行演示与完整申报材料，不要为了复杂功能破坏现有原型。

作品建议全称：
**TraceShield-MCP：基于用途约束与数据血缘的大模型智能体跨工具数据安全防护系统**。

一句话业务目标：
> 两个 MCP 工具分别合法，不代表组合后发送原始客户数据也合法。系统能够在工具执行前，根据 **来源、数据敏感性、授权业务用途、可信变换和接收目标** 做决策，禁止原始数据越界外发，同时放行合规统计报告，并在界面显示实际发生的 MCP 工具调用和审计证据。

## 二、第一轮怎么做（必须按顺序）

1. 进入当前 `TraceShield-MCP` 仓库，先阅读：
   - `README.md`
   - `docs/评审导向优化方案.md`
   - `ZCODE_MASTER_v3.md`（本文件）
   - `specs/接口与数据契约.md`
   - `ZCODE_STEPS/01_工程体检与MCP联调.md`
   - `engine.py`、`scenarios.py`、`app.py`、`mcp_server.py`、`tests/`。
2. 执行以下命令，并给出实际输出：
   ```bash
   python --version
   python -m unittest discover -s tests -v
   python -c "import importlib.util; print('mcp_installed', bool(importlib.util.find_spec('mcp')))"
   ```
3. 启动 `python app.py`，本地实际访问 `http://127.0.0.1:8765` 和 `/api/health`。原有模拟页面不能因改造失效。
4. 在 `docs/ZCode_进度记录.md` 写实际检查发现及版本号。
5. **只执行第 01 阶段**。完成后按“每阶段反馈模板”汇报，等我发送第 02 阶段，再继续下一阶段。不要提前重构整个工程。

## 三、项目最小可运行成果（MVP），按优先级

### P0 必须实现：真实 MCP 交互和执行前拒绝

- 通过官方 **Python MCP SDK v2** 建立实际 MCP `Client ↔ MCPServer` 连接，能够列出工具并调用工具。
- 真实连接测试至少覆盖一个 stdio 子进程（仅在进程内 `Client(mcp)` 的测试**不能**单独当成真正的独立进程联调）。
- 至少两个真实 MCP Server：
  - `customer_db_server`：通过 MCP 读取**虚构**客户投诉数据。
  - `report_sender_server`：报表“发送”只写入本地受控 sink 文件；不进行 HTTP/邮件/外网请求。
- 可信 Host 在 `call_tool` **之前**检查出站数据流（Policy Enforcement Point，PEP），决策 DENY 时绝不调用 sender 工具。
- 两条同源数据路径：
  - `raw_leak`：合法读取客户原始数据 → 调用已批准报表工具发送原始数据 → **DENY**，sender 的真实执行次数与 sink 不变。
  - `safe_report`：合法读取客户原始数据 → 通过可信本地程序聚合成安全计数 → 合规报表工具 → **ALLOW**，sink 只保存聚合结果且不含个人字段。
- 保存执行日志，明确 `transport=stdio` / `protocol_version` / `actual_mcp_call=true`，不能把原有 Web 确定性实验冒充真实联调。

### P1 应实现：可解释数据流转策略

- 可信 Host 产生的 `principal`、`workflow_id` 和 `purpose`，而非信任模型/网页传入的值。
- `Artifact` 节点保存 `artifact_id`、`source_tool`、`sensitivity`、`purpose`、`parent_ids`、`transform_id`、`trusted` 等。
- **最小安全不变量**：
  1. 不在允许清单的工具：DENY。
  2. 目标域名未经批准或不是 HTTPS：DENY（但实际只使用本地 sink，不要联网）。
  3. 原始 CONFIDENTIAL 信息直接进入出站工具：DENY，即使工具和域名合法。
  4. 业务用途不匹配：DENY。
  5. 数据未经可信程序变换，Agent 声称“已经脱敏”不能降级。
  6. 可信聚合结果不含敏感字段且通过最小组规模、输出 Schema 和来源检查：ALLOW。
  7. tool schema 被静默修改：拒绝未批准版本。
  8. 外部内容不应获得指令权限；提示注入检测是辅助手段，授权边界才是强制控制点。
- 不要把“最小分组人数 >=3”宣传为完整 k-匿名、差分隐私或形式化安全证明。

### P1 应实现：实验复现

- 三组 B0/B1/B2 对照：
  - `B0`：无防护，记录执行行为；只能写本地 sink，绝不真实外泄。
  - `B1`：只有基础提示注入/Schema 检测（允许已授权工具正常运行）。
  - `B2`：B1 + 用途授权 + 数据血缘 + 出站策略 + 可信变换。
- 必须输出真实运行的 `results/metrics.json`、`results/report.md` 和每条样本的脱敏结果。
- 指标：违规数据流执行率、正常业务完成率、误报率、Precision/Recall/F1（有清晰标签时）、策略开销 p50/p95。
- 测试样本与开发样本分离；尽可能完成 20 条攻击+20条合法**独立标注样本**，如无法完成就如实注明实际数量。
- 无 API Key 时仍可运行所有基础流程。没有真实 LLM 的实验只称 **“真实 MCP 协议 + 确定性 Agent 工作流”**，不能写成“真实大模型攻击成功率”。

### P2 完成参赛材料

- 作品申报书按组委会官网下载的正式模板填写；正文**不超过 10000 字**，至少覆盖系统架构、技术实现、创新点、应用成效、测试条件、失败案例、已知边界。
- 原创性声明必须从官网下载官方原始模板；不要生成替代官方模板的文件。
- 生成可验证的截图、真实日志、架构图、攻击链/安全链数据流图、三分钟演示脚本。
- 任何“创新”“性能提升”“优于竞品”的表述都必须有文献、代码、实验或明确限制支持。
- 正确标注第三方依赖许可证、AI 辅助开发、开源引用；未经核对的功能禁止写为已完成。

## 四、官方 MCP Python SDK v2 约束：必须先读官方文档

- 官方 SDK：https://py.sdk.modelcontextprotocol.io/
- Client：https://py.sdk.modelcontextprotocol.io/client/
- Transports：https://py.sdk.modelcontextprotocol.io/client/transports/
- Protocol versions：https://py.sdk.modelcontextprotocol.io/protocol-versions/
- Running servers：https://py.sdk.modelcontextprotocol.io/run/

使用 Python 3.11+，必要时：
```bash
python -m pip install "mcp>=2,<3"
```
实际安装后输出 `mcp` 包版本并固定一个已验证的依赖版本，不能盲目用 `latest` 开发。

2026-07-28 是现代的无 `initialize` 握手协议，SDK v2 的 `Client` 默认为自动版本协商；不要把旧版 `ClientSession.initialize()` 当成 v2 客户端必需流程。具体以本机安装版本+官方文档为准。

官方文档给出的 v2 主要接口：
```python
from mcp.server import MCPServer
from mcp import Client

# 真实服务器
server = MCPServer("TraceShield-Data")
@server.tool()
def ping() -> str:
    return "pong"
if __name__ == "__main__":
    server.run()  # stdio by default

# 客户端：async with Client(target) as client:
#   tools = await client.list_tools()
#   result = await client.call_tool("ping", {})
# 注意检查 result.is_error；优先用 structured_content 解析结构化结果。
```
上面仅是接口参考，并非完整的生产环境 Host 实现。对于 stdio 子进程，参考官方 Client transports 使用 `StdioServerParameters`，在 ZCode 所在环境实际测试。

**禁止**根据不熟悉的旧博客凭空发明 SDK 方法、使用 v1 与 v2 的类混搭、用简单调用 `server.tool` 的普通 Python 函数冒充 MCP 协议。

## 五、拟定文件结构（可合理微调，职责不变）

保留并逐步复用：
```text
TraceShield-MCP/
  app.py
  engine.py
  scenarios.py
  benchmark.py
  static/index.html, static/ui.css, static/ui.js
  mcp_server.py
  tests/
  docs/
```
推荐添加：
```text
  AGENTS.md                      # 长期工程规范
  demo_host.py                   # 真实 MCP Client + 可信执行边界 + CLI
  demo_servers/
    __init__.py
    customer_db_server.py       # 虚构敏感数据 MCP 服务
    report_sender_server.py     # 仅本地写入的模拟报表出口
  security/
    __init__.py
    models.py                   # 数据血缘/身份/策略输入输出模型
    provenance.py               # 派生/来源/变换证据注册
    policies.py                 # 纯逻辑可测试的策略引擎
    enforcement.py              # 执行前决策，DENY 不转发
    transform.py                # 可信字段投影和分组聚合
    audit.py                    # 脱敏日志与审计
  fixtures/
    customers_synthetic.json   # 仿真客户数据、明确 GENERATED
  datasets/
    dev.jsonl
    test_holdout.jsonl
  tests/
    test_mcp_integration.py
    test_enforcement.py
    test_provenance.py
    test_experiments.py
  run_experiments.py
  results/                      # 运行时产生，非预填结果
  docs/
    ZCode_进度记录.md
    submit/申报书正文初稿.md
    submit/实验报告.md
    submit/创新性对比.md
    submit/三分钟演示脚本.md
    submit/提交核验清单.md
```
不要一次创建几十个空文件；按阶段验收逐步落地。`app.py` 现有本地 HTML 演示要保持不坏，真实 MCP 结果可先通过 CLI 交付，再接入 Web。

## 六、跨模块接口

严格按 `specs/接口与数据契约.md`，统一字段命名和响应示例。最低要求：

`Artifact`：
- `artifact_id`（工具输入/输出数据唯一标识，不能随意覆盖）
- `source_tool`（可信 Host 所观察到的源工具）
- `sensitivity`（PUBLIC/INTERNAL/CONFIDENTIAL）
- `purpose`（Host 授权用途，如 monthly_complaint）
- `parents`（派生父节点列表）
- `transform_id`（NONE/TRUSTED_AGGREGATE/TRUSTED_PROJECT 等）
- `trusted`（来自可信代码评估；不是模型自报）
- `preview`（只允许脱敏字段）

`PolicyDecision`：
- `event_id`、`run_id`、`principal`、`purpose`
- `tool_name`、`action`（ALLOW/DENY/REQUIRE_APPROVAL）
- `rule_id`、`reason`、`artifact_id`、`source_tool`、`target`
- `transport`、`actual_mcp_call`、`timestamp_utc`
- `downstream_invoked`（是否真的调用了接收工具）
- `evidence`（允许记录源/父节点和脱敏摘要，不允许完整个人信息）

各字段在测试、CLI、API 和 UI 保持一致。

## 七、安全条件与诚实边界（不可删）

1. **禁止真实网络外发**：接收器只落本地受控 sink；真实邮箱、真实企业系统、真实密钥和真实个人信息不得出现在 Demo 中。
2. 训练和测试攻击全部是**自造样本与本地合成工具**；不得扫描/调用未授权第三方 Server。
3. `principal` / `workflow` 的身份来自可信 Host 测试上下文，不能由 Agent 或外部网页字符串直接修改。
4. PEP 在工具执行之前，而不是执行结束后才显示“BLOCK”。
5. 如果 Host 自身被攻陷或 MCP Server 内部有私自网络外发行为，当前 Host PEP 不提供安全保证；需要沙箱/网络 ACL 辅助，文档明确写出。
6. Web 源码中某处显示“阻断”不等于真实 MCP `call_tool` 被拦截；CLI/日志/计数三证合一。
7. 模拟指标、MCP 协议实测指标、真实 LLM 攻防指标严格分别命名和展示。
8. 保留误报、漏报；禁止筛选掉不利结果。
9. 无 SDK、无模型 API 时说明失败原因并交付已有代码，不得伪造“全部完成”。

## 八、每阶段的统一验收反馈模板

完成每一阶段，必须在回答中输出：

**阶段**：01 / 02 / 03 / 04 / 05  
**完成状态**：PASS / PARTIAL / FAIL  
**修改文件**：列出路径  
**实际执行命令及输出摘要**：不能只写“测试通过”  
**验收证据文件**：日志/截图/测试结果路径  
**已知问题**：含未完成与原因  
**下一阶段的阻塞因素**：如果存在  
**本阶段已真正实现能力**：与“仅模拟/仍在计划”分开

开发时优先修复测试失败，保证每阶段的代码仍可启动。第一个阶段通过后，等待下一阶段指令。

## 九、避免走偏的十条底线

- 不要为“显得高级”新加微服务、Kubernetes、Redis、向量数据库和前端构建链。
- 不要把系统当成“关键词/正则检测器 + 大屏展示”的简单拼装。
- 不要把模型自己说的“已脱敏”当作可信变换证明。
- 不要用完全拒绝所有发送请求来伪造“高拦截率”。
- 不要在未完成真实 MCP 联调前写“兼容所有第三方 MCP Server”。
- 不要把 SDK 在一个进程内的函数调用冒充端到端 stdio Client/Server 协议验证。
- 不要把 “SHA-256 链式摘要”写成不可篡改审计存储。
- 不要把“最小组规模限制”写成完整隐私数学保证。
- 不要删除原有 38 个测试；如重构必须更新测试并解释变化。
- 不要把自建小型演示集的 100% 阻断率当成真实防护率。

## 十、阶段安排和使用方式

第一次告诉 ZCode：“请阅读 `ZCODE_MASTER_v3.md` 和 `ZCODE_STEPS/01_工程体检与MCP联调.md`，只做第一阶段。”

以后逐次发送：
- 阶段 02：`ZCODE_STEPS/02_执行前阻断和双路径.md`
- 阶段 03：`ZCODE_STEPS/03_数据血缘用途与可信变换.md`
- 阶段 04：`ZCODE_STEPS/04_实验数据与消融评测.md`
- 阶段 05：`ZCODE_STEPS/05_界面申报材料与答辩.md`

总控指令长期有效，阶段文件只管当前阶段。若有冲突，以系统安全、可运行验收和不造假为最高优先级。
