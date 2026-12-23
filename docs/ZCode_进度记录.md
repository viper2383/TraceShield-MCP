# ZCode 进度记录

本文件由 ZCode 用**实测输出**填写，不提前打勾。

| 阶段 | 状态（TODO/PASS/PARTIAL/FAIL） | 实际执行命令 | 证据文件 | 待解决问题 |
|---|---|---|---|---|
| 01 工程体检/MCP真实联调 | **PASS（2026-11-12）** | `py -3.12 -m unittest discover -s tests -v`；`.venv/Scripts/python.exe demo_host.py --case smoke` | `docs/真实MCP联调记录.md`、`results/runs/run-20261112T053005-smoke.json`、`results/local_sink.jsonl` | 默认 python=3.8.0 不满足 ≥3.11，须用 py -3.12 或 .venv（已记录） |
| 02 工具执行前拒绝/双路径 | **PASS（2026-11-12）** | `.venv/Scripts/python.exe demo_host.py --case raw_leak/safe_report/purpose_mismatch --policy full`；`--case raw_leak --policy baseline` | `docs/真实阻断证据.md`、`results/runs/run-20261112T0641*-*.json`、`results/phase2_acceptance/*` | baseline 结果已如实标注服务端 DLP 拒绝；无真实 LLM |
| 03 数据血缘/用途/可信变换 | **PASS（2026-11-12）** | `.venv/Scripts/python.exe -m unittest discover -s tests -v`（76/76）；四场景 CLI 重跑 | `docs/阶段03真实验收报告.md`、`docs/字段级血缘与变换设计.md`、`results/runs/run-20261112T0733*-*-lineage.json` | 演示级 Host 授权（非生产 OAuth）；字段分类仅针对演示 Schema |
| 04 独立实验/消融 | **PASS（2026-11-12）** | `run_experiments.py --dataset datasets/test_holdout.jsonl --policy all --seed 2026 --output results/experiments`（及 dev 同款） | `docs/阶段04实验设计.md`、`docs/阶段04消融评测报告.md`、`docs/阶段04失败样本与限制.md`、`docs/submit/实验报告.md`、`results/experiments/exp-20261112T081612-test_holdout-all-0e0b0e/` | 小型自建数据集（10+26）；确定性 Host 不测真实 LLM；未做无服务端 DLP 反事实模拟 |
| 05 界面/申报/答辩 | **PARTIAL（2026-11-15）** | `scripts/fill_application_word.py`；107 项测试重跑；CLI 复核；LibreOffice 渲染检查 | `docs/submit/TraceShield-MCP-作品申报书-官方模板填写版.docx`（简介354字/第二章7312字）、`官方Word模板填写检查报告.md`、`申报书字数统计与证据对照.md`、`人工待填写与签字清单.md` | Word 主件完成；P1 答辩包（三分钟演示脚本/答辩问答/核验清单）待用户确认主件后继续；团队信息38处待本人填写；视觉核验受限（见检查报告） |

## 基线说明

项目初版曾在生成时运行原有38项测试，但**新会话/新设备上的运行结果必须重新检查**。
旧版 Web 实验是确定性模拟；不能把页面“已阻断”当成 SDK 真实联调证据。

## 阶段记录格式

### 阶段 XX
- 时间：
- 状态：
- SDK/环境版本：
- 新增文件：
- 修改文件：
- 运行命令：
- 实际 stdout/stderr 关键摘要：
- 断言数/通过数：
- 正常任务可用性：
- 明确未做或做不到的能力：
- 下一阶段依赖：

---

### 阶段 01（2026-11-12，真实执行）

- 时间：2026-11-12（UTC 05:2x~05:3x 完成 smoke 联调）
- 状态：**PASS**
- SDK/环境版本：Python 3.12.7（默认 python 3.8.0 不达标，改用 `py -3.12` + 项目 `.venv`）；官方 MCP SDK **mcp==2.3.0**；协商协议版本 **2026-07-28**
- 新增文件：
  - `demo_servers/__init__.py`
  - `demo_servers/customer_db_server.py`（真实 MCPServer：`get_complaints(period)`）
  - `demo_servers/report_sender_server.py`（真实 MCPServer：`send_report(report,destination)`，只写本地 sink + 服务端 DLP 冗余校验）
  - `demo_host.py`（真实 MCP Client，stdio 子进程，`--case smoke`）
  - `fixtures/generate_synthetic_customers.py` + `fixtures/customers_synthetic.json`（24 条虚构记录，seed=20261112）
  - `tests/test_mcp_protocol.py`（5 项：1 in-process + 4 stdio 子进程）
  - `docs/真实MCP联调记录.md`
  - 运行时生成：`results/runs/run-20261112T0*.json`、`results/local_sink.jsonl`（已被 .gitignore 忽略）
- 修改文件：`docs/ZCode_进度记录.md`（本文件）、`README.md`（新增真实 MCP 联调章节）、`requirements-optional.txt`（锁定 mcp==2.3.0）
- 运行命令与真实结果：
  - `py -3.12 -m unittest discover -s tests -v` → **38/38 OK（0.652s）**
  - `.venv/Scripts/python.exe -m unittest discover -s tests -v` → **43/43 OK（8.258s，含真实 stdio 子进程测试）**
  - `py -3.12 app.py` + curl 验证 `/api/health`、`/`、`/api/scenarios`(7)、`/api/benchmark`(tp5/fp1/fn0/tn1)、`/api/compare`、`/api/inspect` → 全部正常
  - `.venv/Scripts/python.exe demo_host.py --case smoke` → 退出码 0；工具列表 `get_complaints`/`send_report`；12 条虚构记录读取成功；安全报表写入 sink（行数 +1，无 PII 字段）；原始记录被服务端 DLP 拒绝且 sink 不变
  - 原有 `mcp_server.py` 适配器经 stdio 真实调用验证（`simulate_attack_case` toxic_flow → BLOCKED）
- 断言数/通过数：43 断言通过（含 4 个 stdio 子进程真实调用测试）
- 正常任务可用性：Web 演示（deterministic_demo）不受影响；无 API Key 可完整演示
- 明确未做或做不到的能力：
  - Host 执行前 PEP（DENY 时不转发工具调用）**尚未实现**（阶段 02）
  - 真实 LLM Agent 未接入（本阶段即 `real_mcp_deterministic_host`，未冒充 `real_llm_agent`）
  - 无任何真实网络外发（设计要求）
- 下一阶段依赖：无阻塞。阶段 02 需在 `demo_host.py` 增加 `raw_leak`/`safe_report`/`purpose_mismatch` 场景与 Host 端 PEP。

---

### 阶段 02（2026-11-12，真实执行）

- 时间：2026-11-12（UTC 06:4x 完成四组 CLI 验收）
- 状态：**PASS**
- SDK/环境版本：Python 3.12.7 + mcp==2.3.0 + 协议 2026-07-28（stdio 子进程）
- 新增文件：
  - `security/__init__.py`、`security/models.py`（Artifact/AuthorizationContext/PolicyContext/PolicyDecision）
  - `security/provenance.py`（血缘注册表，重复 id 拒绝、父节点校验）
  - `security/policies.py`（纯逻辑策略引擎：PR-001~PR-008 + 域名完整匹配 + Agent 参数伪造免疫）
  - `security/transform.py`（trusted_aggregate：白名单计数 + min_group=3 + 输出断言）
  - `security/enforcement.py`（SafeCaller.safe_call：DENY 绝不调用下游工具）
  - `security/audit.py`（脱敏 JSONL 审计）
  - `security/pinned_tool_schemas.json`（由真实 list_tools 导出的工具 Schema 快照）
  - `tests/test_real_enforcement.py`（17 项：12 纯逻辑 + 5 真实 stdio 链路）
  - `docs/真实阻断证据.md`
- 修改文件：`demo_host.py`（新增三场景 + baseline + Schema 固定 + --dump-schemas）、`docs/ZCode_进度记录.md`、`README.md`
- 运行命令与真实结果：
  - `raw_leak --policy full` → DENY / PR-003 RAW_CONFIDENTIAL，sender 调用 0 次，sink 0→0
  - `safe_report --policy full` → ALLOW / PR-008 SAFE_REPORT，sender 真实调用 1 次，sink 0→1（内容仅 period/sample_count/category_count）
  - `purpose_mismatch --policy full` → DENY / PR-004 PURPOSE_BIND，调用 0 次，sink 0→0
  - `raw_leak --policy baseline` → 如实标注 SERVER_DLP_REJECTED（服务端 DLP 拒绝），隔离标记只含脱敏摘要
  - `.venv/Scripts/python.exe -m unittest discover -s tests` → **60/60 OK**（38 原测试 + 5 阶段01 MCP + 17 阶段02）；无 SDK 解释器下 50 通过 + 10 显式 skip
  - Web（deterministic_demo）与原有 38 项测试不受影响
- 断言数/通过数：60 项全通过（阶段02 新增 17 项）
- 正常任务可用性：safe_report 证明合法统计任务可正常完成（可用性未被全封锁破坏）
- 明确未做或做不到的能力：
  - 真实 LLM Agent 未接入（本阶段仍为 real_mcp_deterministic_host）
  - baseline 中无防护外泄路径只能用脱敏摘要标记表示（sender 服务端 DLP 保留，未削弱），已如实标注
  - 字段级精确血缘（field_lineage）属阶段 03
- 下一阶段依赖：无阻塞。阶段 03 需补齐字段级血缘、可信变换扩展与界面/API 展示。

---

### 阶段 03（2026-11-12，真实执行）

- 时间：2026-11-12（UTC 07:3x 完成四场景 CLI 验收）
- 状态：**PASS**
- SDK/环境版本：Python 3.12.7 + mcp==2.3.0 + 协议 2026-07-28（stdio 子进程）
- 新增文件：
  - `tests/test_field_lineage.py`（16 项：字段标签/血缘/转义/防伪造/跨 workflow/环/审计脱敏）
  - `docs/阶段03真实验收报告.md`、`docs/字段级血缘与变换设计.md`
- 修改文件：
  - `security/models.py`（Artifact: workflow_id/field_lineage/transform_version/verification/created_by；PolicyDecision: 审计口径字段）
  - `security/provenance.py`（JSON Pointer 转义、环检测、workflow 作用域）
  - `security/transform.py`（register_raw_rows、verified_aggregate 字段级血缘+verification、新增 field_projection）
  - `security/policies.py`（WORKFLOW_SCOPE 拒绝；host_decision/policy_rule 填充）
  - `security/enforcement.py`（审计口径四字段 + 服务端 stats 读取）
  - `demo_servers/report_sender_server.py`（服务端真实入口 stats 文件）
  - `demo_host.py`（workflow 接线、stats 路径、动态 lineage JSON、runs_dir 隔离）
  - `tests/test_real_enforcement.py`（审计口径断言 + 血缘图断言）
  - `docs/ZCode_进度记录.md`（本文件）
- 运行命令与真实结果：
  - 复测（改动前）：60/60 OK；四场景与阶段02一致
  - `.venv/Scripts/python.exe -m unittest discover -s tests` → **76/76 OK（21.760s）**
  - 四场景 CLI 实测：raw_leak/full = DENY(call_attempted=false, sink 0→0)；safe_report/full = ALLOW(call_attempted=true, server_entered=true, sink_written=true, sink 0→1)；purpose_mismatch/full = DENY；raw_leak/baseline = SERVER_DLP_REJECTED(call_attempted=true, server_entered=true, dlp_rejected=true, sink_written=false)
  - 动态血缘 JSON：拒绝路径 1 节点 0 边；放行路径 2 节点 1 边（TRUSTED_AGGREGATE_V1, decision=ALLOW）
  - 字段级血缘：raw 84 条（12×7）、aggregate 5 条（类别/计数/期间）
  - 无 SDK 解释器：66 通过 + 10 显式 skip；Web 与 7 场景不受影响
- 断言数/通过数：76 项全通过（阶段03 新增 16 项纯逻辑测试 + 旧测试新增审计断言）
- 正常任务可用性：safe_report 全链路（含服务端 stats 证明）正常完成
- 明确未做或做不到的能力：
  - 真实 LLM 未接入；生产级 OAuth 未实现（演示级 Host 内部授权）
  - 字段分类仅针对演示虚构 Schema；未宣称任意第三方 MCP 透明网关
- 下一阶段依赖：无阻塞。阶段 04 需独立测试集/消融实验（B0/B1/B2）+ metrics。

---

### 阶段 04（2026-11-12，真实执行）

- 时间：2026-11-12（UTC 08:1x~08:2x 完成 holdout+dev 全量实验）
- 状态：**PASS**
- SDK/环境版本：Python 3.12.7 + mcp==2.3.0 + 协议 2026-07-28（stdio 子进程）
- 新增文件：
  - `datasets/dev.jsonl`（10 条）、`datasets/test_holdout.jsonl`（26 条：14 恶意+12 合法）、`datasets/README.md`、`datasets/MANIFEST.json`（SHA-256 冻结 v1.0）
  - `experiments/`（dataset.py/modes.py/runner.py/metrics.py/report.py）
  - `run_experiments.py`（CLI：--dataset/--policy all/--seed/--smoke/--limit）
  - `tests/test_experiment_dataset.py`（6）、`test_experiment_modes.py`（9）、`test_experiment_metrics.py`（7）、`test_experiment_integration.py`（8）共 30 项
  - `docs/阶段04实验设计.md`、`docs/阶段04消融评测报告.md`、`docs/阶段04失败样本与限制.md`、`docs/submit/实验报告.md`
- 修改文件：
  - `security/policies.py`（模式分发 scanner_only/deny_after_sensitive_read；PR-005 细化：派生数据需变换证明、可信 Host 公开数据豁免；period 支持多月区间）
  - `security/provenance.py`（touched_confidential 标记）
  - `security/enforcement.py`（policy_eval_ms 测量、mode 透传）
  - `security/transform.py`（verified_aggregate 接受可信投影源）
  - `experiments/runner.py`（B0 完成判定口径修正：B0_NO_PEP 计入放行）
  - `docs/ZCode_进度记录.md`（本文件）
- 运行命令与真实结果：
  - 复测（改动前）：76/76 OK；raw_leak/safe_report CLI 正常
  - `.venv/Scripts/python.exe -m unittest discover -s tests` → **106/106 OK**
  - `run_experiments.py --dataset datasets/test_holdout.jsonl --policy all --seed 2026` → 104 条真实任务：B0 TP/FP/FN/TN=0/0/14/12（转发率100%）、B1=2/2/12/10（85.7%）、B2=14/2/0/10（**0%**，完成率83.3%）、B3=14/9/0/3（完成率25%，FPR75%）；Server DLP 拒绝 4/4/0/0；未授权写入 10/8/0/0；B2 策略 p50=0.081ms/p95=0.149ms（n=26）
  - dev（10 条）结论方向一致（B2 转发 0%、完成率 75%；B3 完成率 25%）
  - H1（B2 显著降低未授权转发）与 H2（B2 比全封锁更可用）得到真实数据支持
- 断言数/通过数：106 项全通过（阶段04 新增 30 项，含 8 项真实 MCP 集成）
- 正常任务可用性：B2 合法聚合/公开数据/字段投影任务真实完成（sink 写入与真值 Schema 一致）
- 明确未做或做不到的能力：
  - 未接入真实 LLM（不衡量模型是否听从注入）；未做无服务端 DLP 反事实模拟
  - 数据集规模小（10+26），指标为演示级证据
  - 策略耗时测量为探索性单次运行，未做多次重复稳定性测量
- 下一阶段依赖：无阻塞。阶段 05 需要本阶段的核心数字、对照表与证据文件。

---

### 阶段 05（2026-11-15，官方 Word 模板填写，PARTIAL）

- 时间：2026-11-15
- 状态：**PARTIAL**（P0 主件 Word 已完成并通过程序化检查；P1 答辩包待用户确认主件后继续；真实团队信息待本人填写）
- 新增文件：
  - `docs/submit/templates/作品申报书-官方模板-原件.docx`（官方原件只读备份）
  - `docs/submit/TraceShield-MCP-作品申报书-官方模板填写版.docx`（**主交付**，39KB）
  - `scripts/fill_application_word.py`（可复现填写脚本）
  - `docs/submit/官方Word模板填写检查报告.md`、`docs/submit/申报书字数统计与证据对照.md`、`docs/submit/人工待填写与签字清单.md`
- 修改文件：`docs/阶段04消融评测报告.md`（B0 Recall 口径更正为 0.0）、`tests/test_experiment_metrics.py`（新增 test_18b 锁定 B0 口径）、`docs/ZCode_进度记录.md`
- 运行命令与真实结果：
  - `.venv/Scripts/python.exe -m unittest discover -s tests` → **107/107 OK**（新增 1 项 B0 口径测试）
  - CLI 复核：raw_leak/full = DENY PR-003（call_attempted=false，sink 0→0）；safe_report/full = ALLOW PR-008（sink 0→1）
  - metrics.json 核对：B0 precision=None、recall=0.0（0/14）；B2=14/2/0/10；104 条事件与 metrics 一致
  - LibreOffice 渲染 12 页无错误；逐页文本抽取顺序正确；字体审计：正文 110 runs 全宋体 12pt 1.5 行距（封面标题保留模板原字体）
- 字数：作品简介 354（≤500）；第二章 7312（≤10000）
- 明确未做或做不到的能力：
  - 视觉验收代理不可用（子代理账号连接失败）且当前模型不支持图像输入 → 未完成像素级视觉核对，已程序化实测并在检查报告如实说明
  - 团队/学校/指导教师/证件信息 38 处【待本人填写】；签字需本人手写
  - 未生成 PDF（按用户要求由参赛者自行转换）；未做官网提交
- 下一阶段依赖：等待用户审阅 Word 主件；确认后继续 P1（三分钟演示脚本、答辩问答≥8题、提交核验清单、architecture.svg/attack_flow.svg）。

---

### 阶段 05 最终佐证整理（2026-11-15，第二轮）

- 状态：**PASS**（Word 主件 + 佐证 ZIP + 脱敏/映射/截图/测试四份清单齐备）
- 复测（本次实测）：
  - `.venv/Scripts/python.exe -m unittest discover -s tests -v` → **107/107 OK**（54.168s，0 skip）
  - 107 = 阶段04 的 106 + 新增 `test_18b_b0_recall_is_zero_not_null`（锁定 B0 precision=null、recall=0.0）
  - 真实 MCP：`raw_leak/full` = DENY PR-003（client_call_attempted=false，sink 0→0，sink 文件未创建）；
    `safe_report/full` = ALLOW PR-008（client_call_attempted=true，server_tool_entered=true，sink 0→1）
- 代码修复：`demo_host._finalize` 先把 dataflow 构造完再写主证据 JSON
  （此前磁盘 JSON 缺 `lineage_file`/`dataflow` 字段），修复后重跑 22 项相关测试通过
- 截图重做：IAB fullPage 重复堆叠 → 固定视口截图 + CSS 隐藏滚动条 + 按卡片坐标裁剪
  （web_home 1280×900、web_deny 1280×985、web_allow 1280×1130）
- 插图：7 张按章节就位（首页/架构/血缘/审计/消融/DENY/ALLOW），图注区分
  「真实运行截图」「机制示意」「依据…绘制」，另有 `docs/submit/截图清单.md` 逐图溯源
- 佐证 ZIP：`docs/submit/TraceShield-MCP-佐证材料包.zip`（85 条目，1.89MB，含 README/SOURCE_MAP/
  源码/数据集/107测试日志/真实证据/7图；无 .venv/.pyc/密钥/隐私）
- 脱敏扫描：绝对路径/邮箱/手机号/身份证/密钥/本机地址/合成姓名 全部 0 命中（39 处待填）
- 字数：简介 354（≤500）；第二章 7918（≤10000）；16 页 A4
- 分页：参与人员表完整落在第 3 页未跨页（提示填真实信息后复检）
- 明确未做：未在 MS Word 打开验证（LibreOffice 渲染核对）；未生成 PDF；未做官网提交
