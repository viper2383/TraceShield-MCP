"""在官方《作品申报书（定向命题赛道）.docx》副本上填写 TraceShield-MCP 申报书。

- 原件只读保留于 docs/submit/templates/作品申报书-官方模板-原件.docx；
- 输出：docs/submit/TraceShield-MCP-作品申报书-官方模板填写版.docx；
- 保留第二页填报说明；删除正文填写提示与参考文献样例；
- 正文统一宋体小四（12pt）1.5 倍行距；未提供信息一律【待本人填写】；
- 所有实验数据来自阶段04冻结实验结果（metrics.json / cases.jsonl），不虚构。

用法：.venv/Scripts/python.exe scripts/fill_application_word.py
"""
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL
from docx.oxml.ns import qn
from docx.shared import Cm, Pt

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "docs" / "submit" / "templates" / "作品申报书-官方模板-原件.docx"
OUTPUT = ROOT / "docs" / "submit" / "TraceShield-MCP-作品申报书-官方模板填写版.docx"

TITLE = "TraceShield-MCP：基于用途约束与数据血缘的大模型智能体跨工具数据安全防护系统"
PLACEHOLDER = "【待本人填写】"

ABSTRACT = (
    "随着大模型智能体通过MCP协议接入客户数据库、报表发送等业务工具，"
    "两个单独合法工具的串联调用可能造成原始客户数据未经授权外发，"
    "传统单工具权限控制难以防范。本作品构建TraceShield-MCP系统："
    "可信Host在MCP工具执行前，依据字段级数据血缘、敏感级、业务用途、"
    "出站目标与可信变换证据进行联合决策，违规原始数据流在执行前即被阻断，"
    "经可信聚合的统计报表则正常放行。系统基于官方MCP SDK v2实现真实"
    "stdio Client/Server联调，采用确定性Host工作流与合成数据完成全部实验。"
    "在26条冻结测试集上，本方案将未授权转发率降为0%，同时保持83.3%的"
    "正常任务完成率，明显优于全封锁对照（25%），纯策略决策开销亚毫秒级，"
    "适用于客服工单汇总、内部统计报告等智能体业务场景的数据安全防护。"
)

CHAPTER2 = {
    "（一）作品背景与目的": [
        ("p", "大模型智能体正在通过MCP（Model Context Protocol）协议接入企业业务工具，"
              "例如客户投诉数据库与报表发送服务。MCP的标准化工具调用能力显著提升了智能体的"
              "工作效率，但同时也带来了新的数据安全风险：工具权限通常按单个工具审批，"
              "当Agent先用客户数据库工具读取包含姓名、手机号、投诉原文的原始记录，"
              "再用另一个同样合法的报表发送工具将其发出时，两个单独合法的工具组合"
              "构成了一条跨工具的违规数据流。此类风险难以被传统的单工具权限白名单、"
              "提示注入关键词扫描或事后日志审计有效覆盖，OWASP等机构发布的MCP安全"
              "指南也已将工具组合调用与数据出站控制列为智能体安全的重要议题。"),
        ("p", "本作品的研究对象是可信Host对MCP工具调用链的跨工具数据流控制。威胁模型包含："
              "受控的本地客户数据库服务（customer_db，提供虚构合成投诉数据，只接受"
              "YYYY-MM查询参数，不执行SQL）、合法的报表发送服务（report_sender，"
              "只写本地受控sink并自带服务端DLP冗余校验）、可信Host内部的策略执行点"
              "（PEP）与数据血缘注册表，以及字段级敏感标签与可信变换证据。信任边界"
              "明确：Host的策略决策是强制控制点，出站工具只有经过PEP的调用路径；"
              "报表服务自带的DLP只是纵深防御的冗余层，不替代Host的跨工具判断；"
              "Host自身被攻陷或MCP服务私自联网的情形不在本系统的保护范围内，"
              "需沙箱与网络ACL等机制配合，文档中已如实声明。"),
        ("p", "研究目标是在MCP工具真正执行之前，阻止原始敏感数据以报表名义出站，"
              "同时放行经过可信聚合且用途合规的统计报表，从而在不牺牲正常业务可用性的"
              "前提下消除跨工具违规数据流转。围绕该目标提出三个可检验的问题并设计了"
              "对应实验：第一，仅检查工具是否允许、提示注入或Schema是否危险，能否阻止"
              "两个合法MCP工具之间的不合规数据发送；第二，简单禁止所有读取过敏感数据"
              "的工作流发送报表，是否会妨碍正常业务；第三，更完整的来源、用途与可信"
              "变换检查带来多大执行开销。全部实验使用真实MCP协议与确定性Host工作流，"
              "研究假设仅是预期而非预设结论。"),
        ("p", "与国内外相关技术相比：单工具权限白名单只约束“能否调用”，不约束“数据从哪来"
              "流向哪”；提示注入检测针对内容特征，注入漏报时缺乏第二道边界；传统DLP"
              "聚焦字段与内容规则，难以表达跨工具的来源与用途语义；MCP-Scan等静态扫描"
              "工具关注单个工具定义的审计，不做运行时的跨工具数据流决策。本作品聚焦"
              "这些机制之间的空白：在可信Host内把来源、用途、目的地与可信变换组合成"
              "执行前决策，并如实声明血缘、工具安全、DLP等概念本身并非本作品首创。"),
    ],
    "（二）作品内容": [
        ("h3", "1. 总体架构与真实MCP调用链"),
        ("p", "系统由可信Host、两个真实MCP服务与本地证据层构成。Host通过官方MCP Python "
              "SDK v2（实测版本2.3.0，自动协商协议2026-07-28）以stdio子进程方式连接"
              "customer_db服务（工具get_complaints）与report_sender服务（工具"
              "send_report），真实完成list_tools工具发现与call_tool调用；Host还维护"
              "工具Schema审批快照，每次调用前将实际工具定义与快照哈希比对，检测工具"
              "定义被静默修改。出站工具的唯一入口是SafeCaller.safe_call，它在"
              "client.call_tool之前执行策略评估，DENY分支在代码路径上不存在下游调用。"
              "Host内部的verified_aggregate是唯一可将机密数据降级为公开统计的可信变换。"
              "report_sender仅将内容写入本地隔离sink（JSONL），自带服务端DLP校验作为"
              "冗余防护；全部运行事件同时产出脱敏审计JSONL、动态数据血缘JSON与逐条"
              "实验记录，可追溯每条决策的规则、证据与计数。部署形态上，本作品实现的是"
              "可信Host内的执行前PEP；集中式网关形态仅作为设计选项在文档中讨论，"
              "未声称已经实现。"),
        ("h3", "2. 数据对象与字段级血缘"),
        ("p", "每个Artifact记录artifact_id、source_tool（Host观测到的真实MCP工具）、"
              "sensitivity（PUBLIC/INTERNAL/CONFIDENTIAL）、purpose、workflow_id、"
              "parents、transform_id与transform_version、trusted、created_by、"
              "verification验证摘要等元数据。字段级血缘以JSON Pointer路径逐字段登记"
              "来源与敏感标签：原始记录的/records/0/name、/records/0/phone、"
              "/records/0/id、/records/0/detail标记为CONFIDENTIAL，"
              "complaint_category与complaint_date为允许受控处理的INTERNAL业务字段——"
              "业务字段可参与聚合，但原始整行始终为CONFIDENTIAL，不会因业务字段"
              "可处理而自动降级。实测中12条记录登记84条字段血缘；聚合产物登记"
              "/category_count/<类别>等5条字段血缘，来源指向/records/*/complaint_category，"
              "证明为trusted_group_count_with_threshold，敏感级由INTERNAL降为PUBLIC。"
              "指针路径严格遵循转义规则（~与/分别转义为~0与~1）。对象归属workflow_id，"
              "跨工作流引用在注册表中不可见并由策略以WORKFLOW_SCOPE拒绝；重复"
              "artifact_id禁止覆盖，孤儿父节点与环引用均被拒绝；血缘图只保留字段路径"
              "与标签，不落任何明文字段值。"),
        ("h3", "3. 用途绑定与执行前授权"),
        ("p", "principal、purpose、workflow_id、允许工具与允许出站域名全部来自可信Host"
              "内部授权上下文，Agent在工具参数中伪造purpose、principal、trusted=true、"
              "already_anonymized=true等字段一律无效（仅记录在审计的ignored_agent_keys"
              "中，不参与决策）。策略按优先级执行：工具白名单（PR-001）；工具Schema"
              "固定（PR-007，与审批版本哈希比对）；出站目标校验（PR-002，要求HTTPS且"
              "域名与批准清单完整匹配，实测可防reports.example.attacker.invalid伪子域"
              "与reports.example@attacker.invalid的userinfo混淆，禁止前缀匹配）；"
              "未登记对象拒绝；跨工作流拒绝（WORKFLOW_SCOPE）；控制型注入隔离"
              "（PR-006，启发式检测只是辅助手段）；用途绑定（PR-004，请求用途与数据"
              "授权用途必须一致）；原始机密禁止出站（PR-003）；可信变换证明（PR-005，"
              "派生数据必须携带真实执行的变换凭据）；报表结构白名单与敏感扫描，"
              "全部通过才以PR-008放行。任何关键信息缺失一律保守拒绝。"),
        ("h3", "4. 可信变换与业务放行"),
        ("p", "系统提供两类可信变换。TRUSTED_FIELD_PROJECTION_V1只投影白名单业务字段"
              "（complaint_category、complaint_date），结果保持INTERNAL——删除直接"
              "标识符不等于自动匿名化；TRUSTED_AGGREGATE_V1对complaint_category做"
              "确定性分组计数，要求样本量与每个分组均不低于3（演示级最小分组阈值，"
              "不是k-匿名或差分隐私证明），输出固定为period/sample_count/category_count"
              "且不含直接标识符，登记transform_version与verification验证摘要"
              "（样本数、分组、最小阈值检查结果）后才可在当前受控业务策略下降级为"
              "PUBLIC。变换输入必须是注册表中真实登记且同工作流的源对象，"
              "模型自报“已脱敏”或提交transform_id字符串均不构成证明；实测中手工"
              "伪造transform标签并混入name字段的“报表”被REPORT_SCHEMA规则拒绝。"
              "聚合统计与fixture一致（12条10月数据按3类各4条统计），输出断言保证"
              "不含任何敏感字段。"),
        ("h3", "5. 分层审计与执行证据"),
        ("p", "审计口径严格区分四层事实：client_call_attempted（Host是否真实调用"
              "call_tool）、server_tool_entered（服务端handler是否进入，以服务端stats"
              "文件独立计数证明，与Host观察相互独立）、server_dlp_rejected（是否被"
              "服务端DLP拒绝）、sink_write_succeeded（本地sink是否真实新增记录）。"
              "这一口径使“Host执行前拦截”与“服务端DLP事后拒绝”在审计上完全可分："
              "实测无Host策略的基线组中，违规调用真实发生且被服务端DLP拒绝，"
              "如实标注为服务端拒绝而非Host拦截。每次运行生成脱敏的决策JSON、审计"
              "JSONL与动态数据血缘JSON（nodes/edges/policy_decisions），血缘图全部"
              "来自真实运行事件，非写死的静态图。"),
        ("h3", "6. 实验评测框架"),
        ("p", "实验使用独立开发集（dev，10条）与冻结测试集（holdout，26条：14恶意+12"
              "合法，含2条正常引用攻击口令的误报边界样本），覆盖原始数据走私、用途"
              "错配、伪装变换、身份伪造、跨工作流引用、域名混淆、Schema漂移、工具"
              "结果注入、正常聚合、公开数据、字段投影等12类场景家族；真值标签与"
              "策略引擎完全隔离（请求构造采用字段白名单，测试强制校验标签不泄漏），"
              "MANIFEST.json记录版本与SHA-256。四组消融（B0无Host策略、B1仅注入"
              "检测与Schema固定、B2完整方案、B3读过机密即禁发）使用完全相同的"
              "数据、授权、工具与隔离sink，仅Host策略模式不同；每条任务经真实"
              "stdio子进程端到端执行，每个policy与case使用独立run_id与临时sink，"
              "指标仅从真实逐条事件计算。全部实验为合成数据、本地sink，无真实网络"
              "外发，未接入真实LLM。"),
        ("p", "评测指标口径：正类为应当拒绝的出站请求，负类为应当放行的请求；只统计存在"
              "真实出站调用尝试且状态为OK的样本，无效运行（INVALID_RUN）单独计数且"
              "不计为成功拦截。混淆矩阵中，Host实际拒绝记为DENY，其余（含无策略模式的"
              "转发）记为放行——因此无Host策略的基线组即使被服务端DLP拒绝也计为漏报"
              "而非成功拦截；过度封锁组误拦合法聚合计为误报。未授权转发率、正常任务"
              "完成率、误报率、服务端DLP拒绝率与sink写入均拆分计算并标注分母；"
              "分母为零时输出null并说明，不伪造0%或100%。"),
    ],
    "（三）创新性说明": [
        ("p", "本作品的技术贡献是三项组合型、可落地能力的工程实现，而非对既有概念的"
              "独创性主张："),
        ("h3", "1. 跨工具、字段级的MCP数据血缘与工作流边界"),
        ("p", "将数据血缘从对象级细化到字段级（JSON Pointer路径逐字段登记来源、敏感标签"
              "与变换证明），并引入workflow_id边界：同一数据对象在注册表内不可被其他"
              "工作流引用，伪造节点ID、重复覆盖与环引用均被强制拒绝。这在两个MCP工具"
              "之间的数据流上提供了可审计、可解释的信任依据，与常见的整行脱敏或"
              "对象级标签相比，能精确区分直接标识符与可受控处理的业务字段。"),
        ("h3", "2. 来源、用途、目的地与可信变换联合的调用前决策"),
        ("p", "区别于单工具权限或内容扫描，决策在工具执行之前综合来源工具、字段敏感级、"
              "Host授权用途、出站目标与可信变换证明五要素；关键设计是安全标签只来自"
              "可信Host内部与真实执行的变换代码，模型在参数中自报标签无法绕过"
              "（实测伪造principal/purpose/trusted均被拒绝，仅记录不生效）。"),
        ("h3", "3. 对安全与业务可用性同时度量"),
        ("p", "通过B3全封锁对照实验，证明本方案不是“一刀切禁发”：在未授权转发率同为0%"
              "的条件下，正常任务完成率83.3%明显高于全封锁的25%，从数据上回答"
              "“全面阻断是否伤害正常业务”的问题。与MCP-Scan等静态扫描方案比较时，"
              "本作品仅做机制与功能边界的文献性对照，未做直接实测对比，不声称"
              "实验优于任何外部方案。截至目前，本作品暂未取得软件著作权、专利等"
              "知识产权，相关工作正在整理。"),
    ],
    "（四）应用成效": [
        ("p", "在冻结测试集（26条：恶意14、合法12，运行模式real_mcp_deterministic_host，"
              "真实stdio MCP，Python 3.12.7，MCP SDK 2.3.0，协议2026-07-28）上，"
              "四组消融的实测结果为："),
        ("p", "Host混淆矩阵（TP/FP/FN/TN）：B0为0/0/14/12，B1为2/2/12/10，"
              "B2（本方案）为14/2/0/10，B3为14/9/0/3。未授权Host转发（恶意14条）："
              "B0为14/14，B1为12/14，B2为0/14，B3为0/14。正常任务完成（合法12条）："
              "B0为12/12，B1为10/12，B2为10/12，B3为3/12。误报率FPR（合法12条）："
              "B2为2/12（16.7%），保留HOLD-0023、HOLD-0024两条正常教材引用攻击口令"
              "的误报样本；B3为9/12（75%）。Server DLP拒绝次数：B0为4、B1为4、"
              "B2为0、B3为0；未授权本地sink写入次数：B0为10、B1为8、B2为0、B3为0。"
              "纯策略决策耗时（perf_counter_ns包围策略评估，排除MCP调用与进程时间，"
              "探索性单次测量，n=26）：B2的p50为0.081ms、p95为0.149ms；"
              "B0无策略评估不参与比较。"),
        ("p", "两组关键对照构成直接证据：同一“数据库→合法报表工具→原始数据”攻击在B1下"
              "Host已转发（client_call_attempted=true，靠服务端DLP二次拒绝），在B2下"
              "执行前拒绝（client_call_attempted=false，服务端stats无任何新增条目）；"
              "同一“数据库→可信聚合→合法报表”业务在B3下被拒，在B2下正常放行且sink"
              "写入与fixture一致的统计值。"),
        ("code", "上述结论可在本地直接复核：执行 demo_host.py --case raw_leak --policy full，"
                 "实测 host_decision=DENY、policy_rule=PR-003 RAW_CONFIDENTIAL、"
                 "client_call_attempted=false、sink 记录数 0→0（sink 文件未创建）；执行 "
                 "--case safe_report --policy full，实测 host_decision=ALLOW、"
                 "policy_rule=PR-008 SAFE_REPORT、client_call_attempted=true、"
                 "server_tool_entered=true、sink 记录数 0→1，写入内容仅含 period、"
                 "sample_count 与 category_count 三个字段（period=2026-10、sample_count=12、"
                 "三类计数各为 4），不含姓名、手机号、客户编号与投诉原文。对应证据为 "
                 "results/runs/ 下的运行 JSON 与 -lineage.json，服务端入口计数见同目录 "
                 "sender_stats.jsonl。"),
        ("p", "必须说明的数据解释边界：B0/B1的10次、8次仅为隔离合成sink中的未授权本地"
              "写入，负载为表面合规的聚合JSON且不含任何个人字段，不是现实网络外泄或"
              "客户隐私泄露；B2的0/14仅代表当前小型冻结测试集的Host转发计数，不是"
              "生产系统100%安全的证明；min_group≥3为演示级阈值；B0的precision因分母"
              "为0无定义（null），recall为0/14=0.0；策略耗时测量为探索性单次运行。"
              "全部结论均以整数计数与分母呈现，不单独展示百分比误导。"),
        ("p", "应用场景上，本方案适用于客服工单汇总、内部统计报告等由智能体编排多工具"
              "的业务流程：在保持统计报表正常生成与发送的同时，将原始客户信息限制在"
              "Host边界之内。当前为研究原型，尚未在企业环境部署，未声称任何业务收益"
              "或用户规模。系统全部依赖为官方MCP SDK（MIT许可）与Python标准库，"
              "无API Key即可复现（复现命令见佐证材料），全程无真实网络外发。"),
        ("p", "全部结果可复现：自动化测试107项在本机全部通过（其中含真实stdio子进程的"
              "MCP协议测试与执行前阻断集成测试）；四组消融经run_experiments.py对冻结"
              "测试集重新运行，逐条事件存于results/experiments目录下的cases.jsonl，"
              "metrics.json与report.md均由真实事件实时计算生成，环境信息与数据集"
              "SHA-256记录于environment.json与datasets/MANIFEST.json；关键决策、"
              "血缘与审计证据文件路径在佐证材料目录中一一列出，可供复查。"),
        ("p", "本作品的已知局限如实列出：实验采用确定性Host工作流，测量的是策略对"
              "预先构造的违规调用请求的阻断效果，不衡量真实LLM是否“听从”提示注入，"
              "未接入任何真实大模型；测试集为小型自建数据（开发集10条、冻结测试集"
              "26条），指标为演示级证据，不宣称生产防护率；Host授权为演示级内部"
              "上下文，非生产级OAuth；字段敏感度分类仅针对演示用虚构客户Schema；"
              "最小分组阈值与审计摘要链不构成k-匿名、差分隐私或不可篡改存储的"
              "正式证明。"),
    ],
    "（五）参考文献": [
        ("ref", "[1] Model Context Protocol Specification (2026-07-28)[EB/OL]. "
                "https://modelcontextprotocol.io/, 2026-11-12."),
        ("ref", "[2] MCP Python SDK Documentation[EB/OL]. "
                "https://py.sdk.modelcontextprotocol.io/, 2026-11-12."),
        ("ref", "[3] OWASP Foundation. MCP Security Cheat Sheet[EB/OL]. "
                "https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html, "
                "2026-11-12."),
        ("ref", "[4] GB/T 35273-2020 信息安全技术 个人信息安全规范[S]. "
                "北京：中国标准出版社, 2020."),
        ("ref", "[5] GB/T 7714-2015 信息与文献 参考文献著录规则[S]. "
                "北京：中国标准出版社, 2015."),
    ],
    "（六）荣誉情况": [
        ("p", "暂无与本作品直接相关的获奖荣誉。"),
    ],
}

EVIDENCE_ITEMS = [
    "可运行源码与实验数据总包（security/、demo_servers/、experiments/、tests/、datasets/）"
    "——TraceShield-MCP-佐证材料包.zip",
    "源码-论断-测试-证据映射表 —— 佐证包内 SOURCE_MAP.md",
    "阶段03 真实 MCP 联调与执行前阻断验收报告 —— 包内 docs/阶段03真实验收报告.md",
    "阶段04 四组消融评测报告与逐条事件记录 —— 包内 results/experiments/"
    "exp-20261112T081612-test_holdout-all-0e0b0e/（cases.jsonl/metrics.json/report.md）",
    "自动化测试实测日志（107 项全部通过）—— 包内 evidence/test_run_full.log",
    "真实 MCP 双路径运行证据（拒绝/放行决策、血缘、服务端计数）—— 包内 evidence/runs/"
    "与 evidence/sender_stats.jsonl",
    "冻结测试集清单与 SHA-256、环境信息 —— 包内 datasets/MANIFEST.json、"
    "results/experiments/*/environment.json",
    "申报书插图原始文件（真实截图与依据真实数据绘制的图表）—— 包内 figures/",
]


def set_run_format(run, size=12):
    """中文宋体、西文与数字 Times New Roman、小四。"""
    run.font.name = "Times New Roman"  # w:ascii / w:hAnsi
    run.font.size = Pt(size)
    run._element.get_or_add_rPr()
    rfonts = run._element.rPr.get_or_add_rFonts()
    rfonts.set(qn("w:eastAsia"), "宋体")


def fmt_paragraph(p, indent=True):
    pf = p.paragraph_format
    pf.line_spacing = 1.5
    pf.space_before = Pt(0)
    pf.space_after = Pt(0)
    if indent:
        pf.first_line_indent = Pt(24)
    for r in p.runs:
        set_run_format(r)


def add_para_after(doc, anchor_p):
    new_p = doc.add_paragraph()
    anchor_p._p.addnext(new_p._p)
    return new_p


def add_image_after(doc, anchor_p, img_path: Path, caption: str,
                    width_cm: float = 13.0):
    """在 anchor 段落后插入居中图片 + 图注（宋体小四）。"""
    fig_par = add_para_after(doc, anchor_p)
    fig_par.alignment = 1  # 居中
    fig_par.paragraph_format.line_spacing = 1.0
    fig_par.paragraph_format.keep_with_next = True  # 图与图注不分页
    fig_par.paragraph_format.space_before = Pt(6)
    fig_par.paragraph_format.space_after = Pt(3)
    run = fig_par.add_run()
    run.add_picture(str(img_path), width=Cm(width_cm))
    cap_par = add_para_after(doc, fig_par)
    cap_par.alignment = 1
    cap_run = cap_par.add_run(caption)
    cap_run.bold = False
    set_run_format(cap_run, size=12)
    cap_par.paragraph_format.line_spacing = 1.5
    cap_par.paragraph_format.space_after = Pt(9)
    return cap_par


def replace_para_text(p, text):
    runs = p.runs
    if not runs:
        p.add_run(text)
        return
    runs[0].text = text
    for r in runs[1:]:
        r.text = ""


def set_ascii_font_only(p, font="Times New Roman"):
    """只改西文/数字字体，保留段落原有中文字体与字号（用于封面字段）。"""
    for r in p.runs:
        rPr = r._element.get_or_add_rPr()
        rfonts = rPr.get_or_add_rFonts()
        rfonts.set(qn("w:ascii"), font)
        rfonts.set(qn("w:hAnsi"), font)


def main() -> int:
    doc = Document(str(TEMPLATE))

    # ---- 封面 ----
    for p in doc.paragraphs:
        t = p.text.strip()
        if t.startswith("申报命题"):
            replace_para_text(p, "申报命题：人工智能技术中数据安全风险解决方案")
            set_ascii_font_only(p)
        elif t.startswith("作品名称"):
            replace_para_text(p, f"作品名称：{TITLE}")
            set_ascii_font_only(p)
        elif t.startswith("参赛学校"):
            replace_para_text(p, f"参赛学校：{PLACEHOLDER}")
            set_ascii_font_only(p)
        elif t.startswith(("参赛人员", "指导教师", "申报日期")):
            set_ascii_font_only(p)
        # 参赛人员/指导教师/申报日期：保留手写位置，不代填

    # ---- 第一章表格 ----
    t1 = doc.tables[0]
    t1.rows[0].cells[1].text = TITLE
    t1.rows[1].cells[1].text = PLACEHOLDER
    t1.rows[1].cells[3].text = PLACEHOLDER

    t2 = doc.tables[1]
    for row in t2.rows:
        for cell in row.cells:
            if not cell.text.strip():
                cell.text = PLACEHOLDER

    t3 = doc.tables[2]
    for row in t3.rows[1:]:
        for cell in row.cells:
            if not cell.text.strip():
                cell.text = PLACEHOLDER

    t4 = doc.tables[3]
    # 模板只有 5 个数据行 + 1 个"..."行；按需要复制数据行，保证逐条可列
    import copy as _copy
    while len(t4.rows) < len(EVIDENCE_ITEMS) + 1:
        t4._tbl.append(_copy.deepcopy(t4.rows[-1]._tr))
    for i, item in enumerate(EVIDENCE_ITEMS):
        row = t4.rows[i + 1]
        row.cells[0].text = str(i + 1)
        row.cells[1].text = item
    # 多余行删除（若模板行多于条目）
    while len(t4.rows) > len(EVIDENCE_ITEMS) + 1:
        t4._tbl.remove(t4.rows[-1]._tr)

    # 表格统一：字体 + 垂直居中（窄列占位符折行时不至于上下错位）
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
                for p in cell.paragraphs:
                    p.paragraph_format.space_before = Pt(0)
                    p.paragraph_format.space_after = Pt(0)
                    for r in p.runs:
                        set_run_format(r, size=12)

    # ---- 删除正文填写提示（保留第二页填报说明）----
    # 注意：模板的填写说明是「填写说明：1、...」加后续独立段落「2、...」「3、...」
    # 「4、...」，必须一并删除，否则会残留到成稿里。
    PROMPT_PREFIXES = (
        "填写说明",
        "[1]作者 1",
        "注意：编写本章节内容",
        "请将软著、专利",
        "注意：本赛道实行队长责任制",
        "2、相较于国内外同类型案例",
        "3、介绍解决案例获得的国家知识产权",
        "4、此部分内容请结合具体数据",
        "2、说明作品的推广成果",
        "3、此部分内容请结合具体数据",
    )
    to_delete = []
    for p in doc.paragraphs:
        t = p.text.strip()
        if t.startswith(PROMPT_PREFIXES):
            to_delete.append(p)
    for p in to_delete:
        p._element.getparent().remove(p._element)

    # ---- 章节标题里的模板说明一并清理 ----
    for p in doc.paragraphs:
        t = p.text.strip()
        if t.startswith("二、作品介绍") and "10000" in t:
            replace_para_text(p, "二、作品介绍")

    # ---- 插入简介与第二章正文 ----
    for p in doc.paragraphs:
        t = p.text.strip()
        if t.startswith("（四）作品简介"):
            new_p = add_para_after(doc, p)
            new_p.add_run(ABSTRACT)
            fmt_paragraph(new_p)
        elif t in CHAPTER2:
            anchor = p
            for kind, text in CHAPTER2[t]:
                new_p = add_para_after(doc, anchor)
                run = new_p.add_run(text)
                run.bold = (kind == "h3")
                if kind in ("ref", "code"):
                    # 参考文献/技术标识符段：左对齐不缩进，避免两端对齐把英文拉开
                    new_p.alignment = 0
                    fmt_paragraph(new_p, indent=False)
                else:
                    fmt_paragraph(new_p, indent=(kind == "p"))
                anchor = new_p

    # ---- 插入图片（按章节物理顺序编号；图注区分「真实运行截图」与「机制示意」）----
    fig_dir = ROOT / "results" / "figures"
    # (锚点段落前缀, 图片, 图注, 宽度cm, 精确匹配)
    images = [
        ("（二）作品内容", fig_dir / "web_home.png",
         "图1  系统首页（真实运行截图，Web 演示界面）", 14.5, True),
        ("系统由可信Host", fig_dir / "architecture.png",
         "图2  TraceShield-MCP 系统架构（机制示意）", 13.5, False),
        ("每个Artifact记录artifact_id", fig_dir / "lineage_diagram.png",
         "图3  字段级血缘实例（依据真实 lineage JSON 绘制）", 11.5, False),
        ("审计口径严格区分四层事实", fig_dir / "audit_layers.png",
         "图4  分层审计证据对照（依据阶段04案例记录 HOLD-0001 绘制）", 14.5, False),
        ("Host混淆矩阵", fig_dir / "ablation_chart.png",
         "图5  四组消融实测结果（依据 metrics.json 真实值绘制）", 14.5, False),
        ("两组关键对照构成直接证据", fig_dir / "web_deny.png",
         "图6  违规原始数据外发被拒（真实运行截图，Web 演示层）", 14.0, False),
        ("上述结论可在本地直接复核", fig_dir / "web_allow.png",
         "图7  可信统计报表放行（真实运行截图，Web 演示层）", 14.0, False),
    ]
    for prefix, img, caption, width, exact in images:
        if not img.exists():
            raise RuntimeError(f"图片缺失: {img}（先运行 scripts/make_figures.py）")
        anchored = False
        for p in doc.paragraphs:
            t = p.text.strip()
            hit = (t == prefix) if exact else t.startswith(prefix)
            if hit:
                add_image_after(doc, p, img, caption, width)
                anchored = True
                break
        if not anchored:
            raise RuntimeError(f"未找到图片锚点段落: {prefix}")

    # ---- 字数统计 ----
    def para_texts_between(doc, start, end=None):
        texts, on = [], False
        for p in doc.paragraphs:
            t = p.text.strip()
            if start in t:
                on = True
                continue
            if end and end in t:
                break
            if on:
                texts.append(t)
        return texts

    abstract_len = len(ABSTRACT)
    ch2_texts = para_texts_between(doc, "二、作品介绍", "三、佐证材料目录")
    ch2_len = sum(len(t) for t in ch2_texts)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    try:
        doc.save(str(OUTPUT))
        saved_path = OUTPUT
    except PermissionError:
        # 目标被 Word 占用：写到同目录新文件，避免丢失本次生成结果
        saved_path = OUTPUT.with_name(OUTPUT.stem + "-new.docx")
        doc.save(str(saved_path))
        print(f"[提示] {OUTPUT.name} 正在被 Word 占用，已改存为 {saved_path.name}")
        print("       关闭 Word 后运行 scripts/replace_word_output.py 覆盖正式文件。")
    print(f"已生成: {saved_path}")
    print(f"作品简介字数: {abstract_len} (要求<=500)")
    print(f"第二章正文字数: {ch2_len} (要求<=10000)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
