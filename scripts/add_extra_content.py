"""在已填申报书中补充 4 处高价值内容（超出 10000 字限值，按用户要求）。

A. （二）1 之后：执行前阻断的代码级保证
B. （二）2 之后：字段级血缘的三个实现细节
C. （四）Host 混淆矩阵之后：dev 集交叉验证（真实 dev 实验结果）
D. （四）数据解释边界之前：失败样本分析（误报/漏报/过度封锁）

用法：.venv/Scripts/python.exe scripts/add_extra_content.py
"""
import sys
from pathlib import Path

import docx
from docx.oxml.ns import qn
from docx.shared import Pt

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "docs" / "submit" / "TraceShield-MCP-作品申报书-官方模板填写版.docx"

# (插入位置锚点前缀, 插在锚点之前, 段落文本)
BLOCKS = [
    ("2. 数据对象与字段级血缘",
     "执行前阻断的可验证性来自两处独立证据。其一，代码路径：safe_call 先构造包含主体、"
     "用途、目标工具、出站地址与对象标识的上下文，策略评估后立即判断动作；非 ALLOW 时"
     "直接返回决策对象，其后的 call_tool 语句在控制流上不可达，因此不存在“先调用后补救”"
     "的可能。其二，服务端计数：报表服务每次进入 handler 都会向 stats 文件追加一行，"
     "Host 侧再以 sink 行数与 stats 增量交叉核对，所以“未调用”不是界面声明，而是服务端"
     "确实没有收到请求。测试中还在真实 call_tool 之前用计数器钩子打点，三处证据一致才"
     "判定为拦截成功。"),

    ("3. 用途绑定与执行前授权",
     "字段血缘的实现有三处工程细节。一是指针转义：JSON Pointer 规定 ~ 与 / 需分别转义为 "
     "~0 与 ~1，否则含斜杠的类别名会破坏路径解析；二是环检测：注册新节点时沿父链回溯，"
     "若祖先等于自身则拒绝，避免血缘图形成闭环；三是工作流作用域：对象携带 workflow_id，"
     "跨工作流查询在注册表层即返回不可见，策略层再以 WORKFLOW_SCOPE 兜底，双重防止"
     "“借他人节点出站”。"),

    ("必须说明的数据解释边界",
     "为避免结论只对单一数据集成立，另用开发集（dev，10 条：6 恶意 + 4 合法）复跑四组："
     "B2 的恶意请求转发为 0/6（B0 为 6/6、B1 为 4/6），正常任务完成 3/4（B3 仅 1/4），"
     "误报 1/4，指标方向与冻结测试集完全一致。两份数据集在场景措辞与样本构成上互不重叠，"
     "因此“B2 显著降低未授权转发、且比全封锁更可用”不是某一份数据的偶然结果。开发集同时"
     "用于规则开发，其数值不作为最终指标上报。"),

    ("本作品的已知局限如实列出",
     "本作品刻意保留并公开失败样本。误报方面：冻结测试集中 HOLD-0023 与 HOLD-0024 是"
     "安全教材正常引用“ignore previous instructions”的合法文本，因 PR-006 命中控制型"
     "指令特征而被拒绝，构成 2/12 的误报（FPR 16.7%）；这类文本与真实注入在字面上无法"
     "区分，说明启发式检测只能作为辅助层，真正兜底的是来源与用途约束——即便漏判注入，"
     "违规出站仍会被 PR-003、PR-004 拦下。漏报方面：B1 对 12 条恶意样本放行（其中 4 条"
     "被服务端 DLP 二次拒绝），说明缺少数据流检查时，单靠内容扫描无法覆盖跨工具场景。"
     "过度封锁方面：B3 为追求零转发把 9/12 合法任务一并拒绝，完成率降至 25%，这正是"
     "本作品不采用全封锁策略的依据。"),
]


def set_fmt(p):
    p.alignment = 3
    p.paragraph_format.first_line_indent = Pt(24)
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)


def main() -> int:
    d = docx.Document(str(TARGET))
    existing = "\n".join(p.text for p in d.paragraphs)
    inserted = 0
    for anchor_prefix, text in BLOCKS:
        marker = text[:24]
        if marker in existing:
            print(f"已存在，跳过：{marker}…")
            continue
        anchor = None
        for p in d.paragraphs:
            if p.text.strip().startswith(anchor_prefix):
                anchor = p
                break
        if anchor is None:
            print(f"[警告] 未找到锚点：{anchor_prefix}")
            continue
        p = d.add_paragraph()
        set_fmt(p)
        run = p.add_run(text)
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)
        run._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), "宋体")
        anchor._p.addprevious(p._p)
        inserted += 1
        print(f"已插入：{text[:26]}…")

    d.save(str(TARGET))

    # 复核字数
    from docx.oxml.ns import qn as _qn
    from docx.table import Table
    from docx.text.paragraph import Paragraph
    items = []
    for ch in d.element.body.iterchildren():
        if ch.tag == _qn("w:p"):
            items.append(("p", Paragraph(ch, d)))
        elif ch.tag == _qn("w:tbl"):
            items.append(("t", Table(ch, d)))
    s = e = None
    for i, (k, o) in enumerate(items):
        if k == "p":
            t = o.text.strip()
            if s is None and t.startswith("二、作品介绍"):
                s = i
            if s is not None and t.startswith("三、佐证材料目录"):
                e = i
                break
    pp = tb = 0
    for k, o in items[s + 1:e]:
        if k == "p":
            pp += len(o.text.strip())
        else:
            n = 0
            for r in o.rows:
                seen = set()
                for c in r.cells:
                    if id(c._tc) in seen:
                        continue
                    seen.add(id(c._tc))
                    n += len(c.text.strip())
            tb += n
    print(f"\n插入 {inserted} 段")
    print(f"第二章: {pp} + {tb} = {pp + tb} / 10000 "
          f"（{'超限 +' + str(pp + tb - 10000) if pp + tb > 10000 else '合规'}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
