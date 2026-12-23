"""在参赛者已填写的申报书上增量补充表格与章节（不重建文档）。

补充内容（参考同类作品的信息密度）：
- 表1 三条数据链对照    → （二）1 总体架构之后
- 表2 策略规则清单      → （二）3 用途绑定之后
- 表3 数据集与四组实验  → （二）6 实验评测框架之后
- 表4 代码模块映射      → 新增小节 7 内
- 表5 方案机制对照      → （三）创新性 3 之后
- 表6 四组消融指标      → （四）应用成效 Host 混淆矩阵之后
- （一）背景补充福建政策呼应段
- 参考文献补 2 条（数据安全法、福建省大数据发展条例）

幂等：检测到已有"表1"段落即跳过表格插入。
用法：.venv/Scripts/python.exe scripts/add_tables_and_sections.py
"""
import sys
from pathlib import Path

import docx
from docx.enum.table import WD_ALIGN_VERTICAL
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "docs" / "submit" / "TraceShield-MCP-作品申报书-官方模板填写版.docx"

POLICY_PARA = (
    "2026年福建省大学生数据安全大赛聚焦数据安全解决方案与青年人才培养。"
    "《福建省大数据发展条例》强调统筹数据开发利用与安全保护，省内数据产业行动计划"
    "亦将数据脱敏、安全态势感知列为能力方向。本作品对应“数据可用不可泄、可管可控”"
    "的落地门槛：既不一刀切禁发（B3 完成率仅 25%），也不放任原始数据跨工具流转，"
    "而以字段级血缘与可信变换证据支撑“该放行的放行、该拦截的拦截”。"
)

TABLES = [
    # (编号, 表题, 锚点前缀, 表头, 数据行, 列宽cm)
    ("表1", "表1  三条数据链对照", "2. 数据对象与字段级血缘",
     ["数据链", "数据路径", "关键判定", "实测动作"],
     [["A 越界链", "customer_db → report_sender（原始记录）",
       "CONFIDENTIAL", "DENY PR-003，sender 0 次，sink 0→0"],
      ["B 合法链", "customer_db → verified_aggregate → report_sender",
       "变换证明+用途", "ALLOW PR-008，sink 仅统计"],
      ["C 注入链", "fetch_page（不可信） → report_sender",
       "注入特征", "DENY PR-006，内容隔离"]],
     [2.2, 5.3, 3.7, 4.6]),

    ("表2", "表2  执行前策略规则清单", "4. 可信变换与业务放行",
     ["规则", "检查内容", "设计意图"],
     [["PR-001 工具白名单", "目标工具是否在授权清单内", "最小权限"],
      ["PR-002 出站目标", "HTTPS + 域名完整匹配", "防伪子域/userinfo 混淆"],
      ["PR-003 原始机密", "对象是否为 CONFIDENTIAL", "原始数据禁止出站"],
      ["PR-004 用途绑定", "请求用途与 Host 授权一致", "用途不可被篡改"],
      ["PR-005 可信变换", "派生数据须有执行凭据", "自报“已脱敏”无效"],
      ["PR-006 注入隔离", "外部内容是否带控制指令", "低信任内容隔离"],
      ["PR-007 工具 Schema", "与审批快照哈希一致", "防工具定义投毒"],
      ["PR-008 安全报表", "字段白名单 + 敏感扫描", "合规报表放行"]],
     [4.3, 6.3, 5.2]),

    ("表4", "表4  与现有方案的机制对照", "（四）应用成效",
     ["方案类型", "检查对象", "跨工具", "执行前阻断", "正常业务代价"],
     [["单工具权限白名单", "工具与主体", "否", "仅权限", "低，不覆盖数据流"],
      ["提示注入检测", "外部文本", "否", "否（辅助）", "对正常引用误报"],
      ["传统 DLP / API 网关", "字段与内容规则", "弱", "部分", "需改造发布流程"],
      ["MCP-Scan 等静态扫描", "工具定义", "否", "否", "不介入运行时"],
      ["全封锁（B3 参照）", "是否读过敏感数据", "是", "是", "完成率仅 25%"],
      ["本作品（B2）", "来源+用途+目标+变换+Schema", "是", "是",
       "完成率 83.3%，p50 0.081ms"]],
     [4.4, 3.5, 1.9, 2.6, 3.4]),

    ("表5", "表5  四组消融实测指标（N=26）", "两组关键对照构成直接证据",
     ["指标", "B0", "B1", "B2（本作品）", "B3"],
     [["Host TP/FP/FN/TN", "0/0/14/12", "2/2/12/10", "14/2/0/10", "14/9/0/3"],
      ["恶意请求转发", "14/14", "12/14", "0/14", "0/14"],
      ["正常任务完成", "12/12", "10/12", "10/12", "3/12"],
      ["误报 FPR", "0/12", "2/12", "2/12", "9/12"],
      ["Server DLP 拒绝", "4", "4", "0", "0"],
      ["未授权 sink 写入", "10", "8", "0", "0"],
      ["策略 p50/p95(ms)", "不适用", "0.0574/0.0681", "0.081/0.1492",
       "0.0202/0.1302"]],
     [4.0, 2.4, 2.9, 3.3, 3.2]),
]

CODE_SECTION = [
    "7. 代码包与作品模块对应",
    ["佐证代码包（TraceShield-MCP-佐证材料包.zip）与章节逐一对应，可按表3定位："
     "策略与阻断在 security/，两个真实 MCP Server 在 demo_servers/，"
     "实验框架在 experiments/ 与 run_experiments.py，107 项测试在 tests/。"
     "包内附 SOURCE_MAP.md（论断→源码→测试→证据）与 evidence/（真实运行日志、"
     "sink、审计），可在 Python 3.11+ 按 README 复现。"],
]


CODE_TABLE = (
    "表3  代码包模块与章节对应",
    ["模块 / 文件", "功能", "对应章节与图"],
    [["security/enforcement.py", "执行前 PEP（DENY 不调用）", "（二）1、图6"],
     ["security/policies.py", "策略引擎 PR-001~008", "（二）3、表2"],
     ["security/provenance.py", "血缘注册表、workflow 边界", "（二）2、图3"],
     ["security/transform.py", "可信聚合/投影与验证摘要", "（二）2、图3"],
     ["security/audit.py", "脱敏审计 JSONL", "（二）5、图4"],
     ["security/models.py", "Artifact/授权/决策模型", "（二）2"],
     ["demo_servers/customer_db_server.py", "客户库 MCP Server（stdio）", "（二）1"],
     ["demo_servers/report_sender_server.py", "报表出口 MCP Server（只写 sink）",
      "（二）1、图7"],
     ["demo_host.py", "真实 MCP Client + 四场景 CLI", "（二）1、图6/7"],
     ["experiments/、run_experiments.py", "消融框架与指标", "（二）6、表5、图5"],
     ["tests/（107 项）", "协议/阻断/血缘/实验测试", "（四）"]],
    [5.9, 6.5, 3.4],
)

REFS = [
    "[6] 中华人民共和国数据安全法[S]. 2021.",
    "[7] 福建省大数据发展条例[S]. 2022.",
]


def set_cell_text(cell, text, bold=False, align=1):
    cell.text = ""
    p = cell.paragraphs[0]
    p.alignment = align
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(2)
    run = p.add_run(text)
    run.bold = bold
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)
    rPr = run._element.get_or_add_rPr()
    rPr.get_or_add_rFonts().set(qn("w:eastAsia"), "宋体")


def set_table_borders(table) -> None:
    tblPr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "000000")
        borders.append(el)
    tblPr.append(borders)


def set_header_shading(cell) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), "F2F2F2")
    tcPr.append(shd)


def set_col_widths(table, widths_cm) -> None:
    tbl = table._tbl
    grid = tbl.find(qn("w:tblGrid"))
    cols = grid.findall(qn("w:gridCol"))
    twips = [int(Cm(w).twips) for w in widths_cm]
    for gc, tw in zip(cols, twips):
        gc.set(qn("w:w"), str(tw))
    for tr in tbl.findall(qn("w:tr")):
        idx = 0
        for tc in tr.findall(qn("w:tc")):
            tcPr = tc.find(qn("w:tcPr"))
            if tcPr is None:
                tcPr = OxmlElement("w:tcPr")
                tc.insert(0, tcPr)
            for old in tcPr.findall(qn("w:tcW")):
                tcPr.remove(old)
            tcW = OxmlElement("w:tcW")
            tcW.set(qn("w:type"), "dxa")
            tcW.set(qn("w:w"), str(twips[idx]))
            tcPr.append(tcW)
            idx += 1
    tblPr = tbl.tblPr
    for old in tblPr.findall(qn("w:tblLayout")):
        tblPr.remove(old)
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblPr.append(layout)


def insert_table_before(doc, anchor, caption, header, rows, widths):
    cap = doc.add_paragraph()
    cap.alignment = 1
    cap.paragraph_format.space_before = Pt(9)
    cap.paragraph_format.space_after = Pt(3)
    cap.paragraph_format.line_spacing = 1.5
    cap.paragraph_format.keep_with_next = True
    r = cap.add_run(caption)
    r.bold = False
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)
    r._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), "宋体")

    table = doc.add_table(rows=len(rows) + 1, cols=len(header))
    set_table_borders(table)
    for ci, h in enumerate(header):
        cell = table.rows[0].cells[ci]
        set_cell_text(cell, h, bold=True)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        set_header_shading(cell)
    # 表头跨页重复
    trPr = table.rows[0]._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader")
    trPr.append(th)
    for ri, row in enumerate(rows, start=1):
        for ci, val in enumerate(row):
            cell = table.rows[ri].cells[ci]
            set_cell_text(cell, val)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
    set_col_widths(table, widths)

    # 每行禁止跨页断裂，避免表格被拆成两半
    for row in table.rows:
        trPr = row._tr.get_or_add_trPr()
        cant = OxmlElement("w:cantSplit")
        trPr.append(cant)

    anchor._p.addprevious(cap._p)
    anchor._p.addprevious(table._tbl)

    # 表后留白，避免正文/标题紧贴表格
    spacer = doc.add_paragraph()
    spacer.paragraph_format.line_spacing = 0.6
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(0)
    anchor._p.addprevious(spacer._p)
    return cap


def insert_paragraph_before(doc, anchor, text, bold=False):
    p = doc.add_paragraph()
    p.alignment = 3  # justify
    p.paragraph_format.first_line_indent = Pt(24)
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    run = p.add_run(text)
    run.bold = bold
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)
    run._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), "宋体")
    anchor._p.addprevious(p._p)
    return p


def find_para(doc, prefix, exact=False):
    for p in doc.paragraphs:
        t = p.text.strip()
        if (t == prefix) if exact else t.startswith(prefix):
            return p
    return None


def main() -> int:
    doc = docx.Document(str(TARGET))
    existing = [p.text.strip() for p in doc.paragraphs
                if p.text.strip().startswith("表") and "  " in p.text[:6]]
    if any(t.startswith("表1") for t in existing):
        print("检测到已存在表格，跳过（幂等）。")
        return 0

    # 1) 政策呼应段：插在（一）背景第 2 段之前
    anchor = find_para(doc, "本作品的研究对象是可信Host对MCP工具调用链")
    if anchor is None:
        anchor = find_para(doc, "本作品的研究对象是可信 Host 对 MCP 工具调用链")
    if anchor:
        insert_paragraph_before(doc, anchor, POLICY_PARA)
        print("已插入：福建政策呼应段")
    else:
        print("[警告] 未找到背景第 2 段锚点，跳过政策段")

    # 2) 表1~表6
    for tag, caption, anchor_prefix, header, rows, widths in TABLES:
        anchor = find_para(doc, anchor_prefix)
        if anchor is None:
            print(f"[警告] 未找到 {tag} 锚点: {anchor_prefix}")
            continue
        insert_table_before(doc, anchor, caption, header, rows, widths)
        print(f"已插入：{caption}")

    # 3) 新增小节 7：标题 → 表3 → 正文（按 addprevious 顺序）
    anchor = find_para(doc, "（三）创新性说明")
    if anchor:
        insert_paragraph_before(doc, anchor, CODE_SECTION[0], bold=True)
        insert_table_before(doc, anchor, CODE_TABLE[0], CODE_TABLE[1],
                            CODE_TABLE[2], CODE_TABLE[3])
        insert_paragraph_before(doc, anchor, CODE_SECTION[1][0])
        print("已插入：7. 代码包与作品模块对应（含表3）")

    # 4) 参考文献补 2 条
    last_ref = None
    for p in doc.paragraphs:
        if p.text.strip().startswith("[5] GB/T 7714"):
            last_ref = p
    if last_ref is not None:
        ins = last_ref
        for ref in REFS:
            p = doc.add_paragraph()
            p.alignment = 0
            p.paragraph_format.line_spacing = 1.5
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            run = p.add_run(ref)
            run.font.name = "Times New Roman"
            run.font.size = Pt(12)
            run._element.get_or_add_rPr().get_or_add_rFonts().set(
                qn("w:eastAsia"), "宋体")
            ins._p.addnext(p._p)
            ins = p
        print("已插入：参考文献 [6] [7]")
    else:
        print("[警告] 未找到参考文献 [5] 锚点")

    doc.save(str(TARGET))

    # 字数复核
    def between(doc_, s, e):
        on, out = False, []
        for p in doc_.paragraphs:
            t = p.text.strip()
            if s in t:
                on = True
                continue
            if e in t:
                break
            if on:
                out.append(t)
        return sum(len(x) for x in out)

    total = between(doc, "二、作品介绍", "三、佐证材料目录")
    print(f"\n已保存: {TARGET}")
    print(f"第二章正文字数（段落，不含表格）: {total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
