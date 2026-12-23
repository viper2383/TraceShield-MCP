"""对用户已填写的申报书做增量修复（不重新生成，不覆盖已填内容）。

修复项：
1. 恢复被删掉的「指导教师 2」标签；
2. 指导教师表列宽微调，使 11 位联系电话不再折行；
3. 参与人员表总宽从 18.38cm 压到 15.8cm（页面可用 16cm），
   并按内容重新分配列宽，消除「网络空间安全」「联系电话」折行。

用法：.venv/Scripts/python.exe scripts/fix_user_filled_docx.py
"""
import sys
from pathlib import Path

import docx
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "docs" / "submit" / "TraceShield-MCP-作品申报书-官方模板填写版.docx"


def set_table_fixed_layout(table) -> None:
    tblPr = table._tbl.tblPr
    for old in tblPr.findall(qn("w:tblLayout")):
        tblPr.remove(old)
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblPr.append(layout)
    # 表格总宽
    total = sum(c.width.twips for c in table.columns)
    for old in tblPr.findall(qn("w:tblW")):
        tblPr.remove(old)
    tblW = OxmlElement("w:tblW")
    tblW.set(qn("w:type"), "dxa")
    tblW.set(qn("w:w"), str(total))
    tblPr.append(tblW)


def set_col_widths(table, widths_cm: list[float]) -> None:
    """同时更新 tblGrid 与每个 tc 的 tcW（正确处理 gridSpan）。"""
    tbl = table._tbl
    grid = tbl.find(qn("w:tblGrid"))
    cols = grid.findall(qn("w:gridCol"))
    if len(cols) != len(widths_cm):
        raise ValueError(f"列数不匹配: grid={len(cols)} 传入={len(widths_cm)}")
    twips = [int(Cm(w).twips) for w in widths_cm]
    for gc, tw in zip(cols, twips):
        gc.set(qn("w:w"), str(tw))

    for tr in tbl.findall(qn("w:tr")):
        col_idx = 0
        for tc in tr.findall(qn("w:tc")):
            span = 1
            tcPr = tc.find(qn("w:tcPr"))
            if tcPr is not None:
                gs = tcPr.find(qn("w:gridSpan"))
                if gs is not None:
                    span = int(gs.get(qn("w:val")))
            width = sum(twips[col_idx:col_idx + span])
            if tcPr is None:
                tcPr = OxmlElement("w:tcPr")
                tc.insert(0, tcPr)
            for old in tcPr.findall(qn("w:tcW")):
                tcPr.remove(old)
            tcW = OxmlElement("w:tcW")
            tcW.set(qn("w:type"), "dxa")
            tcW.set(qn("w:w"), str(width))
            tcPr.append(tcW)
            col_idx += span
    set_table_fixed_layout(table)


def main() -> int:
    d = docx.Document(str(TARGET))

    # ---- 1. 恢复「指导教师 2」标签（R3 左列，纵向合并 3 行）----
    t2 = d.tables[1]
    label_cell = t2.rows[3].cells[0]
    if not label_cell.text.strip():
        p = label_cell.paragraphs[0]
        run = p.add_run("指导教师 2")
        run.font.name = "Times New Roman"
        run.font.size = docx.shared.Pt(12)
        rPr = run._element.get_or_add_rPr()
        rPr.get_or_add_rFonts().set(qn("w:eastAsia"), "宋体")
        print("已恢复标签：指导教师 2")
    # 让标签居中（与「指导教师1」一致）
    for cell in (t2.rows[0].cells[0], label_cell):
        for p in cell.paragraphs:
            p.alignment = 1

    # ---- 2. 指导教师表列宽：值列加宽，避免 11 位手机号折行 ----
    set_col_widths(t2, [3.05, 3.42, 3.10, 2.35, 3.95])
    print("指导教师表列宽已调整:", [3.05, 3.42, 3.10, 2.35, 3.95], "cm")

    # ---- 3. 参与人员表：压回页面宽度并按内容分配 ----
    t3 = d.tables[2]
    set_col_widths(t3, [1.0, 2.0, 2.2, 2.9, 1.5, 2.9, 3.3])
    print("参与人员表列宽已调整:", [1.0, 2.0, 2.2, 2.9, 1.5, 2.9, 3.3],
          "总宽 15.8cm")

    # ---- 4. 基本信息表与佐证表也设为固定布局（避免渲染漂移）----
    for idx in (0, 3):
        t = d.tables[idx]
        set_col_widths(t, [c.width.cm for c in t.columns])
        print(f"表{idx + 1} 已设为固定布局，总宽 "
              f"{sum(c.width.cm for c in t.columns):.2f}cm")

    d.save(str(TARGET))
    print(f"已保存: {TARGET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
