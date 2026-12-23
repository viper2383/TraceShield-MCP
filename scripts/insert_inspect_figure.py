"""插入「内容检测与审计记录」截图，并重排后续图号。

- 新图作为图5，插在（二）5 分层审计之后、（二）6 实验评测框架之前；
- 原图5/6/7 顺延为图6/7/8；
- 同步修正正文与表格中的图号引用。

用法：.venv/Scripts/python.exe scripts/insert_inspect_figure.py
"""
import sys
from pathlib import Path

import docx
from docx.oxml.ns import qn
from docx.shared import Cm, Pt

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "docs" / "submit" / "TraceShield-MCP-作品申报书-官方模板填写版.docx"
IMG = ROOT / "results" / "figures" / "web_inspect_audit.png"
CAPTION = "图5  本地运行实例：外部内容检测与脱敏审计记录（真实运行截图）"


def set_run(run):
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)
    run._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), "宋体")


def main() -> int:
    d = docx.Document(str(TARGET))
    if any(p.text.strip().startswith("图5  本地运行实例") for p in d.paragraphs):
        print("已存在，跳过。")
        return 0

    # 目标锚点：（二）6 实验评测框架
    anchor = None
    for p in d.paragraphs:
        if p.text.strip().startswith("6. 实验评测框架"):
            anchor = p
            break
    if anchor is None:
        print("[失败] 未找到 6. 实验评测框架 锚点")
        return 1

    # 图段落
    fig_p = d.add_paragraph()
    fig_p.alignment = 1
    fig_p.paragraph_format.line_spacing = 1.0
    fig_p.paragraph_format.keep_with_next = True
    fig_p.paragraph_format.space_before = Pt(6)
    fig_p.paragraph_format.space_after = Pt(3)
    fig_p.add_run().add_picture(str(IMG), width=Cm(14.5))
    anchor._p.addprevious(fig_p._p)

    # 图注
    cap_p = d.add_paragraph()
    cap_p.alignment = 1
    cap_p.paragraph_format.line_spacing = 1.5
    cap_p.paragraph_format.space_after = Pt(9)
    r = cap_p.add_run(CAPTION)
    set_run(r)
    anchor._p.addprevious(cap_p._p)

    # 后续图号顺延：先 7→8，再 6→7，再 5→6（避免覆盖）
    renumber = [("图7  ", "图8  "), ("图6  ", "图7  "), ("图5  ", "图6  ")]
    changed = 0
    for p in d.paragraphs:
        t = p.text
        if not t.strip().startswith(("图5", "图6", "图7")):
            continue
        if "本地运行实例" in t:
            continue
        new_t = t
        for old, new in renumber:
            if new_t.startswith(old):
                new_t = new + new_t[len(old):]
                break
        if new_t != t:
            # 保留首个 run 格式，重写文本
            if p.runs:
                p.runs[0].text = new_t
                for rr in p.runs[1:]:
                    rr.text = ""
                changed += 1
            print(f"  图注重编号：{t[:18]} -> {new_t[:18]}")

    # 表格中的图号引用（表3 的"图5"指消融图，顺延后应为图6）
    for tbl in d.tables:
        for row in tbl.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    for run in p.runs:
                        if "图5" in run.text and "表5" in run.text:
                            run.text = run.text.replace("图5", "图6")
                            print(f"  表格引用修正：图5 -> 图6")

    d.save(str(TARGET))
    print(f"\n已插入图5（检测与审计截图），顺延 {changed} 个图注")
    print(f"图片总数: {len(d.inline_shapes)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
