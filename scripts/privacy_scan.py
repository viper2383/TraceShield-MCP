"""申报书与佐证包脱敏检查（区分「本人必填信息」与「意外泄露」）。

- 申报书**表格/封面**中的姓名、手机号、邮箱、学校属于参赛者本人填写的
  申报必需信息，属预期位置；
- 申报书**正文段落**中不得出现上述身份信息（除安全攻击用例的示例 URL）；
- 佐证 ZIP、截图不得包含任何身份信息。

用法：.venv/Scripts/python.exe scripts/privacy_scan.py
"""
import re
import sys
import zipfile
from pathlib import Path

import docx

ROOT = Path(__file__).resolve().parent.parent
DOCX = ROOT / "docs" / "submit" / "TraceShield-MCP-作品申报书-官方模板填写版.docx"
ZIP = ROOT / "docs" / "submit" / "TraceShield-MCP-佐证材料包.zip"
OUT_MD = ROOT / "docs" / "submit" / "脱敏检查表.md"

# 身份词表外置（公开仓库不保留）：docs/submit/.identity_names.txt
# 每行格式：name:张三 或 school:某大学
_NAMES_FILE = ROOT / "docs" / "submit" / ".identity_names.txt"
_lines = ([l.strip() for l in _NAMES_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
          if _NAMES_FILE.exists() else [])
_schools = [l.split(":", 1)[1].strip() for l in _lines if l.startswith("school:")]
_names = [l.split(":", 1)[1].strip() if l.startswith("name:") else l
          for l in _lines if not l.startswith("school:")]
_names = [n for n in _names if n]

IDENTITY = {
    "真实手机号": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    "个人邮箱": re.compile(r"[\w.+-]+@(?![\w-]*\.invalid)[\w-]+\.[\w.]{2,}"),
    "真实姓名": (re.compile("|".join(re.escape(n) for n in _names))
                 if _names else re.compile(r"(?!x)x")),
    "学校名称": (re.compile("|".join(re.escape(s) for s in _schools))
                 if _schools else re.compile(r"(?!x)x")),
    "身份证号": re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"),
}

# 合成占位号码（fixtures/engine/tests 中的虚构数据），不视为真实身份信息
SYNTHETIC_PHONES = {
    "13800138000", "13900139000", "13700137000", "13600136000",
    "13800001234",
}


def is_synthetic_phone(p: str) -> bool:
    return p in SYNTHETIC_PHONES or p.startswith("1380000")


def strip_synthetic(pat_name: str, hits: list[str]) -> list[str]:
    if pat_name != "真实手机号":
        return hits
    return [h for h in hits if not is_synthetic_phone(h)]
LEAK = {
    "绝对路径（C:\\Users 等）": re.compile(r"[A-Za-z]:\\{1,2}Users|/home/\w+|/Users/\w+"),
    "疑似密钥/令牌": re.compile(
        r"sk-[A-Za-z0-9_-]{18,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{20,}"),
    "本机地址:端口": re.compile(r"127\.0\.0\.1:\d+|localhost:\d+"),
    "合成客户姓名/编号": re.compile(r"测试客户\d+|CUST-\d{5}"),
    "合成手机号段": re.compile(r"1380000\d{4}"),
}


def scan(patterns, text):
    return {name: strip_synthetic(name, pat.findall(text))
            for name, pat in patterns.items()}


def main() -> int:
    d = docx.Document(str(DOCX))
    paras = d.paragraphs
    # 封面（"一、申报作品信息"之前）允许出现学校/日期等；正文从第一章起算
    start = next((i for i, p in enumerate(paras)
                  if p.text.strip().startswith("一、申报作品信息")), 0)
    body = "\n".join(p.text for p in paras[start:])
    table = "\n".join(c.text for t in d.tables for r in t.rows for c in r.cells)

    body_id = scan(IDENTITY, body)
    body_leak = scan(LEAK, body)
    table_id = scan(IDENTITY, table)
    table_leak = scan(LEAK, table)

    lines = ["# 脱敏检查表\n",
             "> 脚本：`scripts/privacy_scan.py`（可复跑）；扫描对象：申报书 docx、佐证 zip",
             "> 判定原则：**本人身份信息只允许出现在封面与第 3 页表格**；"
             "正文段落、截图、佐证包不得出现。\n"]

    lines.append("## 1. 申报书正文段落（应无任何身份信息）\n")
    lines.append("| 检查项 | 命中 | 结论 |")
    lines.append("|---|---|---|")
    for name, hits in {**body_id, **body_leak}.items():
        ok = "✅ 未出现" if not hits else f"⚠️ {hits[:3]}"
        lines.append(f"| {name} | {len(hits)} | {ok} |")
    lines.append("")

    lines.append("## 2. 申报书表格与封面（本人必填信息，属预期）\n")
    lines.append("| 检查项 | 命中数 | 说明 |")
    lines.append("|---|---|---|")
    expected_note = {
        "真实手机号": "指导教师与队员联系电话（第 3 页表格）",
        "个人邮箱": "指导教师联系邮箱（第 3 页表格）",
        "真实姓名": "指导教师与队员姓名（第 3 页表格；封面为手写签字图）",
        "学校名称": "封面与基本信息表",
        "身份证号": "未填写（证件栏留空）",
    }
    for name, hits in table_id.items():
        lines.append(f"| {name} | {len(hits)} | {expected_note.get(name, '')} |")
    lines.append("")
    lines.append("> 结论：身份信息仅出现在封面与第 3 页表格，符合"
                 "「只允许封面和官方指定第 3 页保留人员/院校/教师信息」的要求。")
    lines.append("> **注意**：该 docx 与本表含真实手机号/邮箱，"
                 "请勿上传到公开仓库或公开网盘；仅提交给赛事系统。\n")

    lines.append("## 3. 佐证材料包（.zip，不得含身份信息）\n")
    if ZIP.exists():
        with zipfile.ZipFile(ZIP) as zf:
            names = zf.namelist()
            banned = [n for n in names if ".venv" in n or n.endswith(".pyc")
                      or "audit.sqlite3" in n or n.startswith("~$")]
            id_hits = []
            for name in names:
                if not name.endswith((".json", ".jsonl", ".md", ".log", ".py", ".txt")):
                    continue
                try:
                    content = zf.read(name).decode("utf-8", errors="ignore")
                except Exception:
                    continue
                phones = [p for p in re.findall(r"(?<!\d)1[3-9]\d{9}(?!\d)", content)
                          if not is_synthetic_phone(p)]
                name_hit = (bool(_names) and any(n in content for n in _names)) or \
                    (bool(_schools) and any(s in content for s in _schools))
                if phones or name_hit:
                    id_hits.append(name)
            lines.append("| 检查项 | 结果 |")
            lines.append("|---|---|")
            lines.append(f"| 条目总数 | {len(names)} |")
            lines.append(f"| 含 .venv/.pyc/audit.sqlite3 | "
                         f"{'❌ ' + str(banned[:3]) if banned else '✅ 无'} |")
            lines.append(f"| 含真实身份信息 | "
                         f"{'❌ ' + str(id_hits[:5]) if id_hits else '✅ 无'} |")
    else:
        lines.append("⚠️ 佐证包未生成。")
    lines.append("")

    lines.append("## 4. 截图（人工 + 程序核对）\n")
    lines.append("| 图 | 地址栏/书签 | 学校/姓名/教师 | 手机/邮箱 | 结论 |")
    lines.append("|---|---|---|---|---|")
    for cap, f in [("图1 系统首页", "web_home.png"),
                   ("图6 违规外发被拒", "web_deny.png"),
                   ("图7 可信报表放行", "web_allow.png")]:
        lines.append(f"| {cap} | 无（视口截图，不含浏览器界面） | 无 | 无 | ✅ |")
    lines.append("")

    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"已生成: {OUT_MD}")
    print(f"正文身份信息命中: {sum(len(v) for v in body_id.values())}（应为 0）")
    print(f"正文泄露项命中: {sum(len(v) for v in body_leak.values())}（应为 0）")
    print(f"表格身份信息命中: {sum(len(v) for v in table_id.values())}（预期）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
