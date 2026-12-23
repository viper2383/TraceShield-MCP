"""关闭 Word 后，用 -new.docx 覆盖正式申报书文件。

用法：.venv/Scripts/python.exe scripts/replace_word_output.py
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "docs" / "submit" / "TraceShield-MCP-作品申报书-官方模板填写版.docx"
NEW = TARGET.with_name(TARGET.stem + "-new.docx")


def main() -> int:
    if not NEW.exists():
        print(f"未找到 {NEW.name}，请先运行 scripts/fill_application_word.py")
        return 1
    try:
        os.replace(NEW, TARGET)
    except PermissionError as exc:
        print(f"[失败] 目标仍被占用（请完全关闭 Word/WPS 后重试）: {exc}")
        return 1
    print(f"已覆盖: {TARGET}")
    print(f"大小: {TARGET.stat().st_size / 1024:.1f} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
