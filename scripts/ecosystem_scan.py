"""兼容入口：转发到 run_ecosystem_eval.py 的静态扫描逻辑。

用法：.venv/Scripts/python.exe scripts/ecosystem_scan.py --input <servers.jsonl> --output <dir>
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiments import ecosystem as eco  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", default=str(ROOT / "results" / "ecosystem_scan"))
    args = ap.parse_args()
    path = Path(args.input)
    if not path.exists():
        print(f"[失败] 输入文件不存在: {path}", file=sys.stderr)
        return 1
    servers = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()
               if l.strip()]
    stats = eco.static_scan(servers)
    eco.write_report(stats, Path(args.output))
    print(f"已生成报告: {Path(args.output) / 'report.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
