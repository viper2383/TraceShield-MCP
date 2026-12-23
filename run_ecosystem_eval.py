"""MCP 生态评测 CLI：静态元数据扫描 + 可选只读动态探针。

用法：
  .venv/Scripts/python.exe run_ecosystem_eval.py \
      --input datasets/mcp_servers_sample.jsonl --output results/ecosystem
  .venv/Scripts/python.exe run_ecosystem_eval.py --input <servers.jsonl> --dynamic

说明：静态扫描只读工具元数据（不执行第三方 Server）；--dynamic 仅用
官方 SDK v2 连接一个只读第三方 Server 做 list_tools 探针。
"""
import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from experiments import ecosystem as eco  # noqa: E402


def main() -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    ap = argparse.ArgumentParser(description="MCP 生态静态扫描 + 可选动态探针")
    ap.add_argument("--input", default=str(ROOT / "datasets" / "mcp_servers_sample.jsonl"))
    ap.add_argument("--output", default=str(ROOT / "results" / "ecosystem"))
    ap.add_argument("--dynamic", action="store_true",
                    help="连接第三方只读 Server 做 list_tools 探针（需要 node/npx）")
    ap.add_argument("--dynamic-package",
                    default="@modelcontextprotocol/server-filesystem")
    args = ap.parse_args()

    path = Path(args.input)
    if not path.exists():
        print(f"[失败] 输入文件不存在: {path}", file=sys.stderr)
        return 1
    servers = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            servers.append(json.loads(line))
        except ValueError:
            print(f"[失败] 第 {i} 行不是合法 JSON", file=sys.stderr)
            return 1
    stats = eco.static_scan(servers)
    dynamic = None
    if args.dynamic:
        try:
            dynamic = asyncio.run(eco.dynamic_probe(args.dynamic_package))
        except Exception as exc:  # noqa: BLE001
            dynamic = {"package": args.dynamic_package,
                       "error": str(exc)[:300],
                       "note": "动态探针失败（可能无 node/npx 或网络不可用）"}
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    out = Path(args.output) / f"eco-{stamp}"
    eco.write_report(stats, out, dynamic)
    print(f"已生成: {out / 'report.md'}")
    print(json.dumps(stats, ensure_ascii=False, indent=2)[:800])
    if dynamic:
        print("dynamic:", json.dumps(dynamic, ensure_ascii=False)[:300])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
