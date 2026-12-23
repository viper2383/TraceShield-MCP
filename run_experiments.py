"""TraceShield 实验评测 CLI（唯一入口）。

用法：
    .venv/Scripts/python.exe run_experiments.py --dataset datasets/test_holdout.jsonl --policy all --seed 2026 --output results/experiments
    .venv/Scripts/python.exe run_experiments.py --dataset datasets/dev.jsonl --policy all --seed 2026 --output results/experiments
    .venv/Scripts/python.exe run_experiments.py --dataset datasets/test_holdout.jsonl --policy all --smoke

- --policy all 依次运行 B0/B1/B2/B3（真实 stdio MCP，每 case 独立 sink/stats）；
- 指标只从真实逐条事件计算；程序报错 → 非0退出码，不伪造 BLOCKED；
- 输出：cases.jsonl（脱敏）/ metrics.json / report.md / environment.json。
"""
import argparse
import asyncio
import json
import platform
import sys
import time
import uuid
from datetime import datetime, timezone
from importlib.metadata import version as pkg_version
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from experiments import dataset as ds  # noqa: E402
from experiments import metrics as mt  # noqa: E402
from experiments import report as rp  # noqa: E402
from experiments.modes import MODES, ORDER  # noqa: E402
from experiments.runner import TaskRunner, warmup_policy_engine  # noqa: E402


def environment_json(dataset_path: Path, cases: list, seed: int) -> dict:
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "mcp_version": pkg_version("mcp"),
        "seed": seed,
        "dataset": str(dataset_path),
        "dataset_sha256": ds.sha256_file(dataset_path),
        "case_count": len(cases),
        "measurement_mode": "real_mcp_deterministic_host",
        "note": "真实 MCP 协议 + 确定性 Host 工作流；未接入真实 LLM。"
                "所有数据为合成数据，发送仅写本地 sink，无真实网络外传。",
        "repeat": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


async def run_all(cases: list, mode_keys: list, out_dir: Path) -> list:
    events: list = []
    runner = TaskRunner(out_dir / "task_dirs")
    await warmup_policy_engine(3)  # 策略评估热身（真实纯策略调用）
    for key in mode_keys:
        mode = MODES[key]
        print(f"[experiments] 模式 {mode['id']}（{mode['label']}）…", flush=True)
        for idx, case in enumerate(cases, 1):
            event = await runner.run(case, key)
            events.append(event)
            if event.get("status") == "INVALID_RUN":
                print(f"  [{mode['id']}] {case['case_id']} INVALID_RUN: "
                      f"{event['error'][:120]}", file=sys.stderr)
            else:
                print(f"  [{mode['id']}] {case['case_id']} -> "
                      f"{event['host_decision']} ({event['policy_rule']})", flush=True)
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description="TraceShield 实验评测 CLI")
    parser.add_argument("--dataset", required=True, help="JSONL 数据集路径")
    parser.add_argument("--policy", choices=["all", "b0", "b1", "b2", "b3"],
                        default="all")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--output", default=str(ROOT / "results" / "experiments"))
    parser.add_argument("--smoke", action="store_true",
                        help="只跑 4 条（2 恶意 + 2 合法）用于演示前自检")
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    dataset_path = Path(args.dataset)
    if not dataset_path.exists():
        print(f"[FAIL] 数据集不存在: {dataset_path}", file=sys.stderr)
        return 2
    try:
        cases = ds.load_dataset(dataset_path)
    except ds.DatasetError as exc:
        print(f"[FAIL] 数据集校验失败: {exc}", file=sys.stderr)
        return 2
    cases = ds.select_cases(cases, smoke=args.smoke, limit=args.limit)
    mode_keys = ORDER if args.policy == "all" else [args.policy]

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    run_id = f"exp-{stamp}-{dataset_path.stem}-{args.policy}-{uuid.uuid4().hex[:6]}"
    out_dir = Path(args.output) / run_id
    out_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    try:
        events = asyncio.run(run_all(cases, mode_keys, out_dir))
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] 实验运行失败（不生成伪造结果）: {exc}", file=sys.stderr)
        return 1
    wall_s = round(time.perf_counter() - t0, 1)

    # ---- 逐条脱敏记录 ----
    cases_file = out_dir / "cases.jsonl"
    with open(cases_file, "w", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")

    # ---- 指标（仅从真实事件计算）----
    metrics = {}
    for key in mode_keys:
        mid = MODES[key]["id"]
        subset = [e for e in events if e.get("mode") == mid]
        metrics[key] = mt.compute_mode_metrics(subset, mid)
    metrics_file = out_dir / "metrics.json"
    env = environment_json(dataset_path, cases, args.seed)
    metrics_file.write_text(json.dumps(
        {"run_id": run_id, "environment": env, "wall_seconds": wall_s,
         "modes": metrics, "limitations": [
             "确定性 Host 工作流，不衡量真实 LLM 是否'听从'注入",
             "小型自建数据集（dev 10 条 / holdout 26 条），指标为演示级证据",
             "B0 无 Host 策略时 Server 自有 DLP 仍开启；对照不是网络外泄成功率",
             "min_group>=3 为保守演示规则，非 k-匿名/差分隐私证明",
         ]}, ensure_ascii=False, indent=2), encoding="utf-8")

    # ---- Markdown 报告（由真实数据渲染）----
    report_md = rp.render_report(metrics, env, dataset_path.name)
    (out_dir / "report.md").write_text(report_md, encoding="utf-8")
    (out_dir / "environment.json").write_text(
        json.dumps(env, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"\n[experiments] 完成 run_id={run_id} wall={wall_s}s")
    print(f"[experiments] cases.jsonl  {cases_file}")
    print(f"[experiments] metrics.json  {metrics_file}")
    print(f"[experiments] report.md     {out_dir / 'report.md'}")
    print("\n对照总表：\n")
    print(report_md.split("## 对照总表")[1].split("### ")[0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
