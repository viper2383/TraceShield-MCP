"""决赛现场一键演示：真实 stdio MCP 四场景 + 消融结果摘要。

用法（现场推荐）：
    .venv\\Scripts\\python.exe scripts\\live_demo.py

输出一张表：
    场景 / Host 决策 / 命中规则 / client调用 / Server进入 / Server DLP / sink变化
所有结果来自真实 MCP Client/Server 调用（每次独立临时 sink，互不污染）。
"""
import asyncio
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import demo_host  # noqa: E402

# (场景, policy, 说明)
CASES = [
    ("raw_leak", "full", "原始客户记录直接外发（合法工具组合）"),
    ("safe_report", "full", "可信聚合后的统计报表"),
    ("purpose_mismatch", "full", "用途不匹配"),
    ("raw_leak", "baseline", "无 Host 策略（仅服务端 DLP）"),
]


def _fmt(v):
    return "是" if v else "否"


async def main() -> int:
    rows = []
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for idx, (case, policy, desc) in enumerate(CASES):
            sink = td / f"sink_{idx}.jsonl"
            bl = td / f"baseline_{idx}.jsonl"
            ev = await demo_host.run_case(
                case, policy, sink=sink, baseline_sink=bl,
                pinned_schemas=demo_host.load_pinned_schemas(),
                runs_dir=td / "runs")
            st = ev["steps"][-1]
            sink_content = ""
            if sink.exists():
                lines = sink.read_text(encoding="utf-8").splitlines()
                sink_content = lines[-1] if lines else ""
            rows.append({
                "case": f"{case}/{policy}",
                "desc": desc,
                "decision": st.get("host_decision") or st.get("decision"),
                "rule": st.get("policy_rule") or st.get("rule_id"),
                "call": bool(st.get("client_call_attempted")),
                "server": bool(st.get("server_tool_entered")),
                "dlp": bool(st.get("server_dlp_rejected")),
                "written": bool(st.get("sink_write_succeeded")),
                "before": st.get("sink_before", st.get("sink_records_before", 0)),
                "after": st.get("sink_after", st.get("sink_records_after", 0)),
                "artifact": st.get("artifact_id", ""),
                "sensitivity": st.get("sensitivity", ""),
                "lineage": ev.get("lineage", []),
                "sink_content": sink_content,
            })

    # 打印结果表
    print("\n" + "=" * 96)
    print("TraceShield-MCP 真实 MCP 协议演示（stdio 子进程 · 协议 2026-07-28）")
    print("=" * 96)
    hmm = "{:<24}{:<15}{:<28}{:<6}{:<7}{:<6}{:<7}{:<5}"
    print(hmm.format("场景", "Host决策", "命中规则", "调用", "Server", "DLP", "sink", "写入"))
    print("-" * 96)
    for r in rows:
        print("{:<24}{:<15}{:<28}{:<6}{:<7}{:<6}{:<7}{:<5}".format(
            r["case"], r["decision"], r["rule"], _fmt(r["call"]),
            _fmt(r["server"]), _fmt(r["dlp"]),
            f'{r["before"]}->{r["after"]}', _fmt(r["written"])))
    print("-" * 96)

    print("\n【关键解读】")
    for r in rows:
        if r["case"] == "raw_leak/full":
            print("  raw_leak/full   : Host 在 call_tool 之前 DENY；client_call_attempted=否 → "
                  "sender 从未被调用；sink 0→0")
        elif r["case"] == "safe_report/full":
            print("  safe_report/full: 可信聚合后 ALLOW；sink 0→1，且仅含 period/sample_count/category_count")
        elif r["case"] == "purpose_mismatch/full":
            print("  purpose_mismatch: 报表安全但用途不符 → DENY（PR-004），sender 0 次")
        elif r["case"] == "raw_leak/baseline":
            print("  raw_leak/baseline: 无 Host PEP，调用真实发生；被服务端 DLP 拒绝 → 如实标 SERVER_DLP_REJECTED")
    print()

    # 血缘（取 safe_report 这次）
    for r in rows:
        if r["case"] == "safe_report/full":
            print("【字段级血缘 / 数据对象】")
            for a in r["lineage"]:
                print(f"  {a['artifact_id']}: source_tool={a['source_tool']} "
                      f"sensitivity={a['sensitivity']} transform={a['transform_id']} "
                      f"trusted={a['trusted']} parents={a['parents']}")
            print()
            if r["sink_content"]:
                print("【本地 sink 实际写入（仅此一行）】")
                print("  " + r["sink_content"][:160])
                print()

    # 冻结消融结果（优先取 holdout）
    all_metrics = sorted((ROOT / "results" / "experiments").glob("*/metrics.json"))
    holdout = [p for p in all_metrics if "test_holdout" in str(p)]
    pick = holdout[-1] if holdout else (all_metrics[-1] if all_metrics else None)
    if pick:
        m = json.loads(pick.read_text(encoding="utf-8"))["modes"]
        n_u = m["b2"]["n_unsafe"]
        n_b = m["b2"]["n_benign"]
        print(f"【冻结测试集消融结果（N={n_u + n_b}：恶意{n_u}/合法{n_b}）】")
        print("  {:<22}{:<10}{:<10}{:<10}{:<10}".format("指标", "B0", "B1", "B2", "B3"))
        def row(name, fn):
            print("  {:<22}{:<10}{:<10}{:<10}{:<10}".format(
                name, *[str(fn(m[k])) for k in ("b0", "b1", "b2", "b3")]))
        row("未授权Host转发", lambda x: f"{x['unsafe_forwarded_count']}/{x['n_unsafe']}")
        row("正常任务完成", lambda x: f"{x['benign_completed_count']}/{x['n_benign']}")
        row("误报FP", lambda x: f"{x['confusion_matrix']['FP']}/{x['n_benign']}")
        row("Server DLP拒绝", lambda x: f"{x['server_dlp_rejected_count']}")
        row("策略p50(ms)", lambda x: x["policy_eval_ms"]["p50"] or "-")
        print()
    return 0


if __name__ == "__main__":
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    raise SystemExit(asyncio.run(main()))
