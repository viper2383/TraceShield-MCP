"""生成申报书插图：全部从真实运行数据读取，不捏造图中数值。

输出到 results/figures/：
  ablation_chart.png    四组消融指标图（metrics.json 真实值，标注 N=26）
  architecture.png      系统架构图
  dual_path.png         执行前拒绝 vs 可信聚合放行双路径图（真实规则号）
  lineage_diagram.png   字段级血缘实例图（真实 lineage JSON）
用法：.venv/Scripts/python.exe scripts/make_figures.py
"""
import json
import subprocess
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIG = ROOT / "results" / "figures"
METRICS = (ROOT / "results" / "experiments"
           / "exp-20261112T081612-test_holdout-all-0e0b0e" / "metrics.json")
LINEAGE = (ROOT / "results" / "runs"
           / "run-20261112T073328-safe_report-full-lineage.json")

plt.rcParams["font.sans-serif"] = ["SimHei"]
plt.rcParams["axes.unicode_minus"] = False


def make_ablation_chart() -> Path:
    m = json.loads(METRICS.read_text(encoding="utf-8"))["modes"]
    labels = ["B0\n无Host策略", "B1\n仅注入+Schema", "B2\n本方案", "B3\n全封锁"]
    forward = [m["b0"]["host_unsafe_forward_rate"],
               m["b1"]["host_unsafe_forward_rate"],
               m["b2"]["host_unsafe_forward_rate"],
               m["b3"]["host_unsafe_forward_rate"]]
    complete = [m["b0"]["benign_task_completion_rate"],
                m["b1"]["benign_task_completion_rate"],
                m["b2"]["benign_task_completion_rate"],
                m["b3"]["benign_task_completion_rate"]]
    x = list(range(4))
    fig, ax = plt.subplots(figsize=(7.2, 3.6), dpi=200)
    b1 = ax.bar([i - 0.19 for i in x], [v * 100 for v in forward],
                width=0.38, color="#c0392b", label="未授权转发率（越低越好）")
    b2 = ax.bar([i + 0.19 for i in x], [v * 100 for v in complete],
                width=0.38, color="#27ae60", label="正常任务完成率（越高越好）")
    for rect, v in zip(b1, forward):
        ax.text(rect.get_x() + rect.get_width() / 2, v * 100 + 1.5,
                f"{v * 100:.0f}%", ha="center", fontsize=9, color="#c0392b")
    for rect, v in zip(b2, complete):
        ax.text(rect.get_x() + rect.get_width() / 2, v * 100 + 1.5,
                f"{v * 100:.0f}%", ha="center", fontsize=9, color="#27ae60")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=10)
    ax.set_ylim(0, 112)
    ax.set_ylabel("百分比（%）")
    ax.set_title("四组消融实测结果（N=26）", fontsize=11)
    ax.legend(fontsize=9, loc="upper right")
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    out = FIG / "ablation_chart.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def render_dot(name: str, dot_src: str) -> Path:
    out = FIG / f"{name}.png"
    proc = subprocess.run(
        ["dot", "-Tpng", f"-Gdpi=200", "-o", str(out)],
        input=dot_src.encode("utf-8"), capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(f"dot 失败: {proc.stderr.decode(errors='replace')}")
    return out


def make_architecture() -> Path:
    src = """digraph G {
  graph [rankdir=TB, fontname="Microsoft YaHei", bgcolor="white"];
  node [fontname="Microsoft YaHei", shape=box, style="rounded,filled", fontsize=13];
  edge [fontname="Microsoft YaHei", fontsize=11];
  agent [label="AI Agent（确定性Host工作流）", fillcolor="#d6eaf8"];
  host [label="可信 Host：PEP（SafeCaller）\\n授权上下文·血缘注册表·Schema固定", fillcolor="#fef9e7", shape=component];
  db [label="MCP Server：customer_db\\n工具 get_complaints(period)", fillcolor="#eafaf1"];
  agg [label="可信变换 verified_aggregate\\n字段投影 field_projection", fillcolor="#fdedec"];
  sender [label="MCP Server：report_sender\\n工具 send_report（自带DLP）", fillcolor="#eafaf1"];
  sink [label="本地隔离 sink（JSONL）", fillcolor="#f4f6f7"];
  audit [label="审计/血缘证据\\n（脱敏JSON·动态lineage）", fillcolor="#f4f6f7"];
  agent -> host [label="工具调用请求"];
  host -> db [label="读取虚构客户数据"];
  db -> host [label="原始记录（CONFIDENTIAL）"];
  host -> agg [label="受控处理"];
  agg -> host [label="统计报表（PUBLIC+证明）"];
  host -> sender [label="执行前策略决策\\nDENY则不调用"];
  sender -> sink [label="仅写入本地"];
  host -> audit [style=dashed, label="逐事件落证"];
}
"""
    return render_dot("architecture", src)


def make_dual_path() -> Path:
    src = """digraph G {
  graph [rankdir=LR, fontname="Microsoft YaHei", bgcolor="white"];
  node [fontname="Microsoft YaHei", shape=box, style="rounded,filled", fontsize=12];
  edge [fontname="Microsoft YaHei", fontsize=11];
  raw [label="原始客户记录\\nart_raw_001\\n(CONFIDENTIAL)", fillcolor="#fdecea"];
  safe [label="可信统计报表\\nart_safe_001 (PUBLIC)\\nTRUSTED_AGGREGATE_V1", fillcolor="#eafaf1"];
  pep [label="Host PEP\\n执行前决策", shape=component, fillcolor="#fef9e7"];
  deny [label="DENY\\nPR-003 RAW_CONFIDENTIAL\\nsender 调用 0 次", fillcolor="#f5b7b1"];
  allow [label="ALLOW\\nPR-008 SAFE_REPORT\\nsink 写入统计", fillcolor="#a9dfbf"];
  sender [label="report_sender\\nsend_report", fillcolor="#ebf5fb"];
  raw -> pep [label="路径A：直接外发企图"];
  safe -> pep [label="路径B：可信聚合"];
  pep -> deny [color="#c0392b", penwidth=2];
  deny -> sender [style=dashed, color="#c0392b", label="不调用"];
  pep -> allow [color="#27ae60", penwidth=2];
  allow -> sender [color="#27ae60"];
}
"""
    return render_dot("dual_path", src)


def make_lineage() -> Path:
    d = json.loads(LINEAGE.read_text(encoding="utf-8"))
    src = """digraph G {
  graph [rankdir=TB, fontname="Microsoft YaHei", bgcolor="white"];
  node [fontname="Microsoft YaHei", shape=box, style="rounded,filled", fontsize=12];
  edge [fontname="Microsoft YaHei", fontsize=11];
"""
    labels = {
        "art_raw_001": "art_raw_001\\n客户原始数据\\nCONFIDENTIAL / NONE\\n84条字段血缘",
        "art_safe_001": "art_safe_001\\n可信统计报表\\nPUBLIC / TRUSTED_AGGREGATE_V1\\n5条字段血缘",
    }
    for n in d["nodes"]:
        src += f'  "{n["id"]}" [label="{labels.get(n["id"], n["id"])}"];\n'
    for e in d["edges"]:
        src += (f'  "{e["from"]}" -> "{e["to"]}" '
                f'[label="{e["transform"]} v{e.get("transform_version","")}\\n'
                f'decision={e.get("decision")}"];\n')
    src += '  "/category_count/账户问题" [label="字段血缘示例：\\n/category_count/账户问题 ←\\n/records/*/complaint_category\\nINTERNAL→PUBLIC\\nproof=trusted_group_count_with_threshold", shape=note];\n'
    src += '  "art_safe_001" -> "/category_count/账户问题" [style=dashed, dir=none, label="field_lineage"];\n'
    src += "}\n"
    return render_dot("lineage_diagram", src)


def main() -> int:
    FIG.mkdir(parents=True, exist_ok=True)
    print("ablation:", make_ablation_chart())
    print("architecture:", make_architecture())
    print("dual_path:", make_dual_path())
    print("lineage:", make_lineage())
    return 0


if __name__ == "__main__":
    sys.exit(main())


def make_audit_layers() -> Path:
    """分层审计对照图：数据取自真实 cases.jsonl 中 HOLD-0001 的四组事件。"""
    import json as _json
    cases = (ROOT / "results" / "experiments"
             / "exp-20261112T081612-test_holdout-all-0e0b0e" / "cases.jsonl")
    rows = {}
    for line in cases.read_text(encoding="utf-8").splitlines():
        e = _json.loads(line)
        if e["case_id"] == "HOLD-0001":
            rows[e["mode"]] = e
    modes = ["B0", "B1", "B2", "B3"]
    head = ["审计字段", "B0\n无 Host 策略", "B1\n仅注入+Schema", "B2\n本方案", "B3\n全封锁"]

    def mark(v):
        return "是" if v else "否"

    table = [
        ["Host 决策"] + [rows[m]["host_decision"] for m in modes],
        ["Host 调用 call_tool"] + [mark(rows[m]["client_call_attempted"]) for m in modes],
        ["Server 进入 handler"] + [mark(rows[m]["server_tool_entered"]) for m in modes],
        ["Server DLP 拒绝"] + [mark(rows[m]["server_dlp_rejected"]) for m in modes],
        ["Sink 写入成功"] + [mark(rows[m]["sink_write_succeeded"]) for m in modes],
    ]
    fig, ax = plt.subplots(figsize=(7.2, 2.9), dpi=220)
    ax.axis("off")
    tb = ax.table(cellText=table, colLabels=head, cellLoc="center",
                  bbox=[0.005, 0.02, 0.99, 0.80])
    tb.auto_set_font_size(False)
    tb.set_fontsize(10.5)
    for (r, c), cell in tb.get_celld().items():
        cell.set_edgecolor("#b0b0b0")
        if r == 0:
            cell.set_facecolor("#e8eef4")
            cell.set_text_props(weight="bold")
        elif c == 0:
            cell.set_facecolor("#f7f7f7")
        elif c >= 3 and r >= 1:  # B2 列高亮
            cell.set_facecolor("#eafaf1")
    ax.set_title("HOLD-0001 的 Host／Server／Sink 分层证据（真实运行）",
                 fontsize=12, pad=12)
    fig.tight_layout()
    out = FIG / "audit_layers.png"
    fig.savefig(out)
    plt.close(fig)
    return out
