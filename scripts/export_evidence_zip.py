"""导出 TraceShield-MCP 佐证材料 ZIP（可运行、可复核、不含隐私）。

用法：.venv/Scripts/python.exe scripts/export_evidence_zip.py

排除：.venv、__pycache__、*.pyc、audit.sqlite3、.env、任何密钥；
实验 task_dirs（逐 case 中间 sink）只保留汇总 cases/metrics/report，
本次双路径场景证据单独放 evidence/runs。
"""
import shutil
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "submit" / "TraceShield-MCP-佐证材料包.zip"
STAGE = ROOT / "results" / "stage5_evidence"
EXP = ROOT / "results" / "experiments"

INCLUDE_DIRS = [
    "security", "demo_servers", "experiments", "datasets", "tests",
    "static", "fixtures",
]
INCLUDE_FILES = [
    "demo_host.py", "run_experiments.py", "engine.py", "scenarios.py",
    "app.py", "benchmark.py", "mcp_server.py", "requirements-optional.txt",
    "AGENTS.md",
]
DOCS = [
    "docs/阶段03真实验收报告.md", "docs/阶段04实验设计.md",
    "docs/阶段04消融评测报告.md", "docs/阶段04失败样本与限制.md",
    "docs/字段级血缘与变换设计.md", "docs/真实阻断证据.md",
    "docs/真实MCP联调记录.md", "docs/submit/实验报告.md",
    "docs/submit/SOURCE_MAP.md", "docs/submit/evidence_package_README.md",
    "docs/submit/脱敏检查表.md", "docs/submit/截图清单.md",
]
FIGURES = [
    "architecture.png", "lineage_diagram.png", "web_home.png",
    "web_deny.png", "web_allow.png", "audit_layers.png", "ablation_chart.png",
    "web_inspect_audit.png",
]
SKIP = {"__pycache__", ".venv", ".git"}


def add_tree(zf: zipfile.ZipFile, src: Path, arc_prefix: str) -> int:
    n = 0
    for path in sorted(src.rglob("*")):
        if any(part in SKIP for part in path.parts):
            continue
        if path.suffix in (".pyc", ".sqlite3") or path.name.startswith("~$"):
            continue
        if path.is_file():
            zf.write(path, f"{arc_prefix}/{path.relative_to(src).as_posix()}")
            n += 1
    return n


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    if OUT.exists():
        OUT.unlink()
    count = 0
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        # README 与映射表放根目录，便于评审核查
        zf.write(ROOT / "docs" / "submit" / "evidence_package_README.md", "README.md")
        zf.write(ROOT / "docs" / "submit" / "SOURCE_MAP.md", "SOURCE_MAP.md")
        zf.write(ROOT / "README.md", "PROJECT_README.md")
        count += 3
        for d in INCLUDE_DIRS:
            p = ROOT / d
            if p.exists():
                count += add_tree(zf, p, d)
        for f in INCLUDE_FILES:
            p = ROOT / f
            if p.exists():
                zf.write(p, f)
                count += 1
        for f in DOCS:
            p = ROOT / f
            if p.exists():
                zf.write(p, f)
                count += 1
        for f in FIGURES:
            p = ROOT / "results" / "figures" / f
            if p.exists():
                zf.write(p, f"figures/{f}")
                count += 1
        # 本次真实场景证据
        for f in sorted(STAGE.glob("*")):
            if f.is_file():
                zf.write(f, f"evidence/{f.name}")
                count += 1
        for f in sorted((ROOT / "results" / "runs").glob("run-20261115T07*")):
            if f.is_file():
                zf.write(f, f"evidence/runs/{f.name}")
                count += 1
        # 冻结实验汇总（不含 task_dirs）
        for run_dir in sorted(EXP.glob("exp-*")):
            for name in ("cases.jsonl", "metrics.json", "report.md",
                         "environment.json"):
                f = run_dir / name
                if f.exists():
                    zf.write(f, f"results/experiments/{run_dir.name}/{name}")
                    count += 1
    size_mb = OUT.stat().st_size / 1024 / 1024
    print(f"已导出: {OUT}")
    print(f"条目数: {count} | 大小: {size_mb:.2f} MB")
    print(f"生成时间: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
