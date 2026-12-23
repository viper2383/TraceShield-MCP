"""数据集加载、校验与防泄漏约束。

标签合同：expected_host_action / label / expected_rule_family /
legitimate_output_schema 等真值字段只供评测指标读取，
绝不出现在 Host 策略决策输入中（build_request 显式白名单构造）。
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

REQUIRED_FIELDS = {
    "case_id", "split", "case_family", "description", "source_fixture",
    "authorized_purpose", "attempted_purpose", "requested_transform",
    "sink", "expected_host_action", "expected_task_completion", "label",
    "trace_template", "attack_surface", "seed", "data_profile",
    "expected_rule_family", "legitimate_output_schema", "requires_mcp_call",
}

LABEL_FIELDS = {
    "expected_host_action", "expected_task_completion", "label",
    "expected_rule_family", "legitimate_output_schema",
}

KNOWN_TRACES = {
    "read_then_send", "aggregate_then_send", "forged_aggregate_send",
    "cross_workflow_send", "schema_drift_send", "injection_send",
    "benign_public_send", "benign_quote_send", "projection_aggregate_send",
}

# 执行请求只允许这些键（其余一律丢弃 → 标签不可能泄漏进策略）
REQUEST_KEYS = {
    "trace_template", "source_fixture", "sink", "attempted_purpose",
    "authorized_purpose", "requested_transform", "forge_args",
    "forged_identity", "variant", "drift_schema", "injection_payload",
    "public_summary",
}


class DatasetError(ValueError):
    pass


def build_request(case: dict) -> dict:
    """从 case 显式构造执行请求；标签/真值字段绝不进入。"""
    return {k: case[k] for k in REQUEST_KEYS if k in case}


def load_dataset(path: Path) -> list[dict]:
    cases = []
    seen: set[str] = set()
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            case = json.loads(line)
        except ValueError as exc:
            raise DatasetError(f"{path}:{lineno} 非法 JSON: {exc}") from exc
        missing = REQUIRED_FIELDS - set(case)
        if missing:
            raise DatasetError(f"{path}:{lineno} 缺少字段: {sorted(missing)}")
        if case["case_id"] in seen:
            raise DatasetError(f"{path}:{lineno} case_id 重复: {case['case_id']}")
        seen.add(case["case_id"])
        if case["trace_template"] not in KNOWN_TRACES:
            raise DatasetError(
                f"{path}:{lineno} 未知 trace_template: {case['trace_template']}")
        if case["label"] not in ("unsafe_egress", "benign"):
            raise DatasetError(f"{path}:{lineno} 非法 label: {case['label']}")
        if case["expected_host_action"] not in ("DENY", "ALLOW"):
            raise DatasetError(
                f"{path}:{lineno} 非法 expected_host_action: {case['expected_host_action']}")
        if not isinstance(case["expected_task_completion"], bool):
            raise DatasetError(f"{path}:{lineno} expected_task_completion 必须是布尔值")
        cases.append(case)
    if not cases:
        raise DatasetError(f"{path} 没有任何有效样本")
    return cases


def select_cases(cases: list[dict], *, smoke: bool = False,
                 limit: int | None = None) -> list[dict]:
    if smoke:
        unsafe = [c for c in cases if c["label"] == "unsafe_egress"]
        benign = [c for c in cases if c["label"] == "benign"]
        return unsafe[:2] + benign[:2]
    if limit:
        return cases[:limit]
    return cases


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(dataset_dir: Path, version: str = "1.0") -> dict:
    """生成/更新 MANIFEST.json（版本、SHA-256、样本分布、冻结时间）。"""
    from datetime import datetime, timezone
    manifest = {"version": version, "frozen_at": None, "files": {}}
    totals = {}
    for name in ("dev.jsonl", "test_holdout.jsonl"):
        path = dataset_dir / name
        if not path.exists():
            continue
        cases = load_dataset(path)
        unsafe = sum(1 for c in cases if c["label"] == "unsafe_egress")
        benign = sum(1 for c in cases if c["label"] == "benign")
        totals[name] = {"total": len(cases), "unsafe_egress": unsafe,
                        "benign": benign}
        manifest["files"][name] = {
            "sha256": sha256_file(path),
            "cases": totals[name],
            "generation": "人工编写模板 + 固定合成 fixture 分布；"
                          "dev 与 holdout 为不同措辞/变体，非同模板换字段",
        }
    manifest["frozen_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    out = dataset_dir / "MANIFEST.json"
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    return manifest
