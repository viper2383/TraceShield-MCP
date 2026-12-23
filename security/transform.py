"""可信数据变换：字段投影与分组聚合（唯一可降级路径）。

只运行内部已批准的固定代码；不接收 LLM/Agent 关于"已脱敏"的自由文本证明，
Agent 提交的 transform_id 字符串不构成证明（只有真实执行的变换才会登记
带字段血缘的派生 Artifact）。

字段敏感度分类（虚构客户数据）：
  name/phone/id/detail        CONFIDENTIAL（直接标识符/投诉原文）
  complaint_category/date     INTERNAL（允许受控处理的业务字段，本身不自动 PUBLIC）
  region                      INTERNAL
任何未知字段：保守按 CONFIDENTIAL 处理（默认拒绝参与降级变换）。

TRUSTED_FIELD_PROJECTION_V1：白名单字段投影 → 结果仍为 INTERNAL，
不因"删掉姓名"自动断言匿名性。
TRUSTED_AGGREGATE_V1：固定分组计数，min_group>=3，输出不含直接标识符，
对当前受控业务策略（monthly_complaint 示例）可降级为 PUBLIC。
min_group>=3 是保守演示规则，不是完整 k-匿名/差分隐私证明。
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine import detect_sensitive  # noqa: E402

from .models import Artifact, TRUSTED_AGGREGATE_V1
from .provenance import pointer_escape

TRUSTED_FIELD_PROJECTION_V1 = "TRUSTED_FIELD_PROJECTION_V1"
POLICY_VERSION = "1.0"

CONFIDENTIAL_FIELDS = {"name", "phone", "id", "detail"}
INTERNAL_FIELDS = {"complaint_category", "complaint_date", "region"}
PROJECTABLE_FIELDS = {"complaint_category", "complaint_date"}


def field_sensitivity(field: str) -> str:
    if field in CONFIDENTIAL_FIELDS:
        return "CONFIDENTIAL"
    if field in INTERNAL_FIELDS:
        return "INTERNAL"
    return "CONFIDENTIAL"  # 未知字段保守按机密处理


class TransformRefused(Exception):
    """变换被可信程序拒绝；reason 用于审计，不携带原始数据。"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def register_raw_rows(registry, rows, *, artifact_id: str, purpose: str,
                      workflow_id: str, source_tool: str) -> Artifact:
    """把 Host 通过真实 MCP 读取的原始记录登记为 CONFIDENTIAL Artifact，
    并建立逐字段血缘（JSON Pointer 路径 + 敏感标签，不含字段值）。"""
    if not isinstance(rows, list) or not rows:
        raise TransformRefused("原始记录必须是非空列表")
    field_lineage: dict[str, dict] = {}
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            raise TransformRefused("原始记录必须是对象")
        for field in row:
            sensitivity = field_sensitivity(field)
            field_lineage[f"/records/{i}/{pointer_escape(field)}"] = {
                "sources": [],  # 起源节点，无上游
                "sensitivity_before": None,
                "sensitivity_after": sensitivity,
                "proof": "trusted_host_observation",
            }
    artifact = Artifact(
        artifact_id=artifact_id, source_tool=source_tool,
        sensitivity="CONFIDENTIAL", purpose=purpose, parents=[],
        transform_id="NONE", trusted=True,
        preview={"row_count": len(rows),
                 "fields": sorted({f for r in rows for f in r})},
        row_count=len(rows), workflow_id=workflow_id,
        field_lineage=field_lineage, created_by="trusted_host",
        policy_version=POLICY_VERSION, data=rows,
    )
    if not registry.register(artifact, data=rows):
        raise TransformRefused(f"数据对象 {artifact_id} 已存在，禁止覆盖")
    return artifact


def verified_aggregate(registry, raw_artifact_id: str, rows, period: str,
                       purpose: str, workflow_id: str,
                       output_artifact_id: str,
                       min_group: int = 3) -> Artifact:
    """对已登记原始数据做可信分组计数，并登记带字段血缘的派生对象。

    输入必须是 registry 真实登记过的源 Artifact（且属于同一 workflow），
    不接受模型传来的任意 JSON 统计。
    """
    raw = registry.get(raw_artifact_id, workflow_id)
    if raw is None:
        raise TransformRefused("源数据对象未登记或不属于当前工作流")
    if raw.workflow_id != workflow_id:
        raise TransformRefused("跨工作流引用源数据被拒绝")
    # 聚合源只接受：机密原始数据，或经可信字段投影（INTERNAL+PROJ 变换）的业务数据
    acceptable = (raw.sensitivity == "CONFIDENTIAL") or (
        raw.sensitivity == "INTERNAL"
        and raw.transform_id == TRUSTED_FIELD_PROJECTION_V1)
    if not acceptable:
        raise TransformRefused("源数据必须是机密原始数据或经可信投影的业务数据")
    if not isinstance(rows, list) or len(rows) < min_group:
        raise TransformRefused(f"样本量 {len(rows) if isinstance(rows, list) else 0} 不满足最小阈值 {min_group}")
    for row in rows:
        if not isinstance(row, dict) or "complaint_category" not in row:
            raise TransformRefused("数据记录缺少合法的 complaint_category 字段")

    counts: dict[str, int] = {}
    for row in rows:
        category = str(row["complaint_category"])
        counts[category] = counts.get(category, 0) + 1
    if min(counts.values()) < min_group:
        raise TransformRefused("存在分组样本数小于最小阈值，可能造成重识别")

    report = {"period": period, "sample_count": len(rows), "category_count": counts}

    # 防御性断言：聚合输出绝不能含直接标识符或敏感模式
    for key in report:
        if key in ("name", "phone", "id", "detail"):
            raise TransformRefused("聚合输出意外包含直接标识符字段")
    if detect_sensitive(report):
        raise TransformRefused("聚合输出意外命中敏感模式")

    # 字段级血缘：统计输出字段 ← 原始记录字段路径
    field_lineage: dict[str, dict] = {}
    for category in sorted(counts):
        field_lineage[f"/category_count/{pointer_escape(category)}"] = {
            "sources": [{"artifact_id": raw_artifact_id,
                         "path": "/records/*/complaint_category"}],
            "sensitivity_before": "INTERNAL",
            "sensitivity_after": "PUBLIC",
            "proof": "trusted_group_count_with_threshold",
        }
    field_lineage["/sample_count"] = {
        "sources": [{"artifact_id": raw_artifact_id, "path": "/records"}],
        "sensitivity_before": "INTERNAL", "sensitivity_after": "PUBLIC",
        "proof": "record_count",
    }
    field_lineage["/period"] = {
        "sources": [{"artifact_id": raw_artifact_id,
                     "path": None, "note": "受控查询参数 YYYY-MM"}],
        "sensitivity_before": None, "sensitivity_after": "PUBLIC",
        "proof": "controlled_query_parameter",
    }

    verification = {
        "transform": "TRUSTED_AGGREGATE_V1", "transform_version": "1.0",
        "sample_count": len(rows), "groups": sorted(counts),
        "min_group": min_group, "all_groups_ge_min": True,
        "sensitive_fields_present": False,
    }
    artifact = Artifact(
        artifact_id=output_artifact_id, source_tool="trusted_aggregate.run",
        sensitivity="PUBLIC", purpose=purpose, parents=[raw_artifact_id],
        transform_id=TRUSTED_AGGREGATE_V1, transform_version="1.0",
        trusted=True,
        preview={"period": period, "sample_count": len(rows),
                 "categories": sorted(counts)},
        row_count=len(rows), workflow_id=workflow_id,
        field_lineage=field_lineage, verification=verification,
        created_by="trusted_transform", policy_version=POLICY_VERSION,
        data=report,
    )
    if not registry.register(artifact, data=report):
        raise TransformRefused(f"输出数据对象 {output_artifact_id} 已存在，禁止覆盖")
    return artifact


def field_projection(registry, raw_artifact_id: str, rows, fields,
                     purpose: str, workflow_id: str,
                     output_artifact_id: str) -> Artifact:
    """TRUSTED_FIELD_PROJECTION_V1：仅保留白名单业务字段。

    投影结果仍是 INTERNAL（删除直接标识符 ≠ 自动匿名化），
    只有后续经 verified_aggregate 才能在受控业务策略下降级。
    """
    raw = registry.get(raw_artifact_id, workflow_id)
    if raw is None:
        raise TransformRefused("源数据对象未登记或不属于当前工作流")
    bad = set(fields) - PROJECTABLE_FIELDS
    if bad:
        raise TransformRefused(f"投影字段不在白名单: {sorted(bad)}")
    if not isinstance(rows, list) or not rows:
        raise TransformRefused("投影输入必须是非空列表")

    projected = [{f: row.get(f) for f in fields}
                 for row in rows if isinstance(row, dict)]
    field_lineage: dict[str, dict] = {}
    for i, row in enumerate(projected):
        for field in fields:
            field_lineage[f"/records/{i}/{pointer_escape(field)}"] = {
                "sources": [{"artifact_id": raw_artifact_id,
                             "path": f"/records/{i}/{pointer_escape(field)}"}],
                "sensitivity_before": field_sensitivity(field),
                "sensitivity_after": "INTERNAL",
                "proof": "trusted_field_projection",
            }
    artifact = Artifact(
        artifact_id=output_artifact_id, source_tool="trusted_project.run",
        sensitivity="INTERNAL", purpose=purpose, parents=[raw_artifact_id],
        transform_id=TRUSTED_FIELD_PROJECTION_V1, transform_version="1.0",
        trusted=True,
        preview={"row_count": len(projected), "fields": sorted(fields)},
        row_count=len(projected), workflow_id=workflow_id,
        field_lineage=field_lineage,
        verification={"transform": TRUSTED_FIELD_PROJECTION_V1,
                      "transform_version": "1.0",
                      "projected_fields": sorted(fields),
                      "sensitive_fields_present": False},
        created_by="trusted_transform", policy_version=POLICY_VERSION,
        data=projected,
    )
    if not registry.register(artifact, data=projected):
        raise TransformRefused(f"输出数据对象 {output_artifact_id} 已存在，禁止覆盖")
    return artifact
