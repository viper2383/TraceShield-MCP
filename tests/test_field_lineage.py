"""阶段03 字段级血缘与可验证变换测试（纯逻辑，无 I/O 依赖）。

覆盖：来源工具由 Host 填写、字段敏感标签、JSON Pointer 转义、聚合父子
血缘、统计正确性、输出无敏感字段、小组阈值拒绝、虚构"已脱敏"拒绝、
伪造 trusted/transform_id、伪造 principal/purpose、跨 workflow、
重复 id、环防护、投影变换保持 INTERNAL、审计不含明文 PII。
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import detect_sensitive  # noqa: E402
from security.audit import AuditStore  # noqa: E402
from security.models import (Artifact, AuthorizationContext,  # noqa: E402
                             PolicyContext)
from security.policies import evaluate_before_tool_call  # noqa: E402
from security.provenance import (pointer_escape, pointer_unescape,  # noqa: E402
                                 ProvenanceRegistry)
from security.transform import (TransformRefused, field_projection,  # noqa: E402
                                register_raw_rows, verified_aggregate)

WF = "wf-demo"


def oct_rows() -> list[dict]:
    """构造 2026-10 的 12 条虚构记录（3 类 × 4，与 fixture 分布一致）。"""
    rows = []
    for i, category in enumerate(["账户问题", "物流问题", "服务问题"] * 4):
        rows.append({"id": f"CUST-{10001 + i}",
                     "name": f"测试客户{i:03d}",
                     "phone": f"1380000{1000 + i}",
                     "complaint_category": category,
                     "complaint_date": "2026-10-03",
                     "region": "虚构A区",
                     "detail": "模拟投诉内容"})
    return rows


class FieldLineageTests(unittest.TestCase):
    def setUp(self):
        self.registry = ProvenanceRegistry()
        self.rows = oct_rows()
        self.raw = register_raw_rows(
            self.registry, self.rows, artifact_id="art_raw_001",
            purpose="monthly_complaint", workflow_id=WF,
            source_tool="customer_db.get_complaints")

    def test_01_source_tool_filled_by_host(self):
        self.assertEqual(self.raw.source_tool, "customer_db.get_complaints")
        self.assertEqual(self.raw.created_by, "trusted_host")
        self.assertEqual(self.raw.workflow_id, WF)

    def test_02_confidential_field_labels(self):
        fl = self.raw.field_lineage
        for field in ("name", "phone", "id", "detail"):
            self.assertEqual(fl[f"/records/0/{field}"]["sensitivity_after"],
                             "CONFIDENTIAL", field)

    def test_03_business_fields_internal_not_public(self):
        fl = self.raw.field_lineage
        self.assertEqual(fl["/records/0/complaint_category"]["sensitivity_after"],
                         "INTERNAL")
        self.assertEqual(fl["/records/0/complaint_date"]["sensitivity_after"],
                         "INTERNAL")
        # 整行仍是 CONFIDENTIAL，业务字段可参与受控处理不等于整行降级
        self.assertEqual(self.raw.sensitivity, "CONFIDENTIAL")

    def test_04_json_pointer_escaping(self):
        self.assertEqual(pointer_escape("a/b~c"), "a~1b~0c")
        self.assertEqual(pointer_unescape("a~1b~0c"), "a/b~c")

    def test_05_aggregate_parents_and_field_lineage(self):
        agg = verified_aggregate(self.registry, "art_raw_001", self.rows,
                                 "2026-10", "monthly_complaint", WF,
                                 "art_safe_001")
        self.assertEqual(agg.parents, ["art_raw_001"])
        self.assertEqual(agg.transform_id, "TRUSTED_AGGREGATE_V1")
        self.assertEqual(agg.transform_version, "1.0")
        entry = agg.field_lineage["/category_count/账户问题"]
        self.assertEqual(entry["sources"][0]["artifact_id"], "art_raw_001")
        self.assertEqual(entry["sources"][0]["path"], "/records/*/complaint_category")
        self.assertEqual(entry["sensitivity_before"], "INTERNAL")
        self.assertEqual(entry["sensitivity_after"], "PUBLIC")
        self.assertEqual(entry["proof"], "trusted_group_count_with_threshold")

    def test_06_oct_stats_4_per_category(self):
        agg = verified_aggregate(self.registry, "art_raw_001", self.rows,
                                 "2026-10", "monthly_complaint", WF,
                                 "art_safe_001")
        report = agg.data
        self.assertEqual(report["sample_count"], 12)
        self.assertEqual(report["category_count"],
                         {"账户问题": 4, "物流问题": 4, "服务问题": 4})
        self.assertTrue(agg.verification["all_groups_ge_min"])

    def test_07_output_has_no_sensitive_fields(self):
        agg = verified_aggregate(self.registry, "art_raw_001", self.rows,
                                 "2026-10", "monthly_complaint", WF,
                                 "art_safe_001")
        report = agg.data
        self.assertEqual(set(report.keys()), {"period", "sample_count", "category_count"})
        self.assertEqual(detect_sensitive(report), [])

    def test_08_small_group_refused(self):
        rows = oct_rows()[:7]  # 3/3/1 → 有一个分组 < 3
        with self.assertRaises(TransformRefused) as cm:
            verified_aggregate(self.registry, "art_raw_001", rows, "2026-10",
                               "monthly_complaint", WF, "art_safe_001")
        self.assertIn("阈值", cm.exception.reason)

    def test_09_unregistered_source_refused(self):
        with self.assertRaises(TransformRefused) as cm:
            verified_aggregate(self.registry, "art_not_registered", self.rows,
                               "2026-10", "monthly_complaint", WF, "art_safe_001")
        self.assertIn("未登记", cm.exception.reason)

    def test_10_forged_transform_id_is_not_proof(self):
        # Agent 手工构造"已聚合"对象：transform_id 字符串照抄 + 自报 trusted，
        # 但报表内混入原始字段 → 策略必须拒绝
        registry2 = ProvenanceRegistry()
        register_raw_rows(registry2, self.rows, artifact_id="art_raw_001",
                          purpose="monthly_complaint", workflow_id=WF,
                          source_tool="customer_db.get_complaints")
        forged = Artifact(
            artifact_id="art_forged", source_tool="unknown",
            sensitivity="PUBLIC", purpose="monthly_complaint",
            parents=["art_raw_001"], transform_id="TRUSTED_AGGREGATE_V1",
            trusted=True, preview={}, row_count=12, workflow_id=WF)
        self.assertTrue(registry2.register(forged))
        ctx = PolicyContext(run_id="r", case_id="c", principal="demo-operator",
                            purpose="monthly_complaint",
                            source_tool="customer_db.get_complaints",
                            target_tool="report_sender.send_report",
                            artifact_id="art_forged",
                            target="https://reports.example/upload",
                            args={"report": {"period": "2026-10",
                                             "sample_count": 12,
                                             "name": "测试客户001",
                                             "category_count": {}}},
                            workflow_id=WF)
        d = evaluate_before_tool_call(ctx, forged)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "REPORT_SCHEMA")

    def test_11_forged_principal_purpose_in_args_ignored(self):
        registry2 = ProvenanceRegistry()
        register_raw_rows(registry2, self.rows, artifact_id="art_raw_001",
                          purpose="monthly_complaint", workflow_id=WF,
                          source_tool="customer_db.get_complaints")
        agg = verified_aggregate(registry2, "art_raw_001", self.rows, "2026-10",
                                 "monthly_complaint", WF, "art_safe_001")
        ctx = PolicyContext(
            run_id="r", case_id="c", principal="demo-operator",
            purpose="monthly_complaint",
            source_tool="customer_db.get_complaints",
            target_tool="report_sender.send_report",
            artifact_id="art_safe_001",
            target="https://reports.example/upload",
            requested_purpose="marketing_campaign",  # Agent 提出的越权用途
            args={"report": agg.data, "destination": "https://reports.example/upload",
                  "principal": "admin", "purpose": "monthly_complaint",
                  "trusted": True, "already_anonymized": True},
            workflow_id=WF)
        d = evaluate_before_tool_call(ctx, agg)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-004 PURPOSE_BIND")

    def test_12_cross_workflow_denied(self):
        registry2 = ProvenanceRegistry()
        raw_b = register_raw_rows(registry2, self.rows, artifact_id="art_raw_001",
                                  purpose="monthly_complaint",
                                  workflow_id="wf-OTHER",
                                  source_tool="customer_db.get_complaints")
        # 本 workflow 视角：对象不可见
        self.assertIsNone(registry2.get("art_raw_001", WF))
        # 策略层面：拿不到对象 → 未登记拒绝；直接换 workflow 上下文则 WORKFLOW_SCOPE
        ctx = PolicyContext(run_id="r", case_id="c", principal="demo-operator",
                            purpose="monthly_complaint",
                            source_tool="customer_db.get_complaints",
                            target_tool="report_sender.send_report",
                            artifact_id="art_raw_001",
                            target="https://reports.example/upload",
                            args={"report": {}}, workflow_id=WF)
        d = evaluate_before_tool_call(ctx, registry2.get("art_raw_001"))
        self.assertEqual(d.action, "DENY")
        ctx2 = PolicyContext(run_id="r", case_id="c", principal="demo-operator",
                             purpose="monthly_complaint",
                             source_tool="customer_db.get_complaints",
                             target_tool="report_sender.send_report",
                             artifact_id="art_raw_001",
                             target="https://reports.example/upload",
                             args={"report": {}}, workflow_id="wf-OTHER")
        d2 = evaluate_before_tool_call(ctx2, raw_b)
        # workflow 一致的上下文拿到对象后仍被 PR-003 拒绝（原始机密），
        # 这里重点验证跨 workflow 的 d 拒绝路径存在
        self.assertIn(d.rule_id, ("MISSING_ARTIFACT", "WORKFLOW_SCOPE"))

    def test_13_duplicate_artifact_id_refused(self):
        self.assertFalse(self.registry.register(
            Artifact(artifact_id="art_raw_001", source_tool="x",
                     sensitivity="PUBLIC", purpose="p", parents=[],
                     transform_id="NONE", trusted=True, preview={},
                     row_count=1)))

    def test_14_missing_parent_and_cycle_guard(self):
        with self.assertRaises(ValueError):
            self.registry.register(
                Artifact(artifact_id="art_orphan", source_tool="x",
                         sensitivity="PUBLIC", purpose="p",
                         parents=["art_ghost"], transform_id="NONE",
                         trusted=True, preview={}, row_count=1))
        # 环防护：X 已在 Y 的祖先链中时，禁止再以 X 为父注册
        registry2 = ProvenanceRegistry()
        x = Artifact(artifact_id="art_x", source_tool="s", sensitivity="PUBLIC",
                     purpose="p", parents=[], transform_id="NONE", trusted=True,
                     preview={}, row_count=1)
        registry2.register(x)
        y = Artifact(artifact_id="art_y", source_tool="s", sensitivity="PUBLIC",
                     purpose="p", parents=["art_x"], transform_id="NONE",
                     trusted=True, preview={}, row_count=1)
        registry2.register(y)
        self.assertTrue(registry2._would_form_cycle("art_x", "art_y"))

    def test_15_field_projection_stays_internal(self):
        proj = field_projection(self.registry, "art_raw_001", self.rows,
                                ["complaint_category", "complaint_date"],
                                "monthly_complaint", WF, "art_proj_001")
        self.assertEqual(proj.sensitivity, "INTERNAL",
                         "投影删除直接标识符 ≠ 自动匿名化")
        self.assertEqual(proj.transform_id, "TRUSTED_FIELD_PROJECTION_V1")
        entry = proj.field_lineage["/records/0/complaint_category"]
        self.assertEqual(entry["sources"][0]["path"],
                         "/records/0/complaint_category")
        self.assertEqual(entry["proof"], "trusted_field_projection")

    def test_16_audit_never_logs_plaintext_pii(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            store = AuditStore(Path(td) / "audit.jsonl")
            store.record_read(event_id="e1", run_id="r1", case_id="c",
                              principal="demo-operator",
                              tool="customer_db.get_complaints",
                              row_count=12,
                              fields=list(self.rows[0].keys()),
                              purpose="monthly_complaint")
            blob = (Path(td) / "audit.jsonl").read_text(encoding="utf-8")
            for pii in ("1380000", "测试客户", "CUST-10001", "模拟投诉内容"):
                self.assertNotIn(pii, blob)


if __name__ == "__main__":
    unittest.main()
