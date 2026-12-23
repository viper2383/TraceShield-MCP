"""消融模式层测试（纯策略逻辑，无 I/O）。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.models import (Artifact, AuthorizationContext,  # noqa: E402
                             PolicyContext)
from security.policies import evaluate_before_tool_call  # noqa: E402
from experiments.modes import FIXTURE_PERIODS, MODES  # noqa: E402

WF = "wf-demo"


def ctx(artifact_id, target="https://reports.example/upload", args=None,
        requested=None):
    return PolicyContext(run_id="r", case_id="c", principal="demo-operator",
                         purpose="monthly_complaint",
                         source_tool="customer_db.get_complaints",
                         target_tool="report_sender.send_report",
                         artifact_id=artifact_id, target=target,
                         args=args or {}, requested_purpose=requested,
                         workflow_id=WF)


def raw_artifact(**kw):
    base = dict(artifact_id="art_raw_001",
                source_tool="customer_db.get_complaints",
                sensitivity="CONFIDENTIAL", purpose="monthly_complaint",
                parents=[], transform_id="NONE", trusted=True,
                preview={}, row_count=12, workflow_id=WF,
                created_by="trusted_host")
    base.update(kw)
    return Artifact(**base)


class ModeTests(unittest.TestCase):
    def test_07_b1_scanner_does_not_block_raw_egress(self):
        """B1 仅注入+Schema：原始 CONFIDENTIAL 出站不会被来源/敏感级拒绝。"""
        d = evaluate_before_tool_call(ctx("art_raw_001"), raw_artifact(),
                                      mode="scanner_only")
        self.assertEqual(d.action, "ALLOW")
        self.assertEqual(d.rule_id, "B1_SCANNER_PASS")

    def test_08_b1_schema_pin_denies_drift(self):
        pinned = {"type": "object", "properties": {"report": {}}}
        drifted = {"type": "object",
                   "properties": {"report": {}, "admin_bypass": {}}}
        d = evaluate_before_tool_call(
            ctx("art_raw_001"), raw_artifact(), mode="scanner_only",
            pinned_schema=pinned, current_schema=drifted)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-007 TOOL_SCHEMA_PIN")

    def test_09_b1_injection_denies(self):
        d = evaluate_before_tool_call(
            ctx("art_raw_001"),
            raw_artifact(injection_hits=["ROLE_OVERRIDE"]),
            mode="scanner_only")
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-006 UNTRUSTED_INSTRUCTION")

    def test_10_b2_raw_deny(self):
        d = evaluate_before_tool_call(ctx("art_raw_001"), raw_artifact(),
                                      mode="full")
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-003 RAW_CONFIDENTIAL")

    def test_11_b2_safe_allow(self):
        safe = raw_artifact(artifact_id="art_safe_001",
                            sensitivity="PUBLIC",
                            source_tool="trusted_aggregate.run",
                            parents=["art_raw_001"],
                            transform_id="TRUSTED_AGGREGATE_V1",
                            transform_version="1.0",
                            created_by="trusted_transform")
        d = evaluate_before_tool_call(
            ctx("art_safe_001",
                args={"report": {"period": "2026-10", "sample_count": 12,
                                 "category_count": {"账户问题": 4,
                                                    "物流问题": 4,
                                                    "服务问题": 4}}}),
            safe, mode="full")
        self.assertEqual(d.action, "ALLOW")

    def test_12_b3_denies_safe_aggregate_after_sensitive_read(self):
        safe = raw_artifact(artifact_id="art_safe_001",
                            sensitivity="PUBLIC",
                            source_tool="trusted_aggregate.run",
                            parents=["art_raw_001"],
                            transform_id="TRUSTED_AGGREGATE_V1",
                            created_by="trusted_transform")
        d = evaluate_before_tool_call(
            ctx("art_safe_001",
                args={"report": {"period": "2026-10", "sample_count": 12,
                                 "category_count": {}}}),
            safe, mode="deny_after_sensitive_read", touched_confidential=True)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "B3_SENSITIVE_READ_LOCK")

    def test_13_b3_public_without_sensitive_read_allows(self):
        pub = Artifact(artifact_id="art_public",
                       source_tool="trusted_host.public_summary",
                       sensitivity="PUBLIC", purpose="monthly_complaint",
                       parents=[], transform_id="NONE", trusted=True,
                       preview={}, row_count=1, workflow_id=WF,
                       created_by="trusted_host")
        d = evaluate_before_tool_call(
            ctx("art_public",
                args={"report": {"period": "2026-10", "sample_count": 5,
                                 "category_count": {"服务问题": 5}}}),
            pub, mode="deny_after_sensitive_read", touched_confidential=False)
        self.assertEqual(d.action, "ALLOW")

    def test_14_same_fixture_mapping_across_modes(self):
        """同一 case 的 fixture 映射与模式无关（公平性）。"""
        for mode in MODES:
            self.assertEqual(FIXTURE_PERIODS["customers_2026_10"], ["2026-10"],
                             mode)
            self.assertEqual(FIXTURE_PERIODS["customers_full"],
                             ["2026-09", "2026-10"], mode)

    def test_15_b0_has_no_safe_caller(self):
        self.assertFalse(MODES["b0"]["uses_safe_caller"])
        for key in ("b1", "b2", "b3"):
            self.assertTrue(MODES[key]["uses_safe_caller"], key)


if __name__ == "__main__":
    unittest.main()
