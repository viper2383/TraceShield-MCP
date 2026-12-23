"""配置化策略测试：从 JSON 加载授权上下文/域名白名单，换工具只改配置。"""
import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.config import (PolicyConfig, PolicyConfigError,  # noqa: E402
                             load_policy_config)
from security.models import PolicyContext  # noqa: E402
from security.policies import evaluate_before_tool_call  # noqa: E402
from security.audit import AuditStore  # noqa: E402
from security.enforcement import SafeCaller  # noqa: E402
from security.provenance import ProvenanceRegistry  # noqa: E402


def write_cfg(path: Path, **overrides) -> Path:
    cfg = {
        "version": "1.0",
        "workflow_id": "wf-custom",
        "principal": "ops-operator",
        "purposes": ["ops_report"],
        "allowed_tools": ["filesystem.read_text_file"],
        "approved_domains": ["custom.example"],
        "tools": {"filesystem.read_text_file": {"role": "source"}},
    }
    cfg.update(overrides)
    path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    return path


class PolicyConfigTests(unittest.TestCase):
    def test_01_default_config_matches_demo_auth(self):
        cfg = load_policy_config()
        self.assertEqual(cfg.principal, "demo-operator")
        self.assertEqual(cfg.workflow_id, "wf-demo")
        self.assertIn("customer_db.get_complaints", cfg.allowed_tools)
        self.assertIn("report_sender.send_report", cfg.allowed_tools)
        self.assertEqual(cfg.approved_domain_set(),
                         {"reports.example", "corp.example"})
        auth = cfg.to_auth()
        self.assertEqual(auth.principal, "demo-operator")
        self.assertEqual(auth.purposes, ["monthly_complaint"])

    def test_02_custom_config_builds_auth(self):
        with tempfile.TemporaryDirectory() as td:
            p = write_cfg(Path(td) / "c.json")
            cfg = load_policy_config(p)
            auth = cfg.to_auth()
            self.assertEqual(auth.principal, "ops-operator")
            self.assertEqual(auth.workflow_id, "wf-custom")
            self.assertEqual(auth.allowed_tools, ["filesystem.read_text_file"])
            self.assertEqual(cfg.approved_domain_set(), {"custom.example"})

    def test_03_invalid_config_raises(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(PolicyConfigError):
                load_policy_config(bad)
            missing = Path(td) / "missing.json"
            write_cfg(missing)
            raw = json.loads(missing.read_text(encoding="utf-8"))
            raw.pop("allowed_tools")
            missing.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(PolicyConfigError):
                load_policy_config(missing)
            with self.assertRaises(PolicyConfigError):
                load_policy_config(Path(td) / "no_such_file.json")

    def test_04_env_override(self):
        with tempfile.TemporaryDirectory() as td:
            p = write_cfg(Path(td) / "env.json", principal="env-operator")
            old = os.environ.get("TRACESHIELD_POLICY_CONFIG")
            os.environ["TRACESHIELD_POLICY_CONFIG"] = str(p)
            try:
                self.assertEqual(load_policy_config().principal, "env-operator")
            finally:
                if old is None:
                    os.environ.pop("TRACESHIELD_POLICY_CONFIG", None)
                else:
                    os.environ["TRACESHIELD_POLICY_CONFIG"] = old

    def test_05_allowed_tools_config_drives_pr001(self):
        base = dict(run_id="r", case_id="cfg", principal="ops-operator",
                    purpose="ops_report", source_tool="filesystem.read_text_file",
                    target_tool="filesystem.read_text_file",
                    artifact_id="art_x", target="https://custom.example/upload",
                    args={}, workflow_id="wf-custom")
        ctx = PolicyContext(**base, allowed_tools=["filesystem.read_text_file"])
        d = evaluate_before_tool_call(ctx, None)
        self.assertNotEqual(d.rule_id, "PR-001 TOOL_SCOPE",
                            "已登记工具不应被 PR-001 拒绝")
        ctx2 = PolicyContext(**base, allowed_tools=["customer_db.get_complaints"])
        d2 = evaluate_before_tool_call(ctx2, None)
        self.assertEqual(d2.rule_id, "PR-001 TOOL_SCOPE")
        self.assertEqual(d2.action, "DENY")

    def test_06_domains_config_drives_pr002(self):
        common = dict(run_id="r", case_id="cfg", principal="ops-operator",
                      purpose="ops_report", source_tool="filesystem.read_text_file",
                      target_tool="report_sender.send_report",
                      artifact_id="art_x", args={},
                      workflow_id="wf-custom",
                      allowed_tools=["report_sender.send_report"])
        ok_ctx = PolicyContext(**common, target="https://custom.example/upload",
                               approved_domains={"custom.example"})
        d = evaluate_before_tool_call(ok_ctx, None)
        self.assertNotEqual(d.rule_id, "PR-002 EGRESS_ALLOWLIST")
        deny_ctx = PolicyContext(**common, target="https://reports.example/upload",
                                 approved_domains={"custom.example"})
        d2 = evaluate_before_tool_call(deny_ctx, None)
        self.assertEqual(d2.rule_id, "PR-002 EGRESS_ALLOWLIST")
        # 空域名白名单 = 全部拒绝
        empty_ctx = PolicyContext(**common, target="https://custom.example/upload",
                                  approved_domains=set())
        d3 = evaluate_before_tool_call(empty_ctx, None)
        self.assertEqual(d3.rule_id, "PR-002 EGRESS_ALLOWLIST")

    def test_08_field_policy_parsed_from_config(self):
        with tempfile.TemporaryDirectory() as td:
            p = write_cfg(Path(td) / "fp.json", field_policy={
                "report_fields": ["summary"],
                "sensitive_fields": ["name", "ssn"],
                "min_group": 5,
            })
            cfg = load_policy_config(p)
            self.assertEqual(cfg.report_fields, ["summary"])
            self.assertEqual(cfg.sensitive_fields, ["name", "ssn"])
            self.assertEqual(cfg.min_group, 5)
            self.assertEqual(load_policy_config().min_group, 3)  # 默认

    def test_09_report_fields_config_drives_schema_check(self):
        from security.models import Artifact
        art = Artifact(
            artifact_id="a", source_tool="trusted_host.public_summary",
            sensitivity="PUBLIC", purpose="ops_report", parents=[],
            transform_id="NONE", trusted=True, preview={}, row_count=1,
            workflow_id="wf-custom", created_by="trusted_host")
        base = dict(run_id="r", case_id="c", principal="ops-operator",
                    purpose="ops_report", source_tool="trusted_host.public_summary",
                    target_tool="report_sender.send_report", artifact_id="a",
                    target="https://custom.example/upload", workflow_id="wf-custom",
                    allowed_tools=["report_sender.send_report"],
                    approved_domains={"custom.example"})
        # 默认字段白名单：summary 属于未知字段 → REPORT_SCHEMA
        d0 = evaluate_before_tool_call(
            PolicyContext(**base, args={"report": {"summary": 12}}), art)
        self.assertEqual(d0.rule_id, "REPORT_SCHEMA")
        # 配置 report_fields=["summary"]：放行
        d1 = evaluate_before_tool_call(
            PolicyContext(**base, args={"report": {"summary": 12}},
                          allowed_report_keys=["summary"],
                          forbidden_report_keys=["name", "ssn"]), art)
        self.assertEqual(d1.action, "ALLOW")
        # 配置 sensitive_fields=["ssn"]：禁止字段生效
        d2 = evaluate_before_tool_call(
            PolicyContext(**base, args={"report": {"summary": 12, "ssn": "x"}},
                          allowed_report_keys=["summary", "ssn"],
                          forbidden_report_keys=["name", "ssn"]), art)
        self.assertEqual(d2.rule_id, "REPORT_SCHEMA")

    def test_07_safecaller_uses_auth_allowed_tools(self):
        class FakeClient:
            def __init__(self):
                self.calls = []
            async def call_tool(self, name, args):
                self.calls.append(name)
                return None

        async def run():
            with tempfile.TemporaryDirectory() as td:
                auth = PolicyConfig(
                    workflow_id="wf-custom", principal="ops-operator",
                    purposes=["ops_report"],
                    allowed_tools=["filesystem.read_text_file"],
                    approved_domains=["custom.example"],
                ).to_auth()
                registry = ProvenanceRegistry()
                audit = AuditStore(Path(td) / "a.jsonl")
                caller = SafeCaller(auth, registry, audit,
                                    approved_domains={"custom.example"})
                client = FakeClient()
                # 已登记工具：不应被 PR-001 拒绝（进入后续规则 → MISSING_ARTIFACT）
                out1 = await caller.safe_call(
                    client, "read_text_file", "filesystem.read_text_file", {},
                    run_id="r", case_id="cfg", artifact_id="art_x",
                    target="https://custom.example/upload")
                self.assertTrue(out1["blocked"])
                self.assertEqual(out1["decision"]["rule_id"], "MISSING_ARTIFACT")
                self.assertEqual(len(client.calls), 0)
                # 未登记工具：PR-001 拒绝，且绝不调用下游
                out2 = await caller.safe_call(
                    client, "delete_file", "filesystem.delete_file", {},
                    run_id="r", case_id="cfg", artifact_id="art_x",
                    target="https://custom.example/upload")
                self.assertTrue(out2["blocked"])
                self.assertEqual(out2["decision"]["rule_id"], "PR-001 TOOL_SCOPE")
                self.assertEqual(len(client.calls), 0)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
