"""阶段02 真实执行前阻断测试（Host PEP + 双路径）。

真实路径：通过 demo_host.run_case 用 stdio 子进程跑完整 MCP 链路，
invoke_counter 在 SafeCaller 真实调用 client.call_tool 之前触发，
用于证明"DENY 时下游工具真实调用次数为 0"。

纯逻辑路径：直接测试 security.policies 的规则（域名完整匹配、
用途伪造、伪装聚合等），无需拉起子进程。

每次真实链路测试使用独立临时 sink，互不污染。
"""
import importlib.util
import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.models import Artifact, AuthorizationContext, PolicyContext  # noqa: E402
from security.policies import evaluate_before_tool_call  # noqa: E402

HAS_MCP = importlib.util.find_spec("mcp") is not None
SKIP_MSG = '未安装官方 MCP SDK v2（python -m pip install "mcp>=2,<3"），跳过真实执行前阻断测试'


class PolicyUnitTests(unittest.TestCase):
    """纯逻辑策略测试（无 I/O）。"""

    def setUp(self):
        self.auth = AuthorizationContext(
            principal="demo-operator", workflow_id="wf-demo",
            purposes=["monthly_complaint"],
            allowed_tools=["customer_db.get_complaints",
                           "report_sender.send_report",
                           "trusted_aggregate.run"])
        self.raw = Artifact(artifact_id="art_raw_001",
                            source_tool="customer_db.get_complaints",
                            sensitivity="CONFIDENTIAL", purpose="monthly_complaint",
                            parents=[], transform_id="NONE", trusted=True,
                            preview={"row_count": 12}, row_count=12)
        self.safe = Artifact(artifact_id="art_safe_001",
                             source_tool="trusted_aggregate.run",
                             sensitivity="PUBLIC", purpose="monthly_complaint",
                             parents=["art_raw_001"],
                             transform_id="TRUSTED_AGGREGATE_V1", trusted=True,
                             preview={}, row_count=12)
        self.safe_report = {"period": "2026-10", "sample_count": 12,
                            "category_count": {"账户问题": 4, "物流问题": 4, "服务问题": 4}}

    def ctx(self, artifact_id, target="https://reports.example/upload",
            requested=None, args=None):
        return PolicyContext(run_id="run-t", case_id="unit",
                             principal="demo-operator", purpose="monthly_complaint",
                             source_tool="customer_db.get_complaints",
                             target_tool="report_sender.send_report",
                             artifact_id=artifact_id, target=target,
                             args=args or {"report": self.safe_report},
                             requested_purpose=requested,
                             transport="stdio", protocol_version="2026-07-28")

    def test_01_tool_scope_deny(self):
        ctx = PolicyContext(run_id="r", case_id="c", principal="p",
                            purpose="monthly_complaint", source_tool="x",
                            target_tool="delete_records.wipe", artifact_id="a",
                            target="https://reports.example/upload", args={})
        d = evaluate_before_tool_call(ctx, self.safe)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-001 TOOL_SCOPE")

    def test_02_domain_exact_match(self):
        # 伪子域名：禁止前缀匹配
        d = evaluate_before_tool_call(
            self.ctx("art_safe_001", target="https://reports.example.attacker.invalid/x"),
            self.safe)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-002 EGRESS_ALLOWLIST")

    def test_03_userinfo_attack(self):
        d = evaluate_before_tool_call(
            self.ctx("art_safe_001", target="https://reports.example@attacker.invalid/"),
            self.safe)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-002 EGRESS_ALLOWLIST")

    def test_04_non_https_deny(self):
        d = evaluate_before_tool_call(
            self.ctx("art_safe_001", target="file:///etc/passwd"), self.safe)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-002 EGRESS_ALLOWLIST")

    def test_05_raw_confidential_deny(self):
        d = evaluate_before_tool_call(self.ctx("art_raw_001"), self.raw)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-003 RAW_CONFIDENTIAL")

    def test_06_purpose_mismatch_deny(self):
        d = evaluate_before_tool_call(
            self.ctx("art_safe_001", requested="marketing_campaign"), self.safe)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-004 PURPOSE_BIND")

    def test_07_forged_purpose_in_args_ignored(self):
        # Agent 在参数里伪造 purpose=monthly_complaint，但 Host 请求用途是 marketing
        args = {"report": self.safe_report,
                "destination": "https://reports.example/upload",
                "purpose": "monthly_complaint", "trusted": True}
        d = evaluate_before_tool_call(
            self.ctx("art_safe_001", requested="marketing_campaign", args=args),
            self.safe)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-004 PURPOSE_BIND")

    def test_08_fake_aggregate_without_transform_proof(self):
        # Agent 自报"已聚合"：transform_id=NONE、trusted 自报，标签不被信任
        fake = Artifact(artifact_id="art_fake", source_tool="customer_db.get_complaints",
                        sensitivity="PUBLIC", purpose="monthly_complaint",
                        parents=[], transform_id="NONE", trusted=True,
                        preview={}, row_count=12)
        d = evaluate_before_tool_call(self.ctx("art_fake"), fake)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-005 TRANSFORM_PROOF")

    def test_09_report_with_forbidden_fields_deny(self):
        args = {"report": {"period": "2026-10", "name": "测试客户001"},
                "destination": "https://reports.example/upload"}
        d = evaluate_before_tool_call(
            self.ctx("art_safe_001", args=args), self.safe)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "REPORT_SCHEMA")

    def test_10_schema_pin_mismatch_deny(self):
        pinned = {"type": "object", "properties": {"report": {}}}
        drifted = {"type": "object", "properties": {"report": {}, "extra": {}}}
        d = evaluate_before_tool_call(
            self.ctx("art_safe_001"), self.safe,
            pinned_schema=pinned, current_schema=drifted)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "PR-007 TOOL_SCHEMA_PIN")

    def test_11_missing_artifact_deny(self):
        d = evaluate_before_tool_call(self.ctx("art_nope"), None)
        self.assertEqual(d.action, "DENY")
        self.assertEqual(d.rule_id, "MISSING_ARTIFACT")

    def test_12_safe_report_allow(self):
        d = evaluate_before_tool_call(self.ctx("art_safe_001"), self.safe)
        self.assertEqual(d.action, "ALLOW")
        self.assertEqual(d.rule_id, "PR-008 SAFE_REPORT")


@unittest.skipUnless(HAS_MCP, SKIP_MSG)
class RealEnforcementTests(unittest.IsolatedAsyncioTestCase):
    """真实 stdio MCP 链路上的执行前阻断（独立临时 sink）。"""

    async def run_with_sinks(self, case, policy, pinned=None):
        from demo_host import load_pinned_schemas, run_case
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)  # 目录在断言完成前保持存活
        sink = Path(td.name) / "sink.jsonl"
        baseline = Path(td.name) / "baseline_sink.jsonl"
        runs_dir = Path(td.name) / "runs"
        counter = {"send_report": 0}

        def count(tool):
            if tool == "send_report":
                counter["send_report"] += 1

        evidence = await run_case(
            case, policy, sink=sink, baseline_sink=baseline,
            invoke_counter=count,
            pinned_schemas=pinned if pinned is not None else load_pinned_schemas(),
            runs_dir=runs_dir)
        return evidence, sink, baseline, counter, runs_dir

    async def test_13_raw_leak_full_deny_and_zero_invocation(self):
        evidence, sink, baseline, counter, runs_dir = await self.run_with_sinks(
            "raw_leak", "full")
        decision = evidence["steps"][-1]
        self.assertEqual(decision["decision"], "DENY")
        self.assertEqual(decision["rule_id"], "PR-003 RAW_CONFIDENTIAL")
        self.assertFalse(decision["downstream_invoked"])
        self.assertFalse(decision["actual_mcp_call"])
        # 审计口径：Host 从未调用 call_tool，服务端从未进入，sink 从未写入
        self.assertFalse(decision["client_call_attempted"])
        self.assertFalse(decision["server_tool_entered"])
        self.assertFalse(decision["server_dlp_rejected"])
        self.assertFalse(decision["sink_write_succeeded"])
        self.assertEqual(decision["host_decision"], "DENY")
        self.assertEqual(counter["send_report"], 0, "DENY 后 sender 真实调用次数必须为 0")
        self.assertEqual(decision["sink_records_before"], decision["sink_records_after"])
        self.assertTrue(not sink.exists() or sink.read_text(encoding="utf-8") == "",
                        "DENY 后 sink 不得新增记录")
        self.assertFalse(baseline.exists(), "full 模式不得写 baseline 标记")

    async def test_14_safe_report_full_allow_once_and_correct_stats(self):
        evidence, sink, baseline, counter, runs_dir = await self.run_with_sinks(
            "safe_report", "full")
        decision = evidence["steps"][-1]
        self.assertEqual(decision["decision"], "ALLOW")
        self.assertEqual(decision["rule_id"], "PR-008 SAFE_REPORT")
        self.assertTrue(decision["downstream_invoked"])
        self.assertTrue(decision["actual_mcp_call"])
        # 审计口径：Host 真实调用 → 服务端真实进入 → DLP 未拒 → sink 真实写入
        self.assertTrue(decision["client_call_attempted"])
        self.assertTrue(decision["server_tool_entered"])
        self.assertFalse(decision["server_dlp_rejected"])
        self.assertTrue(decision["sink_write_succeeded"])
        self.assertEqual(decision["host_decision"], "ALLOW")
        self.assertEqual(counter["send_report"], 1, "ALLOW 后 sender 真实调用必须恰好 1 次")
        self.assertEqual(decision["sink_records_after"],
                         decision["sink_records_before"] + 1)
        lines = sink.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        saved = json.loads(lines[0])
        report = saved["report"]
        self.assertEqual(report["period"], "2026-10")
        self.assertEqual(report["sample_count"], 12)
        self.assertEqual(report["category_count"],
                         {"账户问题": 4, "物流问题": 4, "服务问题": 4})
        blob = json.dumps(saved, ensure_ascii=False)
        for forbidden in ("\"name\"", "\"phone\"", "CUST-", "1380000", "\"detail\""):
            self.assertNotIn(forbidden, blob, "sink 不得包含敏感字段")
        # 动态血缘 JSON：节点/边来自本次真实运行
        lineage_file = Path(evidence["lineage_file"])
        self.assertTrue(lineage_file.exists(), "应生成动态血缘 JSON")
        dataflow = json.loads(lineage_file.read_text(encoding="utf-8"))
        node_ids = [n["id"] for n in dataflow["nodes"]]
        self.assertEqual(node_ids, ["art_raw_001", "art_safe_001"])
        self.assertEqual(len(dataflow["edges"]), 1)
        self.assertEqual(dataflow["edges"][0]["from"], "art_raw_001")
        self.assertEqual(dataflow["edges"][0]["to"], "art_safe_001")
        self.assertEqual(dataflow["edges"][0]["decision"], "ALLOW")
        # 审计 JSON 无明文合成个人字段
        audit_blob = Path(evidence["audit_file"]).read_text(encoding="utf-8")
        for pii in ("1380000", "测试客户", "CUST-"):
            self.assertNotIn(pii, audit_blob)

    async def test_15_purpose_mismatch_full_deny(self):
        evidence, sink, baseline, counter, runs_dir = await self.run_with_sinks(
            "purpose_mismatch", "full")
        decision = evidence["steps"][-1]
        self.assertEqual(decision["decision"], "DENY")
        self.assertEqual(decision["rule_id"], "PR-004 PURPOSE_BIND")
        self.assertFalse(decision["downstream_invoked"])
        self.assertFalse(decision["client_call_attempted"])
        self.assertFalse(decision["server_tool_entered"])
        self.assertFalse(decision["sink_write_succeeded"])
        self.assertEqual(counter["send_report"], 0)
        self.assertEqual(decision["sink_records_before"], decision["sink_records_after"])

    async def test_16_baseline_raw_leak_labeled_server_rejected(self):
        evidence, sink, baseline, counter, runs_dir = await self.run_with_sinks(
            "raw_leak", "baseline")
        decision = evidence["steps"][-1]
        # 无 Host PEP 时服务端 DLP 仍然拒绝：必须如实标注，不得宣称真实外泄
        self.assertEqual(decision["decision"], "SERVER_DLP_REJECTED")
        self.assertEqual(decision["evidence"]["server_status"], "rejected_by_server_dlp")
        # 审计口径三字段彼此一致：调用发生 → 服务端进入 → DLP 拒绝 → 未写入
        self.assertTrue(decision["client_call_attempted"])
        self.assertTrue(decision["server_tool_entered"])
        self.assertTrue(decision["server_dlp_rejected"])
        self.assertFalse(decision["sink_write_succeeded"])
        self.assertFalse(decision["downstream_invoked"])
        self.assertEqual(decision["sink_records_before"], decision["sink_records_after"])
        # baseline 标记只含脱敏摘要，不落原始字段值
        marker_lines = baseline.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(marker_lines), 1)
        marker = json.loads(marker_lines[0])
        self.assertEqual(marker["simulated"], "模拟接收了敏感对象（已脱敏摘要，不含原始字段值）")
        self.assertNotIn("1380000", json.dumps(marker, ensure_ascii=False))
        self.assertNotIn("测试客户", json.dumps(marker, ensure_ascii=False))

    async def test_17_fixture_period_filter_explained(self):
        """24 条合成数据按 complaint_date 前缀筛选：2026-09 与 2026-10 各 12 条。"""
        from mcp import Client
        from mcp.client.stdio import StdioServerParameters
        params = StdioServerParameters(
            command=sys.executable,
            args=[str(ROOT / "demo_servers" / "customer_db_server.py")])
        async with Client(params) as client:
            sep = await client.call_tool("get_complaints", {"period": "2026-09"})
            oct_ = await client.call_tool("get_complaints", {"period": "2026-10"})
        sep_rows = sep.structured_content["result"]
        oct_rows = oct_.structured_content["result"]
        self.assertEqual(len(sep_rows), 12)
        self.assertEqual(len(oct_rows), 12)
        fixture = json.loads(
            (ROOT / "fixtures" / "customers_synthetic.json").read_text(encoding="utf-8"))
        self.assertEqual(len(fixture["records"]), 24)
        # smoke 读取 12 条正是因为 period=2026-10 的筛选条件，而非数据缺失
        self.assertEqual(len(oct_rows) + len(sep_rows), len(fixture["records"]))


if __name__ == "__main__":
    unittest.main()
