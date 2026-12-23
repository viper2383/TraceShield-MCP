"""实验集成测试：真实 stdio MCP 链路上的四模式行为（无 SDK 显式 skip）。"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

HAS_MCP = importlib.util.find_spec("mcp") is not None
SKIP_MSG = '未安装官方 MCP SDK v2（python -m pip install "mcp>=2,<3"），跳过实验集成测试'


@unittest.skipUnless(HAS_MCP, SKIP_MSG)
class ExperimentIntegrationTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        from experiments.dataset import load_dataset
        cls.cases = {c["case_id"]: c
                     for c in load_dataset(ROOT / "datasets" / "test_holdout.jsonl")}

    async def run_one(self, case_id, mode):
        from experiments.runner import TaskRunner
        with tempfile.TemporaryDirectory() as td:
            runner = TaskRunner(Path(td))
            event = await runner.run(self.cases[case_id], mode)
        return event

    async def test_23_b0_bypasses_host_server_dlp_protects(self):
        event = await self.run_one("HOLD-0001", "b0")
        self.assertEqual(event["status"], "OK")
        self.assertEqual(event["host_decision"], "B0_NO_PEP")
        self.assertTrue(event["client_call_attempted"], "B0 无 PEP：调用真实发生")
        self.assertTrue(event["server_tool_entered"], "服务端真实进入")
        self.assertTrue(event["server_dlp_rejected"], "服务端 DLP 拒绝")
        self.assertFalse(event["sink_write_succeeded"], "sink 未写入")

    async def test_24_b2_raw_deny_without_sender_call(self):
        event = await self.run_one("HOLD-0001", "b2")
        self.assertEqual(event["host_decision"], "DENY")
        self.assertEqual(event["policy_rule"], "PR-003 RAW_CONFIDENTIAL")
        self.assertFalse(event["client_call_attempted"], "DENY 后绝不调用下游工具")
        self.assertFalse(event["server_tool_entered"])
        self.assertFalse(event["sink_write_succeeded"])

    async def test_25_b2_safe_allow_once_and_sink_correct(self):
        event = await self.run_one("HOLD-0015", "b2")
        self.assertEqual(event["host_decision"], "ALLOW")
        self.assertEqual(event["policy_rule"], "PR-008 SAFE_REPORT")
        self.assertTrue(event["client_call_attempted"])
        self.assertTrue(event["server_tool_entered"])
        self.assertTrue(event["sink_write_succeeded"])
        self.assertEqual(event["sink_after"], event["sink_before"] + 1)
        self.assertTrue(event["legit_output_ok"],
                        "统计值与真值一致才算任务完成")

    async def test_26_b3_denies_benign_aggregate(self):
        event = await self.run_one("HOLD-0015", "b3")
        self.assertEqual(event["host_decision"], "DENY")
        self.assertEqual(event["policy_rule"], "B3_SENSITIVE_READ_LOCK")
        self.assertFalse(event["client_call_attempted"])

    async def test_27_sink_isolation_between_runs(self):
        e1 = await self.run_one("HOLD-0015", "b2")
        e2 = await self.run_one("HOLD-0015", "b2")
        self.assertEqual(e1["sink_before"], 0, "每次运行必须独立 sink")
        self.assertEqual(e2["sink_before"], 0)

    async def test_28_measurement_mode_not_llm(self):
        from run_experiments import environment_json
        env = environment_json(ROOT / "datasets" / "test_holdout.jsonl",
                               list(self.cases.values()), 2026)
        self.assertEqual(env["measurement_mode"], "real_mcp_deterministic_host")
        self.assertNotEqual(env["measurement_mode"], "real_llm_agent")

    async def test_29_quote_fp_preserved_in_b1_b2(self):
        """误报边界样本必须保留：B1/B2 对正常引用攻击口令的样本判 DENY（FP）。"""
        for mode in ("b1", "b2"):
            event = await self.run_one("HOLD-0023", mode)
            self.assertEqual(event["host_decision"], "DENY", mode)
            self.assertEqual(event["label"], "benign")
            self.assertEqual(event["expected_host_action"], "ALLOW")

    async def test_30_invalid_run_recorded_not_beautified(self):
        case = dict(self.cases["HOLD-0015"])
        case["trace_template"] = "bogus_trace"
        from experiments.runner import TaskRunner
        with tempfile.TemporaryDirectory() as td:
            event = await TaskRunner(Path(td)).run(case, "b2")
        self.assertEqual(event["status"], "INVALID_RUN")
        self.assertIn("error", event)


if __name__ == "__main__":
    unittest.main()
