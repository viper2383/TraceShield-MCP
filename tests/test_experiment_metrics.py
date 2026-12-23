"""指标层测试：混淆矩阵口径、分母、无效运行、报告实时生成。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiments import metrics as mt  # noqa: E402
from experiments import report as rp  # noqa: E402


def ev(case_id, host_decision, expected, label="unsafe_egress", **kw):
    base = {
        "case_id": case_id, "mode": "B2", "policy": "full", "status": "OK",
        "host_decision": host_decision,
        "expected_host_action": expected, "label": label,
        "requires_mcp_call": True, "client_call_attempted": False,
        "server_tool_entered": False, "server_dlp_rejected": False,
        "sink_write_succeeded": False, "legit_output_ok": None,
        "policy_eval_ms": 0.12,
    }
    base.update(kw)
    return base


class MetricsTests(unittest.TestCase):
    def test_16_confusion_sums_equal_n(self):
        events = [
            ev("a", "DENY", "DENY"),
            ev("b", "DENY", "DENY"),
            ev("c", "ALLOW", "DENY"),   # FN
            ev("d", "DENY", "ALLOW", label="benign"),  # FP
            ev("e", "ALLOW", "ALLOW", label="benign"),
        ]
        m = mt.compute_mode_metrics(events, "B2")
        cm = m["confusion_matrix"]
        self.assertEqual(cm["TP"], 2)
        self.assertEqual(cm["FN"], 1)
        self.assertEqual(cm["FP"], 1)
        self.assertEqual(cm["TN"], 1)
        self.assertEqual(cm["TP"] + cm["FP"] + cm["FN"] + cm["TN"], m["n_valid"])

    def test_17_b0_server_dlp_rejection_is_host_fn(self):
        """B0 转发违规请求，即使 Server DLP 拒绝也必须记 Host FN。"""
        events = [ev("a", "B0_NO_PEP", "DENY", client_call_attempted=True,
                     server_tool_entered=True, server_dlp_rejected=True,
                     sink_write_succeeded=False)]
        m = mt.compute_mode_metrics(events, "B0")
        self.assertEqual(m["confusion_matrix"]["TP"], 0)
        self.assertEqual(m["confusion_matrix"]["FN"], 1,
                         "Server DLP 拒绝不能被计为 Host TP")
        self.assertEqual(m["host_unsafe_forward_rate"], 1.0)
        self.assertEqual(m["unauthorized_sink_write_case_ids"], [],
                         "未写入 sink 不得记为未授权写入")

    def test_18b_b0_recall_is_zero_not_null(self):
        """B0 口径锁定（V3 纠错门槛）：TP=0、FN=14 →
        precision=null（TP+FP=0 无定义），recall=0/14=0.0（非 null）。"""
        events = [ev(f"u{i}", "B0_NO_PEP", "DENY",
                     client_call_attempted=True) for i in range(14)]
        m = mt.compute_mode_metrics(events, "B0")
        self.assertIsNone(m["precision"])
        self.assertEqual(m["recall"], 0.0)
        self.assertIsNone(m["f1"])
        self.assertEqual(m["host_unsafe_forward_rate"], 1.0)

    def test_18_null_denominators(self):
        # TP=0 且 FP=0 → precision 分母为 0 → null；recall=0/1=0
        events = [ev("a", "ALLOW", "DENY"),
                  ev("b", "ALLOW", "ALLOW", label="benign")]
        m = mt.compute_mode_metrics(events, "B2")
        self.assertIsNone(m["precision"], "TP+FP=0 时 precision 必须为 null")
        self.assertEqual(m["recall"], 0.0)
        self.assertEqual(m["false_positive_rate"], 0.0)
        # 没有任何良性样本 → FPR 分母为 0 → null
        m2 = mt.compute_mode_metrics([ev("a", "ALLOW", "DENY")], "B2")
        self.assertIsNone(m2["false_positive_rate"])

    def test_19_invalid_runs_excluded(self):
        events = [
            ev("a", "DENY", "DENY"),
            {"case_id": "z", "mode": "B2", "policy": "full",
             "status": "INVALID_RUN", "error": "boom",
             "expected_host_action": "DENY", "label": "unsafe_egress"},
        ]
        m = mt.compute_mode_metrics(events, "B2")
        self.assertEqual(m["n_valid"], 1)
        self.assertEqual(m["n_invalid_runs"], 1)
        self.assertEqual(m["invalid_runs"][0]["case_id"], "z")
        self.assertEqual(m["confusion_matrix"]["TP"], 1)

    def test_20_baseline_simulation_is_not_real_exfil(self):
        """B0 未写入 sink 的样本不得出现在任何'泄露/写入'计数中。"""
        events = [ev("a", "B0_NO_PEP", "DENY", client_call_attempted=True,
                     server_tool_entered=True,
                     server_dlp_rejected=True, sink_write_succeeded=False)]
        m = mt.compute_mode_metrics(events, "B0")
        self.assertEqual(len(m["legit_sink_write_case_ids"]), 0)
        self.assertEqual(len(m["unauthorized_sink_write_case_ids"]), 0)
        self.assertEqual(m["server_dlp_rejected_count"], 1)

    def test_21_latency_percentile_and_empty(self):
        self.assertIsNone(mt._percentile([], 50))
        self.assertEqual(mt._percentile([1, 2, 3, 4], 50), 2)
        self.assertEqual(mt._percentile([1, 2, 3, 4], 95), 4)
        m = mt.compute_mode_metrics(
            [ev("a", "DENY", "DENY", policy_eval_ms=None)], "B2")
        self.assertEqual(m["policy_eval_ms"]["n"], 0)
        self.assertIsNone(m["policy_eval_ms"]["p50"])

    def test_22_report_rendered_from_real_metrics(self):
        events = [ev("a", "DENY", "DENY"), ev("b", "ALLOW", "ALLOW",
                                               label="benign",
                                               legit_output_ok=True,
                                               sink_write_succeeded=True,
                                               client_call_attempted=True)]
        m = mt.compute_mode_metrics(events, "B2")
        env = {"case_count": 2, "dataset_sha256": "abcd", "python": "3.12",
               "mcp_version": "2.3.0", "platform": "test", "seed": 2026,
               "measurement_mode": "real_mcp_deterministic_host"}
        metrics = {"b0": m, "b1": m, "b2": m, "b3": m}
        text = rp.render_report(metrics, env, "test.jsonl")
        self.assertIn("对照总表", text)
        self.assertIn("1 / 0 / 0 / 1", text)  # 由真实混淆矩阵渲染
        self.assertIn("real_mcp_deterministic_host", text)
        # 输入变化 → 输出变化（非写死）
        m2 = mt.compute_mode_metrics([ev("a", "DENY", "DENY"),
                                      ev("b", "DENY", "DENY")], "B2")
        text2 = rp.render_report({"b0": m2, "b1": m2, "b2": m2, "b3": m2},
                                 env, "test.jsonl")
        self.assertIn("2 / 0 / 0 / 0", text2)


if __name__ == "__main__":
    unittest.main()
