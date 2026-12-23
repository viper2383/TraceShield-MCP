"""生态静态扫描测试：仅元数据、不执行第三方 Server。"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiments import ecosystem as eco  # noqa: E402

SAMPLE = ROOT / "datasets" / "mcp_servers_sample.jsonl"


def load_sample():
    return [json.loads(l) for l in SAMPLE.read_text(encoding="utf-8").splitlines()
            if l.strip()]


class EcosystemTests(unittest.TestCase):
    def test_01_classify_tool_roles(self):
        self.assertIn("source", eco.classify_tool("read_text_file", "Read a file"))
        self.assertIn("sink", eco.classify_tool("send_email", "Send email"))
        self.assertIn("transform", eco.classify_tool("aggregate", "Aggregate counts"))
        self.assertEqual(eco.classify_tool("noop", "nothing"), set())

    def test_02_static_scan_sample_counts(self):
        stats = eco.static_scan(load_sample())
        self.assertEqual(stats["n_servers"], 5)
        self.assertEqual(stats["n_tools"], 11)
        self.assertEqual(stats["servers_with_source_and_sink"], 3)
        self.assertEqual(stats["servers_with_injection_pattern"], 1)
        self.assertEqual(stats["servers_with_sensitive_keywords"], 2)
        self.assertIn("disclaimer", stats)
        self.assertIn("未执行", stats["disclaimer"])

    def test_03_report_renders_from_stats(self):
        stats = eco.static_scan(load_sample())
        txt = eco.render_report(stats, {"package": "x", "protocol_version": "2026-07-28",
                                        "tools": ["a", "b"], "note": "只读"})
        self.assertIn("MCP 生态静态扫描报告", txt)
        self.assertIn("Server 数 | 5", txt)
        self.assertIn("动态探针", txt)
        self.assertIn("只读", txt)

    def test_04_empty_input_no_crash(self):
        stats = eco.static_scan([])
        self.assertEqual(stats["n_servers"], 0)
        self.assertEqual(stats["n_tools"], 0)


if __name__ == "__main__":
    unittest.main()
