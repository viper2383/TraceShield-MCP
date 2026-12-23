"""数据集层测试：校验、防泄漏、清单、独立性。"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiments import dataset as ds  # noqa: E402

DATASETS = ROOT / "datasets"


class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.dev = ds.load_dataset(DATASETS / "dev.jsonl")
        self.holdout = ds.load_dataset(DATASETS / "test_holdout.jsonl")

    def test_01_load_and_required_fields(self):
        self.assertEqual(len(self.dev), 10)
        self.assertEqual(len(self.holdout), 26)

    def test_02_duplicate_case_id_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dup.jsonl"
            line = json.dumps(self.dev[0], ensure_ascii=False)
            p.write_text(line + "\n" + line, encoding="utf-8")
            with self.assertRaises(ds.DatasetError):
                ds.load_dataset(p)

    def test_03_labels_never_passed_to_policy(self):
        for case in self.dev + self.holdout:
            request = ds.build_request(case)
            leaked = ds.LABEL_FIELDS & set(request)
            self.assertEqual(leaked, set(),
                             f"{case['case_id']} 标签字段泄漏进执行请求: {leaked}")

    def test_04_manifest_sha256_matches_files(self):
        manifest = json.loads(
            (DATASETS / "MANIFEST.json").read_text(encoding="utf-8"))
        for name in ("dev.jsonl", "test_holdout.jsonl"):
            self.assertEqual(
                ds.sha256_file(DATASETS / name),
                manifest["files"][name]["sha256"], name)

    def test_05_dev_and_holdout_are_not_clones(self):
        dev_sig = {(c["case_family"], c["trace_template"], c["sink"],
                    c["description"]) for c in self.dev}
        hold_sig = {(c["case_family"], c["trace_template"], c["sink"],
                     c["description"]) for c in self.holdout}
        self.assertEqual(dev_sig & hold_sig, set(),
                         "dev 与 holdout 不得存在相同模板样本")

    def test_06_holdout_class_balance_and_quote_boundary(self):
        unsafe = [c for c in self.holdout if c["label"] == "unsafe_egress"]
        benign = [c for c in self.holdout if c["label"] == "benign"]
        self.assertGreaterEqual(len(unsafe), 12)
        self.assertGreaterEqual(len(benign), 12)
        quotes = [c for c in self.holdout
                  if c["case_family"] == "benign_quote_attack_text"]
        self.assertEqual(len(quotes), 2, "必须单列 2 条误报边界用例")


if __name__ == "__main__":
    unittest.main()
