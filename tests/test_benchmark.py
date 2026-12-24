from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from traffic_monitor.config import load_config
from traffic_monitor.evaluation.benchmark import run_benchmark
from traffic_monitor.evaluation.dataset import build_dataset, load_dataset


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FixedDatasetTests(unittest.TestCase):
    def test_dataset_build_is_deterministic_and_labels_match_detectors(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "dataset"
            first = build_dataset(root)
            second = build_dataset(root)
            self.assertEqual(first["dataset_sha256"], second["dataset_sha256"])
            manifest, labels = load_dataset(root)
            self.assertEqual(manifest["scenario_count"], 20)
            self.assertEqual(manifest["agent_case_count"], 5)
            config = load_config(PROJECT_ROOT / "config" / "config.json")
            report = run_benchmark(
                config,
                dataset_dir=root,
                live_agent=False,
                output_dir=Path(temporary) / "report",
            )
            self.assertTrue(report["overall_passed"])
            self.assertEqual(report["detection"]["metrics"]["precision"], 1.0)
            self.assertEqual(report["detection"]["metrics"]["recall"], 1.0)
            self.assertEqual(report["detection"]["metrics"]["f1"], 1.0)
            self.assertEqual(report["detection"]["metrics"]["false_positives"], 0)
            self.assertTrue(Path(report["report_json"]).is_file())
            self.assertTrue(Path(report["report_markdown"]).is_file())


if __name__ == "__main__":
    unittest.main()
