from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import protocol_v43 as protocol
from tools import analyze_protocol_v43 as analyzer
from tools import protocol_v43_statistics as statistics

SECRET = "protocol-v43-unit-test-secret-with-at-least-32-bytes"
CONTRASTS = protocol.anonymous_contrast_table(protocol.deterministic_method_mapping(SECRET))


def rows():
    data = []
    for scenario_index, scenario in enumerate(protocol.SCENARIOS):
        for seed_index, seed in enumerate(protocol.FORMAL_SEEDS):
            for method_index, code in enumerate(protocol.ANONYMOUS_METHODS):
                base = 1000.0 + scenario_index * 100 + seed_index * 2 + method_index
                data.append({"scenario_id": scenario, "seed": seed, "method_code": code, "travel_time": base,
                    "throughput": 0.8 + method_index * 0.01, "completion_rate": 0.99 - method_index * 0.001,
                    "delay": 20.0 + method_index, "queue": 5.0 + method_index})
    return data


class ProtocolV43StatisticsTests(unittest.TestCase):
    def test_real_evaluation_metrics_are_normalized_by_frozen_keys_and_mean(self):
        raw = {"scenario_id": "ingolstadt7", "seed": protocol.FORMAL_SEEDS[0], "method_code": "M01",
               "evaluation_metrics": {"travel_times": [10.0, 20.0, 30.0], "throughput": [0.5, 0.7],
                   "completion_rates": [0.8, 1.0], "delays": [3.0, 5.0], "queue_lengths": [2.0, 4.0],
                   "rewards": [1.0], "waiting_times": [7.0]}}
        normalized = statistics.normalize_evaluation_metrics(raw)
        self.assertEqual(normalized["travel_time"], 20.0)
        self.assertEqual(normalized["throughput"], 0.6)
        self.assertEqual(normalized["completion_rate"], 0.9)
        self.assertEqual(normalized["delay"], 4.0); self.assertEqual(normalized["queue"], 3.0)

    def test_metric_normalization_does_not_guess_similar_keys(self):
        raw = {"scenario_id": "ingolstadt7", "seed": protocol.FORMAL_SEEDS[0], "method_code": "M01",
               "evaluation_metrics": {"travel_time": [10], "throughputs": [1], "completion_rate": [1], "delay": [1], "queue": [1]}}
        with self.assertRaises(protocol.IntegrityError): statistics.normalize_evaluation_metrics(raw)

    def test_complete_matrix_and_frozen_holm_families(self):
        result = statistics.analyze_anonymous(rows(), CONTRASTS)
        self.assertEqual(result["analysis_mode"], "blinded-anonymous")
        self.assertEqual(result["primary_global_family"]["family_size"], 12)
        self.assertEqual(len(result["primary_global_family"]["comparisons"]), 12)
        self.assertEqual([family["endpoint"] for family in result["secondary_independent_families"]], list(protocol.SECONDARY_ENDPOINTS))
        self.assertTrue(all(len(family["comparisons"]) == 12 for family in result["secondary_independent_families"]))
        self.assertNotIn("method_mapping", result)

    def test_incomplete_or_leaking_rows_are_rejected(self):
        data = rows()
        with self.assertRaises(protocol.IntegrityError): statistics.validate_anonymous_results(data[:-1])
        data[0]["real_method"] = "IPPO"
        with self.assertRaises(protocol.IntegrityError): statistics.validate_anonymous_results(data)

    def test_unblind_only_adds_mapping_after_validating_real_semantics(self):
        blinded = statistics.analyze_anonymous(rows(), CONTRASTS); mapping = protocol.deterministic_method_mapping(SECRET)
        unblinded = statistics.unblind_statistics(blinded, CONTRASTS, mapping)
        self.assertEqual(unblinded["analysis_mode"], "unblinded"); self.assertEqual(unblinded["method_mapping"], mapping)
        self.assertEqual([(item["contrast_id"], item["treatment"], item["control"]) for item in unblinded["real_contrasts"]], list(protocol.REAL_CONTRASTS))

    def test_public_mapping_loads_and_unblinds_without_secret(self):
        mapping_path = Path("paper/archival_v43/public_method_mapping_v4_3.json")
        contrasts = protocol.read_json(Path("results/protocol_v43/assets/anonymous_contrasts.json"))
        mapping = analyzer.load_public_method_mapping(mapping_path)
        blinded = protocol.with_self_hash(statistics.analyze_anonymous(rows(), contrasts), "blinded_statistics_sha256")
        unblinded = analyzer.unblind_with_mapping(blinded, contrasts, mapping)
        protocol.validate_self_hash(unblinded, "unblinded_statistics_sha256", "unblinded statistics")
        self.assertEqual(unblinded["method_mapping"], mapping)
        self.assertEqual(unblinded["blinded_statistics_sha256"], blinded["blinded_statistics_sha256"])

    def test_public_mapping_rejects_invalid_method_set(self):
        document = protocol.read_json(Path("paper/archival_v43/public_method_mapping_v4_3.json"))
        document.pop("public_method_mapping_sha256")
        document["method_mapping"]["M09"] = "MAPPO"
        document = protocol.with_self_hash(document, "public_method_mapping_sha256")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mapping.json"
            protocol.write_json(path, document)
            with self.assertRaises(protocol.IntegrityError):
                analyzer.load_public_method_mapping(path)

    def test_public_mapping_rejects_self_hash_tampering(self):
        document = protocol.read_json(Path("paper/archival_v43/public_method_mapping_v4_3.json"))
        document["status"] += " tampered"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mapping.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaises(protocol.IntegrityError):
                analyzer.load_public_method_mapping(path)

    def test_public_mapping_rejects_wrong_anonymous_semantics(self):
        mapping = analyzer.load_public_method_mapping(Path("paper/archival_v43/public_method_mapping_v4_3.json"))
        blinded = protocol.with_self_hash(statistics.analyze_anonymous(rows(), CONTRASTS), "blinded_statistics_sha256")
        altered = dict(CONTRASTS)
        altered["comparisons"] = [dict(item) for item in CONTRASTS["comparisons"]]
        altered["comparisons"][0]["control_code"] = "M01"
        altered.pop("anonymous_contrasts_sha256")
        altered = protocol.with_self_hash(altered, "anonymous_contrasts_sha256")
        with self.assertRaises(protocol.IntegrityError):
            analyzer.unblind_with_mapping(blinded, altered, mapping)


if __name__ == "__main__": unittest.main()
