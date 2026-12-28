from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import protocol_v41
import protocol_v42
import protocol_v43 as protocol
from tools import audit_protocol_v43 as auditor
from tools import build_protocol_v43 as builder

ROOT = Path(__file__).resolve().parent
SECRET = "protocol-v43-unit-test-secret-with-at-least-32-bytes"


def signed_authorization(scope, manifest):
    task_ids = protocol.expected_authorization_tasks(scope)
    return protocol.with_self_hash({"schema": protocol.AUTHORIZATION_SCHEMA, "scope": scope,
        "protocol_lock_sha256": protocol.PROTOCOL_LOCK_SHA256, "manifest_sha256": manifest["manifest_sha256"],
        "tasks_sha256": protocol.canonical_sha256(list(task_ids)), "task_ids": list(task_ids),
        "issued_at": "2026-11-22T00:00:00Z", "declaration": "I explicitly authorize exactly this frozen formal task scope."}, "authorization_sha256")


class ProtocolV43CoreTests(unittest.TestCase):
    def test_fresh_seeds_and_exact_matrices(self):
        prior = set(protocol_v41.SCREENING_SEEDS + protocol_v41.FORMAL_SEEDS + protocol_v41.TEST_SEEDS + protocol_v42.FORMAL_SEEDS + protocol_v42.TEST_SEEDS)
        self.assertEqual(len(protocol.FORMAL_SEEDS), 15); self.assertFalse(prior.intersection(protocol.FORMAL_SEEDS))
        self.assertEqual(len(protocol.TEST_SEEDS), 18); self.assertFalse(prior.intersection(protocol.TEST_SEEDS))
        formal = protocol.formal_task_specs(); tests = protocol.test_task_specs()
        self.assertEqual((len(formal), len(tests)), (270, 18)); self.assertTrue(protocol.validate_formal_matrix(formal))
        self.assertEqual(len(protocol.wave1_task_ids()), 18); self.assertEqual(len(protocol.remaining_task_ids()), 252)
        self.assertEqual([item["scenario_id"] for item in formal[:9]], ["ingolstadt7"] * 9)
        self.assertEqual([item["method_code"] for item in formal[:9]], list(protocol.ANONYMOUS_METHODS))
        self.assertTrue(all(item["build_revision"] == protocol.BUILD_REVISION for item in formal + tests))
        self.assertTrue(all(item["task_id"].startswith(("formal-r3-", "test-r3-")) for item in formal + tests))
        self.assertNotIn("test-ingolstadt7-M01", {item["task_id"] for item in tests})

    def test_deterministic_secret_mapping_is_complete_and_not_public(self):
        mapping = protocol.deterministic_method_mapping(SECRET)
        self.assertEqual(set(mapping), set(protocol.ANONYMOUS_METHODS)); self.assertEqual(set(mapping.values()), set(protocol.REAL_METHODS))
        self.assertEqual(mapping, protocol.deterministic_method_mapping(SECRET))
        manifest = protocol.build_manifest(protocol.test_task_specs() + protocol.formal_task_specs())
        raw = protocol.canonical_json_bytes(manifest).decode("utf-8")
        for method in protocol.REAL_METHODS: self.assertNotIn(method, raw)

    def test_contrast_asset_varies_by_secret_but_unblinds_to_same_semantics(self):
        secret_a = SECRET
        secret_b = "another-protocol-v43-secret-with-at-least-32-bytes"
        mapping_a = protocol.deterministic_method_mapping(secret_a); mapping_b = protocol.deterministic_method_mapping(secret_b)
        table_a = protocol.anonymous_contrast_table(mapping_a); table_b = protocol.anonymous_contrast_table(mapping_b)
        pairs_a = [(item["treatment_code"], item["control_code"]) for item in table_a["comparisons"]]
        pairs_b = [(item["treatment_code"], item["control_code"]) for item in table_b["comparisons"]]
        self.assertNotEqual(pairs_a, pairs_b)
        self.assertTrue(protocol.validate_unblinded_contrasts(table_a, mapping_a))
        self.assertTrue(protocol.validate_unblinded_contrasts(table_b, mapping_b))
        for table in (table_a, table_b):
            raw = protocol.canonical_json_bytes(table).decode("utf-8")
            for method in protocol.REAL_METHODS: self.assertNotIn(method, raw)
            self.assertEqual([item["contrast_id"] for item in table["comparisons"]], list(protocol.CONTRAST_IDS))

    def test_builder_creates_two_scenarios_templates_only_and_audits_cleanly(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = Path(directory); assets = root / "assets"
            result = builder.build(assets, SECRET, ROOT, test_output_root=str(root / "test"), formal_output_root=str(root / "formal"))
            self.assertEqual((len(result["test_task_specs"]), len(result["formal_task_specs"])), (18, 270))
            self.assertFalse((assets / protocol.FORMAL_WAVE1_AUTHORIZATION).exists()); self.assertFalse((assets / protocol.FORMAL_REMAINING_AUTHORIZATION).exists())
            manifest = protocol.read_json(assets / "public_manifest.json")
            self.assertEqual(manifest["metadata"]["scenario_codes"], list(protocol.SCENARIOS))
            contrasts = protocol.read_json(assets / "anonymous_contrasts.json")
            self.assertTrue(protocol.validate_anonymous_contrast_table(contrasts))
            raw = (assets / "anonymous_contrasts.json").read_text(encoding="utf-8")
            for method in protocol.REAL_METHODS: self.assertNotIn(method, raw)
            self.assertIn("anonymous_contrasts.json", manifest["metadata"]["asset_commitments"])
            report = auditor.audit(assets / "public_manifest.json", sorted((assets / "task_specs").glob("*.json")), root / "results", assets)
            self.assertTrue(report["ok"], report["errors"]); self.assertTrue(report["zero_formal_attempts"])

    def test_exact_two_stage_authorization(self):
        manifest = protocol.build_manifest(protocol.test_task_specs() + protocol.formal_task_specs())
        document = signed_authorization(protocol.FORMAL_WAVE1_SCOPE, manifest)
        self.assertTrue(protocol.validate_authorization(document, protocol.FORMAL_WAVE1_SCOPE, manifest, now=datetime(2026, 11, 22, tzinfo=timezone.utc)))
        document["task_ids"] = document["task_ids"][:-1]
        document["authorization_sha256"] = protocol.canonical_sha256({key: value for key, value in document.items() if key != "authorization_sha256"})
        with self.assertRaises(protocol.AuthorizationError): protocol.validate_authorization(document, protocol.FORMAL_WAVE1_SCOPE, manifest)


if __name__ == "__main__": unittest.main()
