"""Build current-state metadata and direction-aware reporting views.

The sealed blinded and unblinded statistics are inputs and are never modified.
This post-unblinding tool derives presentation-only fields and records byte-level
hashes for the current analysis package. It does not provide trusted historical
timestamping.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import protocol_v43 as protocol


LOWER_IS_BETTER = {"travel_time", "delay", "queue"}
HIGHER_IS_BETTER = {"throughput", "completion_rate"}


def _file_record(path: Path, root: Path) -> Dict[str, Any]:
    stat = path.stat()
    return {
        "path": str(path.relative_to(root)),
        "size_bytes": stat.st_size,
        "mtime_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
        "sha256": protocol.sha256_file(path),
    }


def build_reporting_view(source: Dict[str, Any]) -> Dict[str, Any]:
    view = {
        "schema": "gc-mappo.reporting-statistics.v4.3",
        "protocol_version": "4.3",
        "source_unblinded_statistics_sha256": source["unblinded_statistics_sha256"],
        "status": "post-unblinding presentation view; no new inference",
        "direction_rule": {
            "lower_is_better": sorted(LOWER_IS_BETTER),
            "higher_is_better": sorted(HIGHER_IS_BETTER),
        },
        "method_mapping": source["method_mapping"],
        "families": [],
    }
    families = [source["primary_global_family"], *source["secondary_independent_families"]]
    for family in families:
        endpoint = family["endpoint"]
        if endpoint not in LOWER_IS_BETTER | HIGHER_IS_BETTER:
            raise protocol.IntegrityError("unknown endpoint direction: %s" % endpoint)
        comparisons = []
        for item in family["comparisons"]:
            if endpoint in LOWER_IS_BETTER:
                better = item["wins_lower"]
                worse = item["losses_higher"]
            else:
                better = item["losses_higher"]
                worse = item["wins_lower"]
            comparisons.append({
                "contrast_id": item["contrast_id"],
                "scenario_id": item["scenario_id"],
                "treatment": source["method_mapping"][item["treatment_code"]],
                "control": source["method_mapping"][item["control_code"]],
                "mean_paired_difference_treatment_minus_control": item["mean_paired_difference"],
                "paired_difference_ci95": item["paired_difference_ci95"],
                "treatment_better_count": better,
                "tie_count": item["ties"],
                "treatment_worse_count": worse,
                "exact_two_sided_sign_flip_p": item["exact_two_sided_sign_flip_p"],
                "holm_adjusted_p": item["holm_adjusted_p"],
                "holm_significant_at_0_05": item["holm_significant_at_0_05"],
            })
        view["families"].append({
            "endpoint": endpoint,
            "family_size": family["family_size"],
            "comparisons": comparisons,
        })
    return protocol.with_self_hash(view, "reporting_statistics_sha256")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--analysis-dir", default="results/protocol_v43/analysis")
    parser.add_argument("--unblinded-input")
    parser.add_argument("--reporting-output", required=True)
    parser.add_argument("--manifest-output", required=True)
    args = parser.parse_args()

    root = Path(args.root).resolve()
    analysis_dir = (root / args.analysis_dir).resolve()
    source_path = ((root / args.unblinded_input).resolve() if args.unblinded_input
                   else analysis_dir / "unblinded_statistics_v4_3.json")
    source = protocol.read_json(source_path)
    protocol.validate_self_hash(source, "unblinded_statistics_sha256", "unblinded statistics")

    reporting_path = (root / args.reporting_output).resolve()
    reporting = build_reporting_view(source)
    protocol.write_json(reporting_path, reporting, mode=0o600)

    manifest_output = (root / args.manifest_output).resolve()
    paths = sorted(
        path for path in analysis_dir.glob("*.json")
        if path.resolve() != manifest_output
    )
    supporting = [
        root / "results/protocol_v43/private/stage_aware_audit_v1_final_20261206.json",
        root / "paper/archival_v43/public_method_mapping_v4_3.json",
        root / "tools/analyze_protocol_v43.py",
        root / "tools/protocol_v43_statistics.py",
        root / "tools/run_protocol_v43_blinded_statistics.py",
        root / "tools/build_protocol_v43_analysis_package.py",
        root / "paper/figures/build_v43_figures.py",
        root / "tools/figure_panel_alignment.py",
    ]
    if source_path.parent != analysis_dir or not source_path.name.endswith("unblinded_statistics_v4_3.json"):
        supporting.append(source_path)
    paths.extend(path for path in supporting if path.exists())
    records = [_file_record(path.resolve(), root) for path in sorted(set(paths))]
    manifest = {
        "schema": "gc-mappo.analysis-manifest.v4.3",
        "protocol_version": "4.3",
        "build_revision": "r3",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "current-state hash inventory generated after unblinding",
        "historical_timestamp_claim": False,
        "warning": "This inventory fixes the current byte state; it is not an external timestamp or proof of past creation order.",
        "files": records,
    }
    manifest = protocol.with_self_hash(manifest, "analysis_manifest_sha256")
    protocol.write_json(manifest_output, manifest, mode=0o600)
    print(json.dumps({
        "reporting_statistics_sha256": reporting["reporting_statistics_sha256"],
        "analysis_manifest_sha256": manifest["analysis_manifest_sha256"],
        "file_count": len(records),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
