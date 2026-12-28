"""Frozen anonymous statistics for protocol v4.3."""
from __future__ import annotations

import itertools
import math
import random
from typing import Any, Dict, List, Mapping, Sequence


def _finite(value: Any, field: str) -> float:
    try: numeric = float(value)
    except (TypeError, ValueError) as exc: raise ValueError("non-numeric %s" % field) from exc
    if not math.isfinite(numeric): raise ValueError("non-finite %s" % field)
    return numeric


def _mean_metric(values: Any, source_field: str) -> float:
    if not isinstance(values, list) or not values:
        raise ValueError("evaluation_metrics.%s must be a non-empty list" % source_field)
    numbers = [_finite(value, source_field) for value in values]
    return sum(numbers) / len(numbers)


def normalize_evaluation_metrics(task: Mapping[str, Any]) -> Dict[str, Any]:
    import protocol_v43 as protocol
    required_identity = {"scenario_id", "seed", "method_code", "evaluation_metrics"}
    if set(task) != required_identity:
        raise protocol.IntegrityError("raw task result fields do not match the frozen schema")
    metrics = task.get("evaluation_metrics")
    if not isinstance(metrics, Mapping): raise protocol.IntegrityError("evaluation_metrics must be an object")
    required_sources = set(protocol.EVALUATION_METRIC_FIELDS.values())
    missing = required_sources.difference(metrics)
    if missing: raise protocol.IntegrityError("evaluation_metrics missing frozen source fields: %s" % sorted(missing))
    row = {"scenario_id": task["scenario_id"], "seed": task["seed"], "method_code": task["method_code"]}
    for endpoint, source_field in protocol.EVALUATION_METRIC_FIELDS.items():
        row[endpoint] = _mean_metric(metrics[source_field], source_field)
    return row


def normalize_evaluation_results(tasks: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    return [normalize_evaluation_metrics(task) for task in tasks]


def validate_anonymous_results(rows: Sequence[Mapping[str, Any]]) -> bool:
    import protocol_v43 as protocol
    allowed = {"scenario_id", "seed", "method_code", protocol.PRIMARY_ENDPOINT, *protocol.SECONDARY_ENDPOINTS}
    expected = {(scenario, seed, code) for scenario in protocol.SCENARIOS for seed in protocol.FORMAL_SEEDS for code in protocol.ANONYMOUS_METHODS}
    observed = set()
    for row in rows:
        protocol.reject_real_method_fields(row, "statistics row")
        if set(row) != allowed: raise protocol.IntegrityError("statistics row fields do not match the frozen anonymous schema")
        key = (row.get("scenario_id"), row.get("seed"), row.get("method_code"))
        if key not in expected or key in observed: raise protocol.IntegrityError("statistics row is outside or duplicates the formal anonymous matrix")
        observed.add(key)
        for field in (protocol.PRIMARY_ENDPOINT, *protocol.SECONDARY_ENDPOINTS): _finite(row[field], field)
        if float(row[protocol.PRIMARY_ENDPOINT]) <= 0: raise protocol.IntegrityError("travel_time must be positive")
    if observed != expected or len(rows) != 270: raise protocol.IntegrityError("statistics require exactly the complete 270-task matrix")
    return True


def exact_sign_flip_p(values: Sequence[float]) -> float:
    values = [float(value) for value in values]; observed = abs(sum(values) / len(values)); extreme = 0; tolerance = max(1.0, observed) * 1e-12
    for signs in itertools.product((-1.0, 1.0), repeat=len(values)):
        candidate = abs(sum(value * sign for value, sign in zip(values, signs)) / len(values))
        if candidate >= observed - tolerance: extreme += 1
    return extreme / float(2 ** len(values))


def bootstrap_ci(values: Sequence[float], seed: int, resamples: int = 10000) -> List[float]:
    values = [float(value) for value in values]; rng = random.Random(seed); means = []
    for _ in range(resamples): means.append(sum(values[rng.randrange(len(values))] for _ in values) / len(values))
    means.sort(); return [means[int(0.025 * resamples)], means[int(0.975 * resamples) - 1]]


def holm_adjust(p_values: Sequence[float]) -> List[float]:
    order = sorted(range(len(p_values)), key=lambda index: (p_values[index], index)); adjusted = [0.0] * len(p_values); running = 0.0
    for rank, index in enumerate(order):
        running = max(running, min(1.0, (len(p_values) - rank) * float(p_values[index]))); adjusted[index] = running
    return adjusted


def _comparison(grouped, scenario, contrast, endpoint, seed_offset):
    import protocol_v43 as protocol
    treatment = contrast["treatment_code"]; control = contrast["control_code"]
    differences = [float(grouped[(scenario, seed, treatment)][endpoint]) - float(grouped[(scenario, seed, control)][endpoint]) for seed in protocol.FORMAL_SEEDS]
    return {"contrast_id": contrast["contrast_id"], "scenario_id": scenario, "treatment_code": treatment, "control_code": control,
            "endpoint": endpoint, "difference_definition": "treatment-control", "n_seed_pairs": len(differences),
            "mean_paired_difference": sum(differences) / len(differences), "paired_difference_ci95": bootstrap_ci(differences, 430000 + seed_offset),
            "wins_lower": sum(value < 0 for value in differences), "losses_higher": sum(value > 0 for value in differences),
            "ties": sum(value == 0 for value in differences), "exact_two_sided_sign_flip_p": exact_sign_flip_p(differences)}


def analyze_anonymous(rows: Sequence[Mapping[str, Any]], anonymous_contrasts: Mapping[str, Any]) -> Dict[str, Any]:
    import protocol_v43 as protocol
    validate_anonymous_results(rows); protocol.validate_anonymous_contrast_table(anonymous_contrasts)
    contrasts = anonymous_contrasts["comparisons"]
    grouped = {(row["scenario_id"], row["seed"], row["method_code"]): row for row in rows}
    primary = []; offset = 0
    for scenario in protocol.SCENARIOS:
        for contrast in contrasts: primary.append(_comparison(grouped, scenario, contrast, protocol.PRIMARY_ENDPOINT, offset)); offset += 1
    adjusted = holm_adjust([item["exact_two_sided_sign_flip_p"] for item in primary])
    for item, value in zip(primary, adjusted): item["holm_adjusted_p"] = value; item["holm_significant_at_0_05"] = value < 0.05
    families = []
    for endpoint_index, endpoint in enumerate(protocol.SECONDARY_ENDPOINTS):
        comparisons = []
        for scenario in protocol.SCENARIOS:
            for contrast in contrasts: comparisons.append(_comparison(grouped, scenario, contrast, endpoint, 100 + endpoint_index * 12 + len(comparisons)))
        adjusted = holm_adjust([item["exact_two_sided_sign_flip_p"] for item in comparisons])
        for item, value in zip(comparisons, adjusted): item["holm_adjusted_p"] = value; item["holm_significant_at_0_05"] = value < 0.05
        families.append({"endpoint": endpoint, "multiplicity_control": "Holm", "family_size": 12, "comparisons": comparisons})
    return {"schema": "gc-mappo.blinded-statistics.v4.3", "protocol_version": protocol.PROTOCOL_VERSION,
            "analysis_mode": "blinded-anonymous", "anonymous_contrasts_sha256": anonymous_contrasts["anonymous_contrasts_sha256"],
            "primary_global_family": {"endpoint": protocol.PRIMARY_ENDPOINT, "multiplicity_control": "Holm", "family_size": 12, "comparisons": primary},
            "secondary_independent_families": families,
            "inference": {"unit": "scenario-specific paired formal seed", "formal_seeds_per_comparison": 15,
                          "exact_sign_flip_enumerations_per_comparison": 32768, "bootstrap_resamples": 10000}}


def unblind_statistics(blinded, anonymous_contrasts, mapping):
    import protocol_v43 as protocol
    if blinded.get("analysis_mode") != "blinded-anonymous" or set(mapping) != set(protocol.ANONYMOUS_METHODS): raise protocol.IntegrityError("unblinding inputs are invalid")
    protocol.validate_unblinded_contrasts(anonymous_contrasts, mapping)
    result = dict(blinded); result["analysis_mode"] = "unblinded"; result["method_mapping"] = dict(mapping)
    result["real_contrasts"] = [{"contrast_id": contrast_id, "treatment": treatment, "control": control} for contrast_id, treatment, control in protocol.REAL_CONTRASTS]
    return result
