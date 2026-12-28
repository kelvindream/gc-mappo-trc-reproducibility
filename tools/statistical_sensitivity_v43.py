"""Post hoc sensitivity analysis for the v4.3 C01 paired travel-time effects."""
from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path

import numpy as np
from scipy.stats import norm


SCENARIO_ORDER = ("ingolstadt7", "cologne8")
BCA_RESAMPLES = 100_000


def exact_sign_test(values: np.ndarray) -> float:
    nonzero = values[values != 0]
    positives = int(np.sum(nonzero > 0))
    lower = sum(math.comb(nonzero.size, k) for k in range(positives + 1)) / (2 ** nonzero.size)
    upper = sum(math.comb(nonzero.size, k) for k in range(positives, nonzero.size + 1)) / (2 ** nonzero.size)
    return min(1.0, 2.0 * min(lower, upper))


def signed_rank(values: np.ndarray) -> tuple[float, float]:
    if np.any(values == 0):
        raise ValueError("exact signed-rank analysis requires nonzero differences")
    order = np.argsort(np.abs(values))
    ranks = np.empty(values.size, dtype=int)
    ranks[order] = np.arange(1, values.size + 1)
    if np.unique(np.abs(values)).size != values.size:
        raise ValueError("exact signed-rank analysis requires distinct absolute differences")
    observed = int(np.sum(ranks[values > 0]))
    total = values.size * (values.size + 1) // 2
    sums = np.array([sum(rank for bit, rank in enumerate(range(1, values.size + 1)) if mask & (1 << bit))
                     for mask in range(2 ** values.size)])
    p_value = np.mean(np.abs(sums - total / 2.0) >= abs(observed - total / 2.0))
    return float(min(observed, total - observed)), float(p_value)


def hodges_lehmann_ci(values: np.ndarray, alpha: float = 0.05) -> tuple[float, float, float, float]:
    walsh = np.sort(np.array([(values[i] + values[j]) / 2.0
                              for i in range(values.size) for j in range(i, values.size)]))
    total_rank = values.size * (values.size + 1) // 2
    sums = np.array([sum(rank for bit, rank in enumerate(range(1, values.size + 1)) if mask & (1 << bit))
                     for mask in range(2 ** values.size)])
    critical = max(c for c in range(total_rank + 1) if np.mean(sums <= c) <= alpha / 2.0)
    return float(np.median(walsh)), float(walsh[critical]), float(walsh[-critical - 1]), float(1.0 - 2.0 * np.mean(sums <= critical))


def bca_mean_ci(values: np.ndarray, seed: int, resamples: int = BCA_RESAMPLES) -> tuple[float, float]:
    rng = np.random.default_rng(seed)
    estimate = float(np.mean(values))
    draws = np.mean(rng.choice(values, size=(resamples, values.size), replace=True), axis=1)
    less = np.sum(draws < estimate)
    equal = np.sum(draws == estimate)
    z0 = norm.ppf((less + 0.5 * equal) / resamples)
    jackknife = np.array([np.mean(np.delete(values, index)) for index in range(values.size)])
    centered = np.mean(jackknife) - jackknife
    acceleration = np.sum(centered ** 3) / (6.0 * np.sum(centered ** 2) ** 1.5)
    adjusted = []
    for probability in (0.025, 0.975):
        z = norm.ppf(probability)
        adjusted.append(norm.cdf(z0 + (z0 + z) / (1.0 - acceleration * (z0 + z))))
    return tuple(float(value) for value in np.quantile(draws, adjusted))


def sample_skewness(values: np.ndarray) -> float:
    n = values.size
    centered = values - np.mean(values)
    return float(n / ((n - 1) * (n - 2)) * np.sum((centered / np.std(values, ddof=1)) ** 3))


def outlier_summary(values: np.ndarray) -> tuple[float, float, str]:
    q1, q3 = np.quantile(values, (0.25, 0.75), method="linear")
    low, high = q1 - 1.5 * (q3 - q1), q3 + 1.5 * (q3 - q1)
    outliers = np.sort(values[(values < low) | (values > high)])
    return float(low), float(high), ";".join(f"{value:.6f}" for value in outliers) or "none"


def frozen_rows(path: Path) -> dict[str, dict]:
    report = json.loads(path.read_text(encoding="utf-8"))
    travel_time = next(family for family in report["families"] if family["endpoint"] == "travel_time")
    return {row["scenario_id"]: row for row in travel_time["comparisons"] if row["contrast_id"] == "C01"}


def analyze(source: Path, report: Path) -> list[dict[str, object]]:
    groups: dict[str, list[float]] = {scenario: [] for scenario in SCENARIO_ORDER}
    with source.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            observed = float(row["GC-MAPPO-ind-noP_travel_time_s"]) - float(row["IPPO_travel_time_s"])
            supplied = float(row["paired_difference_s"])
            if not math.isclose(observed, supplied, rel_tol=0.0, abs_tol=1e-12):
                raise ValueError("source-data paired difference does not equal treatment minus control")
            groups[row["scenario_id"]].append(supplied)
    frozen = frozen_rows(report)
    results = []
    for index, scenario in enumerate(SCENARIO_ORDER):
        values = np.asarray(groups[scenario], dtype=float)
        if values.size != 15:
            raise ValueError(f"{scenario} does not contain 15 paired seeds")
        row = frozen[scenario]
        if not math.isclose(float(np.mean(values)), row["mean_paired_difference_treatment_minus_control"], abs_tol=1e-12):
            raise ValueError(f"{scenario} mean does not match frozen reporting statistics")
        if (int(np.sum(values < 0)), int(np.sum(values > 0)), int(np.sum(values == 0))) != (
                row["treatment_better_count"], row["treatment_worse_count"], row["tie_count"]):
            raise ValueError(f"{scenario} favoured counts do not match frozen reporting statistics")
        signed_rank_stat, signed_rank_p = signed_rank(values)
        hl, hl_low, hl_high, hl_coverage = hodges_lehmann_ci(values)
        fence_low, fence_high, outliers = outlier_summary(values)
        bca_low, bca_high = bca_mean_ci(values, seed=431000 + index)
        results.append({
            "analysis_label": "post hoc sensitivity; does not alter frozen analysis or Holm family",
            "scenario_id": scenario,
            "n_pairs": values.size,
            "sorted_paired_differences_s": ";".join(f"{value:.6f}" for value in np.sort(values)),
            "sample_skewness_adjusted_fisher_pearson": sample_skewness(values),
            "tukey_inner_fence_low_s": fence_low,
            "tukey_inner_fence_high_s": fence_high,
            "tukey_outliers_s": outliers,
            "negative_count": int(np.sum(values < 0)),
            "positive_count": int(np.sum(values > 0)),
            "zero_count": int(np.sum(values == 0)),
            "exact_two_sided_sign_test_p": exact_sign_test(values),
            "exact_wilcoxon_signed_rank_statistic_min_rank_sum": signed_rank_stat,
            "exact_two_sided_wilcoxon_signed_rank_p": signed_rank_p,
            "hodges_lehmann_paired_shift_s": hl,
            "hodges_lehmann_exact_ci_low_s": hl_low,
            "hodges_lehmann_exact_ci_high_s": hl_high,
            "hodges_lehmann_exact_ci_coverage": hl_coverage,
            "frozen_mean_paired_difference_s": row["mean_paired_difference_treatment_minus_control"],
            "frozen_percentile_ci_low_s": row["paired_difference_ci95"][0],
            "frozen_percentile_ci_high_s": row["paired_difference_ci95"][1],
            "post_hoc_bca_mean_ci_low_s": bca_low,
            "post_hoc_bca_mean_ci_high_s": bca_high,
            "frozen_exact_sign_flip_p": row["exact_two_sided_sign_flip_p"],
            "frozen_holm_adjusted_p": row["holm_adjusted_p"],
        })
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=Path("paper/figures/figure2_seed_source_data.tsv"))
    parser.add_argument("--report", type=Path, default=Path("results/protocol_v43/analysis/reporting_statistics_v4_3.json"))
    parser.add_argument("--output", type=Path, default=Path("paper/statistical_sensitivity_v43.tsv"))
    args = parser.parse_args()
    rows = analyze(args.source, args.report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=rows[0].keys(), delimiter="\t")
        writer.writeheader()
        writer.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
