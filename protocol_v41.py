"""Machine-verifiable, auditable protocol primitives for frozen Q41--Q112."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.metadata
import json
import os
import platform
import secrets
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union


PROTOCOL_VERSION = "4.1"
PROTOCOL_SCHEMA = "gc-mappo.protocol.v4.1"
PROTOCOL_LOCK_QUESTION_RANGE = (41, 112)
PUBLIC_MANIFEST_SCHEMA = "public-manifest.v4.1"
SEALED_MAPPING_SCHEMA = "gc-mappo.sealed-method-mapping.v1"
TASK_STORE_SCHEMA = "gc-mappo.task-store.v4.1"

SEED_DERIVATION_NAMESPACE = "GC-MAPPO/protocol-v4.1/Q53-Q112"
SCREENING_SEED_COUNT = 5
FORMAL_SEED_COUNT = 20
TEST_SEED_COUNT = 3


class ProtocolError(RuntimeError):
    """Base error for protocol violations."""


class IntegrityError(ProtocolError):
    """Raised when a hash, seal, lock, or immutable record is invalid."""


class FailureClass(str, Enum):
    CONFIGURATION = "CONFIGURATION"
    INTEGRITY = "INTEGRITY"
    ENVIRONMENT = "ENVIRONMENT"
    DETERMINISM = "DETERMINISM"
    RESOURCE = "RESOURCE"
    TIMEOUT = "TIMEOUT"
    TRAINING = "TRAINING"
    EVALUATION = "EVALUATION"
    ARTIFACT = "ARTIFACT"
    INTERRUPTED = "INTERRUPTED"
    UNKNOWN = "UNKNOWN"


class AttemptStatus(str, Enum):
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class LeakFinding:
    path: str
    token_sha256: str
    line: Optional[int]
    byte_offset: int


@dataclass(frozen=True)
class AuditReport:
    ok: bool
    task_count: int
    attempt_count: int
    completed_count: int
    failed_count: int
    errors: Tuple[str, ...]


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Union[str, os.PathLike]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def protected_file_hashes(
    project_root: Union[str, os.PathLike],
    patterns: Sequence[str],
    excluded_root: Optional[Union[str, os.PathLike]] = None,
) -> Dict[str, str]:
    root = Path(project_root).resolve()
    excluded = Path(excluded_root).resolve() if excluded_root is not None else None
    if excluded is not None:
        try:
            excluded.relative_to(root)
        except ValueError:
            excluded = None
    files = set()
    for pattern in patterns:
        for path in root.glob(pattern):
            resolved = path.resolve()
            if path.is_file() and (excluded is None or excluded not in resolved.parents):
                files.add(resolved)
    return {
        sha256_bytes(path.relative_to(root).as_posix().encode("utf-8")): sha256_file(path)
        for path in sorted(files)
    }


def _derive_seed(label: str, index: int) -> int:
    payload = "%s/%s/%d" % (SEED_DERIVATION_NAMESPACE, label, index)
    # Keep seeds in the positive signed 31-bit range accepted by common RNG APIs.
    return int.from_bytes(hashlib.sha256(payload.encode("utf-8")).digest()[:8], "big") % (2 ** 31 - 1)


def generate_seed_sets() -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
    screening: List[int] = []
    formal: List[int] = []
    used = set()
    for label, count, target in (
        ("screening", SCREENING_SEED_COUNT, screening),
        ("formal", FORMAL_SEED_COUNT, formal),
    ):
        index = 0
        while len(target) < count:
            seed = _derive_seed(label, index)
            index += 1
            if seed == 0 or seed in used:
                continue
            used.add(seed)
            target.append(seed)
    return tuple(screening), tuple(formal)


SCREENING_SEEDS, FORMAL_SEEDS = generate_seed_sets()
TEST_SEEDS = tuple(_derive_seed("test", index) for index in range(TEST_SEED_COUNT))
SCREENING_5_SEEDS = SCREENING_SEEDS
FORMAL_20_SEEDS = FORMAL_SEEDS


def validate_seed_sets(
    screening: Sequence[int] = SCREENING_SEEDS,
    formal: Sequence[int] = FORMAL_SEEDS,
) -> bool:
    if len(screening) != SCREENING_SEED_COUNT or len(formal) != FORMAL_SEED_COUNT:
        raise IntegrityError("seed counts do not match the frozen protocol")
    values = list(screening) + list(formal)
    if any(type(seed) is not int or seed <= 0 or seed >= 2 ** 31 for seed in values):
        raise IntegrityError("seeds must be positive signed 31-bit integers")
    if len(set(values)) != len(values):
        raise IntegrityError("screening and formal seeds must be mutually exclusive")
    expected = generate_seed_sets()
    if tuple(screening) != expected[0] or tuple(formal) != expected[1]:
        raise IntegrityError("seed values do not match deterministic derivation")
    return True


def _lock_decision(frozen_value: Any, applicable_stage: str, validator: str) -> Dict[str, Any]:
    return {
        "frozen_value": frozen_value,
        "applicable_stage": applicable_stage,
        "validator": validator,
    }


_PROTOCOL_DECISIONS = {
    "Q41": _lock_decision(
        {"GC-MAPPO": "heterogeneous observation/action dimensions are supported per agent",
         "other_non-IPPO_baselines": "heterogeneous spaces are rejected"},
        "build/train/evaluate", "GC receives dimension vectors; unsupported baselines require equal dimensions",
    ),
    "Q42": _lock_decision(
        {"actor_updates": "pre-action decision slots only", "critic_updates": "all dense environment transitions"},
        "train", "actor mask equals pre-action decision_mask; critic batch retains every transition",
    ),
    "Q43": _lock_decision("pre-action decision_mask", "train/audit", "decision eligibility is captured before action execution"),
    "Q44": _lock_decision(
        ["decision_mask", "sampled_action", "requested_action", "executed_action", "environment_do_action"],
        "train/audit", "every dense step records all five action-audit fields",
    ),
    "Q45": _lock_decision(
        {"sampled_equals_requested": True, "executed_equals_requested_when_decision": True,
         "executed_is_null_otherwise": True},
        "train/audit", "action audit rows satisfy all three equalities",
    ),
    "Q46": _lock_decision(
        {"algorithm": "SHA-256", "canonical_json": True, "self_hash_field_excluded": True},
        "build/launch/audit", "manifest_sha256 equals SHA-256 of canonical manifest without manifest_sha256",
    ),
    "Q47": _lock_decision("path-to-SHA-256 protected-file inventory", "build/launch/audit", "every protected path exists and matches its frozen hash"),
    "Q48": _lock_decision(
        {"field": "complete_travel_time", "direction": "lower_is_better",
         "definition": "demand-complete mean: arrived actual TT; in-network elapsed plus remaining free-flow; due-but-uninserted waiting plus full free-flow; abnormal exit elapsed-to-failure plus 3600 seconds"},
        "evaluate/analyze", "primary endpoint is exactly complete_travel_time, finite and positive",
    ),
    "Q49": _lock_decision("fresh deterministic evaluation after checkpoint reload", "evaluate", "evaluation loads the recorded checkpoint in a fresh environment"),
    "Q50": _lock_decision("anonymous method codes only", "build/launch/analyze", "public inputs contain codes and no real-method labels"),
    "Q51": _lock_decision("analysis remains blinded through statistics production", "analyze", "blinded analysis rejects label-bearing configuration fields"),
    "Q52": _lock_decision("unblinding replaces labels only", "unblind", "authenticated statistics remain byte-for-byte numerically unchanged"),
    "Q53": _lock_decision(
        {"stage": "blinded_screening", "seed_count": 5},
        "screening", "screening begins only in blinded mode with exactly five frozen seeds",
    ),
    "Q54": _lock_decision(
        {"v4.0": "immutable baseline", "changes": "v4.1 only"},
        "build/audit", "v4.0 artifacts remain unchanged and every protocol change is recorded under v4.1",
    ),
    "Q55": _lock_decision(
        {"LD_LIBRARY_PATH": "cleared", "environment_fingerprint": "required"},
        "launch/run/audit", "LD_LIBRARY_PATH is empty and the complete runtime environment fingerprint matches the frozen record",
    ),
    "Q56": _lock_decision(
        {"primary_endpoint": "complete_travel_time", "auxiliary_quality_gates": "complete"},
        "evaluate/analyze", "the full complete-travel-time primary endpoint and every auxiliary quality gate are present",
    ),
    "Q57": _lock_decision(
        "engineering criteria only; no performance selection",
        "screening", "screening decisions use integrity, operability and resource criteria without method performance statistics",
    ),
    "Q58": _lock_decision(
        "sealed isolation of identities, mapping and results",
        "build/screening/formal/analyze", "real-method mapping and label-bearing artifacts remain sealed and isolated until authorized unblinding",
    ),
    "Q59": _lock_decision(
        {"seed_count": 5, "scope": "all RNG sources"},
        "screening", "the same five frozen screening seeds control Python, NumPy, Torch, CUDA, environment and demand RNGs",
    ),
    "Q60": _lock_decision(
        {"screening": {"episodes": 50, "evaluation_seconds": 3600},
         "formal_per_seed": {"episodes": 50, "evaluation_seconds": 3600}},
        "screening/formal", "screening and formal runs use the identical per-seed 50-episode and 3600-second budgets",
    ),
    "Q61": _lock_decision(
        {"eligible": "infrastructure failure only", "maximum_retries": 1,
         "retry": "same seed and identical configuration"},
        "screening/formal", "only an infrastructure failure may be retried once with the original seed and byte-identical configuration",
    ),
    "Q62": _lock_decision(
        ["infrastructure", "algorithm", "reproducibility", "integrity"],
        "run/audit", "every failed attempt is assigned exactly one frozen failure class before disposition",
    ),
    "Q63": _lock_decision(
        "seed-blocked anonymous rotation",
        "launch", "within each seed block anonymous methods execute in the frozen rotated order without exposing identities",
    ),
    "Q64": _lock_decision(
        ["model", "optimizer", "RNG_state", "configuration", "topology"],
        "train/evaluate/audit", "the final checkpoint contains all five components and evaluation reloads it from disk",
    ),
    "Q65": _lock_decision(
        "reproducibility or algorithm failure pauses all work, requires a protocol-version upgrade, and invalidates prior results",
        "screening/formal", "no task resumes and no old result remains valid after a reproducibility or algorithm failure under the same version",
    ),
    "Q66": _lock_decision(
        "complete integrity matrix only; no performance statistics",
        "screening", "screening output contains the full integrity matrix and emits no endpoint comparison, ranking or significance statistic",
    ),
    "Q67": _lock_decision(
        {"seed_count": 20, "pre_frozen": True, "disjoint_from_screening": True},
        "formal", "the twenty formal seeds are frozen before execution and do not overlap any screening seed",
    ),
    "Q68": _lock_decision(
        {"hypothesis": "GC-P versus IPPO", "endpoint": "complete_travel_time", "role": "sole primary"},
        "formal/analyze", "exactly one primary hypothesis compares GC-P with IPPO on complete travel time",
    ),
    "Q69": _lock_decision(
        {"method": "GC-noP", "role": "mechanism ablation only"},
        "formal/analyze", "GC-noP is analyzed only as a mechanism ablation and cannot replace or modify the primary contrast",
    ),
    "Q70": _lock_decision(
        "within-seed paired design",
        "formal/analyze", "every formal seed has one matched observation for each anonymous method under identical seed-controlled conditions",
    ),
    "Q71": _lock_decision(
        {"test": "two-sided paired permutation", "estimate": "mean paired difference",
         "confidence_interval": "95% paired bootstrap", "effect_size": "standardized paired effect"},
        "analyze", "the primary report includes all four frozen paired inferential quantities",
    ),
    "Q72": _lock_decision(
        "Holm adjustment for secondary endpoints",
        "analyze", "all secondary endpoint p-values are adjusted together by the frozen Holm procedure",
    ),
    "Q73": _lock_decision(
        "retain extreme seeds that pass integrity; never replace failed seeds",
        "formal/analyze", "integrity-valid extreme outcomes remain included and any failed seed stays failed without substitution",
    ),
    "Q74": _lock_decision(
        {"completed_tasks": 60, "requirements": ["verified hashes", "locked scripts", "anonymous statistics"]},
        "analyze/unblind", "unblinding is blocked until all sixty tasks complete and hashes, scripts and anonymous statistics are frozen",
    ),
    "Q75": _lock_decision(
        "complete publication regardless of outcome",
        "publish", "the full protocol, methods, exclusions, results and artifacts are released without conditioning on significance or direction",
    ),
    "Q76": _lock_decision(
        {"training_episodes": 50, "evaluation_seconds": 3600, "early_stopping": False},
        "train/evaluate", "every run completes all fifty training episodes and the full 3600-second evaluation without early stopping",
    ),
    "Q77": _lock_decision(
        {"checkpoint": "episode_50_final", "best_checkpoint_selection": False},
        "train/evaluate", "evaluation uses only the final episode-50 checkpoint and never selects a best checkpoint",
    ),
    "Q78": _lock_decision(
        "seed controls training and demand generation; methods are paired within seed",
        "train/evaluate", "each paired method run shares the same frozen seed for all training and demand randomness",
    ),
    "Q79": _lock_decision(
        {"policy": "deterministic argmax over legal actions", "tie_break": "lowest action index"},
        "evaluate", "evaluation chooses the legal action with maximum score and resolves exact ties by the smallest index",
    ),
    "Q80": _lock_decision(
        {"evaluations_per_model": 1, "evaluation_seconds": 3600, "paired": True},
        "evaluate", "each final model receives exactly one paired full-length 3600-second evaluation",
    ),
    "Q81": _lock_decision(
        {"batch": "complete episode", "optimization_epochs": 5,
         "actor_samples": "decision slots", "critic_samples": "dense transitions"},
        "train", "updates use complete-episode batches for five epochs with actor decision slots and dense critic transitions",
    ),
    "Q82": _lock_decision(
        "padding is always illegal and no hidden no-op action exists",
        "train/evaluate/audit", "action masks reject every padding action and the implementation exposes no implicit no-op fallback",
    ),
    "Q83": _lock_decision(
        {"difference": "GC-P - IPPO", "improvement_direction": "negative"},
        "analyze", "every paired primary difference is computed as GC-P minus IPPO so lower negative values indicate improvement",
    ),
    "Q84": _lock_decision(
        "paired seed",
        "analyze", "bootstrap resampling draws complete paired-seed records rather than tasks, episodes or individual vehicles",
    ),
    "Q85": _lock_decision(
        {"freeze_time": "before screening", "permutation_assignments": 1048576,
         "bootstrap_resamples": 100000, "RNG_seed": 20261115},
        "build/analyze", "the pre-screening-frozen analysis script uses exactly 2^20 permutations, 100000 bootstraps and the fixed RNG seed",
    ),
    "Q86": _lock_decision(
        5.0,
        "analyze", "the actual-improvement threshold equals five percent",
    ),
    "Q87": _lock_decision(
        {"p_value": "<0.05", "mean_difference": "<0", "relative_improvement_pct": ">=5"},
        "analyze", "primary success requires all three conditions simultaneously",
    ),
    "Q88": _lock_decision(
        "(IPPO complete_travel_time - GC-P complete_travel_time) / IPPO complete_travel_time * 100",
        "analyze", "seed-level relative improvement is computed from the paired IPPO denominator using the frozen formula",
    ),
    "Q89": _lock_decision(
        ["normal_arrival_travel_time", "completion_rate", "abnormal_exit_rate", "teleport_count",
         "throughput_rate", "mean_queue", "mean_waiting_time"],
        "analyze", "the auxiliary endpoint list contains exactly the seven frozen measures in the frozen order",
    ),
    "Q90": _lock_decision(
        "paired auxiliary effects with Holm adjustment; auxiliary results cannot change the primary conclusion",
        "analyze", "each auxiliary endpoint reports a paired effect and Holm-adjusted inference without altering primary success",
    ),
    "Q91": _lock_decision(
        ["GC-P versus GC-noP", "GC-noP versus IPPO"],
        "analyze", "the two and only two mechanism-ablation contrasts are reported in the frozen direction",
    ),
    "Q92": _lock_decision(
        {"completion_rate_max_decline_percentage_points": 1.0,
         "abnormal_exit_rate_max_increase_percentage_points": 1.0},
        "analyze", "both one-percentage-point safety gates pass for the primary treatment-control contrast",
    ),
    "Q93": _lock_decision(
        "algorithm failure forbids incomplete statistical analysis",
        "formal/analyze", "if any algorithm failure occurs the formal dataset is marked incomplete and no inferential statistics are produced",
    ),
    "Q94": _lock_decision(
        {"machine_artifacts": "full precision", "display": {"seconds_decimals": 1,
         "proportions_decimals_percentage_points": 1, "p_value_decimals": 4}},
        "analyze/display", "stored values remain unrounded and presentation applies the three frozen display precisions only",
    ),
    "Q95": _lock_decision(
        ["anonymous per-task results", "anonymous integrity matrix",
         "anonymous statistical report", "anonymous run-cost report"],
        "analyze", "all four anonymous artifacts are complete, hashed and label-free before unblinding",
    ),
    "Q96": _lock_decision(
        "one GPU runs one task at a time",
        "launch/run", "no GPU has overlapping protocol tasks",
    ),
    "Q97": _lock_decision(
        {"torch_deterministic_algorithms": True, "cudnn_benchmark": False, "TF32": False},
        "launch/run", "Torch deterministic algorithms are enabled while cuDNN benchmark and every TF32 path are disabled",
    ),
    "Q98": _lock_decision(
        "complete resource fingerprint",
        "launch/run/audit", "CPU, GPU, driver, CUDA, libraries, OS, container and hardware resource limits match the frozen fingerprint",
    ),
    "Q99": _lock_decision(
        ["public anonymous log", "sealed full log", "immutable audit log"],
        "run/audit", "each task produces all three logging layers with the required visibility and immutability",
    ),
    "Q100": _lock_decision(
        "atomic write followed by fsync and SHA-256",
        "build/run/analyze", "every protected artifact is atomically replaced, durably fsynced and recorded with its SHA-256 digest",
    ),
    "Q101": _lock_decision(
        "independent protocol-version/stage/anonymous-method/seed directories; pre-existence blocks execution",
        "launch", "each task owns a unique directory path and launch aborts if that path already exists",
    ),
    "Q102": _lock_decision(
        "resume only from a hash-verified checkpoint together with its RNG state",
        "run", "resume aborts unless both checkpoint and RNG state exist and match their recorded hashes",
    ),
    "Q103": _lock_decision(
        "preflight disk-space check with frozen retention policy",
        "launch/run", "available space is checked before launch and artifacts follow the frozen keep/delete policy without ad hoc cleanup",
    ),
    "Q104": _lock_decision(
        "independent read-only audit after screening",
        "audit", "a separate auditor verifies screening artifacts without writing, repairing or revealing method identities",
    ),
    "Q105": _lock_decision(
        "formal experiments require renewed explicit authorization",
        "formal", "successful screening or audit cannot itself authorize formal execution",
    ),
    "Q106": _lock_decision(
        "machine-verifiable protocol lock",
        "asset-preparation/audit", "the canonical protocol lock exists, hashes correctly and validates every frozen Q41-Q112 decision",
    ),
    "Q107": _lock_decision(
        {"derivation": "public constant", "sets": "mutually exclusive screening and formal seeds",
         "evidence": ["generation script", "script SHA-256", "seed-list SHA-256"]},
        "asset-preparation/audit", "seed lists regenerate from the public constant, remain disjoint and match the saved script and hashes",
    ),
    "Q108": _lock_decision(
        "sealed method mapping stored separately from public artifacts",
        "asset-preparation/audit", "the authenticated mapping is mode 0600, code-complete and absent from public manifests and logs",
    ),
    "Q109": _lock_decision(
        {"analyzer": "anonymous labels only", "unblinder": "label substitution only"},
        "analyze/unblind", "analysis rejects real labels and unblinding changes labels only while preserving authenticated numeric results",
    ),
    "Q110": _lock_decision(
        "protocol v4.1 experiment manifest",
        "asset-preparation/audit", "the manifest freezes protocol hash, anonymous arms, seeds, tasks, budgets, environment and protected-file hashes",
    ),
    "Q111": _lock_decision(
        "current round permits infrastructure and integrity dry-run only; 15-task screening and 60-task formal execution are forbidden",
        "asset-preparation/launch", "the launcher rejects screening or formal task matrices until the corresponding later authorization is frozen",
    ),
    "Q112": _lock_decision(
        ["protocol lock validates", "seed generation and disjointness validate",
         "sealed mapping validates", "anonymous analyzer and label-only unblinder validate",
         "v4.1 experiment manifest validates", "infrastructure dry-run passes without launching 15 or 60 tasks"],
        "acceptance", "all six acceptance items pass before this protocol-preparation round is accepted",
    ),
}

_FROZEN_QUESTION_KEYS = tuple("Q%d" % number for number in range(41, 113))
_DECISION_FIELDS = {"frozen_value", "applicable_stage", "validator"}

PROTOCOL_LOCK = {
    "schema": PROTOCOL_SCHEMA,
    "protocol_version": PROTOCOL_VERSION,
    "question_range": list(PROTOCOL_LOCK_QUESTION_RANGE),
    "frozen_questions": list(_FROZEN_QUESTION_KEYS),
    "decisions": _PROTOCOL_DECISIONS,
    "screening_seeds": list(SCREENING_SEEDS),
    "formal_seeds": list(FORMAL_SEEDS),
    "test_seeds": list(TEST_SEEDS),
}
PROTOCOL_LOCK_SHA256 = canonical_sha256(PROTOCOL_LOCK)


def protocol_lock_document() -> Dict[str, Any]:
    document = json.loads(json.dumps(PROTOCOL_LOCK))
    document["lock_sha256"] = PROTOCOL_LOCK_SHA256
    return document


def validate_protocol_lock(document: Optional[Mapping[str, Any]] = None) -> bool:
    value = protocol_lock_document() if document is None else dict(document)
    expected_top_level = set(PROTOCOL_LOCK) | {"lock_sha256"}
    if set(value) != expected_top_level:
        raise IntegrityError("protocol lock top-level fields differ from the frozen schema")
    claimed_hash = value.pop("lock_sha256")
    if not isinstance(claimed_hash, str) or claimed_hash != canonical_sha256(value):
        raise IntegrityError("protocol lock hash is invalid")
    decisions = value.get("decisions")
    if not isinstance(decisions, Mapping) or set(decisions) != set(_FROZEN_QUESTION_KEYS):
        raise IntegrityError("protocol lock must contain consecutive Q41-Q112 decision keys")
    if value.get("frozen_questions") != list(_FROZEN_QUESTION_KEYS):
        raise IntegrityError("frozen question index differs from consecutive Q41-Q112")
    for question, decision in decisions.items():
        if not isinstance(decision, Mapping) or set(decision) != _DECISION_FIELDS:
            raise IntegrityError("%s does not use the frozen decision schema" % question)
        if not isinstance(decision["applicable_stage"], str) or not decision["applicable_stage"]:
            raise IntegrityError("%s has an invalid applicable stage" % question)
        if not isinstance(decision["validator"], str) or not decision["validator"]:
            raise IntegrityError("%s has an invalid machine-checkable constraint" % question)
    if value != PROTOCOL_LOCK:
        raise IntegrityError("protocol lock content differs from frozen Q41-Q112")
    validate_seed_sets(value["screening_seeds"], value["formal_seeds"])
    if tuple(value["test_seeds"]) != TEST_SEEDS:
        raise IntegrityError("test seeds do not match deterministic derivation")
    return True


def _validate_method_codes(method_codes: Sequence[str]) -> Tuple[str, ...]:
    codes = tuple(method_codes)
    if not codes or len(set(codes)) != len(codes):
        raise ValueError("anonymous method codes must be unique and non-empty")
    for code in codes:
        if not isinstance(code, str) or not code or any(ch.isspace() for ch in code):
            raise ValueError("anonymous method codes must be non-empty strings without whitespace")
    return tuple(sorted(codes))


def _reject_mapping_fields(value: Any, location: str = "manifest") -> None:
    forbidden = {"method_mapping", "real_method", "real_methods", "real_method_name"}
    if isinstance(value, Mapping):
        for key, nested in value.items():
            normalized = str(key).strip().lower()
            if normalized in forbidden:
                raise IntegrityError("%s contains forbidden mapping field: %s" % (location, key))
            _reject_mapping_fields(nested, "%s.%s" % (location, key))
    elif isinstance(value, (list, tuple)):
        for index, nested in enumerate(value):
            _reject_mapping_fields(nested, "%s[%d]" % (location, index))


def manifest_leak_scan_payload(manifest: Mapping[str, Any]) -> bytes:
    """Serialize the manifest fields that could carry method identity.

    The schema constant and protected file paths are public repository facts
    that cannot reveal the anonymous mapping, so they are excluded from leak
    scans; protected file hashes are retained so content commitments stay
    covered.
    """
    excluded = {"schema", "manifest_sha256", "protected_files"}
    value = {key: item for key, item in manifest.items() if key not in excluded}
    protected = manifest.get("protected_files") or {}
    value["protected_file_hashes"] = sorted(str(item) for item in protected.values())
    return canonical_json_bytes(value)


def assert_manifest_has_no_method_leaks(
    manifest: Mapping[str, Any], forbidden_real_methods: Iterable[str],
) -> None:
    payload = manifest_leak_scan_payload(manifest).lower()
    for method in forbidden_real_methods:
        token = str(method).strip().encode("utf-8").lower()
        if token and token in payload:
            raise IntegrityError("public manifest contains a forbidden real method token")


def build_public_manifest(
    method_codes: Sequence[str],
    environment_fingerprint: Mapping[str, Any],
    protected_files: Optional[Mapping[str, str]] = None,
    metadata: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a public manifest containing anonymous codes, never real method names."""
    codes = _validate_method_codes(method_codes)
    validate_environment_fingerprint(environment_fingerprint)
    _reject_mapping_fields(metadata or {})
    manifest = {
        "schema": PUBLIC_MANIFEST_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "protocol_lock_sha256": PROTOCOL_LOCK_SHA256,
        "anonymous_method_codes": list(codes),
        "seed_sets": {
            "test": list(TEST_SEEDS),
            "screening": list(SCREENING_SEEDS),
            "formal": list(FORMAL_SEEDS),
        },
        "environment_fingerprint": dict(environment_fingerprint),
        "protected_files": dict(sorted((protected_files or {}).items())),
        "metadata": dict(metadata or {}),
    }
    manifest["manifest_sha256"] = canonical_sha256(manifest)
    return manifest


def validate_public_manifest(
    manifest: Mapping[str, Any],
    forbidden_real_methods: Iterable[str] = (),
) -> bool:
    value = dict(manifest)
    claimed_hash = value.pop("manifest_sha256", None)
    if value.get("schema") != PUBLIC_MANIFEST_SCHEMA:
        raise IntegrityError("unsupported public manifest schema")
    if value.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256:
        raise IntegrityError("public manifest protocol lock mismatch")
    if claimed_hash != canonical_sha256(value):
        raise IntegrityError("public manifest hash is invalid")
    _reject_mapping_fields(value)
    _validate_method_codes(value.get("anonymous_method_codes", ()))
    seed_sets = value.get("seed_sets", {})
    validate_seed_sets(seed_sets.get("screening", ()), seed_sets.get("formal", ()))
    if tuple(seed_sets.get("test", ())) != TEST_SEEDS:
        raise IntegrityError("test seeds do not match deterministic derivation")
    validate_environment_fingerprint(value.get("environment_fingerprint", {}))
    assert_manifest_has_no_method_leaks(manifest, forbidden_real_methods)
    return True


def _fsync_directory(directory: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    descriptor = os.open(str(directory), flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write_bytes(
    path: Union[str, os.PathLike], payload: bytes, mode: int = 0o644,
) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=".%s." % target.name, dir=str(target.parent))
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=True) as destination:
            destination.write(payload)
            destination.flush()
            os.fsync(destination.fileno())
        os.replace(str(temporary), str(target))
        os.chmod(str(target), mode)
        _fsync_directory(target.parent)
        return target
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def atomic_write_json(
    path: Union[str, os.PathLike], value: Any, mode: int = 0o644,
) -> Path:
    return atomic_write_bytes(path, canonical_json_bytes(value) + b"\n", mode=mode)


def atomic_torch_save(
    path: Union[str, os.PathLike], value: Any, mode: int = 0o644,
) -> Path:
    try:
        import torch
    except ImportError as exc:
        raise ProtocolError("atomic_torch_save requires torch") from exc
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=".%s." % target.name, dir=str(target.parent))
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        torch.save(value, str(temporary))
        with open(temporary, "rb") as source:
            os.fsync(source.fileno())
        os.chmod(str(temporary), mode)
        os.replace(str(temporary), str(target))
        os.chmod(str(target), mode)
        _fsync_directory(target.parent)
        return target
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


atomic_write_pt = atomic_torch_save


def _key_material(secret: Union[str, bytes]) -> bytes:
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, bytes) or len(secret) < 16:
        raise ValueError("mapping secret must contain at least 16 bytes")
    return secret


def _scrypt(secret: bytes, salt: bytes, length: int) -> bytes:
    return hashlib.scrypt(secret, salt=salt, n=2 ** 14, r=8, p=1, dklen=length)


def _fallback_seal(plaintext: bytes, secret: bytes, associated_data: bytes) -> Dict[str, Any]:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    key = _scrypt(secret, salt, 64)
    encryption_key, authentication_key = key[:32], key[32:]
    stream = bytearray()
    counter = 0
    while len(stream) < len(plaintext):
        block = hmac.new(
            encryption_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256,
        ).digest()
        stream.extend(block)
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(
        authentication_key,
        associated_data + salt + nonce + ciphertext,
        hashlib.sha256,
    ).digest()
    return {
        "algorithm": "HMAC-SHA256-ETM-SCRYPT-v1",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def _fallback_unseal(envelope: Mapping[str, Any], secret: bytes, associated_data: bytes) -> bytes:
    salt = base64.b64decode(envelope["salt"], validate=True)
    nonce = base64.b64decode(envelope["nonce"], validate=True)
    ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
    expected_tag = base64.b64decode(envelope["tag"], validate=True)
    key = _scrypt(secret, salt, 64)
    encryption_key, authentication_key = key[:32], key[32:]
    actual_tag = hmac.new(
        authentication_key,
        associated_data + salt + nonce + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise IntegrityError("sealed mapping authentication failed")
    stream = bytearray()
    counter = 0
    while len(stream) < len(ciphertext):
        stream.extend(hmac.new(
            encryption_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256,
        ).digest())
        counter += 1
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def seal_method_mapping(
    path: Union[str, os.PathLike],
    mapping: Mapping[str, str],
    secret: Union[str, bytes],
    associated_data: bytes = PROTOCOL_SCHEMA.encode("ascii"),
) -> Path:
    codes = _validate_method_codes(tuple(mapping))
    normalized = {code: mapping[code] for code in codes}
    if any(not isinstance(name, str) or not name for name in normalized.values()):
        raise ValueError("real method names must be non-empty strings")
    plaintext = canonical_json_bytes(normalized)
    key_material = _key_material(secret)
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        sealed = _fallback_seal(plaintext, key_material, associated_data)
    else:
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        key = _scrypt(key_material, salt, 32)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data)
        sealed = {
            "algorithm": "AES-256-GCM-SCRYPT-v1",
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
    envelope = {
        "schema": SEALED_MAPPING_SCHEMA,
        "associated_data_sha256": sha256_bytes(associated_data),
        "sealed": sealed,
    }
    envelope["envelope_sha256"] = canonical_sha256(envelope)
    result = atomic_write_json(path, envelope, mode=0o600)
    if stat.S_IMODE(result.stat().st_mode) != 0o600:
        raise IntegrityError("sealed mapping file mode is not 0600")
    return result


def unseal_method_mapping(
    path: Union[str, os.PathLike],
    secret: Union[str, bytes],
    associated_data: bytes = PROTOCOL_SCHEMA.encode("ascii"),
) -> Dict[str, str]:
    target = Path(path)
    if stat.S_IMODE(target.stat().st_mode) != 0o600:
        raise IntegrityError("sealed mapping file mode must be 0600")
    envelope = json.loads(target.read_text(encoding="utf-8"))
    claimed_hash = envelope.pop("envelope_sha256", None)
    if claimed_hash != canonical_sha256(envelope):
        raise IntegrityError("sealed mapping envelope hash is invalid")
    if envelope.get("schema") != SEALED_MAPPING_SCHEMA:
        raise IntegrityError("unsupported sealed mapping schema")
    if envelope.get("associated_data_sha256") != sha256_bytes(associated_data):
        raise IntegrityError("sealed mapping associated data mismatch")
    sealed = envelope["sealed"]
    key_material = _key_material(secret)
    algorithm = sealed.get("algorithm")
    if algorithm == "AES-256-GCM-SCRYPT-v1":
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise ProtocolError("cryptography is required to open this AES-GCM mapping") from exc
        salt = base64.b64decode(sealed["salt"], validate=True)
        nonce = base64.b64decode(sealed["nonce"], validate=True)
        ciphertext = base64.b64decode(sealed["ciphertext"], validate=True)
        try:
            plaintext = AESGCM(_scrypt(key_material, salt, 32)).decrypt(
                nonce, ciphertext, associated_data,
            )
        except Exception as exc:
            raise IntegrityError("sealed mapping authentication failed") from exc
    elif algorithm == "HMAC-SHA256-ETM-SCRYPT-v1":
        plaintext = _fallback_unseal(sealed, key_material, associated_data)
    else:
        raise IntegrityError("unsupported sealed mapping algorithm")
    mapping = json.loads(plaintext.decode("utf-8"))
    _validate_method_codes(tuple(mapping))
    return mapping


def determinism_policy(seed: int, strict: bool = True) -> Dict[str, Any]:
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a non-negative integer")
    return {
        "seed": seed,
        "python_hash_seed": str(seed),
        "torch_deterministic_algorithms": bool(strict),
        "torch_cudnn_deterministic": bool(strict),
        "torch_cudnn_benchmark": False,
        "cublas_workspace_config": ":4096:8" if strict else None,
        "warn_only": False,
    }


def apply_determinism_policy(seed: int, strict: bool = True) -> Dict[str, Any]:
    import random

    policy = determinism_policy(seed, strict)
    os.environ["PYTHONHASHSEED"] = policy["python_hash_seed"]
    if strict:
        os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", policy["cublas_workspace_config"])
    random.seed(seed)
    try:
        import numpy as np
        np.random.seed(seed)
    except ImportError:
        pass
    try:
        import torch
        torch.manual_seed(seed)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(seed)
        torch.use_deterministic_algorithms(strict, warn_only=False)
        if hasattr(torch.backends, "cudnn"):
            torch.backends.cudnn.deterministic = strict
            torch.backends.cudnn.benchmark = False
    except ImportError:
        pass
    return policy


def environment_fingerprint(
    package_names: Sequence[str] = ("torch", "numpy", "gymnasium", "traci", "sumolib"),
    extra: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    packages: Dict[str, Optional[str]] = {}
    for name in sorted(set(package_names)):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    value = {
        "python": {
            "implementation": platform.python_implementation(),
            "version": platform.python_version(),
            "executable_sha256": sha256_file(sys.executable),
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "packages": packages,
        "extra": dict(extra or {}),
    }
    value["fingerprint_sha256"] = canonical_sha256(value)
    return value


def validate_environment_fingerprint(fingerprint: Mapping[str, Any]) -> bool:
    value = dict(fingerprint)
    claimed_hash = value.pop("fingerprint_sha256", None)
    if claimed_hash != canonical_sha256(value):
        raise IntegrityError("environment fingerprint hash is invalid")
    return True


def classify_failure(error: BaseException, phase: Optional[str] = None) -> FailureClass:
    if isinstance(error, (IntegrityError, PermissionError)):
        return FailureClass.INTEGRITY
    if isinstance(error, (ValueError, TypeError, KeyError)):
        return FailureClass.CONFIGURATION
    if isinstance(error, TimeoutError):
        return FailureClass.TIMEOUT
    if isinstance(error, (MemoryError, OSError)):
        return FailureClass.RESOURCE
    if isinstance(error, KeyboardInterrupt):
        return FailureClass.INTERRUPTED
    if phase == "training":
        return FailureClass.TRAINING
    if phase == "evaluation":
        return FailureClass.EVALUATION
    return FailureClass.UNKNOWN


def _exclusive_json(path: Path, value: Any, mode: int = 0o444) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = canonical_json_bytes(value) + b"\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(str(path), flags, mode)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as destination:
            destination.write(payload)
            destination.flush()
            os.fsync(destination.fileno())
        os.chmod(str(path), mode)
        _fsync_directory(path.parent)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise


class TaskStore:
    """Append-only task store: attempt and terminal records are write-once files."""

    def __init__(self, root: Union[str, os.PathLike], read_only: bool = False):
        self.root = Path(root)
        self.read_only = read_only
        if not read_only:
            self.root.mkdir(parents=True, exist_ok=True)
            schema_path = self.root / "STORE.json"
            if not schema_path.exists():
                _exclusive_json(schema_path, {
                    "schema": TASK_STORE_SCHEMA,
                    "protocol_lock_sha256": PROTOCOL_LOCK_SHA256,
                })

    def _require_writable(self) -> None:
        if self.read_only:
            raise PermissionError("TaskStore is read-only")

    def _attempt_dir(self, task_id: str, attempt_id: str) -> Path:
        identifiers = (task_id, attempt_id)
        if any(
            not value or value in {".", ".."} or Path(value).name != value
            for value in identifiers
        ):
            raise ValueError("task_id and attempt_id must be non-empty path-safe strings")
        return self.root / "tasks" / task_id / "attempts" / attempt_id

    def create_attempt(
        self,
        task_id: str,
        attempt_id: str,
        method_code: str,
        seed: int,
        config: Mapping[str, Any],
        environment: Mapping[str, Any],
    ) -> Dict[str, Any]:
        self._require_writable()
        _validate_method_codes((method_code,))
        validate_environment_fingerprint(environment)
        attempt = {
            "schema": TASK_STORE_SCHEMA,
            "task_id": task_id,
            "attempt_id": attempt_id,
            "method_code": method_code,
            "seed": seed,
            "config": dict(config),
            "config_sha256": canonical_sha256(config),
            "environment_fingerprint_sha256": environment.get("fingerprint_sha256"),
            "created_at_ns": time.time_ns(),
            "status": AttemptStatus.RUNNING.value,
        }
        attempt["attempt_sha256"] = canonical_sha256(attempt)
        directory = self._attempt_dir(task_id, attempt_id)
        _exclusive_json(directory / "attempt.json", attempt)
        return attempt

    def _terminal_path(self, task_id: str, attempt_id: str) -> Path:
        directory = self._attempt_dir(task_id, attempt_id)
        if not (directory / "attempt.json").is_file():
            raise FileNotFoundError("attempt does not exist")
        return directory / "terminal.json"

    def complete_attempt(
        self,
        task_id: str,
        attempt_id: str,
        artifacts: Mapping[str, Union[str, os.PathLike]],
        metrics: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        self._require_writable()
        if not artifacts:
            raise ValueError("COMPLETED attempts require at least one artifact")
        artifact_records = {}
        for name, artifact_path in sorted(artifacts.items()):
            path = Path(artifact_path).resolve()
            if not path.is_file():
                raise FileNotFoundError(str(path))
            artifact_records[name] = {
                "path": str(path),
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        terminal = {
            "schema": TASK_STORE_SCHEMA,
            "status": AttemptStatus.COMPLETED.value,
            "completed_at_ns": time.time_ns(),
            "artifacts": artifact_records,
            "metrics": dict(metrics or {}),
        }
        terminal["terminal_sha256"] = canonical_sha256(terminal)
        _exclusive_json(self._terminal_path(task_id, attempt_id), terminal)
        return terminal

    def fail_attempt(
        self,
        task_id: str,
        attempt_id: str,
        failure_class: Union[FailureClass, str],
        message: str,
        phase: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._require_writable()
        classification = FailureClass(failure_class).value
        terminal = {
            "schema": TASK_STORE_SCHEMA,
            "status": AttemptStatus.FAILED.value,
            "failed_at_ns": time.time_ns(),
            "failure": {
                "classification": classification,
                "phase": phase,
                "message": str(message),
            },
        }
        terminal["terminal_sha256"] = canonical_sha256(terminal)
        _exclusive_json(self._terminal_path(task_id, attempt_id), terminal)
        return terminal

    def get_attempt(self, task_id: str, attempt_id: str) -> Dict[str, Any]:
        directory = self._attempt_dir(task_id, attempt_id)
        attempt = json.loads((directory / "attempt.json").read_text(encoding="utf-8"))
        terminal_path = directory / "terminal.json"
        terminal = json.loads(terminal_path.read_text(encoding="utf-8")) if terminal_path.is_file() else None
        return {"attempt": attempt, "terminal": terminal}


def _verify_hashed_record(record: Dict[str, Any], hash_field: str, label: str) -> None:
    claimed_hash = record.pop(hash_field, None)
    if claimed_hash != canonical_sha256(record):
        raise IntegrityError("%s hash is invalid" % label)


def audit_task_store(root: Union[str, os.PathLike], verify_artifacts: bool = True) -> AuditReport:
    """Read-only audit. It never creates, updates, chmods, or repairs files."""
    root_path = Path(root)
    errors: List[str] = []
    task_ids = set()
    attempt_count = completed_count = failed_count = 0
    store_file = root_path / "STORE.json"
    try:
        store = json.loads(store_file.read_text(encoding="utf-8"))
        if store.get("schema") != TASK_STORE_SCHEMA:
            errors.append("STORE.json schema mismatch")
        if store.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256:
            errors.append("STORE.json protocol lock mismatch")
    except Exception as exc:
        errors.append("STORE.json unreadable: %s" % exc)
    attempts_root = root_path / "tasks"
    if attempts_root.is_dir():
        for attempt_file in sorted(attempts_root.glob("*/attempts/*/attempt.json")):
            attempt_count += 1
            task_ids.add(attempt_file.parents[2].name)
            prefix = str(attempt_file.parent.relative_to(root_path))
            try:
                attempt = json.loads(attempt_file.read_text(encoding="utf-8"))
                _verify_hashed_record(dict(attempt), "attempt_sha256", prefix + "/attempt.json")
                if attempt.get("status") != AttemptStatus.RUNNING.value:
                    raise IntegrityError("immutable attempt status must remain RUNNING")
                if canonical_sha256(attempt.get("config")) != attempt.get("config_sha256"):
                    raise IntegrityError("config hash is invalid")
                if stat.S_IMODE(attempt_file.stat().st_mode) & 0o222:
                    raise IntegrityError("attempt record is writable")
                terminal_path = attempt_file.parent / "terminal.json"
                if not terminal_path.is_file():
                    continue
                terminal = json.loads(terminal_path.read_text(encoding="utf-8"))
                _verify_hashed_record(dict(terminal), "terminal_sha256", prefix + "/terminal.json")
                if stat.S_IMODE(terminal_path.stat().st_mode) & 0o222:
                    raise IntegrityError("terminal record is writable")
                if terminal.get("status") == AttemptStatus.COMPLETED.value:
                    completed_count += 1
                    artifacts = terminal.get("artifacts")
                    if not artifacts:
                        raise IntegrityError("COMPLETED record has no artifact hashes")
                    if verify_artifacts:
                        for name, artifact in artifacts.items():
                            path = Path(artifact["path"])
                            if not path.is_file():
                                raise IntegrityError("artifact missing: %s" % name)
                            if path.stat().st_size != artifact["size"]:
                                raise IntegrityError("artifact size mismatch: %s" % name)
                            if sha256_file(path) != artifact["sha256"]:
                                raise IntegrityError("artifact hash mismatch: %s" % name)
                elif terminal.get("status") == AttemptStatus.FAILED.value:
                    failed_count += 1
                    FailureClass(terminal["failure"]["classification"])
                else:
                    raise IntegrityError("unknown terminal status")
            except Exception as exc:
                errors.append("%s: %s" % (prefix, exc))
    return AuditReport(
        ok=not errors,
        task_count=len(task_ids),
        attempt_count=attempt_count,
        completed_count=completed_count,
        failed_count=failed_count,
        errors=tuple(errors),
    )


def scan_bytes_leaks(
    payload: bytes, forbidden_tokens: Iterable[str],
    label: str = "<memory>",
) -> Tuple[LeakFinding, ...]:
    """Scan one in-memory buffer for forbidden plaintext without returning the
    sensitive token itself."""
    tokens = []
    for token in forbidden_tokens:
        encoded = str(token).encode("utf-8")
        if encoded:
            tokens.append((encoded.lower(), sha256_bytes(encoded)))
    findings: List[LeakFinding] = []
    lowered = bytes(payload).lower()
    for token, token_hash in tokens:
        start = 0
        while True:
            offset = lowered.find(token, start)
            if offset < 0:
                break
            line = lowered.count(b"\n", 0, offset) + 1
            findings.append(LeakFinding(label, token_hash, line, offset))
            start = offset + max(1, len(token))
    return tuple(findings)


def scan_plaintext_leaks(
    paths: Iterable[Union[str, os.PathLike]],
    forbidden_tokens: Iterable[str],
    chunk_size: int = 1024 * 1024,
) -> Tuple[LeakFinding, ...]:
    """Scan files for forbidden plaintext without returning the sensitive token itself."""
    findings: List[LeakFinding] = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            continue
        data = bytearray()
        with open(path, "rb") as source:
            for chunk in iter(lambda: source.read(chunk_size), b""):
                data.extend(chunk)
        findings.extend(scan_bytes_leaks(bytes(data), forbidden_tokens, str(path)))
    return tuple(findings)


def assert_no_plaintext_leaks(
    paths: Iterable[Union[str, os.PathLike]], forbidden_tokens: Iterable[str],
) -> None:
    findings = scan_plaintext_leaks(paths, forbidden_tokens)
    if findings:
        raise IntegrityError("plaintext leak scan found %d forbidden occurrence(s)" % len(findings))


__all__ = [
    "PROTOCOL_VERSION", "PROTOCOL_SCHEMA", "PROTOCOL_LOCK_QUESTION_RANGE",
    "PROTOCOL_LOCK", "PROTOCOL_LOCK_SHA256", "SCREENING_SEED_COUNT",
    "FORMAL_SEED_COUNT", "TEST_SEED_COUNT", "TEST_SEEDS", "SCREENING_SEEDS", "FORMAL_SEEDS",
    "SCREENING_5_SEEDS", "FORMAL_20_SEEDS", "FailureClass", "AttemptStatus",
    "ProtocolError", "IntegrityError", "LeakFinding", "AuditReport", "TaskStore",
    "canonical_json_bytes", "canonical_sha256", "sha256_bytes", "sha256_file",
    "protected_file_hashes",
    "manifest_leak_scan_payload", "assert_manifest_has_no_method_leaks",
    "generate_seed_sets", "validate_seed_sets", "protocol_lock_document",
    "validate_protocol_lock", "build_public_manifest", "validate_public_manifest",
    "seal_method_mapping", "unseal_method_mapping", "atomic_write_bytes",
    "atomic_write_json", "atomic_torch_save", "atomic_write_pt",
    "determinism_policy", "apply_determinism_policy", "environment_fingerprint",
    "validate_environment_fingerprint", "classify_failure", "audit_task_store",
    "scan_plaintext_leaks", "assert_no_plaintext_leaks",
]
