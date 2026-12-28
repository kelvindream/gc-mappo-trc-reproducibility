"""Independent, frozen protocol v4.3 primitives."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import protocol_v41
import protocol_v42

PROTOCOL_VERSION = "4.3"
BUILD_REVISION = "r3"
PROTOCOL_SCHEMA = "gc-mappo.protocol.v4.3"
MANIFEST_SCHEMA = "gc-mappo.public-manifest.v4.3"
TASK_SPEC_SCHEMA = "gc-mappo.task-spec.v4.3"
AUTHORIZATION_SCHEMA = "gc-mappo.authorization.v4.3"
ATTEMPT_SCHEMA = "gc-mappo.attempt.v4.3"
HEARTBEAT_SCHEMA = "gc-mappo.private-heartbeat.v4.3"

ANONYMOUS_METHODS = tuple("M%02d" % index for index in range(1, 10))
REAL_METHODS = (
    "IPPO", "MAPPO", "Max-Pressure", "GC-MAPPO-ind-noP", "GC-MAPPO-ind-P",
    "GC-noAV", "GC-noPressure", "GraphActor-LocalCritic", "IPPO-ActorPressure-DS",
)
SCENARIOS = ("ingolstadt7", "cologne8")
PRIMARY_ENDPOINT = "travel_time"
SECONDARY_ENDPOINTS = ("throughput", "completion_rate", "delay", "queue")
EVALUATION_METRIC_FIELDS = {
    "travel_time": "travel_times",
    "throughput": "throughput",
    "completion_rate": "completion_rates",
    "delay": "delays",
    "queue": "queue_lengths",
}
REAL_CONTRASTS = (
    ("C01", "GC-MAPPO-ind-noP", "IPPO"),
    ("C02", "GC-MAPPO-ind-noP", "GC-MAPPO-ind-P"),
    ("C03", "GC-MAPPO-ind-noP", "GC-noPressure"),
    ("C04", "GC-MAPPO-ind-noP", "GC-noAV"),
    ("C05", "GC-noAV", "GraphActor-LocalCritic"),
    ("C06", "GraphActor-LocalCritic", "IPPO-ActorPressure-DS"),
)
CONTRAST_IDS = tuple(item[0] for item in REAL_CONTRASTS)
FORMAL_SEED_NAMESPACE = "gc-mappo/protocol-v4.3/formal-seeds/2026-11-22"
TEST_SEED_NAMESPACE = "gc-mappo/protocol-v4.3/test-seeds/2026-11-22"
FORMAL_SEED_COUNT = 15
FORMAL_WAVE1_AUTHORIZATION = "formal_wave1_authorization.json"
FORMAL_REMAINING_AUTHORIZATION = "formal_remaining_authorization.json"
FORMAL_WAVE1_SCOPE = "formal-wave1"
FORMAL_REMAINING_SCOPE = "formal-remaining"
FORMAL_EPISODES = 50
FORMAL_EVALUATION_SECONDS = 3600
TEST_EPISODES = 1
TEST_EVALUATION_SECONDS = 120
HEARTBEAT_INTERVAL_SECONDS = 60
STALL_TIMEOUT_SECONDS = 15 * 60
DISK_SAFETY_MULTIPLIER = 1.5
INFRASTRUCTURE_FAILURE = "infrastructure"


class ProtocolError(RuntimeError): pass
class IntegrityError(ProtocolError): pass
class AuthorizationError(ProtocolError): pass
class ResourceGateError(ProtocolError): pass


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def sha256_file(path: os.PathLike | str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: os.PathLike | str, value: Any, mode: int = 0o644) -> Path:
    target = Path(path); target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(".%s.tmp" % target.name)
    with open(temporary, "wb") as destination:
        destination.write(canonical_json_bytes(value) + b"\n"); destination.flush(); os.fsync(destination.fileno())
    os.chmod(temporary, mode); os.replace(temporary, target); os.chmod(target, mode)
    return target


def read_json(path: os.PathLike | str) -> Dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict): raise IntegrityError("JSON document must be an object")
    return value


def with_self_hash(value: Mapping[str, Any], field: str) -> Dict[str, Any]:
    document = dict(value)
    if field in document: raise ValueError("self-hash field already present")
    document[field] = canonical_sha256(document)
    return document


def validate_self_hash(value: Mapping[str, Any], field: str, label: str) -> bool:
    document = dict(value); claimed = document.pop(field, None)
    if not isinstance(claimed, str) or claimed != canonical_sha256(document):
        raise IntegrityError("%s self-hash is invalid" % label)
    return True


def _derive_unique_seeds(namespace: str, count: int, excluded: Sequence[int]) -> Tuple[int, ...]:
    seeds: List[int] = []; used = set(int(seed) for seed in excluded); index = 0
    while len(seeds) < count:
        payload = "%s/%d" % (namespace, index); index += 1
        seed = int.from_bytes(hashlib.sha256(payload.encode("utf-8")).digest()[:8], "big") % (2 ** 31 - 1)
        if seed and seed not in used:
            used.add(seed); seeds.append(seed)
    return tuple(seeds)


_PRIOR_SEEDS = tuple(protocol_v41.SCREENING_SEEDS) + tuple(protocol_v41.FORMAL_SEEDS) + tuple(protocol_v41.TEST_SEEDS) + tuple(protocol_v42.FORMAL_SEEDS) + tuple(protocol_v42.TEST_SEEDS)
FORMAL_SEEDS = _derive_unique_seeds(FORMAL_SEED_NAMESPACE, FORMAL_SEED_COUNT, _PRIOR_SEEDS)
TEST_SEEDS = _derive_unique_seeds(TEST_SEED_NAMESPACE, len(SCENARIOS) * len(ANONYMOUS_METHODS), _PRIOR_SEEDS + FORMAL_SEEDS)
FIRST_WAVE_SEED = FORMAL_SEEDS[0]


def deterministic_method_mapping(secret: str) -> Dict[str, str]:
    key = secret.encode("utf-8")
    if len(key) < 32: raise IntegrityError("mapping secret must contain at least 32 UTF-8 bytes")
    ranked = sorted(REAL_METHODS, key=lambda method: hmac.new(key, ("v4.3/mapping/" + method).encode("utf-8"), hashlib.sha256).digest())
    return dict(zip(ANONYMOUS_METHODS, ranked))


def real_contrast_commitment() -> str:
    return canonical_sha256([{"contrast_id": contrast_id, "treatment": treatment, "control": control}
                             for contrast_id, treatment, control in REAL_CONTRASTS])


def anonymous_contrast_table(mapping: Mapping[str, str]) -> Dict[str, Any]:
    if set(mapping) != set(ANONYMOUS_METHODS) or set(mapping.values()) != set(REAL_METHODS):
        raise IntegrityError("method mapping is incomplete")
    inverse = {real: code for code, real in mapping.items()}
    document = {"schema": "gc-mappo.anonymous-contrasts.v4.3", "protocol_version": PROTOCOL_VERSION,
                "protocol_lock_sha256": PROTOCOL_LOCK_SHA256, "real_contrasts_sha256": real_contrast_commitment(),
                "comparisons": [{"contrast_id": contrast_id, "treatment_code": inverse[treatment], "control_code": inverse[control]}
                                for contrast_id, treatment, control in REAL_CONTRASTS]}
    reject_real_method_fields(document)
    return with_self_hash(document, "anonymous_contrasts_sha256")


def validate_anonymous_contrast_table(document: Mapping[str, Any]) -> bool:
    validate_self_hash(document, "anonymous_contrasts_sha256", "anonymous contrast table")
    if document.get("schema") != "gc-mappo.anonymous-contrasts.v4.3" or document.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256:
        raise IntegrityError("anonymous contrast table schema or lock mismatch")
    if document.get("real_contrasts_sha256") != real_contrast_commitment():
        raise IntegrityError("real contrast commitment mismatch")
    comparisons = document.get("comparisons")
    if not isinstance(comparisons, list) or [item.get("contrast_id") for item in comparisons] != list(CONTRAST_IDS):
        raise IntegrityError("anonymous contrasts IDs or order mismatch")
    for item in comparisons:
        if set(item) != {"contrast_id", "treatment_code", "control_code"} or item["treatment_code"] not in ANONYMOUS_METHODS or item["control_code"] not in ANONYMOUS_METHODS or item["treatment_code"] == item["control_code"]:
            raise IntegrityError("anonymous contrast entry is invalid")
    reject_real_method_fields(document)
    return True


def validate_unblinded_contrasts(document: Mapping[str, Any], mapping: Mapping[str, str]) -> bool:
    validate_anonymous_contrast_table(document)
    observed = [(item["contrast_id"], mapping[item["treatment_code"]], mapping[item["control_code"]]) for item in document["comparisons"]]
    if tuple(observed) != REAL_CONTRASTS:
        raise IntegrityError("unblinded contrasts do not match the frozen real semantics")
    return True


def formal_task_id(scenario: str, seed: int, method_code: str) -> str:
    return "formal-%s-%s-%d-%s" % (BUILD_REVISION, scenario, seed, method_code)


def test_task_id(scenario: str, method_code: str) -> str:
    return "test-%s-%s-%s" % (BUILD_REVISION, scenario, method_code)


def _placeholder_scenario(name: str, episodes: int, seconds: int) -> Dict[str, Any]:
    zero = "0" * 64
    return {"scenario_id": name, "net_file": "nets/RESCO/%s/%s.net.xml" % (name, name),
            "route_file": "nets/RESCO/%s/%s.rou.xml" % (name, name),
            "sumocfg_file": "nets/RESCO/%s/%s.sumocfg" % (name, name), "tls_min_links": 4,
            "simulation_time": seconds, "train_episodes": episodes,
            "file_sha256": {"net_file": zero, "route_file": zero, "sumocfg_file": zero},
            "tls_fingerprint_sha256": zero, "topology_fingerprint_sha256": zero}


def _task_spec(task_id: str, stage: str, scenario_id: str, method_code: str, seed: int, index: int,
               episodes: int, seconds: int, output_dir: str, scenario: Mapping[str, Any], gpu: int,
               asset_root: str, interpreter: str) -> Dict[str, Any]:
    value = {"schema": TASK_SPEC_SCHEMA, "protocol_version": PROTOCOL_VERSION,
             "build_revision": BUILD_REVISION, "protocol_lock_sha256": PROTOCOL_LOCK_SHA256,
             "task_id": task_id, "stage": stage,
             "scenario_id": scenario_id, "method_code": method_code, "seed": int(seed),
             "schedule": "scenario-block/seed-block/method-serial", "schedule_index": int(index),
             "episodes": episodes, "evaluation_seconds": seconds, "gpu": int(gpu),
             "output_dir": output_dir, "scenario": dict(scenario),
             "command": [interpreter, "tools/run_protocol_v43_task.py", "--manifest", "%s/public_manifest.json" % asset_root.rstrip("/"),
                         "--task-spec", "%s/task_specs/%s.json" % (asset_root.rstrip("/"), task_id),
                         "--sealed-mapping", "%s/method_mapping.sealed.json" % asset_root.rstrip("/")]}
    return with_self_hash(value, "task_spec_sha256")


def formal_task_specs(output_root: str = "results/protocol_v43/formal", scenarios: Optional[Mapping[str, Mapping[str, Any]]] = None,
                      gpu: int = 0, asset_root: str = "results/protocol_v43/assets", interpreter: str = ".venv/bin/python") -> List[Dict[str, Any]]:
    specs = []; index = 0
    for scenario_id in SCENARIOS:
        scenario = (scenarios or {}).get(scenario_id) or _placeholder_scenario(scenario_id, FORMAL_EPISODES, FORMAL_EVALUATION_SECONDS)
        for seed in FORMAL_SEEDS:
            for code in ANONYMOUS_METHODS:
                task_id = formal_task_id(scenario_id, seed, code)
                specs.append(_task_spec(task_id, "formal", scenario_id, code, seed, index, FORMAL_EPISODES,
                                        FORMAL_EVALUATION_SECONDS, "%s/%s" % (output_root.rstrip("/"), task_id),
                                        scenario, gpu, asset_root, interpreter)); index += 1
    return specs


def test_task_specs(output_root: str = "results/protocol_v43/test", scenarios: Optional[Mapping[str, Mapping[str, Any]]] = None,
                    gpu: int = 0, asset_root: str = "results/protocol_v43/assets", interpreter: str = ".venv/bin/python") -> List[Dict[str, Any]]:
    specs = []; index = 0
    for scenario_id in SCENARIOS:
        scenario = (scenarios or {}).get(scenario_id) or _placeholder_scenario(scenario_id, TEST_EPISODES, TEST_EVALUATION_SECONDS)
        for code in ANONYMOUS_METHODS:
            task_id = test_task_id(scenario_id, code)
            specs.append(_task_spec(task_id, "test", scenario_id, code, TEST_SEEDS[index], index, TEST_EPISODES,
                                    TEST_EVALUATION_SECONDS, "%s/%s" % (output_root.rstrip("/"), task_id),
                                    scenario, gpu, asset_root, interpreter)); index += 1
    return specs


def validate_task_spec(spec: Mapping[str, Any]) -> bool:
    validate_self_hash(spec, "task_spec_sha256", "task spec")
    if spec.get("schema") != TASK_SPEC_SCHEMA or spec.get("build_revision") != BUILD_REVISION or spec.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256: raise IntegrityError("task spec schema, revision, or lock mismatch")
    stage = spec.get("stage")
    if stage not in {"test", "formal"} or spec.get("scenario_id") not in SCENARIOS or spec.get("method_code") not in ANONYMOUS_METHODS: raise IntegrityError("task identity is invalid")
    expected_task_id = (test_task_id(spec["scenario_id"], spec["method_code"]) if stage == "test"
                        else formal_task_id(spec["scenario_id"], int(spec.get("seed", -1)), spec["method_code"]))
    if spec.get("task_id") != expected_task_id: raise IntegrityError("task ID does not match frozen identity")
    expected = (TEST_EPISODES, TEST_EVALUATION_SECONDS) if stage == "test" else (FORMAL_EPISODES, FORMAL_EVALUATION_SECONDS)
    if (spec.get("episodes"), spec.get("evaluation_seconds")) != expected: raise IntegrityError("task budget mismatch")
    if spec.get("schedule") != "scenario-block/seed-block/method-serial": raise IntegrityError("task schedule mismatch")
    if type(spec.get("gpu")) is not int or spec["gpu"] < 0: raise IntegrityError("task GPU is invalid")
    scenario = spec.get("scenario")
    required = {"scenario_id", "net_file", "route_file", "sumocfg_file", "tls_min_links", "simulation_time", "train_episodes", "file_sha256", "tls_fingerprint_sha256", "topology_fingerprint_sha256"}
    if not isinstance(scenario, Mapping) or set(scenario) != required or scenario.get("scenario_id") != spec.get("scenario_id"): raise IntegrityError("task scenario commitment is incomplete")
    if (scenario.get("train_episodes"), scenario.get("simulation_time")) != expected: raise IntegrityError("task scenario budget mismatch")
    command = spec.get("command")
    if not isinstance(command, list) or len(command) < 2 or command[1] != "tools/run_protocol_v43_task.py": raise IntegrityError("task worker command mismatch")
    return True


def expected_formal_task_ids() -> Tuple[str, ...]:
    return tuple(formal_task_id(scenario, seed, code) for scenario in SCENARIOS for seed in FORMAL_SEEDS for code in ANONYMOUS_METHODS)


def wave1_task_ids() -> Tuple[str, ...]:
    return tuple(formal_task_id(scenario, FIRST_WAVE_SEED, code) for scenario in SCENARIOS for code in ANONYMOUS_METHODS)


def remaining_task_ids() -> Tuple[str, ...]:
    first = set(wave1_task_ids()); return tuple(task for task in expected_formal_task_ids() if task not in first)


AMENDMENT_RECORD = with_self_hash({"schema": "gc-mappo.prospective-amendment.v4.3", "protocol_version": PROTOCOL_VERSION,
    "prospective": True, "screening": {"status": "explicitly-skipped", "seed_count": 0, "performance_screening": False},
    "scientific_design": {"anonymous_method_count": 9, "scenario_count": 2, "formal_seed_count": 15,
        "formal_task_count": 270, "test_task_count": 18, "first_wave_seed": FIRST_WAVE_SEED,
        "first_wave_task_count": 18, "first_wave_included_in_statistics": True, "remaining_task_count": 252,
        "remaining_requires_independent_authorization": True,
        "primary": {"endpoint": PRIMARY_ENDPOINT, "source_field": EVALUATION_METRIC_FIELDS[PRIMARY_ENDPOINT],
                    "aggregation": "arithmetic mean of the complete per-task evaluation list",
                    "contrast_ids": list(CONTRAST_IDS), "real_contrasts_sha256": real_contrast_commitment(),
                    "comparisons_per_scenario": 6, "global_holm_family_size": 12},
        "secondary": {"endpoints": list(SECONDARY_ENDPOINTS),
                      "source_fields": {endpoint: EVALUATION_METRIC_FIELDS[endpoint] for endpoint in SECONDARY_ENDPOINTS},
                      "aggregation": "arithmetic mean of each complete per-task evaluation list",
                      "independent_holm_families": 4, "comparisons_per_family": 12, "total_tests": 48}}}, "amendment_sha256")

PROTOCOL_LOCK = {"schema": PROTOCOL_SCHEMA, "protocol_version": PROTOCOL_VERSION,
    "build_revision": BUILD_REVISION,
    "revision_reason": "Rebuild after r2 formal wave1 exposed policy-dependent secondary throughput undercount during intermediate yellow-phase simulation advances; r2 test and formal IDs are retired.",
    "anonymous_methods": list(ANONYMOUS_METHODS), "scenarios": list(SCENARIOS), "formal_seeds": list(FORMAL_SEEDS),
    "test_seeds": list(TEST_SEEDS), "first_wave_seed": FIRST_WAVE_SEED,
    "formal_budget": {"episodes": FORMAL_EPISODES, "evaluation_seconds": FORMAL_EVALUATION_SECONDS},
    "test_budget": {"task_count": 18, "episodes": TEST_EPISODES, "evaluation_seconds": TEST_EVALUATION_SECONDS},
    "schedule": "scenario-block/seed-block/method-serial", "performance_screening": False,
    "statistics": {"primary_endpoint": PRIMARY_ENDPOINT, "contrast_ids": list(CONTRAST_IDS),
                   "real_contrasts_sha256": real_contrast_commitment(),
                   "anonymous_contrasts_asset": "anonymous_contrasts.json",
                   "metric_source_fields": dict(EVALUATION_METRIC_FIELDS),
                   "metric_aggregation": "arithmetic mean of the complete per-task evaluation list",
                   "primary_global_holm_family_size": 12, "secondary_endpoints": list(SECONDARY_ENDPOINTS),
                   "secondary_independent_holm_families": 4, "secondary_family_size": 12},
    "authorization_files": [FORMAL_WAVE1_AUTHORIZATION, FORMAL_REMAINING_AUTHORIZATION],
    "heartbeat": {"private": True, "interval_seconds": HEARTBEAT_INTERVAL_SECONDS, "stall_seconds": STALL_TIMEOUT_SECONDS},
    "retry": {"maximum_retries": 0, "failure_stops_controller": True},
    "resources": {"single_gpu": True, "disk_safety_multiplier": DISK_SAFETY_MULTIPLIER, "failure_stops_controller": True}}
PROTOCOL_LOCK_SHA256 = canonical_sha256(PROTOCOL_LOCK)


def protocol_lock_document() -> Dict[str, Any]:
    value = dict(PROTOCOL_LOCK); value["lock_sha256"] = PROTOCOL_LOCK_SHA256; return value


def validate_protocol_lock(value: Mapping[str, Any]) -> bool:
    document = dict(value); claimed = document.pop("lock_sha256", None)
    if claimed != canonical_sha256(document) or document != PROTOCOL_LOCK: raise IntegrityError("protocol v4.3 lock mismatch")
    validate_seed_sets()
    if len(expected_formal_task_ids()) != 270 or len(set(expected_formal_task_ids())) != 270: raise IntegrityError("formal matrix is not exactly 270 unique tasks")
    return True


def validate_seed_sets() -> bool:
    prior = set(_PRIOR_SEEDS)
    if len(FORMAL_SEEDS) != 15 or len(set(FORMAL_SEEDS)) != 15 or prior.intersection(FORMAL_SEEDS): raise IntegrityError("formal seeds are not fresh and unique")
    if len(TEST_SEEDS) != 18 or set(TEST_SEEDS).intersection(prior) or set(TEST_SEEDS).intersection(FORMAL_SEEDS): raise IntegrityError("test seeds are not fresh and unique")
    return True


def build_manifest(specs: Sequence[Mapping[str, Any]], metadata: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    for spec in specs: validate_task_spec(spec)
    ordered = sorted(specs, key=lambda item: (item["stage"] != "test", item["schedule_index"]))
    value = {"schema": MANIFEST_SCHEMA, "protocol_version": PROTOCOL_VERSION, "protocol_lock_sha256": PROTOCOL_LOCK_SHA256,
             "amendment_sha256": AMENDMENT_RECORD["amendment_sha256"], "anonymous_methods": list(ANONYMOUS_METHODS),
             "scenarios": list(SCENARIOS), "formal_seeds": list(FORMAL_SEEDS),
             "tasks": [{"task_id": spec["task_id"], "task_spec_sha256": spec["task_spec_sha256"]} for spec in ordered],
             "tasks_sha256": canonical_sha256([spec["task_id"] for spec in ordered]), "metadata": dict(metadata or {})}
    reject_real_method_fields(value); return with_self_hash(value, "manifest_sha256")


def validate_manifest(manifest: Mapping[str, Any], specs: Sequence[Mapping[str, Any]]) -> bool:
    validate_self_hash(manifest, "manifest_sha256", "manifest")
    if manifest.get("schema") != MANIFEST_SCHEMA or manifest.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256: raise IntegrityError("manifest schema or lock mismatch")
    ordered = sorted(specs, key=lambda item: (item["stage"] != "test", item["schedule_index"]))
    for spec in ordered: validate_task_spec(spec)
    expected = [{"task_id": spec["task_id"], "task_spec_sha256": spec["task_spec_sha256"]} for spec in ordered]
    committed = manifest.get("tasks")
    if not isinstance(committed, list) or any(item not in committed for item in expected): raise IntegrityError("manifest task commitments mismatch")
    ids = [item.get("task_id") for item in committed if isinstance(item, Mapping)]
    if manifest.get("tasks_sha256") != canonical_sha256(ids): raise IntegrityError("manifest tasks hash mismatch")
    reject_real_method_fields(manifest); return True


def authorization_template(scope: str, manifest: Mapping[str, Any], task_ids: Sequence[str]) -> Dict[str, Any]:
    return {"schema": AUTHORIZATION_SCHEMA, "scope": scope, "protocol_lock_sha256": PROTOCOL_LOCK_SHA256,
            "manifest_sha256": manifest["manifest_sha256"], "tasks_sha256": canonical_sha256(list(task_ids)),
            "task_ids": list(task_ids), "issued_at": "REPLACE_WITH_UTC_TIMESTAMP",
            "declaration": "REPLACE_WITH_EXPLICIT_AUTHORIZATION_DECLARATION", "authorization_sha256": "RECOMPUTE_AFTER_SIGNING"}


def expected_authorization_tasks(scope: str) -> Tuple[str, ...]:
    if scope == FORMAL_WAVE1_SCOPE: return wave1_task_ids()
    if scope == FORMAL_REMAINING_SCOPE: return remaining_task_ids()
    raise AuthorizationError("unsupported authorization scope")


def validate_authorization(document: Mapping[str, Any], scope: str, manifest: Mapping[str, Any], now: Optional[datetime] = None) -> bool:
    required = {"schema", "scope", "protocol_lock_sha256", "manifest_sha256", "tasks_sha256", "task_ids", "issued_at", "declaration", "authorization_sha256"}
    if set(document) != required: raise AuthorizationError("authorization fields do not match schema")
    try: validate_self_hash(document, "authorization_sha256", "authorization")
    except IntegrityError as exc: raise AuthorizationError(str(exc)) from exc
    expected = list(expected_authorization_tasks(scope))
    if document.get("schema") != AUTHORIZATION_SCHEMA or document.get("scope") != scope: raise AuthorizationError("authorization schema or scope mismatch")
    if document.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256 or document.get("manifest_sha256") != manifest.get("manifest_sha256"): raise AuthorizationError("authorization commitment mismatch")
    if document.get("task_ids") != expected or document.get("tasks_sha256") != canonical_sha256(expected): raise AuthorizationError("authorization task set or order mismatch")
    declaration = document.get("declaration")
    if not isinstance(declaration, str) or declaration.strip() in {"", "REPLACE_WITH_EXPLICIT_AUTHORIZATION_DECLARATION"}: raise AuthorizationError("authorization declaration is not explicit")
    try: issued = datetime.fromisoformat(str(document.get("issued_at")).replace("Z", "+00:00"))
    except ValueError as exc: raise AuthorizationError("authorization timestamp is invalid") from exc
    if issued.tzinfo is None or issued.utcoffset() != timezone.utc.utcoffset(issued) or issued > (now or datetime.now(timezone.utc)): raise AuthorizationError("authorization timestamp must be non-future UTC")
    return True


def reject_real_method_fields(value: Any, location: str = "public") -> None:
    forbidden = {"real_method", "real_methods", "method_mapping", "algorithm_name"}
    if isinstance(value, Mapping):
        for key, nested in value.items():
            if str(key).lower() in forbidden: raise IntegrityError("%s contains a real-method field" % location)
            reject_real_method_fields(nested, "%s.%s" % (location, key))
    elif isinstance(value, (list, tuple)):
        for index, nested in enumerate(value): reject_real_method_fields(nested, "%s[%d]" % (location, index))


def required_authorization_name(task_id: str) -> str:
    if task_id in wave1_task_ids(): return FORMAL_WAVE1_AUTHORIZATION
    if task_id in remaining_task_ids(): return FORMAL_REMAINING_AUTHORIZATION
    raise AuthorizationError("task is not in the formal matrix")


def resource_probe(output_root: os.PathLike | str, gpu: int = 0) -> Dict[str, Any]:
    usage = shutil.disk_usage(Path(output_root).resolve().parent); gpu_processes: List[Any] = []
    try:
        import subprocess
        result = subprocess.run(["nvidia-smi", "--query-compute-apps=pid", "--format=csv,noheader,nounits", "-i", str(gpu)], text=True, capture_output=True, check=False, timeout=5)
        gpu_processes = [line.strip() for line in result.stdout.splitlines() if line.strip()] if result.returncode == 0 else []
    except (FileNotFoundError, OSError): pass
    return {"disk_free_bytes": usage.free, "gpu_processes": gpu_processes}


def enforce_resource_gate(remaining_estimated_bytes: int, probe: Callable[[], Mapping[str, Any]]) -> Dict[str, Any]:
    if type(remaining_estimated_bytes) is not int or remaining_estimated_bytes < 0: raise ValueError("remaining estimate must be a non-negative integer")
    state = dict(probe())
    if state.get("gpu_processes"): raise ResourceGateError("GPU is not exclusive")
    required = int(remaining_estimated_bytes * DISK_SAFETY_MULTIPLIER)
    if int(state.get("disk_free_bytes", -1)) < required: raise ResourceGateError("disk safety gate failed")
    state["required_disk_bytes"] = required; return state


def retry_allowed(attempt_number: int, failure_class: str, same_seed: bool, same_config_hash: bool) -> bool:
    return False


def validate_formal_matrix(specs: Sequence[Mapping[str, Any]]) -> bool:
    if len(specs) != 270: raise IntegrityError("formal matrix must contain 270 tasks")
    ordered = sorted(specs, key=lambda item: item["schedule_index"]); expected = formal_task_specs(output_root="__ignored__")
    for index, (actual, reference) in enumerate(zip(ordered, expected)):
        validate_task_spec(actual)
        for field in ("task_id", "stage", "scenario_id", "method_code", "seed", "schedule", "schedule_index", "episodes", "evaluation_seconds"):
            if actual.get(field) != reference.get(field): raise IntegrityError("formal matrix order/content mismatch at index %d" % index)
    return True
