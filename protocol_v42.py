"""Independent protocol v4.2 primitives.

This module imports only the frozen v4.1 formal seed tuple.  It does not write
or mutate any v4.1 artifact.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from protocol_v41 import FORMAL_SEEDS as V41_FORMAL_SEEDS

PROTOCOL_VERSION = "4.2"
PROTOCOL_SCHEMA = "gc-mappo.protocol.v4.2"
MANIFEST_SCHEMA = "gc-mappo.public-manifest.v4.2"
TASK_SPEC_SCHEMA = "gc-mappo.task-spec.v4.2"
AUTHORIZATION_SCHEMA = "gc-mappo.authorization.v4.2"
ATTEMPT_SCHEMA = "gc-mappo.attempt.v4.2"
HEARTBEAT_SCHEMA = "gc-mappo.private-heartbeat.v4.2"

ANONYMOUS_METHODS = ("M01", "M02", "M03")
FORMAL_SEEDS = tuple(V41_FORMAL_SEEDS)
FIRST_WAVE_SEED = 1019936800
TEST_SEEDS = (17042001, 17042002, 17042003)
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


class ProtocolError(RuntimeError):
    pass


class IntegrityError(ProtocolError):
    pass


class AuthorizationError(ProtocolError):
    pass


class ResourceGateError(ProtocolError):
    pass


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
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(".%s.tmp" % target.name)
    payload = canonical_json_bytes(value) + b"\n"
    with open(temporary, "wb") as destination:
        destination.write(payload)
        destination.flush()
        os.fsync(destination.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, target)
    os.chmod(target, mode)
    return target


def read_json(path: os.PathLike | str) -> Dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise IntegrityError("JSON document must be an object")
    return value


def with_self_hash(value: Mapping[str, Any], field: str) -> Dict[str, Any]:
    document = dict(value)
    if field in document:
        raise ValueError("self-hash field already present")
    document[field] = canonical_sha256(document)
    return document


def validate_self_hash(value: Mapping[str, Any], field: str, label: str) -> bool:
    document = dict(value)
    claimed = document.pop(field, None)
    if not isinstance(claimed, str) or claimed != canonical_sha256(document):
        raise IntegrityError("%s self-hash is invalid" % label)
    return True


def formal_task_id(seed: int, method_code: str) -> str:
    return "formal-%d-%s" % (seed, method_code)


def test_task_id(index: int, method_code: str) -> str:
    return "test-%03d-%s" % (index, method_code)


def _placeholder_scenario(episodes: int, evaluation_seconds: int) -> Dict[str, Any]:
    placeholder = "0" * 64
    return {
        "net_file": "nets/RESCO/ingolstadt7/ingolstadt7.net.xml",
        "route_file": "nets/RESCO/ingolstadt7/ingolstadt7.rou.xml",
        "sumocfg_file": "nets/RESCO/ingolstadt7/ingolstadt7.sumocfg",
        "tls_min_links": 4, "simulation_time": evaluation_seconds, "train_episodes": episodes,
        "file_sha256": {"net_file": placeholder, "route_file": placeholder, "sumocfg_file": placeholder},
        "tls_fingerprint_sha256": placeholder, "topology_fingerprint_sha256": placeholder,
    }


def formal_task_specs(output_root: str = "results/protocol_v42/formal",
                      scenario: Optional[Mapping[str, Any]] = None, gpu: int = 0,
                      asset_root: str = "results/protocol_v42/assets",
                      interpreter: str = ".venv/bin/python") -> List[Dict[str, Any]]:
    specs: List[Dict[str, Any]] = []
    index = 0
    for seed in FORMAL_SEEDS:
        for method_code in ANONYMOUS_METHODS:
            task_id = formal_task_id(seed, method_code)
            specs.append(_task_spec(task_id, "formal", method_code, seed, index, FORMAL_EPISODES,
                                    FORMAL_EVALUATION_SECONDS, "%s/%s" % (output_root.rstrip("/"), task_id),
                                    scenario or _placeholder_scenario(FORMAL_EPISODES, FORMAL_EVALUATION_SECONDS),
                                    gpu, asset_root, interpreter))
            index += 1
    return specs


def test_task_specs(output_root: str = "results/protocol_v42/test",
                    scenario: Optional[Mapping[str, Any]] = None, gpu: int = 0,
                    asset_root: str = "results/protocol_v42/assets",
                    interpreter: str = ".venv/bin/python") -> List[Dict[str, Any]]:
    return [
        _task_spec(test_task_id(index, code), "test", code, TEST_SEEDS[index], index,
                   TEST_EPISODES, TEST_EVALUATION_SECONDS,
                   "%s/%s" % (output_root.rstrip("/"), test_task_id(index, code)),
                   scenario or _placeholder_scenario(TEST_EPISODES, TEST_EVALUATION_SECONDS),
                   gpu, asset_root, interpreter)
        for index, code in enumerate(ANONYMOUS_METHODS)
    ]


def _task_spec(task_id: str, stage: str, method_code: str, seed: int, index: int,
               episodes: int, evaluation_seconds: int, output_dir: str,
               scenario: Optional[Mapping[str, Any]], gpu: int, asset_root: str,
               interpreter: str) -> Dict[str, Any]:
    value = {
        "schema": TASK_SPEC_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "protocol_lock_sha256": PROTOCOL_LOCK_SHA256,
        "task_id": task_id,
        "stage": stage,
        "method_code": method_code,
        "seed": int(seed),
        "schedule": "seed-block/method-serial",
        "schedule_index": int(index),
        "episodes": int(episodes),
        "evaluation_seconds": int(evaluation_seconds),
        "gpu": int(gpu),
        "output_dir": output_dir,
        "scenario": dict(scenario or {}),
        "command": [
            interpreter,
            "tools/run_protocol_v42_task.py",
            "--manifest", "%s/public_manifest.json" % asset_root.rstrip("/"),
            "--task-spec", "%s/task_specs/%s.json" % (asset_root.rstrip("/"), task_id),
            "--sealed-mapping", "%s/method_mapping.sealed.json" % asset_root.rstrip("/"),
        ],
    }
    return with_self_hash(value, "task_spec_sha256")


def validate_task_spec(spec: Mapping[str, Any]) -> bool:
    validate_self_hash(spec, "task_spec_sha256", "task spec")
    if spec.get("schema") != TASK_SPEC_SCHEMA or spec.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256:
        raise IntegrityError("task spec schema or lock mismatch")
    stage = spec.get("stage")
    if stage not in {"test", "formal"}:
        raise IntegrityError("unsupported task stage")
    if spec.get("method_code") not in ANONYMOUS_METHODS:
        raise IntegrityError("task spec method is not anonymous")
    expected = (TEST_EPISODES, TEST_EVALUATION_SECONDS) if stage == "test" else (FORMAL_EPISODES, FORMAL_EVALUATION_SECONDS)
    if (spec.get("episodes"), spec.get("evaluation_seconds")) != expected:
        raise IntegrityError("task budget mismatch")
    if spec.get("schedule") != "seed-block/method-serial":
        raise IntegrityError("task schedule mismatch")
    if type(spec.get("gpu")) is not int or spec["gpu"] < 0:
        raise IntegrityError("task GPU is invalid")
    scenario = spec.get("scenario")
    required_scenario = {"net_file", "route_file", "sumocfg_file", "tls_min_links", "simulation_time",
                         "train_episodes", "file_sha256", "tls_fingerprint_sha256", "topology_fingerprint_sha256"}
    if not isinstance(scenario, Mapping) or set(scenario) != required_scenario:
        raise IntegrityError("task scenario commitment is incomplete")
    if (scenario.get("train_episodes"), scenario.get("simulation_time")) != expected:
        raise IntegrityError("task scenario budget mismatch")
    command = spec.get("command")
    if not isinstance(command, list) or len(command) < 2 or command[1] != "tools/run_protocol_v42_task.py":
        raise IntegrityError("task worker command mismatch")
    return True


def expected_formal_task_ids() -> Tuple[str, ...]:
    return tuple(formal_task_id(seed, code) for seed in FORMAL_SEEDS for code in ANONYMOUS_METHODS)


def wave1_task_ids() -> Tuple[str, ...]:
    return tuple(formal_task_id(FIRST_WAVE_SEED, code) for code in ANONYMOUS_METHODS)


def remaining_task_ids() -> Tuple[str, ...]:
    first = set(wave1_task_ids())
    return tuple(task_id for task_id in expected_formal_task_ids() if task_id not in first)


AMENDMENT_RECORD = with_self_hash({
    "schema": "gc-mappo.prospective-amendment.v4.2",
    "protocol_version": PROTOCOL_VERSION,
    "prospective": True,
    "screening": {"status": "explicitly-skipped", "seed_count": 0, "reason": "v4.2 prospective amendment"},
    "scientific_design": {
        "anonymous_method_count": 3,
        "formal_seed_source": "protocol_v41.FORMAL_SEEDS",
        "formal_seed_count": 20,
        "formal_task_count": 60,
        "first_wave_seed": FIRST_WAVE_SEED,
        "first_wave_task_count": 3,
        "first_wave_included_in_statistics": True,
        "remaining_task_count": 57,
        "remaining_requires_independent_authorization": True,
    },
}, "amendment_sha256")

PROTOCOL_LOCK = {
    "schema": PROTOCOL_SCHEMA,
    "protocol_version": PROTOCOL_VERSION,
    "anonymous_methods": list(ANONYMOUS_METHODS),
    "formal_seeds": list(FORMAL_SEEDS),
    "first_wave_seed": FIRST_WAVE_SEED,
    "formal_budget": {"episodes": FORMAL_EPISODES, "evaluation_seconds": FORMAL_EVALUATION_SECONDS},
    "test_budget": {"task_count": 3, "episodes": TEST_EPISODES, "evaluation_seconds": TEST_EVALUATION_SECONDS},
    "schedule": "seed-block/method-serial",
    "authorization_files": [FORMAL_WAVE1_AUTHORIZATION, FORMAL_REMAINING_AUTHORIZATION],
    "heartbeat": {"private": True, "interval_seconds": HEARTBEAT_INTERVAL_SECONDS, "stall_seconds": STALL_TIMEOUT_SECONDS},
    "retry": {"eligible_failure": INFRASTRUCTURE_FAILURE, "maximum_retries": 1, "same_seed_and_configuration": True},
    "disk_safety_multiplier": DISK_SAFETY_MULTIPLIER,
}
PROTOCOL_LOCK_SHA256 = canonical_sha256(PROTOCOL_LOCK)


def protocol_lock_document() -> Dict[str, Any]:
    value = dict(PROTOCOL_LOCK)
    value["lock_sha256"] = PROTOCOL_LOCK_SHA256
    return value


def validate_protocol_lock(value: Mapping[str, Any]) -> bool:
    document = dict(value)
    claimed = document.pop("lock_sha256", None)
    if claimed != canonical_sha256(document) or document != PROTOCOL_LOCK:
        raise IntegrityError("protocol v4.2 lock mismatch")
    if FIRST_WAVE_SEED not in FORMAL_SEEDS or FORMAL_SEEDS[0] != FIRST_WAVE_SEED:
        raise IntegrityError("first-wave seed is not the frozen leading formal seed")
    if len(expected_formal_task_ids()) != 60 or len(set(expected_formal_task_ids())) != 60:
        raise IntegrityError("formal matrix is not exactly 60 unique tasks")
    return True


def build_manifest(specs: Sequence[Mapping[str, Any]], metadata: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    for spec in specs:
        validate_task_spec(spec)
    ordered = sorted(specs, key=lambda item: item["schedule_index"])
    value = {
        "schema": MANIFEST_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "protocol_lock_sha256": PROTOCOL_LOCK_SHA256,
        "amendment_sha256": AMENDMENT_RECORD["amendment_sha256"],
        "anonymous_methods": list(ANONYMOUS_METHODS),
        "formal_seeds": list(FORMAL_SEEDS),
        "tasks": [{"task_id": spec["task_id"], "task_spec_sha256": spec["task_spec_sha256"]} for spec in ordered],
        "tasks_sha256": canonical_sha256([spec["task_id"] for spec in ordered]),
        "metadata": dict(metadata or {}),
    }
    reject_real_method_fields(value)
    return with_self_hash(value, "manifest_sha256")


def validate_manifest(manifest: Mapping[str, Any], specs: Sequence[Mapping[str, Any]]) -> bool:
    validate_self_hash(manifest, "manifest_sha256", "manifest")
    if manifest.get("schema") != MANIFEST_SCHEMA or manifest.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256:
        raise IntegrityError("manifest schema or lock mismatch")
    ordered = sorted(specs, key=lambda item: item["schedule_index"])
    for spec in ordered:
        validate_task_spec(spec)
    expected_tasks = [{"task_id": spec["task_id"], "task_spec_sha256": spec["task_spec_sha256"]} for spec in ordered]
    committed_tasks = manifest.get("tasks")
    if not isinstance(committed_tasks, list) or any(item not in committed_tasks for item in expected_tasks):
        raise IntegrityError("manifest task commitments mismatch")
    committed_ids = [item.get("task_id") for item in committed_tasks if isinstance(item, Mapping)]
    if manifest.get("tasks_sha256") != canonical_sha256(committed_ids):
        raise IntegrityError("manifest tasks hash mismatch")
    reject_real_method_fields(manifest)
    return True


def authorization_template(scope: str, manifest: Mapping[str, Any], task_ids: Sequence[str]) -> Dict[str, Any]:
    return {
        "schema": AUTHORIZATION_SCHEMA,
        "scope": scope,
        "protocol_lock_sha256": PROTOCOL_LOCK_SHA256,
        "manifest_sha256": manifest["manifest_sha256"],
        "tasks_sha256": canonical_sha256(list(task_ids)),
        "task_ids": list(task_ids),
        "issued_at": "REPLACE_WITH_UTC_TIMESTAMP",
        "declaration": "REPLACE_WITH_EXPLICIT_AUTHORIZATION_DECLARATION",
        "authorization_sha256": "RECOMPUTE_AFTER_SIGNING",
    }


def expected_authorization_tasks(scope: str) -> Tuple[str, ...]:
    if scope == FORMAL_WAVE1_SCOPE:
        return wave1_task_ids()
    if scope == FORMAL_REMAINING_SCOPE:
        return remaining_task_ids()
    raise AuthorizationError("unsupported authorization scope")


def validate_authorization(document: Mapping[str, Any], scope: str, manifest: Mapping[str, Any],
                           now: Optional[datetime] = None) -> bool:
    required = {"schema", "scope", "protocol_lock_sha256", "manifest_sha256", "tasks_sha256",
                "task_ids", "issued_at", "declaration", "authorization_sha256"}
    if set(document) != required:
        raise AuthorizationError("authorization fields do not match schema")
    try:
        validate_self_hash(document, "authorization_sha256", "authorization")
    except IntegrityError as exc:
        raise AuthorizationError(str(exc)) from exc
    if document.get("schema") != AUTHORIZATION_SCHEMA or document.get("scope") != scope:
        raise AuthorizationError("authorization schema or scope mismatch")
    if document.get("protocol_lock_sha256") != PROTOCOL_LOCK_SHA256:
        raise AuthorizationError("authorization lock mismatch")
    if document.get("manifest_sha256") != manifest.get("manifest_sha256"):
        raise AuthorizationError("authorization manifest mismatch")
    expected = list(expected_authorization_tasks(scope))
    if document.get("task_ids") != expected:
        raise AuthorizationError("authorization task set or order mismatch")
    if document.get("tasks_sha256") != canonical_sha256(expected):
        raise AuthorizationError("authorization tasks hash mismatch")
    declaration = document.get("declaration")
    if not isinstance(declaration, str) or declaration.strip() in {"", "REPLACE_WITH_EXPLICIT_AUTHORIZATION_DECLARATION"}:
        raise AuthorizationError("authorization declaration is not explicit")
    timestamp = document.get("issued_at")
    try:
        issued = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except ValueError as exc:
        raise AuthorizationError("authorization timestamp is invalid") from exc
    if issued.tzinfo is None or issued.utcoffset() != timezone.utc.utcoffset(issued):
        raise AuthorizationError("authorization timestamp must be UTC")
    if issued > (now or datetime.now(timezone.utc)):
        raise AuthorizationError("authorization timestamp is in the future")
    return True


def reject_real_method_fields(value: Any, location: str = "public") -> None:
    forbidden = {"real_method", "real_methods", "method_mapping", "algorithm_name"}
    if isinstance(value, Mapping):
        for key, nested in value.items():
            if str(key).lower() in forbidden:
                raise IntegrityError("%s contains a real-method field" % location)
            reject_real_method_fields(nested, "%s.%s" % (location, key))
    elif isinstance(value, (list, tuple)):
        for index, nested in enumerate(value):
            reject_real_method_fields(nested, "%s[%d]" % (location, index))


def required_authorization_name(task_id: str) -> str:
    if task_id in wave1_task_ids():
        return FORMAL_WAVE1_AUTHORIZATION
    if task_id in remaining_task_ids():
        return FORMAL_REMAINING_AUTHORIZATION
    raise AuthorizationError("task is not in the formal matrix")


def resource_probe(output_root: os.PathLike | str, gpu: int = 0) -> Dict[str, Any]:
    usage = shutil.disk_usage(Path(output_root).resolve().parent)
    gpu_processes: List[Any] = []
    try:
        import subprocess
        result = subprocess.run(
            ["nvidia-smi", "--query-compute-apps=pid", "--format=csv,noheader,nounits", "-i", str(gpu)],
            text=True, capture_output=True, check=False, timeout=5,
        )
        gpu_processes = [line.strip() for line in result.stdout.splitlines() if line.strip()] if result.returncode == 0 else []
    except (FileNotFoundError, OSError):
        gpu_processes = []
    return {"disk_free_bytes": usage.free, "gpu_processes": gpu_processes}


def enforce_resource_gate(remaining_estimated_bytes: int, probe: Callable[[], Mapping[str, Any]]) -> Dict[str, Any]:
    if type(remaining_estimated_bytes) is not int or remaining_estimated_bytes < 0:
        raise ValueError("remaining estimate must be a non-negative integer")
    state = dict(probe())
    if state.get("gpu_processes"):
        raise ResourceGateError("GPU is not exclusive")
    required = int(remaining_estimated_bytes * DISK_SAFETY_MULTIPLIER)
    if int(state.get("disk_free_bytes", -1)) < required:
        raise ResourceGateError("disk safety gate failed")
    state["required_disk_bytes"] = required
    return state


def retry_allowed(attempt_number: int, failure_class: str, same_seed: bool, same_config_hash: bool) -> bool:
    return attempt_number == 1 and failure_class == INFRASTRUCTURE_FAILURE and same_seed and same_config_hash


def validate_formal_matrix(specs: Sequence[Mapping[str, Any]]) -> bool:
    if len(specs) != 60:
        raise IntegrityError("formal matrix must contain 60 tasks")
    ordered = sorted(specs, key=lambda item: item["schedule_index"])
    expected = formal_task_specs(output_root="__ignored__")
    for index, (actual, reference) in enumerate(zip(ordered, expected)):
        validate_task_spec(actual)
        for field in ("task_id", "stage", "method_code", "seed", "schedule", "schedule_index", "episodes", "evaluation_seconds"):
            if actual.get(field) != reference.get(field):
                raise IntegrityError("formal matrix order/content mismatch at index %d" % index)
    return True
