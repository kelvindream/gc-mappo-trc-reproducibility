#!/usr/bin/env python3
"""Protocol v4.3 blinded analysis and validated post-freeze unblinding."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))

import protocol_v41
import protocol_v43 as protocol
from tools import protocol_v43_statistics as statistics

PUBLIC_METHOD_MAPPING_SCHEMA = "gc-mappo.public-method-mapping.v4.3"


def _list(path: Path):
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list): raise protocol.IntegrityError("results must be a JSON list")
    return value


def _validate_mapping(mapping: Mapping[str, Any]) -> Dict[str, str]:
    if set(mapping) != set(protocol.ANONYMOUS_METHODS):
        raise protocol.IntegrityError("method mapping does not cover the frozen anonymous method set")
    if set(mapping.values()) != set(protocol.REAL_METHODS) or any(not isinstance(value, str) for value in mapping.values()):
        raise protocol.IntegrityError("method mapping does not cover the frozen real method set")
    return {code: str(mapping[code]) for code in protocol.ANONYMOUS_METHODS}


def load_public_method_mapping(path: Path) -> Dict[str, str]:
    document = protocol.read_json(path)
    protocol.validate_self_hash(document, "public_method_mapping_sha256", "public method mapping")
    expected_fields = {"schema", "protocol_version", "status", "method_mapping", "public_method_mapping_sha256"}
    if set(document) != expected_fields:
        raise protocol.IntegrityError("public method mapping fields do not match the frozen schema")
    if document.get("schema") != PUBLIC_METHOD_MAPPING_SCHEMA or document.get("protocol_version") != protocol.PROTOCOL_VERSION:
        raise protocol.IntegrityError("public method mapping schema or protocol version mismatch")
    if not isinstance(document.get("status"), str) or not document["status"].strip():
        raise protocol.IntegrityError("public method mapping status is invalid")
    mapping = document.get("method_mapping")
    if not isinstance(mapping, Mapping):
        raise protocol.IntegrityError("public method mapping is not an object")
    return _validate_mapping(mapping)


def _load_blinded_statistics(path: Path) -> Dict[str, Any]:
    blinded = protocol.read_json(path)
    protocol.validate_self_hash(blinded, "blinded_statistics_sha256", "blinded statistics")
    if (blinded.get("schema") != "gc-mappo.blinded-statistics.v4.3" or
            blinded.get("protocol_version") != protocol.PROTOCOL_VERSION or
            blinded.get("analysis_mode") != "blinded-anonymous"):
        raise protocol.IntegrityError("blinded statistics schema, version, or mode mismatch")
    return blinded


def _with_unblinded_self_hash(result: Mapping[str, Any]) -> Dict[str, Any]:
    document = dict(result)
    document.pop("unblinded_statistics_sha256", None)
    return protocol.with_self_hash(document, "unblinded_statistics_sha256")


def analyze(results_path: Path, anonymous_contrasts_path: Path) -> Dict[str, Any]:
    raw_tasks = _list(results_path)
    rows = statistics.normalize_evaluation_results(raw_tasks)
    anonymous_contrasts = protocol.read_json(anonymous_contrasts_path)
    return statistics.analyze_anonymous(rows, anonymous_contrasts)


def unblind_with_mapping(blinded: Mapping[str, Any], anonymous_contrasts: Mapping[str, Any], mapping: Mapping[str, str]) -> Dict[str, Any]:
    validated_mapping = _validate_mapping(mapping)
    protocol.validate_unblinded_contrasts(anonymous_contrasts, validated_mapping)
    return _with_unblinded_self_hash(statistics.unblind_statistics(blinded, anonymous_contrasts, validated_mapping))


def unblind_with_secret(results_path: Path, anonymous_contrasts_path: Path, sealed_mapping_path: Path, secret_file: Path) -> Dict[str, Any]:
    secret = secret_file.read_text(encoding="utf-8").rstrip("\r\n")
    mapping = protocol_v41.unseal_method_mapping(sealed_mapping_path, secret)
    if mapping != protocol.deterministic_method_mapping(secret):
        raise protocol.IntegrityError("sealed mapping is not the frozen deterministic v4.3 mapping")
    anonymous_contrasts = protocol.read_json(anonymous_contrasts_path)
    blinded = protocol.with_self_hash(analyze(results_path, anonymous_contrasts_path), "blinded_statistics_sha256")
    return unblind_with_mapping(blinded, anonymous_contrasts, mapping)


def unblind(results_path: Path, anonymous_contrasts_path: Path, sealed_mapping_path: Path, secret_file: Path) -> Dict[str, Any]:
    return unblind_with_secret(results_path, anonymous_contrasts_path, sealed_mapping_path, secret_file)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results")
    parser.add_argument("--anonymous-contrasts", required=True)
    parser.add_argument("--unblind", action="store_true")
    parser.add_argument("--sealed-mapping")
    parser.add_argument("--secret-file")
    parser.add_argument("--public-method-mapping")
    parser.add_argument("--blinded-statistics")
    parser.add_argument("--output")
    args = parser.parse_args(argv)

    secret_mode = bool(args.sealed_mapping or args.secret_file)
    public_mode = bool(args.public_method_mapping)
    if public_mode and secret_mode:
        raise protocol.IntegrityError("public mapping and sealed mapping modes are mutually exclusive")
    if args.results and args.blinded_statistics:
        raise protocol.IntegrityError("choose either --results or --blinded-statistics")
    if not args.results and not args.blinded_statistics:
        raise protocol.IntegrityError("one of --results or --blinded-statistics is required")
    if args.blinded_statistics and not public_mode:
        raise protocol.IntegrityError("--blinded-statistics requires --public-method-mapping")

    contrasts_path = Path(args.anonymous_contrasts)
    if public_mode:
        mapping = load_public_method_mapping(Path(args.public_method_mapping))
        anonymous_contrasts = protocol.read_json(contrasts_path)
        if args.blinded_statistics:
            blinded = _load_blinded_statistics(Path(args.blinded_statistics))
        else:
            blinded = protocol.with_self_hash(analyze(Path(args.results), contrasts_path), "blinded_statistics_sha256")
        result = unblind_with_mapping(blinded, anonymous_contrasts, mapping)
    elif args.unblind or secret_mode:
        if not args.results or not args.sealed_mapping or not args.secret_file:
            raise protocol.IntegrityError("sealed unblinding requires --results, --sealed-mapping, and --secret-file")
        result = unblind_with_secret(Path(args.results), contrasts_path, Path(args.sealed_mapping), Path(args.secret_file))
    else:
        if not args.results:
            raise protocol.IntegrityError("blinded analysis requires --results")
        result = analyze(Path(args.results), contrasts_path)

    if args.output:
        protocol.write_json(Path(args.output), result, mode=0o644 if public_mode else 0o600)
    else:
        print(protocol.canonical_json_bytes(result).decode("utf-8"))
    return 0


if __name__ == "__main__": raise SystemExit(main())
