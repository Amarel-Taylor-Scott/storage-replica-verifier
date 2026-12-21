"""Multi-Silo Org Brain and Computer-Use action-tape replica parity verifier with 0-100 analog confidence and RFC 8785 JCS receipts."""

from __future__ import annotations

import hmac
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .jcs import jcs_sha256, verify_jcs_receipt
from .manifests import split_tagged_digest
from .verifier import load_grid


def _param(cfg: Dict[str, Any], key: str) -> Any:
    return cfg["parameters"][key]["active"]


def _clamp(value: float, low: float, high: float) -> float:
    if value < low:
        return low
    if value > high:
        return high
    return value


def seal_action_tape_steps(
    steps: Sequence[Mapping[str, Any]],
    *,
    grid: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Hash-chain an ordered list of Computer-Use action-tape steps using RFC 8785 JCS SHA-256."""
    cfg = grid or load_grid()
    fill_char = str(_param(cfg, "tape_genesis_fill_char"))
    hex_len = int(_param(cfg, "tape_hash_hex_length"))
    prev_hash = fill_char * hex_len
    sealed: List[Dict[str, Any]] = []
    for idx, raw in enumerate(steps):
        body: Dict[str, Any] = {k: v for k, v in raw.items() if k != "step_sha256"}
        body.setdefault("step_index", idx)
        body["prev_step_sha256"] = prev_hash
        step_sha = jcs_sha256(body, grid=cfg)[:hex_len]
        sealed.append({**body, "step_sha256": step_sha})
        prev_hash = step_sha
    return sealed


def verify_action_tape_chain(
    steps: Sequence[Mapping[str, Any]],
    *,
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify an RFC 8785 JCS hash-chained Computer-Use action tape."""
    cfg = grid or load_grid()
    fill_char = str(_param(cfg, "tape_genesis_fill_char"))
    hex_len = int(_param(cfg, "tape_hash_hex_length"))
    expected_prev = fill_char * hex_len
    errors: List[Dict[str, Any]] = []
    step_hashes: List[str] = []

    for idx, step in enumerate(steps):
        if not isinstance(step, Mapping):
            errors.append({"step_index": idx, "reason": "non_mapping_step"})
            continue
        actual_prev = str(step.get("prev_step_sha256") or "")
        if not hmac.compare_digest(actual_prev, expected_prev):
            errors.append({
                "step_index": idx,
                "reason": "prev_step_sha256_mismatch",
            })
        actual_sha = str(step.get("step_sha256") or "")
        body = {k: v for k, v in step.items() if k != "step_sha256"}
        computed_sha = jcs_sha256(body, grid=cfg)[:hex_len]
        if not actual_sha or not hmac.compare_digest(actual_sha, computed_sha):
            errors.append({
                "step_index": idx,
                "reason": "step_sha256_mismatch",
            })
        step_hashes.append(actual_sha)
        expected_prev = actual_sha if actual_sha else computed_sha

    head_sha = step_hashes[-1] if step_hashes else (fill_char * hex_len)
    return {
        "chain_valid": len(errors) == 0,
        "step_count": len(steps),
        "tape_head_sha256": head_sha,
        "errors": errors,
    }


def _extract_silo_digests(
    silo: Mapping[str, Any],
    cfg: Dict[str, Any],
) -> Tuple[Dict[str, Dict[str, str]], List[str]]:
    errors: List[str] = []
    entries = silo.get("corpus_entries")
    if entries is None:
        manifest = silo.get("manifest")
        if isinstance(manifest, Mapping):
            if manifest.get("io_errors"):
                errors.append("manifest_has_io_errors")
            entries = manifest.get("entries")
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        return ({}, errors)

    out: Dict[str, Dict[str, str]] = {}
    for row in entries:
        if not isinstance(row, Mapping):
            errors.append("non_mapping_corpus_entry")
            continue
        key = str(row.get("rel_path") or row.get("artifact_id") or row.get("id") or "").strip()
        if not key:
            errors.append("missing_entry_key")
            continue
        digests: Dict[str, str] = {}
        raw_multi = row.get("digests")
        if isinstance(raw_multi, Mapping):
            for raw_alg, raw_val in raw_multi.items():
                try:
                    alg, hex_val = split_tagged_digest(str(raw_val), grid=cfg)
                    if alg != str(raw_alg).strip().lower():
                        errors.append(f"algorithm_key_mismatch:{key}")
                        continue
                    digests[alg] = f"{alg}:{hex_val}"
                except ValueError:
                    errors.append(f"invalid_digest:{key}")
        single = row.get("digest")
        if single:
            try:
                alg, hex_val = split_tagged_digest(str(single), grid=cfg)
                digests.setdefault(alg, f"{alg}:{hex_val}")
            except ValueError:
                errors.append(f"invalid_digest:{key}")
        if digests:
            out[key] = digests
        else:
            errors.append(f"missing_digest:{key}")
    return (out, errors)


def _compare_corpus_maps(
    primary_map: Mapping[str, Mapping[str, str]],
    replica_map: Mapping[str, Mapping[str, str]],
    require_all_algorithms: bool,
) -> Tuple[int, int, List[str]]:
    total = len(primary_map)
    if total == 0:
        return (0, 0, [])
    matched = 0
    drifted: List[str] = []
    for key, p_digests in sorted(primary_map.items()):
        r_digests = replica_map.get(key)
        if not r_digests:
            drifted.append(key)
            continue
        if require_all_algorithms:
            ok = all(
                alg in r_digests and hmac.compare_digest(r_digests[alg], p_val)
                for alg, p_val in p_digests.items()
            )
        else:
            ok = any(
                alg in r_digests and hmac.compare_digest(r_digests[alg], p_val)
                for alg, p_val in p_digests.items()
            )
        if ok:
            matched += 1
        else:
            drifted.append(key)
    return (matched, total, drifted)


def evaluate_multi_silo_replica_parity(
    primary_silo: Mapping[str, Any],
    replica_silos: Sequence[Mapping[str, Any]],
    *,
    required_quorum: Optional[int] = None,
    usable_confidence_floor_0_100: Optional[float] = None,
    strict: bool = False,
    require_all_algorithms: Optional[bool] = None,
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify Multi-Silo Org Brain and Computer-Use action-tape replica parity with 0-100 analog confidence and RFC 8785 JCS receipt."""
    cfg = grid or load_grid()
    quorum = int(required_quorum if required_quorum is not None else _param(cfg, "required_replica_quorum"))
    if quorum < 1:
        raise ValueError("required_quorum must be >= 1.")

    scale_max = float(_param(cfg, "analog_scale_max"))
    round_digits = int(_param(cfg, "analog_round_digits"))
    hex_len = int(_param(cfg, "tape_hash_hex_length"))
    verified_tokens = {str(tok).lower() for tok in _param(cfg, "verified_status_tokens")}
    strict_all_algs = bool(
        _param(cfg, "pre_delete_require_all_algorithms")
        if require_all_algorithms is None
        else require_all_algorithms
    )

    floor_param = cfg["parameters"]["usable_replica_confidence_floor_0_100"]
    strict_floor = float(_param(cfg, "strict_replica_confidence_floor_0_100"))
    if usable_confidence_floor_0_100 is not None:
        raw_floor = float(usable_confidence_floor_0_100)
        usable_floor = round(
            _clamp(raw_floor, float(floor_param["low"]), float(floor_param["high"])),
            round_digits,
        )
    elif strict:
        usable_floor = round(strict_floor, round_digits)
    else:
        usable_floor = round(float(floor_param["active"]), round_digits)

    w_manifest = float(_param(cfg, "silo_weight_manifest_parity"))
    w_quorum = float(_param(cfg, "silo_weight_quorum_coverage"))
    w_tape = float(_param(cfg, "silo_weight_tape_chain_integrity"))
    weight_sum = w_manifest + w_quorum + w_tape

    primary_id = str(primary_silo.get("silo_id") or primary_silo.get("store_id") or "primary").strip().lower()
    primary_map, primary_corpus_errors = _extract_silo_digests(primary_silo, cfg)

    primary_tape_steps = primary_silo.get("action_tape")
    primary_has_tape = isinstance(primary_tape_steps, Sequence) and not isinstance(primary_tape_steps, (str, bytes))
    if primary_has_tape:
        primary_tape_check = verify_action_tape_chain(primary_tape_steps, grid=cfg)
        primary_tape_valid = bool(primary_tape_check["chain_valid"])
        primary_tape_head = str(primary_tape_check["tape_head_sha256"])
        primary_tape_steps_count = int(primary_tape_check["step_count"])
    else:
        primary_tape_head = str(primary_silo.get("tape_head_sha256") or "").strip()
        primary_tape_valid = True
        primary_tape_steps_count = 0

    primary_corrupted = (not primary_tape_valid) or bool(primary_corpus_errors)

    seen_silos = set()
    ignored_silos: List[Dict[str, str]] = []
    replica_reports: List[Dict[str, Any]] = []
    fully_verified_silos: List[str] = []
    manifest_ratios: List[float] = []
    tape_ratios: List[float] = []

    for rep in replica_silos:
        if not isinstance(rep, Mapping):
            ignored_silos.append({"silo_id": "unknown", "reason": "non_mapping_replica"})
            continue
        raw_id = str(rep.get("silo_id") or rep.get("store_id") or "").strip()
        norm_id = raw_id.lower()
        status = str(rep.get("status") or "").strip().lower()

        if not norm_id:
            ignored_silos.append({"silo_id": "", "reason": "missing_silo_id"})
            continue
        if norm_id == primary_id:
            ignored_silos.append({"silo_id": raw_id, "reason": "matches_primary_silo"})
            continue
        if norm_id in seen_silos:
            ignored_silos.append({"silo_id": raw_id, "reason": "duplicate_silo_id"})
            continue
        if status not in verified_tokens:
            ignored_silos.append({"silo_id": raw_id, "reason": f"unverified_status:{status or 'blank'}"})
            continue
        seen_silos.add(norm_id)

        rep_map, rep_corpus_errors = _extract_silo_digests(rep, cfg)
        matched_artifacts, total_artifacts, drifted_artifacts = _compare_corpus_maps(
            primary_map, rep_map, strict_all_algs
        )
        manifest_ratio = (
            1.0
            if total_artifacts == 0 and not rep_corpus_errors
            else (0.0 if total_artifacts == 0 else float(matched_artifacts) / float(total_artifacts))
        )

        rep_tape_steps = rep.get("action_tape")
        rep_has_tape = isinstance(rep_tape_steps, Sequence) and not isinstance(rep_tape_steps, (str, bytes))
        if rep_has_tape:
            rep_tape_check = verify_action_tape_chain(rep_tape_steps, grid=cfg)
            rep_tape_chain_valid = bool(rep_tape_check["chain_valid"])
            rep_tape_head = str(rep_tape_check["tape_head_sha256"])
        else:
            rep_tape_chain_valid = True
            rep_tape_head = str(rep.get("tape_head_sha256") or "").strip()

        if primary_tape_head:
            tape_head_match = bool(
                rep_tape_chain_valid
                and rep_tape_head
                and hmac.compare_digest(rep_tape_head, primary_tape_head)
            )
        else:
            tape_head_match = rep_tape_chain_valid

        tape_ratio = 1.0 if tape_head_match else 0.0
        manifest_ratios.append(manifest_ratio)
        tape_ratios.append(tape_ratio)

        silo_full_parity = (
            (not rep_corpus_errors)
            and (matched_artifacts == total_artifacts)
            and tape_head_match
        )
        if silo_full_parity:
            fully_verified_silos.append(norm_id)

        replica_reports.append({
            "silo_id": norm_id,
            "status": status,
            "matched_artifacts": matched_artifacts,
            "total_artifacts": total_artifacts,
            "drifted_artifacts": drifted_artifacts,
            "manifest_parity_0_100": round(manifest_ratio * scale_max, round_digits),
            "tape_chain_valid": rep_tape_chain_valid,
            "tape_head_match": tape_head_match,
            "full_parity": silo_full_parity,
            "corpus_errors": rep_corpus_errors,
        })

    distinct_verified_count = len(fully_verified_silos)
    quorum_met = distinct_verified_count >= quorum

    avg_manifest_ratio = (
        sum(manifest_ratios) / float(len(manifest_ratios)) if manifest_ratios else 0.0
    )
    avg_tape_ratio = (
        sum(tape_ratios) / float(len(tape_ratios)) if tape_ratios else 0.0
    )
    quorum_ratio = _clamp(float(distinct_verified_count) / float(quorum), 0.0, 1.0)

    if primary_corrupted or not replica_reports:
        replica_confidence = 0.0
    else:
        blended = (
            (w_manifest * avg_manifest_ratio)
            + (w_quorum * quorum_ratio)
            + (w_tape * avg_tape_ratio)
        ) / weight_sum
        replica_confidence = round(_clamp(blended * scale_max, 0.0, scale_max), round_digits)

    confidence_margin = round(replica_confidence - usable_floor, round_digits)
    meets_usable_floor = (not primary_corrupted) and (replica_confidence >= usable_floor)

    reasons: List[str] = []
    if not primary_tape_valid:
        reasons.append("primary_action_tape_chain_corrupted")
    if primary_corpus_errors:
        reasons.append("primary_corpus_manifest_errors")
    if not replica_reports:
        reasons.append("no_eligible_off_primary_replicas")
    if not quorum_met:
        reasons.append(f"insufficient_full_parity_silos:{distinct_verified_count}<{quorum}")
    if not meets_usable_floor:
        reasons.append(f"below_usable_confidence_floor:{replica_confidence}<{usable_floor}")

    if primary_corrupted or not replica_reports or replica_confidence == 0.0:
        parity_verdict = "parity_failed_block"
    elif meets_usable_floor and quorum_met:
        parity_verdict = "verified_parity"
    else:
        parity_verdict = "degraded_partial_parity"

    body: Dict[str, Any] = {
        "schema_id": str(_param(cfg, "silo_parity_schema_id")),
        "grid_schema_id": str(cfg["schema_id"]),
        "primary_silo_id": primary_id,
        "primary_artifact_count": len(primary_map),
        "primary_tape_step_count": primary_tape_steps_count,
        "primary_tape_chain_valid": primary_tape_valid,
        "primary_tape_head_sha256": primary_tape_head,
        "required_quorum": quorum,
        "distinct_full_parity_silos": sorted(fully_verified_silos),
        "distinct_full_parity_count": distinct_verified_count,
        "quorum_met": quorum_met,
        "analog_replica_confidence_0_100": replica_confidence,
        "usable_confidence_floor_0_100": usable_floor,
        "confidence_margin_vs_floor": confidence_margin,
        "meets_usable_confidence_floor": meets_usable_floor,
        "manifest_parity_component_0_100": round(avg_manifest_ratio * scale_max, round_digits),
        "quorum_coverage_component_0_100": round(quorum_ratio * scale_max, round_digits),
        "tape_integrity_component_0_100": round(avg_tape_ratio * scale_max, round_digits),
        "parity_verdict": parity_verdict,
        "reasons": reasons,
        "replica_reports": replica_reports,
        "ignored_silos": ignored_silos,
    }
    receipt_sha = jcs_sha256(body, grid=cfg)[:hex_len]
    return {**body, "receipt_sha256": receipt_sha}


def verify_silo_parity_receipt(
    receipt: Mapping[str, Any],
    *,
    grid: Optional[Dict[str, Any]] = None,
) -> bool:
    """Return True iff the parity receipt matches its embedded RFC 8785 JCS SHA-256 digest."""
    cfg = grid or load_grid()
    return verify_jcs_receipt(receipt, hash_field="receipt_sha256", grid=cfg)
