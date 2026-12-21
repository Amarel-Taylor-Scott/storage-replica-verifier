"""Fail-closed N-replica quorum delete-safety gate."""

from __future__ import annotations

import hmac
from typing import Any, Dict, List, Optional, Sequence, Set

from .manifests import split_tagged_digest
from .verifier import load_grid


def _axis(grid: Dict[str, Any], key: str) -> Any:
    return grid["parameters"][key]["active"]


def evaluate_reclaim_quorum(
    expected_digest: str,
    replica_records: Sequence[Dict[str, Any]],
    *,
    source_store_id: Optional[str] = None,
    required_quorum: Optional[int] = None,
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Authorize source reclaim ONLY when >= required distinct verified stores hold the exact digest."""
    cfg = grid or load_grid()
    quorum = int(required_quorum if required_quorum is not None else _axis(cfg, "required_replica_quorum"))
    if quorum < 1:
        raise ValueError("required_quorum must be >= 1.")
    verified_tokens = {str(x).lower() for x in _axis(cfg, "verified_status_tokens")}

    reasons: List[str] = []
    try:
        expected_alg, expected_hex = split_tagged_digest(expected_digest, grid=cfg)
    except ValueError as exc:
        return {
            "schema_id": "universal.replica_reclaim_quorum.v1",
            "eligible_for_reclaim": False,
            "expected_digest": expected_digest,
            "required_quorum": quorum,
            "distinct_verified_stores": [],
            "verified_store_count": 0,
            "rejected_records": [],
            "reasons": [f"invalid_expected_digest:{exc}"],
        }

    src_norm = source_store_id.strip().lower() if source_store_id else None
    verified_stores: Set[str] = set()
    rejected: List[Dict[str, str]] = []

    for rec in replica_records:
        if not isinstance(rec, dict):
            rejected.append({"store_id": "unknown", "reason": "non_dict_record"})
            continue
        store_raw = str(rec.get("store_id") or "").strip()
        store_norm = store_raw.lower()
        status = str(rec.get("status") or "").strip().lower()
        rec_digest = str(rec.get("digest") or "").strip()

        if not store_norm:
            rejected.append({"store_id": "", "reason": "missing_store_id"})
            continue
        if src_norm and store_norm == src_norm:
            rejected.append({"store_id": store_raw, "reason": "matches_source_store"})
            continue
        if status not in verified_tokens:
            rejected.append({"store_id": store_raw, "reason": f"unverified_status:{status or 'blank'}"})
            continue
        try:
            rec_alg, rec_hex = split_tagged_digest(rec_digest, grid=cfg)
        except ValueError:
            rejected.append({"store_id": store_raw, "reason": "malformed_replica_digest"})
            continue
        if rec_alg != expected_alg:
            rejected.append({"store_id": store_raw, "reason": "algorithm_mismatch"})
            continue
        if not hmac.compare_digest(rec_hex, expected_hex):
            rejected.append({"store_id": store_raw, "reason": "digest_mismatch"})
            continue
        verified_stores.add(store_norm)

    eligible = len(verified_stores) >= quorum
    if not eligible:
        reasons.append(f"insufficient_verified_replicas:{len(verified_stores)}<{quorum}")

    return {
        "schema_id": "universal.replica_reclaim_quorum.v1",
        "eligible_for_reclaim": eligible,
        "expected_digest": f"{expected_alg}:{expected_hex}",
        "required_quorum": quorum,
        "distinct_verified_stores": sorted(verified_stores),
        "verified_store_count": len(verified_stores),
        "rejected_records": rejected,
        "reasons": reasons,
    }


def _extract_entry_digests(
    entry: Dict[str, Any],
    cfg: Dict[str, Any],
) -> Dict[str, str]:
    digests: Dict[str, str] = {}
    raw_multi = entry.get("digests")
    if isinstance(raw_multi, dict):
        for raw_alg, raw_val in raw_multi.items():
            alg, hex_val = split_tagged_digest(str(raw_val), grid=cfg)
            if alg != str(raw_alg).strip().lower():
                raise ValueError(f"Mismatched algorithm key '{raw_alg}' vs tagged '{alg}'.")
            digests[alg] = f"{alg}:{hex_val}"
    single = entry.get("digest")
    if single:
        alg, hex_val = split_tagged_digest(str(single), grid=cfg)
        digests.setdefault(alg, f"{alg}:{hex_val}")
    if not digests:
        raise ValueError("Entry contains no valid tagged digests.")
    return digests


def evaluate_pre_delete_quorum_gate(
    source_manifest: Dict[str, Any],
    replica_manifests: Sequence[Dict[str, Any]],
    *,
    source_store_id: str,
    required_quorum: Optional[int] = None,
    now_epoch_sec: Optional[float] = None,
    min_quiet_seconds: Optional[int] = None,
    require_all_algorithms: Optional[bool] = None,
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Fail-closed tree-level N-replica quorum pre-delete gate with multi-digest and quiet-age checks."""
    cfg = grid or load_grid()
    quorum = int(required_quorum if required_quorum is not None else _axis(cfg, "required_replica_quorum"))
    if quorum < 1:
        raise ValueError("required_quorum must be >= 1.")
    quiet_sec = int(
        min_quiet_seconds if min_quiet_seconds is not None else _axis(cfg, "min_quiet_seconds_before_delete")
    )
    if quiet_sec < 0:
        raise ValueError("min_quiet_seconds must be >= 0.")
    strict_all_algs = bool(
        _axis(cfg, "pre_delete_require_all_algorithms")
        if require_all_algorithms is None
        else require_all_algorithms
    )
    ns_per_sec = int(_axis(cfg, "ns_per_second"))
    verified_tokens = {str(x).lower() for x in _axis(cfg, "verified_status_tokens")}
    src_norm = source_store_id.strip().lower()
    if not src_norm:
        raise ValueError("source_store_id must be non-empty.")

    reasons: List[str] = []
    source_entries = list(source_manifest.get("entries") or [])
    if source_manifest.get("io_errors"):
        reasons.append("source_manifest_has_io_errors")
    if not source_entries:
        reasons.append("source_manifest_empty")

    # Index eligible verified off-source replica manifests by store_id -> rel_path -> row
    indexed_replicas: Dict[str, Dict[str, Dict[str, Any]]] = {}
    ignored_stores: List[Dict[str, str]] = []
    for rep in replica_manifests:
        if not isinstance(rep, dict):
            ignored_stores.append({"store_id": "unknown", "reason": "non_dict_replica"})
            continue
        store_raw = str(rep.get("store_id") or "").strip()
        store_norm = store_raw.lower()
        status = str(rep.get("status") or "").strip().lower()
        if not store_norm:
            ignored_stores.append({"store_id": "", "reason": "missing_store_id"})
            continue
        if store_norm == src_norm:
            ignored_stores.append({"store_id": store_raw, "reason": "matches_source_store"})
            continue
        if status not in verified_tokens:
            ignored_stores.append({"store_id": store_raw, "reason": f"unverified_status:{status or 'blank'}"})
            continue
        inner = rep.get("manifest") if isinstance(rep.get("manifest"), dict) else rep
        if inner.get("io_errors"):
            ignored_stores.append({"store_id": store_raw, "reason": "replica_manifest_has_io_errors"})
            continue
        rows = inner.get("entries") or []
        by_path: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            if isinstance(row, dict) and row.get("rel_path"):
                by_path[str(row["rel_path"])] = row
        indexed_replicas[store_norm] = by_path

    verified_file_count = 0
    blocked_files: List[Dict[str, Any]] = []
    per_file_summary: List[Dict[str, Any]] = []

    for src_row in source_entries:
        rel_path = str(src_row.get("rel_path") or "")
        src_size = int(src_row.get("size_bytes", -1))
        file_block_reasons: List[str] = []

        if now_epoch_sec is not None and quiet_sec > 0 and "mtime_ns" in src_row:
            age_sec = float(now_epoch_sec) - (float(src_row["mtime_ns"]) / float(ns_per_sec))
            if age_sec < float(quiet_sec):
                file_block_reasons.append("active_writer_quiet_window_not_met")

        try:
            src_digests = _extract_entry_digests(src_row, cfg)
        except ValueError as exc:
            file_block_reasons.append(f"invalid_source_digest:{exc}")
            src_digests = {}

        matched_stores: List[str] = []
        if src_digests:
            for store_norm, rep_by_path in sorted(indexed_replicas.items()):
                rep_row = rep_by_path.get(rel_path)
                if rep_row is None:
                    continue
                rep_size = int(rep_row.get("size_bytes", -1))
                if src_size >= 0 and rep_size != src_size:
                    continue
                try:
                    rep_digests = _extract_entry_digests(rep_row, cfg)
                except ValueError:
                    continue
                if strict_all_algs:
                    all_match = all(
                        alg in rep_digests and hmac.compare_digest(rep_digests[alg], src_val)
                        for alg, src_val in src_digests.items()
                    )
                else:
                    all_match = any(
                        alg in rep_digests and hmac.compare_digest(rep_digests[alg], src_val)
                        for alg, src_val in src_digests.items()
                    )
                if all_match:
                    matched_stores.append(store_norm)

        if len(matched_stores) < quorum:
            file_block_reasons.append(f"insufficient_verified_replicas:{len(matched_stores)}<{quorum}")

        file_ok = not file_block_reasons
        if file_ok:
            verified_file_count += 1
        else:
            blocked_files.append(
                {
                    "rel_path": rel_path,
                    "verified_store_count": len(matched_stores),
                    "distinct_verified_stores": matched_stores,
                    "reasons": file_block_reasons,
                }
            )
        per_file_summary.append(
            {
                "rel_path": rel_path,
                "safe_to_delete": file_ok,
                "verified_store_count": len(matched_stores),
                "distinct_verified_stores": matched_stores,
                "algorithms_checked": sorted(src_digests.keys()),
            }
        )

    if blocked_files:
        reasons.append(f"blocked_files_present:{len(blocked_files)}")
    safe_to_delete = (not reasons) and (len(source_entries) > 0) and (verified_file_count == len(source_entries))

    return {
        "schema_id": "universal.replica_pre_delete_quorum_gate.v1",
        "safe_to_delete": safe_to_delete,
        "source_store_id": src_norm,
        "required_quorum": quorum,
        "require_all_algorithms": strict_all_algs,
        "total_source_files": len(source_entries),
        "verified_file_count": verified_file_count,
        "blocked_file_count": len(blocked_files),
        "blocked_files": blocked_files,
        "ignored_stores": ignored_stores,
        "per_file_summary": per_file_summary,
        "reasons": reasons,
    }
