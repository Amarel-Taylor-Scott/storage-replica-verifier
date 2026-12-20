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
