"""Grid-governed mount headroom evaluation and replica ledger auditing."""

from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


def load_grid(grid_path: Optional[str | Path] = None) -> Dict[str, Any]:
    path = Path(grid_path) if grid_path else Path(__file__).parent / "data" / "verifier_grid.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _axis(grid: Dict[str, Any], key: str) -> Any:
    return grid["parameters"][key]["active"]


def audit_mount_headroom(
    mount_paths: Sequence[str],
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    cfg = grid or load_grid()
    warn_bytes = int(_axis(cfg, "min_free_bytes_warn"))
    block_bytes = int(_axis(cfg, "min_free_bytes_block"))
    results: List[Dict[str, Any]] = []
    blocked_any = False

    for mp in mount_paths:
        path = Path(mp)
        if not path.exists():
            results.append({"mount": mp, "status": "missing", "free_bytes": 0, "total_bytes": 0})
            continue
        usage = shutil.disk_usage(path)
        if usage.free < block_bytes:
            status = "block_writes"
            blocked_any = True
        elif usage.free < warn_bytes:
            status = "warn_low_space"
        else:
            status = "healthy"
        results.append(
            {
                "mount": mp,
                "status": status,
                "free_bytes": usage.free,
                "total_bytes": usage.total,
            }
        )

    return {
        "schema_id": "universal.mount_headroom_report.v1",
        "blocked_any": blocked_any,
        "mounts": results,
    }


def audit_sync_ledger(
    entries: Sequence[Dict[str, Any]],
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    cfg = grid or load_grid()
    verified_tokens = set(str(x).lower() for x in _axis(cfg, "verified_status_tokens"))
    retry_tokens = set(str(x).lower() for x in _axis(cfg, "retry_status_tokens"))
    counts: Counter[str] = Counter()
    needs_attention: List[Dict[str, Any]] = []

    for row in entries:
        status = str(row.get("status") or row.get("state") or "unknown").strip().lower()
        counts[status] += 1
        if status in retry_tokens or status not in verified_tokens:
            needs_attention.append(
                {
                    "id": str(row.get("id") or row.get("key") or row.get("name") or "unnamed"),
                    "status": status,
                }
            )

    return {
        "schema_id": "universal.replica_ledger_audit.v1",
        "total_entries": len(entries),
        "status_counts": dict(counts),
        "verified_total": sum(v for k, v in counts.items() if k in verified_tokens),
        "needs_attention_count": len(needs_attention),
        "needs_attention": needs_attention,
    }
