"""CLI entrypoint for read-only storage headroom and replica ledger audits."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

from .verifier import audit_mount_headroom, audit_sync_ledger, load_grid


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only storage headroom and replica ledger auditor.")
    parser.add_argument("--mounts", nargs="*", default=[], help="Mount paths to evaluate.")
    parser.add_argument("--ledger-json", help="Optional JSON ledger file to audit.")
    parser.add_argument("--grid", help="Optional path to verifier_grid.json.")
    args = parser.parse_args()

    grid = load_grid(args.grid)
    report: Dict[str, Any] = {}
    if args.mounts:
        report["headroom"] = audit_mount_headroom(args.mounts, grid=grid)
    if args.ledger_json:
        raw = json.loads(Path(args.ledger_json).read_text(encoding="utf-8"))
        entries: List[Dict[str, Any]] = []
        if isinstance(raw, list):
            entries = raw
        elif isinstance(raw, dict):
            for key in ("entries", "items", "jobs", "lanes"):
                if isinstance(raw.get(key), list):
                    entries = raw[key]
                    break
            else:
                entries = [
                    {"id": k, **(v if isinstance(v, dict) else {"status": str(v)})}
                    for k, v in raw.items()
                ]
        report["ledger"] = audit_sync_ledger(entries, grid=grid)
    indent = int(grid["parameters"]["json_indent_spaces"]["active"])
    print(json.dumps(report, indent=indent))
    blocked = bool(report.get("headroom", {}).get("blocked_any", False))
    attention = int(report.get("ledger", {}).get("needs_attention_count", 0)) > 0
    return 1 if (blocked or attention) else 0


if __name__ == "__main__":
    raise SystemExit(main())
