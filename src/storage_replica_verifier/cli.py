"""CLI entrypoint for read-only storage headroom, manifests, tool parsers, and replica quorum checks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

from .manifests import (
    build_hashdeep_manifest,
    build_tree_manifest,
    format_hashdeep_csv,
    format_hashdeep_v1,
    verify_manifest_against_tree,
)
from .parsers import TOOL_PARSERS, parse_tool_output
from .quorum import evaluate_pre_delete_quorum_gate, evaluate_reclaim_quorum
from .silo_tape_parity import (
    evaluate_multi_silo_replica_parity,
    verify_silo_parity_receipt,
)
from .verifier import audit_mount_headroom, audit_sync_ledger, load_grid


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only storage headroom, streaming manifest, tool-report parser, and N-replica quorum verifier."
    )
    parser.add_argument("--mounts", nargs="*", default=[], help="Mount paths to evaluate.")
    parser.add_argument("--ledger-json", help="Optional JSON ledger file to audit.")
    parser.add_argument("--manifest-build", help="Directory to scan into a streaming content-digest manifest.")
    parser.add_argument("--manifest-format", choices=["json", "hashdeep_csv", "hashdeep_v1", "dual_json"], default="json", help="Output format for --manifest-build.")
    parser.add_argument("--manifest-algorithm", help="Hash algorithm override (sha256, sha512, blake2b, blake3).")
    parser.add_argument("--allow-cross-device", action="store_true", help="Allow crossing mount boundaries during --manifest-build.")
    parser.add_argument("--manifest-verify", help="Existing manifest JSON file to verify.")
    parser.add_argument("--verify-root", help="Target directory for --manifest-verify.")
    parser.add_argument("--parse-tool", choices=sorted(TOOL_PARSERS.keys()), help="Parse output from an external integrity tool.")
    parser.add_argument("--tool-output", help="Path to captured stdout/stderr text file for --parse-tool.")
    parser.add_argument("--quorum-json", help="JSON payload containing expected_digest, replicas, optional source_store_id.")
    parser.add_argument("--pre-delete-gate-json", help="JSON payload for tree-level N-replica multi-digest pre-delete quorum gate.")
    parser.add_argument("--silo-parity-json", help="JSON payload for Multi-Silo Org Brain and Computer-Use action-tape 0-100 analog parity check.")
    parser.add_argument("--usable-floor", type=float, default=None, help="Override 0-100 usable replica confidence floor (default: 70.0).")
    parser.add_argument("--strict-parity", action="store_true", help="Use strict 85/100 analog replica confidence floor for --silo-parity-json.")
    parser.add_argument("--verify-receipt", help="Verify an RFC 8785 JCS parity receipt JSON file.")
    parser.add_argument("--grid", help="Optional path to verifier_grid.json.")
    args = parser.parse_args()

    grid = load_grid(args.grid)
    indent = int(grid["parameters"]["json_indent_spaces"]["active"])

    if args.manifest_build and args.manifest_format == "hashdeep_csv":
        manifest = build_tree_manifest(
            args.manifest_build,
            same_filesystem=not args.allow_cross_device,
            algorithm=args.manifest_algorithm,
            grid=grid,
        )
        print(format_hashdeep_csv(manifest, grid=grid), end="")
        return 1 if manifest["io_errors"] else 0

    if args.manifest_build and args.manifest_format == "hashdeep_v1":
        algs = [args.manifest_algorithm] if args.manifest_algorithm else None
        manifest = build_hashdeep_manifest(
            args.manifest_build,
            same_filesystem=not args.allow_cross_device,
            algorithms=algs,
            grid=grid,
        )
        print(format_hashdeep_v1(manifest, grid=grid), end="")
        return 1 if manifest["io_errors"] else 0

    report: Dict[str, Any] = {}
    failed = False

    if args.mounts:
        hr = audit_mount_headroom(args.mounts, grid=grid)
        report["headroom"] = hr
        failed = failed or bool(hr.get("blocked_any", False))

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
        led = audit_sync_ledger(entries, grid=grid)
        report["ledger"] = led
        failed = failed or int(led.get("needs_attention_count", 0)) > 0

    if args.manifest_build:
        if args.manifest_format == "dual_json":
            algs = [args.manifest_algorithm] if args.manifest_algorithm else None
            man = build_hashdeep_manifest(
                args.manifest_build,
                same_filesystem=not args.allow_cross_device,
                algorithms=algs,
                grid=grid,
            )
        else:
            man = build_tree_manifest(
                args.manifest_build,
                same_filesystem=not args.allow_cross_device,
                algorithm=args.manifest_algorithm,
                grid=grid,
            )
        report["manifest"] = man
        failed = failed or bool(man["io_errors"])

    if args.manifest_verify:
        if not args.verify_root:
            raise SystemExit("--manifest-verify requires --verify-root")
        man_in = json.loads(Path(args.manifest_verify).read_text(encoding="utf-8"))
        ver = verify_manifest_against_tree(man_in, args.verify_root, grid=grid)
        report["manifest_verification"] = ver
        failed = failed or (not bool(ver["verified_ok"]))

    if args.parse_tool:
        if not args.tool_output:
            raise SystemExit("--parse-tool requires --tool-output")
        text = Path(args.tool_output).read_text(encoding="utf-8")
        parsed = parse_tool_output(args.parse_tool, text)
        report["tool_check"] = parsed
        failed = failed or (not bool(parsed["healthy"]))

    if args.quorum_json:
        qraw = json.loads(Path(args.quorum_json).read_text(encoding="utf-8"))
        qrep = evaluate_reclaim_quorum(
            str(qraw.get("expected_digest") or ""),
            qraw.get("replicas", []),
            source_store_id=qraw.get("source_store_id"),
            required_quorum=qraw.get("required_quorum"),
            grid=grid,
        )
        report["quorum"] = qrep
        failed = failed or (not bool(qrep["eligible_for_reclaim"]))

    if args.pre_delete_gate_json:
        praw = json.loads(Path(args.pre_delete_gate_json).read_text(encoding="utf-8"))
        prep = evaluate_pre_delete_quorum_gate(
            praw.get("source_manifest", {}),
            praw.get("replica_manifests", []),
            source_store_id=str(praw.get("source_store_id") or ""),
            required_quorum=praw.get("required_quorum"),
            now_epoch_sec=praw.get("now_epoch_sec"),
            min_quiet_seconds=praw.get("min_quiet_seconds"),
            require_all_algorithms=praw.get("require_all_algorithms"),
            grid=grid,
        )
        report["pre_delete_gate"] = prep
        failed = failed or (not bool(prep["safe_to_delete"]))

    if args.silo_parity_json:
        sraw = json.loads(Path(args.silo_parity_json).read_text(encoding="utf-8"))
        srep = evaluate_multi_silo_replica_parity(
            sraw.get("primary_silo", {}),
            sraw.get("replica_silos", []),
            required_quorum=sraw.get("required_quorum"),
            usable_confidence_floor_0_100=args.usable_floor,
            strict=bool(args.strict_parity or sraw.get("strict", False)),
            require_all_algorithms=sraw.get("require_all_algorithms"),
            grid=grid,
        )
        report["silo_parity"] = srep
        failed = failed or (srep["parity_verdict"] != "verified_parity")

    if args.verify_receipt:
        rraw = json.loads(Path(args.verify_receipt).read_text(encoding="utf-8"))
        target = rraw.get("silo_parity") if isinstance(rraw, dict) and isinstance(rraw.get("silo_parity"), dict) else rraw
        ok = verify_silo_parity_receipt(target, grid=grid)
        report["receipt_verification"] = {
            "valid": ok,
            "receipt_sha256": target.get("receipt_sha256") if isinstance(target, dict) else None,
        }
        failed = failed or (not ok)

    print(json.dumps(report, indent=indent))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
