---
name: storage-replica-verifier
description: Pure-stdlib, read-only storage headroom checker, symlink-safe streaming manifest builder/verifier, integrity tool output parser, fail-closed N-replica quorum delete gate, and Multi-Silo Org Brain + Computer-Use action-tape 0-100 analog parity verifier with RFC 8785 JCS receipts.
---

# storage-replica-verifier

Audit mount free-space headroom, replica sync ledgers, streaming content manifests (`sha256`, `sha512`, `blake2b`, optional `blake3`), backup/filesystem tool logs, delete-safety quorum checks, and Multi-Silo Org Brain + Computer-Use action-tape replica parity without mutating archives.

## Guardrails
- Keep operations strictly read-only; refuse symlink traversal (`O_NOFOLLOW`) and cross-filesystem descent (`same_filesystem=True`) by default.
- Never approve reclaim unless `evaluate_reclaim_quorum` finds at least `required_replica_quorum` distinct independent stores (excluding `source_store_id`) holding a verified matching digest.
- Verify Multi-Silo Org Brain + Computer-Use action-tape parity via `evaluate_multi_silo_replica_parity()` against the continuous `0-100` analog confidence scale (`70.0` default usable floor, `85.0` strict), fail closed (`0.0`) on corrupted primary tape chains, and confirm receipt integrity with `verify_silo_parity_receipt()` (RFC 8785 JCS SHA-256).
- Neutralize spreadsheet formulas when exporting `hashdeep_csv` and verify digests in constant time via `hmac.compare_digest`.
- Store all tuning parameters in `src/storage_replica_verifier/data/verifier_grid.json` (AST-gated against hardcoded magic literals).

## Workflow
1. Install editable (optional): `python3 -m pip install --no-build-isolation --no-deps -e .`.
2. Check mount headroom: `storage-replica-verifier --mounts / /tmp`.
3. Build or verify a streaming content manifest: `storage-replica-verifier --manifest-build ./archive --manifest-format hashdeep_v1` and `storage-replica-verifier --manifest-verify manifest.json --verify-root ./archive`.
4. Verify Multi-Silo Org Brain and Computer-Use action-tape parity:
   - `storage-replica-verifier --silo-parity-json silo_parity.json > parity_receipt.json`
   - `storage-replica-verifier --verify-receipt parity_receipt.json`
5. Parse read-only tool logs (`rclone_check`, `restic_check`, `kopia_verify`, `zpool_status`, `btrfs_scrub`): `storage-replica-verifier --parse-tool rclone_check --tool-output check.log`.
6. Execute unit tests: `PYTHONPATH=src python3 -m pytest -q`.
