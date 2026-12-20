---
name: storage-replica-verifier
description: Pure-stdlib, read-only storage headroom checker, symlink-safe streaming manifest builder/verifier, integrity tool output parser, and fail-closed N-replica quorum delete gate.
---

# storage-replica-verifier

Audit mount free-space headroom, replica sync ledgers, streaming content manifests (`sha256`, `sha512`, `blake2b`, optional `blake3`), backup/filesystem tool logs, and delete-safety quorum checks without mutating archives.

## Guardrails
- Keep operations strictly read-only; refuse symlink traversal (`O_NOFOLLOW`) and cross-filesystem descent (`same_filesystem=True`) by default.
- Never approve reclaim unless `evaluate_reclaim_quorum` finds at least `required_replica_quorum` distinct independent stores (excluding `source_store_id`) holding a verified matching digest.
- Neutralize spreadsheet formulas when exporting `hashdeep_csv` and verify digests in constant time via `hmac.compare_digest`.
- Store all tuning parameters in `src/storage_replica_verifier/data/verifier_grid.json` (AST-gated against hardcoded magic literals).

## Workflow
1. Install editable (optional): `pip install -e .`.
2. Check mount headroom: `storage-replica-verifier --mounts / /tmp`.
3. Build or verify a streaming content manifest: `storage-replica-verifier --manifest-build ./archive --manifest-format hashdeep_csv` and `storage-replica-verifier --manifest-verify manifest.json --verify-root ./archive`.
4. Parse read-only tool logs (`rclone_check`, `restic_check`, `kopia_verify`, `zpool_status`, `btrfs_scrub`): `storage-replica-verifier --parse-tool rclone_check --tool-output check.log`.
5. Run the fail-closed N-replica quorum gate: `storage-replica-verifier --quorum-json reclaim_check.json`.
6. Execute unit tests: `PYTHONPATH=src python3 -m pytest -q tests/test_verifier.py`.
