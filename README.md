# storage-replica-verifier

Pure-stdlib, read-only storage safety and backup verification toolkit (MIT, Python 3.10+).

## Capabilities (v0.3.0)

1. **Mount headroom guardrails** (`audit_mount_headroom`) configured via `verifier_grid.json` (`healthy`, `warn_low_space`, `block_writes`, `missing`, `io_error`).
2. **Replica sync ledger auditing** (`audit_sync_ledger`) bucketing verified, retry-pending, and failed/unknown jobs.
3. **Symlink-safe streaming single-pass SHA-256/BLAKE2b & HASHDEEP-1.0 manifests** (`build_tree_manifest`, `build_hashdeep_manifest`, `digest_file_multi_streaming`, `format_hashdeep_v1`, `parse_hashdeep_v1`, `verify_manifest_against_tree`, `format_hashdeep_csv`):
   - Computes both `sha256` and `blake2b` in a single streaming `O_NOFOLLOW` pass, emits and parses `%%%% HASHDEEP-1.0` headers, enforces `-xdev` (`same_filesystem=True`), uses constant-time `hmac.compare_digest`, and neutralizes CSV formulas.
4. **Read-only integrity tool output parsers** (`parse_tool_output`): `rclone_check`, `restic_check`, `kopia_verify`, `zpool_status`, and `btrfs_scrub`.
5. **Fail-closed N-replica quorum & tree-level pre-delete gate** (`evaluate_reclaim_quorum`, `evaluate_pre_delete_quorum_gate`): refuses delete/reclaim unless every source file satisfies `>= required_replica_quorum` distinct verified off-source stores across all required cryptographic algorithms (`sha256` + `blake2b`) and passes the active-writer quiet age window (`min_quiet_seconds_before_delete`).

## CLI Examples

```bash
storage-replica-verifier --mounts / /tmp
storage-replica-verifier --manifest-build ./archive --manifest-format hashdeep_v1
storage-replica-verifier --manifest-build ./archive --manifest-format dual_json
storage-replica-verifier --manifest-verify manifest.json --verify-root ./archive
storage-replica-verifier --parse-tool rclone_check --tool-output check.log
storage-replica-verifier --quorum-json reclaim_check.json
storage-replica-verifier --pre-delete-gate-json pre_delete_gate.json
```

All tuning parameters live inside `src/storage_replica_verifier/data/verifier_grid.json` (AST-gated for zero hardcoded magic literals).
