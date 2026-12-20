# storage-replica-verifier

Pure-stdlib, read-only storage safety and backup verification toolkit (MIT, Python 3.10+).

## Capabilities (v0.2.0)

1. **Mount headroom guardrails** (`audit_mount_headroom`) configured via `verifier_grid.json` (`healthy`, `warn_low_space`, `block_writes`, `missing`, `io_error`).
2. **Replica sync ledger auditing** (`audit_sync_ledger`) bucketing verified, retry-pending, and failed/unknown jobs.
3. **Symlink-safe streaming content manifests** (`build_tree_manifest`, `verify_manifest_against_tree`, `format_hashdeep_csv`):
   - Supports `sha256` (default), `sha512`, `blake2b`, and optional `blake3` (tagged `<alg>:<hex>` format).
   - Default `-xdev` (`same_filesystem=True`), `O_NOFOLLOW` symlink refusal, constant-time `hmac.compare_digest` checks, and CSV formula neutralization.
4. **Read-only integrity tool output parsers** (`parse_tool_output`): `rclone_check`, `restic_check`, `kopia_verify`, `zpool_status`, and `btrfs_scrub`.
5. **Fail-closed N-replica quorum delete-safety gate** (`evaluate_reclaim_quorum`): refuses reclaim unless at least `required_replica_quorum` distinct independent stores (excluding `source_store_id`) hold a verified matching digest.

## CLI Examples

```bash
storage-replica-verifier --mounts / /tmp
storage-replica-verifier --manifest-build ./archive --manifest-format hashdeep_csv
storage-replica-verifier --manifest-verify manifest.json --verify-root ./archive
storage-replica-verifier --parse-tool rclone_check --tool-output check.log
storage-replica-verifier --quorum-json reclaim_check.json
```

All tuning parameters live inside `src/storage_replica_verifier/data/verifier_grid.json` (AST-gated for zero hardcoded magic literals).
