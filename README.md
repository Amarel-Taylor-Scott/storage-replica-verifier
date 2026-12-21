# storage-replica-verifier

Pure-stdlib, read-only storage safety, backup quorum, and Multi-Silo Org Brain + Computer-Use action-tape replica parity toolkit (MIT, Python 3.10+).

## Capabilities (`v0.4.0`)

1. **Multi-Silo Org Brain & Computer-Use Action-Tape Replica Parity (`silo_tape_parity.py`, `jcs.py`)**:
   - Verifies Multi-Silo corpus manifest digests (`sha256` + `blake2b`) and RFC 8785 JCS hash-chained Computer-Use action tapes (`seal_action_tape_steps`, `verify_action_tape_chain`) across independent off-primary silos (`evaluate_multi_silo_replica_parity`).
   - Computes continuous `0-100` analog replica confidence against a grid-governed usable floor (`70.0` default, `85.0` strict), fails closed on corrupted primary tapes (`0.0`), rejects duplicate/source/unverified silos, and seals every verdict with a tamper-evident **RFC 8785 JCS SHA-256 receipt** (`verify_silo_parity_receipt`).
2. **Mount headroom guardrails** (`audit_mount_headroom`) configured via `verifier_grid.json` (`healthy`, `warn_low_space`, `block_writes`, `missing`, `io_error`).
3. **Replica sync ledger auditing** (`audit_sync_ledger`) bucketing verified, retry-pending, and failed/unknown jobs.
4. **Symlink-safe streaming single-pass SHA-256/BLAKE2b & HASHDEEP-1.0 manifests** (`build_tree_manifest`, `build_hashdeep_manifest`, `digest_file_multi_streaming`, `format_hashdeep_v1`, `parse_hashdeep_v1`, `verify_manifest_against_tree`, `format_hashdeep_csv`):
   - Computes both `sha256` and `blake2b` in a single streaming `O_NOFOLLOW` pass, emits and parses `%%%% HASHDEEP-1.0` headers, enforces `-xdev` (`same_filesystem=True`), uses constant-time `hmac.compare_digest`, and neutralizes CSV formulas.
5. **Read-only integrity tool output parsers** (`parse_tool_output`): `rclone_check`, `restic_check`, `kopia_verify`, `zpool_status`, and `btrfs_scrub`.
6. **Fail-closed N-replica quorum & tree-level pre-delete gate** (`evaluate_reclaim_quorum`, `evaluate_pre_delete_quorum_gate`): refuses delete/reclaim unless every source file satisfies `>= required_replica_quorum` distinct verified off-source stores across all required cryptographic algorithms (`sha256` + `blake2b`) and passes the active-writer quiet age window (`min_quiet_seconds_before_delete`).

## Multi-Silo & Action-Tape Parity Quickstart

```python
from storage_replica_verifier import (
    evaluate_multi_silo_replica_parity,
    seal_action_tape_steps,
    verify_silo_parity_receipt,
)

tape = seal_action_tape_steps([
    {"action": "click", "som_mark_id": "2", "step_confidence_0_100": 92.0},
    {"action": "verify", "step_confidence_0_100": 96.0},
])
primary = {
    "silo_id": "primary_nvme",
    "corpus_entries": [{"rel_path": "org_brain/index.json", "digest": "sha256:" + ("a" * 64)}],
    "action_tape": tape,
}
replicas = [
    {"silo_id": "drive_mirror", "status": "verified", "corpus_entries": primary["corpus_entries"], "action_tape": tape},
    {"silo_id": "r2_vault", "status": "synced", "corpus_entries": primary["corpus_entries"], "action_tape": tape},
]
receipt = evaluate_multi_silo_replica_parity(primary, replicas)
assert receipt["analog_replica_confidence_0_100"] == 100.0
assert receipt["usable_confidence_floor_0_100"] == 70.0
assert receipt["parity_verdict"] == "verified_parity"
assert verify_silo_parity_receipt(receipt) is True
```

## CLI Examples

```bash
storage-replica-verifier --mounts / /tmp
storage-replica-verifier --manifest-build ./archive --manifest-format hashdeep_v1
storage-replica-verifier --manifest-build ./archive --manifest-format dual_json
storage-replica-verifier --manifest-verify manifest.json --verify-root ./archive
storage-replica-verifier --parse-tool rclone_check --tool-output check.log
storage-replica-verifier --quorum-json reclaim_check.json
storage-replica-verifier --pre-delete-gate-json pre_delete_gate.json
storage-replica-verifier --silo-parity-json silo_parity.json > parity_receipt.json
storage-replica-verifier --verify-receipt parity_receipt.json
```

All tuning parameters live inside `src/storage_replica_verifier/data/verifier_grid.json` (AST-gated for zero hardcoded magic literals).

## Ecosystem & Free Hosted Org Brain

- **Open-Core Analog Org Brain Generator:** [Amarel-Taylor-Scott/org-brain-generator](https://github.com/Amarel-Taylor-Scott/org-brain-generator)
- **Free Computer-Use Org Brain Overview:** [teleionlabs.com/computer-use](https://teleionlabs.com/computer-use)
- **Interactive Computer-Use Journey Studio Playground:** [amarel-taylor-scott.github.io/playgrounds/computer-use-journey-studio](https://amarel-taylor-scott.github.io/playgrounds/computer-use-journey-studio/)
- **Free One-Click Remote MCP Org Brain:** [app.teleionlabs.com/start](https://app.teleionlabs.com/start)
- **Reference Artifacts:** [SKILL.md](SKILL.md) | [llms.txt](llms.txt) | [ATTRIBUTION_AND_PRIOR_ART.md](ATTRIBUTION_AND_PRIOR_ART.md)

## License

MIT License. See [LICENSE](LICENSE).
