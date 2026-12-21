# Attribution, Prior Art, and Originality Notice

This repository contains **original, clean-room Python standard library implementations** released under the MIT License (`LICENSE`). No third-party source code is copied or vendored into `src/` or `config/`.

| Concept Used | Foundational Author(s) / Standard | Reference | Our Implementation |
| :--- | :--- | :--- | :--- |
| Cryptographic Digest Algorithms | NIST; J.-P. Aumasson et al. | FIPS 180-4 (SHA-256/512); RFC 7693 (BLAKE2b); optional BLAKE3 | Tagged `<alg>:<hex>` streaming content manifests with constant-time comparison. |
| `hashdeep`-Compatible Manifest Output | J. Kornblum (`md5deep` / `hashdeep`) | Public `hashdeep` CSV and `HASHDEEP-1.0` conventions | Interoperable manifest export/parsing in `format_hashdeep_csv`, `format_hashdeep_v1`, and `parse_hashdeep_v1` with CSV formula neutralization. |
| Filesystem Traversal & Symlink Safety | POSIX / IEEE Std 1003.1 | `same_filesystem` (`-xdev`) and `O_NOFOLLOW` | Read-only safe manifest generation refusing symlink escape. |
| Quorum Replication Safety | R. Thomas (1979); D. K. Gifford (1979) | Weighted/majority replica agreement concepts | Fail-closed `evaluate_reclaim_quorum`, `evaluate_pre_delete_quorum_gate`, and `evaluate_multi_silo_replica_parity` requiring independent distinct verified stores. |
| JSON Canonicalization Scheme (JCS) | A. Rundgren, B. Jordan, S. Erdtman (2020) | IETF RFC 8785 (*JSON Canonicalization Scheme (JCS)*) | Pure-stdlib UTF-16 code-unit key sorting, ECMAScript number formatting, action-tape hash-chaining, and SHA-256 receipt sealing in `jcs.py` and `silo_tape_parity.py`. |
| External Integrity Tool Formats | `rclone`, `restic`, `kopia`, OpenZFS, `btrfs-progs` | Public CLI stdout conventions (no binaries bundled) | Read-only output parsers (`parse_tool_output`); zero invocation of destructive commands. |

Please report any missing attribution or license notice issue via the repository tracker.
