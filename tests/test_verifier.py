import ast
import json
import subprocess
import sys
from pathlib import Path

from storage_replica_verifier import (
    audit_mount_headroom,
    audit_sync_ledger,
    build_hashdeep_manifest,
    build_tree_manifest,
    digest_file_multi_streaming,
    digest_file_streaming,
    evaluate_pre_delete_quorum_gate,
    evaluate_reclaim_quorum,
    format_hashdeep_csv,
    format_hashdeep_v1,
    load_grid,
    parse_hashdeep_v1,
    parse_tool_output,
    verify_manifest_against_tree,
)

ALLOWED_NUMBERS = {0, 1, -1, 0.0, 1.0}


def test_mount_headroom_and_ledger_audit(tmp_path):
    grid = load_grid()
    rep = audit_mount_headroom([str(tmp_path), str(tmp_path / "does_not_exist")], grid=grid)
    assert rep["mounts"][0]["status"] in {"healthy", "warn_low_space", "block_writes"}
    assert rep["mounts"][1]["status"] == "missing"

    ledger = audit_sync_ledger(
        [
            {"id": "job_a", "status": "VERIFIED"},
            {"id": "job_b", "status": "RETRY_PENDING"},
            {"id": "job_c", "status": "SOURCE_NOT_PRESENT"},
        ],
        grid=grid,
    )
    assert ledger["verified_total"] == 1
    assert ledger["needs_attention_count"] == 2


def test_streaming_manifest_verify_tamper_symlink_and_csv(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "alpha.txt").write_text("hello world\n", encoding="utf-8")
    (data_dir / "=danger.txt").write_text("formula test\n", encoding="utf-8")
    (data_dir / "link.txt").symlink_to(data_dir / "alpha.txt")

    man = build_tree_manifest(data_dir)
    assert man["entry_count"] == 2
    assert "link.txt" in man["skipped_symlinks"]
    assert not man["io_errors"]

    ok = verify_manifest_against_tree(man, data_dir)
    assert ok["verified_ok"] is True
    assert ok["matched"] == 2

    csv_out = format_hashdeep_csv(man)
    assert "'=danger.txt" in csv_out

    # Tamper bytes and confirm verification fails closed
    (data_dir / "alpha.txt").write_text("hello WORLD\n", encoding="utf-8")
    bad = verify_manifest_against_tree(man, data_dir)
    assert bad["verified_ok"] is False
    assert any(m["reason"] == "digest_mismatch" for m in bad["mismatches"])

    # Traversal path rejected
    traversal = {"entries": [{"rel_path": "../escape.txt", "size_bytes": 1, "digest": man["entries"][0]["digest"]}]}
    trav_res = verify_manifest_against_tree(traversal, data_dir)
    assert trav_res["verified_ok"] is False
    assert trav_res["mismatches"][0]["reason"] == "unsafe_rel_path"

    # Multi-algorithm support (blake2b)
    b2_digest, b2_size = digest_file_streaming(data_dir / "alpha.txt", algorithm="blake2b")
    assert b2_digest.startswith("blake2b:")
    assert b2_size == len("hello WORLD\n")


def test_all_five_tool_parsers():
    assert parse_tool_output("rclone_check", "NOTICE: 0 differences found\nNOTICE: 12 matching files\n")["healthy"] is True
    assert parse_tool_output("rclone_check", "ERROR : a.bin: corrupted\nNOTICE: 1 differences found\n")["healthy"] is False

    assert parse_tool_output("restic_check", "using temporary cache\nno errors were found\n")["healthy"] is True
    assert parse_tool_output("restic_check", "Fatal: pack 1234 damaged\n")["healthy"] is False

    assert parse_tool_output("kopia_verify", "Verified 24 objects\n")["healthy"] is True
    assert parse_tool_output("kopia_verify", "Verified 20 objects\nerror reading blob abc\n")["healthy"] is False

    z_ok = "  pool: tank\n state: ONLINE\n  scan: scrub repaired 0B in 00:05:00 with 0 errors\nerrors: No known data errors\n"
    z_bad = "  pool: tank\n state: DEGRADED\nerrors: Permanent errors have been detected\n"
    assert parse_tool_output("zpool_status", z_ok)["healthy"] is True
    assert parse_tool_output("zpool_status", z_bad)["healthy"] is False

    b_ok = "Status: finished\nError summary: no errors found\n"
    b_bad = "Status: finished\nError summary: csum_errors: 2\n"
    assert parse_tool_output("btrfs_scrub", b_ok)["healthy"] is True
    assert parse_tool_output("btrfs_scrub", b_bad)["healthy"] is False


def test_quorum_gate_enforces_independence_and_digest_match(tmp_path):
    f = tmp_path / "blob.bin"
    f.write_bytes(b"replica-test-bytes")
    digest, _ = digest_file_streaming(f, algorithm="sha256")
    other_digest = "sha256:" + ("0" * 64)

    # Same store repeated twice must NOT satisfy quorum=2
    dup = evaluate_reclaim_quorum(
        digest,
        [
            {"store_id": "remote_a", "status": "verified", "digest": digest},
            {"store_id": "remote_a", "status": "verified", "digest": digest},
            {"store_id": "src_disk", "status": "verified", "digest": digest},
        ],
        source_store_id="src_disk",
        required_quorum=2,
    )
    assert dup["eligible_for_reclaim"] is False
    assert dup["verified_store_count"] == 1

    # Digest mismatch on second store blocks reclaim
    mismatch = evaluate_reclaim_quorum(
        digest,
        [
            {"store_id": "remote_a", "status": "verified", "digest": digest},
            {"store_id": "remote_b", "status": "verified", "digest": other_digest},
        ],
        source_store_id="src_disk",
        required_quorum=2,
    )
    assert mismatch["eligible_for_reclaim"] is False

    # Two independent verified matching stores satisfy quorum=2
    ok = evaluate_reclaim_quorum(
        digest,
        [
            {"store_id": "remote_a", "status": "verified", "digest": digest},
            {"store_id": "remote_b", "status": "synced", "digest": digest},
        ],
        source_store_id="src_disk",
        required_quorum=2,
    )
    assert ok["eligible_for_reclaim"] is True
    assert ok["distinct_verified_stores"] == ["remote_a", "remote_b"]


def test_cli_manifest_and_quorum_roundtrip(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "sample.dat").write_bytes(b"123456")
    proc = subprocess.run(
        [sys.executable, "-m", "storage_replica_verifier.cli", "--manifest-build", str(src)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    man_file = tmp_path / "man.json"
    man_file.write_text(json.dumps(payload["manifest"]), encoding="utf-8")

    ver = subprocess.run(
        [
            sys.executable,
            "-m",
            "storage_replica_verifier.cli",
            "--manifest-verify",
            str(man_file),
            "--verify-root",
            str(src),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert ver.returncode == 0, ver.stderr
    assert json.loads(ver.stdout)["manifest_verification"]["verified_ok"] is True


def test_dual_sha256_blake2b_hashdeep_v1_roundtrip_and_pre_delete_quorum_gate(tmp_path):
    src = tmp_path / "src_tree"
    src.mkdir()
    (src / "alpha.bin").write_bytes(b"alpha-content-001")
    sub = src / "nested"
    sub.mkdir()
    (sub / "beta.bin").write_bytes(b"beta-content-002")

    # Single-pass multi-digest streaming (SHA-256 + BLAKE2b)
    digests, size = digest_file_multi_streaming(src / "alpha.bin")
    assert set(digests.keys()) == {"sha256", "blake2b"}
    assert digests["sha256"].startswith("sha256:")
    assert digests["blake2b"].startswith("blake2b:")
    assert size == len(b"alpha-content-001")

    # Build dual hashdeep manifest and round-trip through HASHDEEP-1.0 format
    manifest = build_hashdeep_manifest(src)
    assert manifest["algorithms"] == ["sha256", "blake2b"]
    assert manifest["entry_count"] == 2
    hd_text = format_hashdeep_v1(manifest)
    assert hd_text.startswith("%%%% HASHDEEP-1.0\n%%%% size,sha256,blake2b,filename\n")
    parsed = parse_hashdeep_v1(hd_text)
    assert parsed["algorithms"] == ["sha256", "blake2b"]
    assert parsed["entry_count"] == 2
    assert parsed["entries"][0]["digests"] == manifest["entries"][0]["digests"]
    assert parsed["entries"][1]["digests"] == manifest["entries"][1]["digests"]

    # Tree-level N-replica pre-delete quorum gate:
    # 1. Fail closed when active-writer quiet window not met
    now_young = (manifest["entries"][0]["mtime_ns"] / 1_000_000_000.0) + 10.0
    young_gate = evaluate_pre_delete_quorum_gate(
        manifest,
        [
            {"store_id": "cloud_a", "status": "verified", "manifest": parsed},
            {"store_id": "cloud_b", "status": "synced", "manifest": parsed},
        ],
        source_store_id="nvme_local",
        required_quorum=2,
        now_epoch_sec=now_young,
        min_quiet_seconds=300,
    )
    assert young_gate["safe_to_delete"] is False
    assert any("active_writer_quiet_window_not_met" in f["reasons"] for f in young_gate["blocked_files"])

    # 2. Fail closed when one replica matches SHA-256 but fails BLAKE2b (require_all_algorithms=True)
    bad_b2 = json.loads(json.dumps(parsed))
    bad_b2["entries"][0]["digests"]["blake2b"] = "blake2b:" + ("0" * 128)
    now_quiet = (manifest["entries"][0]["mtime_ns"] / 1_000_000_000.0) + 600.0
    mismatch_gate = evaluate_pre_delete_quorum_gate(
        manifest,
        [
            {"store_id": "cloud_a", "status": "verified", "manifest": parsed},
            {"store_id": "cloud_b", "status": "verified", "manifest": bad_b2},
            {"store_id": "nvme_local", "status": "verified", "manifest": parsed},
        ],
        source_store_id="nvme_local",
        required_quorum=2,
        now_epoch_sec=now_quiet,
    )
    assert mismatch_gate["safe_to_delete"] is False
    assert mismatch_gate["blocked_file_count"] == 1

    # 3. Succeed ONLY when >= 2 distinct verified off-source stores match ALL digests and quiet window passed
    ok_gate = evaluate_pre_delete_quorum_gate(
        manifest,
        [
            {"store_id": "cloud_a", "status": "verified", "manifest": parsed},
            {"store_id": "cloud_b", "status": "complete", "manifest": parsed},
            {"store_id": "cloud_a", "status": "verified", "manifest": parsed},
        ],
        source_store_id="nvme_local",
        required_quorum=2,
        now_epoch_sec=now_quiet,
    )
    assert ok_gate["safe_to_delete"] is True
    assert ok_gate["verified_file_count"] == 2
    assert ok_gate["blocked_file_count"] == 0

    # CLI hashdeep_v1 + pre-delete-gate-json end-to-end check
    cli_hd = subprocess.run(
        [sys.executable, "-m", "storage_replica_verifier.cli", "--manifest-build", str(src), "--manifest-format", "hashdeep_v1"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert cli_hd.returncode == 0, cli_hd.stderr
    assert "%%%% HASHDEEP-1.0" in cli_hd.stdout

    gate_file = tmp_path / "gate.json"
    gate_file.write_text(
        json.dumps(
            {
                "source_store_id": "nvme_local",
                "source_manifest": manifest,
                "replica_manifests": [
                    {"store_id": "cloud_a", "status": "verified", "manifest": parsed},
                    {"store_id": "cloud_b", "status": "synced", "manifest": parsed},
                ],
                "required_quorum": 2,
                "now_epoch_sec": now_quiet,
            }
        ),
        encoding="utf-8",
    )
    cli_gate = subprocess.run(
        [sys.executable, "-m", "storage_replica_verifier.cli", "--pre-delete-gate-json", str(gate_file)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert cli_gate.returncode == 0, cli_gate.stderr
    assert json.loads(cli_gate.stdout)["pre_delete_gate"]["safe_to_delete"] is True


def test_zero_hardcoded_numeric_literals_and_no_em_dash():
    src_dir = Path(__file__).parent.parent / "src" / "storage_replica_verifier"
    offenders = []
    em_dashes = []
    for py_file in sorted(src_dir.glob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        if "\u2014" in text:
            em_dashes.append(py_file.name)
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                if node.value not in ALLOWED_NUMBERS:
                    offenders.append(f"{py_file.name}:{node.lineno}:{node.value}")
    assert not offenders, f"Hardcoded numeric literals found: {offenders}"
    assert not em_dashes, f"Em dashes found: {em_dashes}"
