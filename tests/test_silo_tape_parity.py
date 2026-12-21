"""Tests for Multi-Silo Org Brain & Computer-Use action-tape replica parity + RFC 8785 JCS receipts."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

from storage_replica_verifier import (
    evaluate_multi_silo_replica_parity,
    jcs_canonicalize,
    jcs_sha256,
    seal_action_tape_steps,
    verify_action_tape_chain,
    verify_silo_parity_receipt,
)


def _sample_corpus() -> list[dict]:
    return [
        {
            "rel_path": "org_brain/graph_nodes.jsonl",
            "digests": {
                "sha256": "sha256:" + ("a" * 64),
                "blake2b": "blake2b:" + ("b" * 128),
            },
        },
        {
            "rel_path": "org_brain/vector_chunks.jsonl",
            "digests": {
                "sha256": "sha256:" + ("c" * 64),
                "blake2b": "blake2b:" + ("d" * 128),
            },
        },
    ]


def _sample_tape() -> list[dict]:
    return seal_action_tape_steps([
        {"action": "navigate", "url": "https://app.test/dashboard", "step_confidence_0_100": 94.0},
        {"action": "click", "som_mark_id": "5", "step_confidence_0_100": 91.5},
        {"action": "verify_claim", "step_confidence_0_100": 96.0},
    ])


def test_full_multi_silo_and_action_tape_parity_verified() -> None:
    corpus = _sample_corpus()
    tape = _sample_tape()
    tape_check = verify_action_tape_chain(tape)
    assert tape_check["chain_valid"] is True
    assert tape_check["step_count"] == 3

    primary = {
        "silo_id": "primary_nvme",
        "corpus_entries": corpus,
        "action_tape": tape,
    }
    replicas = [
        {"silo_id": "cloud_drive", "status": "verified", "corpus_entries": corpus, "action_tape": tape},
        {"silo_id": "r2_edge", "status": "synced", "corpus_entries": corpus, "action_tape": tape},
        {"silo_id": "primary_nvme", "status": "verified", "corpus_entries": corpus, "action_tape": tape},
        {"silo_id": "cloud_drive", "status": "verified", "corpus_entries": corpus, "action_tape": tape},
    ]
    receipt = evaluate_multi_silo_replica_parity(primary, replicas, required_quorum=2)
    assert receipt["usable_confidence_floor_0_100"] == 70.0
    assert receipt["analog_replica_confidence_0_100"] == 100.0
    assert receipt["confidence_margin_vs_floor"] == 30.0
    assert receipt["meets_usable_confidence_floor"] is True
    assert receipt["quorum_met"] is True
    assert receipt["distinct_full_parity_silos"] == ["cloud_drive", "r2_edge"]
    assert receipt["parity_verdict"] == "verified_parity"
    assert len(receipt["ignored_silos"]) == 2
    assert len(receipt["receipt_sha256"]) == 64
    assert verify_silo_parity_receipt(receipt) is True


def test_partial_drift_and_strict_floor_comparison() -> None:
    corpus = _sample_corpus()
    tape = _sample_tape()
    drifted_corpus = copy.deepcopy(corpus)
    drifted_corpus[1]["digests"]["sha256"] = "sha256:" + ("f" * 64)

    primary = {"silo_id": "primary_nvme", "corpus_entries": corpus, "action_tape": tape}
    # Replica 1 full match, Replica 2 has 1/2 artifacts drifted but matching tape -> quorum 1/2 (0.5), manifest avg 0.75, tape 1.0
    # Weighted: 0.45*0.75 + 0.35*0.5 + 0.20*1.0 = 0.3375 + 0.175 + 0.20 = 0.7125 -> 71.25 / 100
    replicas = [
        {"silo_id": "cloud_drive", "status": "verified", "corpus_entries": corpus, "action_tape": tape},
        {"silo_id": "r2_edge", "status": "verified", "corpus_entries": drifted_corpus, "action_tape": tape},
    ]
    r_default = evaluate_multi_silo_replica_parity(primary, replicas, required_quorum=2)
    r_strict = evaluate_multi_silo_replica_parity(primary, replicas, required_quorum=2, strict=True)

    assert r_default["analog_replica_confidence_0_100"] == 71.25
    assert r_default["meets_usable_confidence_floor"] is True
    assert r_default["quorum_met"] is False
    assert r_default["parity_verdict"] == "degraded_partial_parity"

    assert r_strict["usable_confidence_floor_0_100"] == 85.0
    assert r_strict["meets_usable_confidence_floor"] is False
    assert r_strict["parity_verdict"] == "degraded_partial_parity"


def test_corrupted_primary_action_tape_fails_closed() -> None:
    corpus = _sample_corpus()
    bad_tape = _sample_tape()
    bad_tape[1]["action"] = "tampered_click"

    primary = {"silo_id": "primary_nvme", "corpus_entries": corpus, "action_tape": bad_tape}
    replicas = [
        {"silo_id": "cloud_drive", "status": "verified", "corpus_entries": corpus, "action_tape": bad_tape},
        {"silo_id": "r2_edge", "status": "verified", "corpus_entries": corpus, "action_tape": bad_tape},
    ]
    receipt = evaluate_multi_silo_replica_parity(primary, replicas)
    assert receipt["primary_tape_chain_valid"] is False
    assert receipt["analog_replica_confidence_0_100"] == 0.0
    assert receipt["meets_usable_confidence_floor"] is False
    assert receipt["parity_verdict"] == "parity_failed_block"
    assert "primary_action_tape_chain_corrupted" in receipt["reasons"]
    assert verify_silo_parity_receipt(receipt) is True


def test_rfc8785_jcs_and_tamper_detection() -> None:
    assert jcs_canonicalize({"b": -0.0, "a": 1.0}) == '{"a":1,"b":0}'
    assert jcs_sha256({"k": 1, "m": 2}) == jcs_sha256({"m": 2, "k": 1})

    corpus = _sample_corpus()
    tape = _sample_tape()
    receipt = evaluate_multi_silo_replica_parity(
        {"silo_id": "p", "corpus_entries": corpus, "action_tape": tape},
        [
            {"silo_id": "r1", "status": "verified", "corpus_entries": corpus, "action_tape": tape},
            {"silo_id": "r2", "status": "verified", "corpus_entries": corpus, "action_tape": tape},
        ],
    )
    assert verify_silo_parity_receipt(receipt) is True
    tampered = dict(receipt)
    tampered["analog_replica_confidence_0_100"] = 99.5
    assert verify_silo_parity_receipt(tampered) is False


def test_cli_silo_parity_and_verify_receipt_roundtrip(tmp_path: Path) -> None:
    corpus = _sample_corpus()
    tape = _sample_tape()
    payload_file = tmp_path / "parity_in.json"
    payload_file.write_text(
        json.dumps({
            "required_quorum": 2,
            "primary_silo": {"silo_id": "primary", "corpus_entries": corpus, "action_tape": tape},
            "replica_silos": [
                {"silo_id": "mirror_a", "status": "verified", "corpus_entries": corpus, "action_tape": tape},
                {"silo_id": "mirror_b", "status": "complete", "corpus_entries": corpus, "action_tape": tape},
            ],
        }),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, "-m", "storage_replica_verifier.cli", "--silo-parity-json", str(payload_file)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    receipt_file = tmp_path / "parity_receipt.json"
    receipt_file.write_text(proc.stdout, encoding="utf-8")

    ver = subprocess.run(
        [sys.executable, "-m", "storage_replica_verifier.cli", "--verify-receipt", str(receipt_file)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert ver.returncode == 0, ver.stderr
    assert json.loads(ver.stdout)["receipt_verification"]["valid"] is True

    # Tamper receipt and confirm non-zero exit
    tampered = json.loads(proc.stdout)
    tampered["silo_parity"]["parity_verdict"] = "tampered"
    receipt_file.write_text(json.dumps(tampered), encoding="utf-8")
    ver_bad = subprocess.run(
        [sys.executable, "-m", "storage_replica_verifier.cli", "--verify-receipt", str(receipt_file)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert ver_bad.returncode == 1
    assert json.loads(ver_bad.stdout)["receipt_verification"]["valid"] is False
