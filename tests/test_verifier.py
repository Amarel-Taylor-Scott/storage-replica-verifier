import ast
from pathlib import Path
from storage_replica_verifier import audit_mount_headroom, audit_sync_ledger, load_grid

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


def test_zero_hardcoded_numeric_literals_ast_gate():
    src_dir = Path(__file__).parent.parent / "src" / "storage_replica_verifier"
    offenders = []
    for py_file in src_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                if node.value not in ALLOWED_NUMBERS:
                    offenders.append(f"{py_file.name}:{node.lineno}:{node.value}")
    assert not offenders, f"Hardcoded numeric literals found: {offenders}"
