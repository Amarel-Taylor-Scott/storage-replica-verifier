"""Streaming content-digest manifests, -xdev traversal, tamper verification, and CSV export."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import os
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .verifier import load_grid


def _axis(grid: Dict[str, Any], key: str) -> Any:
    return grid["parameters"][key]["active"]


def _new_hasher(algorithm: str) -> Any:
    alg = algorithm.strip().lower()
    if alg == "sha256":
        return hashlib.sha256()
    if alg == "sha512":
        return hashlib.sha512()
    if alg == "blake2b":
        return hashlib.blake2b()
    if alg == "blake3":
        try:
            import blake3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ValueError("Optional dependency 'blake3' is not installed; use sha256, sha512, or blake2b.") from exc
        return blake3.blake3()
    raise ValueError(f"Unsupported hash algorithm: {algorithm}")


def format_tagged_digest(algorithm: str, hex_digest: str) -> str:
    return f"{algorithm.strip().lower()}:{hex_digest.strip().lower()}"


def split_tagged_digest(tagged: str, grid: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
    cfg = grid or load_grid()
    supported = {str(x).lower() for x in _axis(cfg, "supported_hash_algorithms")}
    min_hex = int(_axis(cfg, "max_hash_hex_min_chars"))
    if ":" not in tagged:
        raise ValueError("Digest must be formatted as '<algorithm>:<hex>'.")
    alg, hex_val = tagged.split(":", 1)
    alg_norm = alg.strip().lower()
    hex_norm = hex_val.strip().lower()
    if alg_norm not in supported:
        raise ValueError(f"Unsupported digest algorithm '{alg_norm}'.")
    if len(hex_norm) < min_hex or not all(ch in "0123456789abcdef" for ch in hex_norm):
        raise ValueError("Digest hex payload is malformed or shorter than configured minimum.")
    return alg_norm, hex_norm


def digest_file_streaming(
    file_path: str | Path,
    *,
    algorithm: Optional[str] = None,
    grid: Optional[Dict[str, Any]] = None,
) -> Tuple[str, int]:
    """Hash a regular file strictly without following symlinks and return (tagged_digest, size_bytes)."""
    cfg = grid or load_grid()
    alg = (algorithm or str(_axis(cfg, "default_hash_algorithm"))).strip().lower()
    supported = {str(x).lower() for x in _axis(cfg, "supported_hash_algorithms")}
    if alg not in supported:
        raise ValueError(f"Unsupported hash algorithm '{alg}'.")
    chunk_bytes = int(_axis(cfg, "stream_chunk_bytes"))
    if chunk_bytes <= 0:
        raise ValueError("stream_chunk_bytes must be positive.")

    path = Path(file_path)
    if path.is_symlink():
        raise PermissionError(f"Refusing to follow symlink: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        hasher = _new_hasher(alg)
        total_bytes = 0
        with os.fdopen(fd, "rb", closefd=False) as handle:
            while True:
                buf = handle.read(chunk_bytes)
                if not buf:
                    break
                hasher.update(buf)
                total_bytes += len(buf)
    finally:
        os.close(fd)
    return format_tagged_digest(alg, hasher.hexdigest()), total_bytes


def build_tree_manifest(
    root_dir: str | Path,
    *,
    same_filesystem: bool = True,
    algorithm: Optional[str] = None,
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a read-only, symlink-safe, optional -xdev content-digest manifest for root_dir."""
    cfg = grid or load_grid()
    alg = (algorithm or str(_axis(cfg, "default_hash_algorithm"))).strip().lower()
    root = Path(root_dir)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {root}")
    if root.is_symlink():
        raise PermissionError(f"Refusing to traverse symlink root: {root}")

    root_dev = root.stat().st_dev
    entries: List[Dict[str, Any]] = []
    skipped_symlinks: List[str] = []
    skipped_cross_device: List[str] = []
    io_errors: List[Dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        current = Path(dirpath)
        kept_dirs: List[str] = []
        for dname in sorted(dirnames):
            cand = current / dname
            rel = cand.relative_to(root).as_posix()
            if cand.is_symlink():
                skipped_symlinks.append(rel)
                continue
            if same_filesystem:
                try:
                    if cand.lstat().st_dev != root_dev:
                        skipped_cross_device.append(rel)
                        continue
                except OSError as exc:
                    io_errors.append({"path": rel, "error": type(exc).__name__})
                    continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            cand = current / fname
            rel = cand.relative_to(root).as_posix()
            if cand.is_symlink():
                skipped_symlinks.append(rel)
                continue
            try:
                lstat = cand.lstat()
                if same_filesystem and lstat.st_dev != root_dev:
                    skipped_cross_device.append(rel)
                    continue
                if not stat.S_ISREG(lstat.st_mode):
                    continue
                tagged, size_bytes = digest_file_streaming(cand, algorithm=alg, grid=cfg)
                entries.append(
                    {
                        "rel_path": rel,
                        "size_bytes": size_bytes,
                        "mtime_ns": int(lstat.st_mtime_ns),
                        "digest": tagged,
                    }
                )
            except (OSError, PermissionError, ValueError) as exc:
                io_errors.append({"path": rel, "error": type(exc).__name__})

    entries.sort(key=lambda item: item["rel_path"])
    return {
        "schema_id": "universal.replica_content_manifest.v1",
        "algorithm": alg,
        "same_filesystem": same_filesystem,
        "entry_count": len(entries),
        "total_bytes": sum(int(e["size_bytes"]) for e in entries),
        "skipped_symlinks": skipped_symlinks,
        "skipped_cross_device": skipped_cross_device,
        "io_errors": io_errors,
        "entries": entries,
    }


def verify_manifest_against_tree(
    manifest: Dict[str, Any],
    root_dir: str | Path,
    *,
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify every manifest row against root_dir without following symlinks or escaping root."""
    cfg = grid or load_grid()
    max_errors = int(_axis(cfg, "max_manifest_errors_before_fail"))
    root = Path(root_dir).resolve(strict=True)
    raw_entries: Sequence[Dict[str, Any]] = manifest.get("entries", [])

    matched = 0
    mismatches: List[Dict[str, Any]] = []

    for row in raw_entries:
        rel_str = str(row.get("rel_path") or "")
        expected_digest = str(row.get("digest") or "")
        expected_size = int(row.get("size_bytes", -1))
        rel = Path(rel_str)
        if not rel_str or rel.is_absolute() or ".." in rel.parts:
            mismatches.append({"rel_path": rel_str, "reason": "unsafe_rel_path"})
            continue

        candidate = root / rel
        if any(parent.is_symlink() for parent in (candidate, *candidate.parents) if parent != root and root in parent.parents):
            mismatches.append({"rel_path": rel_str, "reason": "symlink_blocked"})
            continue
        if not candidate.exists():
            mismatches.append({"rel_path": rel_str, "reason": "missing"})
            continue
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root)
        except (OSError, ValueError):
            mismatches.append({"rel_path": rel_str, "reason": "path_escape_blocked"})
            continue

        try:
            alg, expected_hex = split_tagged_digest(expected_digest, grid=cfg)
            actual_digest, actual_size = digest_file_streaming(candidate, algorithm=alg, grid=cfg)
            _, actual_hex = split_tagged_digest(actual_digest, grid=cfg)
        except (OSError, PermissionError, ValueError) as exc:
            mismatches.append({"rel_path": rel_str, "reason": f"error:{type(exc).__name__}"})
            continue

        if expected_size >= 0 and actual_size != expected_size:
            mismatches.append(
                {
                    "rel_path": rel_str,
                    "reason": "size_mismatch",
                    "expected_size": expected_size,
                    "actual_size": actual_size,
                }
            )
            continue
        if not hmac.compare_digest(actual_hex, expected_hex):
            mismatches.append(
                {
                    "rel_path": rel_str,
                    "reason": "digest_mismatch",
                    "expected_digest": expected_digest,
                    "actual_digest": actual_digest,
                }
            )
            continue
        matched += 1

    error_count = len(mismatches)
    return {
        "schema_id": "universal.replica_manifest_verification.v1",
        "verified_ok": error_count <= max_errors,
        "total_expected": len(raw_entries),
        "matched": matched,
        "error_count": error_count,
        "mismatches": mismatches,
    }


def _neutralize_csv_cell(value: str, prefixes: Sequence[str]) -> str:
    if value and any(value.startswith(p) for p in prefixes):
        return "'" + value
    return value


def format_hashdeep_csv(
    manifest: Dict[str, Any],
    *,
    grid: Optional[Dict[str, Any]] = None,
) -> str:
    """Export manifest entries as formula-neutralized hashdeep-style CSV."""
    cfg = grid or load_grid()
    prefixes = tuple(str(p) for p in _axis(cfg, "csv_formula_prefixes"))
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["size_bytes", "digest", "rel_path"])
    for row in manifest.get("entries", []):
        size_val = str(int(row.get("size_bytes", 0)))
        digest_val = _neutralize_csv_cell(str(row.get("digest") or ""), prefixes)
        path_val = _neutralize_csv_cell(str(row.get("rel_path") or ""), prefixes)
        writer.writerow([size_val, digest_val, path_val])
    return buf.getvalue()


def digest_file_multi_streaming(
    file_path: str | Path,
    *,
    algorithms: Optional[Sequence[str]] = None,
    grid: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, str], int]:
    """Hash a regular file across multiple algorithms (default SHA-256 + BLAKE2b) in a single pass."""
    cfg = grid or load_grid()
    raw_algs = list(algorithms) if algorithms is not None else [str(x) for x in _axis(cfg, "dual_hash_algorithms")]
    if not raw_algs:
        raise ValueError("At least one hash algorithm is required.")
    supported = {str(x).lower() for x in _axis(cfg, "supported_hash_algorithms")}
    norm_algs: List[str] = []
    for item in raw_algs:
        alg = str(item).strip().lower()
        if alg not in supported:
            raise ValueError(f"Unsupported hash algorithm '{alg}'.")
        if alg not in norm_algs:
            norm_algs.append(alg)

    chunk_bytes = int(_axis(cfg, "stream_chunk_bytes"))
    if chunk_bytes <= 0:
        raise ValueError("stream_chunk_bytes must be positive.")

    path = Path(file_path)
    if path.is_symlink():
        raise PermissionError(f"Refusing to follow symlink: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        hashers = {alg: _new_hasher(alg) for alg in norm_algs}
        total_bytes = 0
        with os.fdopen(fd, "rb", closefd=False) as handle:
            while True:
                buf = handle.read(chunk_bytes)
                if not buf:
                    break
                for hasher in hashers.values():
                    hasher.update(buf)
                total_bytes += len(buf)
    finally:
        os.close(fd)

    digests = {alg: format_tagged_digest(alg, hashers[alg].hexdigest()) for alg in norm_algs}
    return digests, total_bytes


def build_hashdeep_manifest(
    root_dir: str | Path,
    *,
    same_filesystem: bool = True,
    algorithms: Optional[Sequence[str]] = None,
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a single-pass multi-algorithm (SHA-256 + BLAKE2b) symlink-safe manifest."""
    cfg = grid or load_grid()
    raw_algs = list(algorithms) if algorithms is not None else [str(x) for x in _axis(cfg, "dual_hash_algorithms")]
    norm_algs = [str(x).strip().lower() for x in raw_algs]
    root = Path(root_dir)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {root}")
    if root.is_symlink():
        raise PermissionError(f"Refusing to traverse symlink root: {root}")

    root_dev = root.stat().st_dev
    entries: List[Dict[str, Any]] = []
    skipped_symlinks: List[str] = []
    skipped_cross_device: List[str] = []
    io_errors: List[Dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        current = Path(dirpath)
        kept_dirs: List[str] = []
        for dname in sorted(dirnames):
            cand = current / dname
            rel = cand.relative_to(root).as_posix()
            if cand.is_symlink():
                skipped_symlinks.append(rel)
                continue
            if same_filesystem:
                try:
                    if cand.lstat().st_dev != root_dev:
                        skipped_cross_device.append(rel)
                        continue
                except OSError as exc:
                    io_errors.append({"path": rel, "error": type(exc).__name__})
                    continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            cand = current / fname
            rel = cand.relative_to(root).as_posix()
            if cand.is_symlink():
                skipped_symlinks.append(rel)
                continue
            try:
                lstat = cand.lstat()
                if same_filesystem and lstat.st_dev != root_dev:
                    skipped_cross_device.append(rel)
                    continue
                if not stat.S_ISREG(lstat.st_mode):
                    continue
                digests, size_bytes = digest_file_multi_streaming(
                    cand,
                    algorithms=norm_algs,
                    grid=cfg,
                )
                primary_alg = norm_algs[0]
                entries.append(
                    {
                        "rel_path": rel,
                        "size_bytes": size_bytes,
                        "mtime_ns": int(lstat.st_mtime_ns),
                        "digest": digests[primary_alg],
                        "digests": digests,
                    }
                )
            except (OSError, PermissionError, ValueError) as exc:
                io_errors.append({"path": rel, "error": type(exc).__name__})

    entries.sort(key=lambda item: item["rel_path"])
    return {
        "schema_id": "universal.replica_multi_hashdeep_manifest.v1",
        "algorithms": norm_algs,
        "same_filesystem": same_filesystem,
        "entry_count": len(entries),
        "total_bytes": sum(int(e["size_bytes"]) for e in entries),
        "skipped_symlinks": skipped_symlinks,
        "skipped_cross_device": skipped_cross_device,
        "io_errors": io_errors,
        "entries": entries,
    }


def format_hashdeep_v1(
    manifest: Dict[str, Any],
    *,
    neutralize_formulas: bool = True,
    grid: Optional[Dict[str, Any]] = None,
) -> str:
    """Emit a HASHDEEP-1.0 compatible multi-algorithm manifest."""
    cfg = grid or load_grid()
    header = str(_axis(cfg, "hashdeep_format_header"))
    prefixes = tuple(str(p) for p in _axis(cfg, "csv_formula_prefixes"))
    algs = list(manifest.get("algorithms") or [])
    if not algs:
        single = str(manifest.get("algorithm") or _axis(cfg, "default_hash_algorithm"))
        algs = [single]

    lines = [
        header,
        f"%%%% size,{','.join(algs)},filename",
        "## Generated by storage-replica-verifier",
    ]
    for row in manifest.get("entries", []):
        size_val = str(int(row.get("size_bytes", 0)))
        row_digests = row.get("digests")
        hex_cols: List[str] = []
        for alg in algs:
            tagged = ""
            if isinstance(row_digests, dict) and alg in row_digests:
                tagged = str(row_digests[alg])
            elif row.get("digest"):
                tagged = str(row["digest"])
            _, hex_val = split_tagged_digest(tagged, grid=cfg)
            hex_cols.append(hex_val)
        rel_path = str(row.get("rel_path") or "")
        if neutralize_formulas:
            rel_path = _neutralize_csv_cell(rel_path, prefixes)
        lines.append(",".join([size_val, *hex_cols, rel_path]))
    return "\n".join(lines) + "\n"


def parse_hashdeep_v1(
    text: str,
    *,
    grid: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Parse a HASHDEEP-1.0 compatible manifest back into structured entries."""
    cfg = grid or load_grid()
    expected_header = str(_axis(cfg, "hashdeep_format_header"))
    supported = {str(x).lower() for x in _axis(cfg, "supported_hash_algorithms")}

    raw_lines = [line.rstrip("\r\n") for line in text.splitlines() if line.strip()]
    if not raw_lines or raw_lines[0] != expected_header:
        raise ValueError(f"Invalid hashdeep header: expected '{expected_header}'.")

    columns: List[str] = []
    entries: List[Dict[str, Any]] = []
    for line in raw_lines[1:]:
        if line.startswith("%%%% "):
            columns = [part.strip().lower() for part in line[len("%%%% ") :].split(",")]
            continue
        if line.startswith("##"):
            continue
        if not columns or columns[0] != "size" or columns[-1] != "filename":
            raise ValueError("Missing or invalid hashdeep column declaration line.")
        algs = columns[1:-1]
        if not algs or any(alg not in supported for alg in algs):
            raise ValueError(f"Unsupported hashdeep algorithm columns: {algs}")
        expected_split_count = len(algs) + 1
        parts = line.split(",", expected_split_count)
        if len(parts) != expected_split_count + 1:
            raise ValueError(f"Malformed hashdeep data row: {line}")
        size_bytes = int(parts[0])
        if size_bytes < 0:
            raise ValueError("Negative file size in hashdeep row.")
        rel_path = parts[-1]
        digests: Dict[str, str] = {}
        for idx, alg in enumerate(algs):
            hex_val = parts[idx + 1]
            tagged = format_tagged_digest(alg, hex_val)
            split_tagged_digest(tagged, grid=cfg)
            digests[alg] = tagged
        entries.append(
            {
                "rel_path": rel_path,
                "size_bytes": size_bytes,
                "digest": digests[algs[0]],
                "digests": digests,
            }
        )

    if not columns:
        raise ValueError("Missing hashdeep column declaration line.")
    parsed_algs = columns[1:-1]
    entries.sort(key=lambda item: item["rel_path"])
    return {
        "schema_id": "universal.replica_multi_hashdeep_manifest.v1",
        "algorithms": parsed_algs,
        "entry_count": len(entries),
        "total_bytes": sum(int(e["size_bytes"]) for e in entries),
        "entries": entries,
    }
