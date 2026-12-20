"""Read-only stdout/stderr parsers for backup and filesystem integrity tool reports."""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List

_RE_RCLONE_DIFF = re.compile(r"(\d+)\s+differences?\s+found", re.IGNORECASE)
_RE_RCLONE_MATCH = re.compile(r"(\d+)\s+matching\s+files?", re.IGNORECASE)
_RE_RCLONE_UNCHECKED = re.compile(r"(\d+)\s+hashes?\s+could\s+not\s+be\s+checked", re.IGNORECASE)
_RE_RCLONE_ERROR = re.compile(r"\bERROR\s*:", re.IGNORECASE)

_RE_RESTIC_OK = re.compile(r"no\s+errors?\s+were\s+found", re.IGNORECASE)
_RE_RESTIC_ERR = re.compile(r"(\bERROR\b|\bFatal\s*:|\bmissing\b|\bdamaged\b|\bcorrupt\b)", re.IGNORECASE)

_RE_KOPIA_VERIFIED = re.compile(r"verified\s+(\d+)", re.IGNORECASE)
_RE_KOPIA_ERR = re.compile(r"(\berror\b|\bmissing\s+blob\b|\bcorrupt\b|\bfailed\b)", re.IGNORECASE)

_RE_ZPOOL_STATE = re.compile(r"^\s*state:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_RE_ZPOOL_ERRORS = re.compile(r"^\s*errors:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_RE_ZPOOL_REPAIRED = re.compile(r"repaired\s+([0-9.]+[KMGTP]?)", re.IGNORECASE)

_RE_BTRFS_STATUS = re.compile(r"^\s*Status:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_RE_BTRFS_NO_ERR = re.compile(r"no\s+errors?\s+found", re.IGNORECASE)
_RE_BTRFS_ERR_KV = re.compile(r"^\s*([a-z_]+errors?)\s*:\s*(\d+)", re.IGNORECASE | re.MULTILINE)


def parse_rclone_check(output: str) -> Dict[str, Any]:
    diff_matches = _RE_RCLONE_DIFF.findall(output)
    match_matches = _RE_RCLONE_MATCH.findall(output)
    unchecked_matches = _RE_RCLONE_UNCHECKED.findall(output)
    error_lines = len(_RE_RCLONE_ERROR.findall(output))

    differences = int(diff_matches[-1]) if diff_matches else 0
    matching_files = int(match_matches[-1]) if match_matches else 0
    unchecked_hashes = int(unchecked_matches[-1]) if unchecked_matches else 0
    saw_summary = bool(diff_matches or match_matches)
    healthy = saw_summary and differences == 0 and error_lines == 0 and unchecked_hashes == 0
    return {
        "schema_id": "universal.replica_tool_check.v1",
        "tool": "rclone_check",
        "healthy": healthy,
        "saw_summary": saw_summary,
        "matching_files": matching_files,
        "differences": differences,
        "unchecked_hashes": unchecked_hashes,
        "error_lines": error_lines,
    }


def parse_restic_check(output: str) -> Dict[str, Any]:
    saw_ok = bool(_RE_RESTIC_OK.search(output))
    error_hits = _RE_RESTIC_ERR.findall(output)
    healthy = saw_ok and len(error_hits) == 0
    return {
        "schema_id": "universal.replica_tool_check.v1",
        "tool": "restic_check",
        "healthy": healthy,
        "saw_clean_banner": saw_ok,
        "error_hits": len(error_hits),
    }


def parse_kopia_verify(output: str) -> Dict[str, Any]:
    counts = [int(x) for x in _RE_KOPIA_VERIFIED.findall(output)]
    error_hits = _RE_KOPIA_ERR.findall(output)
    verified_items = sum(counts)
    healthy = len(counts) > 0 and len(error_hits) == 0
    return {
        "schema_id": "universal.replica_tool_check.v1",
        "tool": "kopia_verify",
        "healthy": healthy,
        "verified_items": verified_items,
        "error_hits": len(error_hits),
    }


def parse_zpool_status(output: str) -> Dict[str, Any]:
    states = [s.upper() for s in _RE_ZPOOL_STATE.findall(output)]
    errors_lines = [line.strip() for line in _RE_ZPOOL_ERRORS.findall(output)]
    repaired = _RE_ZPOOL_REPAIRED.findall(output)
    all_online = bool(states) and all(s == "ONLINE" for s in states)
    all_no_data_errors = bool(errors_lines) and all("no known data errors" in e.lower() for e in errors_lines)
    healthy = all_online and all_no_data_errors
    return {
        "schema_id": "universal.replica_tool_check.v1",
        "tool": "zpool_status",
        "healthy": healthy,
        "pool_states": states,
        "error_summaries": errors_lines,
        "repaired_tokens": repaired,
    }


def parse_btrfs_scrub(output: str) -> Dict[str, Any]:
    status_match = _RE_BTRFS_STATUS.search(output)
    status = status_match.group(1).lower() if status_match else "unknown"
    saw_no_err = bool(_RE_BTRFS_NO_ERR.search(output))
    error_counts: Dict[str, int] = {}
    for key, val in _RE_BTRFS_ERR_KV.findall(output):
        error_counts[key.lower()] = int(val)
    nonzero_errors = sum(error_counts.values())
    healthy = status == "finished" and nonzero_errors == 0 and (saw_no_err or bool(error_counts))
    return {
        "schema_id": "universal.replica_tool_check.v1",
        "tool": "btrfs_scrub",
        "healthy": healthy,
        "status": status,
        "saw_no_errors_banner": saw_no_err,
        "error_counts": error_counts,
        "nonzero_error_total": nonzero_errors,
    }


TOOL_PARSERS: Dict[str, Callable[[str], Dict[str, Any]]] = {
    "rclone_check": parse_rclone_check,
    "restic_check": parse_restic_check,
    "kopia_verify": parse_kopia_verify,
    "zpool_status": parse_zpool_status,
    "btrfs_scrub": parse_btrfs_scrub,
}


def parse_tool_output(tool_name: str, output: str) -> Dict[str, Any]:
    key = tool_name.strip().lower()
    if key not in TOOL_PARSERS:
        allowed: List[str] = sorted(TOOL_PARSERS.keys())
        raise ValueError(f"Unsupported tool '{tool_name}'; allowed: {allowed}")
    return TOOL_PARSERS[key](output)
