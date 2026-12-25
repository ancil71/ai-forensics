"""
forensics/ingest/verifier.py
============================
Evidence integrity verification engine (PRD Phase 2, task 7).

Integrity Rules (PRD §4.3):
- Recompute SHA-256 of preserved files in `data/raw/<case_id>/` and compare against `log_source`.
- Recompute per-line SHA-256 from preserved raw files and compare against `log_event.raw_sha256`.
- If a raw file is modified or tampered with, report explicit line-level and file-level mismatches.
- Write audit_log entry recording the verification result.
"""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from forensics.db.repository import DatabaseRepository
from forensics.ingest.ingester import compute_file_sha256

logger = logging.getLogger(__name__)


def verify_case(
    case_id: str,
    db_repo: DatabaseRepository,
    raw_dir: Path | str = "data/raw",
) -> Dict[str, Any]:
    """
    Verify evidence integrity for all sources under `case_id`.

    Returns:
        Summary dict containing:
        - status: 'PASSED' or 'FAILED'
        - verified_sources: list of source check details
        - mismatch_count: total mismatches encountered
    """
    sources = db_repo.list_log_sources(case_id)
    if not sources:
        return {
            "status": "FAILED",
            "case_id": case_id,
            "message": f"No evidence sources found for case_id='{case_id}'",
            "mismatch_count": 1,
            "sources": [],
        }

    raw_base = Path(raw_dir) / case_id
    all_passed = True
    total_mismatches = 0
    results: List[Dict[str, Any]] = []

    for src in sources:
        src_id = src["source_id"]
        fname = src["file_name"]
        expected_file_sha = src["file_sha256"]
        target_path = raw_base / fname

        src_res: Dict[str, Any] = {
            "source_id": src_id,
            "file_name": fname,
            "expected_file_sha256": expected_file_sha,
            "actual_file_sha256": None,
            "file_integrity": "UNKNOWN",
            "line_mismatches": [],
        }

        if not target_path.is_file():
            src_res["file_integrity"] = "FILE_MISSING"
            all_passed = False
            total_mismatches += 1
            results.append(src_res)
            continue

        # Check whole-file hash
        actual_file_sha = compute_file_sha256(target_path)
        src_res["actual_file_sha256"] = actual_file_sha

        if actual_file_sha != expected_file_sha:
            src_res["file_integrity"] = "FILE_HASH_MISMATCH"
            all_passed = False
            total_mismatches += 1
        else:
            src_res["file_integrity"] = "PASSED"

        # Check line-by-line hashes
        db_events = db_repo.get_events_for_source(src_id)
        db_event_map = {ev["raw_line_no"]: ev["raw_sha256"] for ev in db_events}

        with target_path.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f):
                line_no = idx + 1
                raw_line = line.rstrip("\r\n")
                actual_line_sha = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()
                expected_line_sha = db_event_map.get(line_no)

                if expected_line_sha != actual_line_sha:
                    all_passed = False
                    total_mismatches += 1
                    src_res["line_mismatches"].append({
                        "line_no": line_no,
                        "expected_sha256": expected_line_sha,
                        "actual_sha256": actual_line_sha,
                    })

        results.append(src_res)

    status_str = "PASSED" if all_passed else "FAILED"
    db_repo.insert_audit_log(
        actor="system",
        action="VERIFY_CASE",
        detail=f"Verification completed for case={case_id}. Result={status_str}, Mismatches={total_mismatches}",
    )

    return {
        "status": status_str,
        "case_id": case_id,
        "total_sources": len(sources),
        "mismatch_count": total_mismatches,
        "sources": results,
    }
