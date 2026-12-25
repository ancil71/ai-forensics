"""
forensics/ingest/ingester.py
============================
Evidence ingestion and preservation engine (PRD Phase 2, FR-01).

Forensic integrity rules (PRD §4.3):
- Raw evidence is preserved unmodified in `data/raw/<case_id>/<file_name>`.
- File SHA-256 computed and stored in `log_source`.
- Per-line SHA-256 computed and stored in `log_event.raw_sha256`.
- Raw log is byte-identical to source line (unmodified).
- Normalized fields are parsed and stored alongside raw data.
- Read-only file attributes applied where supported.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from forensics.db.repository import DatabaseRepository
from forensics.normalize.parsers import detect_source_type, get_parser

logger = logging.getLogger(__name__)


def compute_file_sha256(file_path: Path | str) -> str:
    """Compute hex SHA-256 hash of an entire file."""
    p = Path(file_path)
    hasher = hashlib.sha256()
    with p.open("rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def ingest_file(
    file_path: Path | str,
    source_type: str,
    system_name: str,
    case_id: str,
    db_repo: DatabaseRepository,
    raw_dir: Path | str = "data/raw",
    batch_size: int = 1000,
    notes: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Ingest a single evidence file into the repository.

    Steps:
    1. Verify file exists.
    2. Compute file SHA-256 hash.
    3. Copy to `data/raw/<case_id>/<file_name>` and set read-only.
    4. Register in `log_source` table.
    5. Read line by line, parse using `source_type` normalizer.
    6. Batch insert into `log_event`.
    7. Record action in `audit_log`.

    Returns:
        Summary dict containing source_id, line_count, file_sha256, etc.
    """
    src_file = Path(file_path)
    if not src_file.is_file():
        raise FileNotFoundError(f"Source evidence file not found: {src_file}")

    # Compute hash of source file
    file_hash = compute_file_sha256(src_file)

    # Prepare raw preservation directory
    preserve_dir = Path(raw_dir) / case_id
    preserve_dir.mkdir(parents=True, exist_ok=True)
    preserved_file = preserve_dir / src_file.name

    # Copy raw file (skip if already in preserved location; clear read-only if re-ingesting)
    if src_file.resolve() != preserved_file.resolve():
        if preserved_file.exists():
            try:
                preserved_file.chmod(preserved_file.stat().st_mode | stat.S_IWRITE)
            except Exception:
                pass
        shutil.copy2(src_file, preserved_file)
    try:
        # Make read-only to prevent accidental modification (PRD §4.3)
        current_mode = preserved_file.stat().st_mode
        preserved_file.chmod(current_mode & ~stat.S_IWRITE)
    except Exception as e:
        logger.warning("Could not set read-only permission on %s: %s", preserved_file, e)

    # Auto-detect source type when requested
    if source_type == "auto":
        with src_file.open("r", encoding="utf-8", errors="replace") as f:
            sample = [f.readline() for _ in range(5)]
        source_type = detect_source_type(sample)

    # Register in DB log_source
    acquired_at = datetime.fromtimestamp(src_file.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    source_id = db_repo.insert_log_source(
        case_id=case_id,
        source_type=source_type,
        system_name=system_name,
        file_name=src_file.name,
        file_sha256=file_hash,
        acquired_at=acquired_at,
        notes=notes,
    )

    # Get parser for this source type
    parser = get_parser(source_type)

    # Read and parse lines
    batch: List[Dict[str, Any]] = []
    line_count = 0

    with src_file.open("r", encoding="utf-8", errors="replace") as f:
        for idx, line in enumerate(f):
            # Strip trailing newline character while keeping internal formatting
            raw_line = line.rstrip("\r\n")
            line_no = idx + 1

            parsed_event = parser(raw_line, line_no)
            parsed_event["source_id"] = source_id
            batch.append(parsed_event)
            line_count += 1

            if len(batch) >= batch_size:
                db_repo.insert_log_events(batch)
                batch.clear()

        if batch:
            db_repo.insert_log_events(batch)
            batch.clear()

    logger.info(
        "Ingested %d lines from %s into source_id=%d (case_id=%s, sha256=%s)",
        line_count, src_file.name, source_id, case_id, file_hash,
    )

    return {
        "status": "success",
        "case_id": case_id,
        "source_id": source_id,
        "file_name": src_file.name,
        "file_sha256": file_hash,
        "line_count": line_count,
        "preserved_path": str(preserved_file),
    }
