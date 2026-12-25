"""
forensics.ingest
================
Evidence ingestion, raw file preservation, and integrity verification (PRD Phase 2).

Exposes:
- `ingest_file`: Copy raw evidence, hash, parse, and persist to SQLite.
- `compute_file_sha256`: Helper to compute SHA-256 of any file.
- `verify_case`: Recompute hashes and report mismatches.

IMPORTANT (PRD §1.3): Anomalies are investigation leads, not proof of
an attack. All outputs require human validation.
"""

from forensics.ingest.ingester import compute_file_sha256, ingest_file
from forensics.ingest.verifier import verify_case

__all__ = ["compute_file_sha256", "ingest_file", "verify_case"]
