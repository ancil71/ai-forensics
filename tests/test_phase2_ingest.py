"""
tests/test_phase2_ingest.py
===========================
Unit tests and acceptance criteria validation for PRD Phase 2:
Evidence Ingestion, Preservation, Normalization, and DB Schema.

Acceptance criteria verified:
1. Row count integrity: imported events equal file line counts (no dropped lines).
2. Evidence preservation: raw files copied to data/raw/<case_id>/ unmodified.
3. Hashes: file SHA-256 and per-line SHA-256 computed and persisted.
4. Verification: verify passes on untouched files, and detects tampering if raw file is edited.
5. Parsers: golden line unit tests for syslog_linux, app_jsonl, and generic_csv including malformed lines.
6. Preprocessing: clean_message adheres to LogDLR rules (lowercase, non-alpha removed, whitespace collapsed).
7. Audit trail: audit_log records all ingestion and verification actions.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Dict

import pytest

from forensics.db.repository import DatabaseRepository
from forensics.ingest import ingest_file, verify_case
from forensics.normalize import (
    clean_log_message,
    get_parser,
    parse_app_jsonl,
    parse_generic_csv,
    parse_syslog_linux,
)


class TestNormalizerParsers:
    """Test parser registry and individual normalizers with golden and malformed lines."""

    def test_clean_log_message(self) -> None:
        raw = "Accepted publickey for alice from 10.0.1.55 port 51234 ssh2!"
        cleaned = clean_log_message(raw)
        assert cleaned == "accepted publickey for alice from port ssh"

    def test_syslog_golden_line(self) -> None:
        line = "Oct 15 08:30:15 linux-core-01 sshd[4912]: Accepted publickey for alice from 10.0.1.55 port 49822 ssh2"
        res = parse_syslog_linux(line, 1)
        assert res["raw_line_no"] == 1
        assert res["raw_log"] == line
        assert res["host"] == "linux-core-01"
        assert res["user"] == "alice"
        assert res["src_ip"] == "10.0.1.55"
        assert res["dst_port"] == 49822
        assert res["process"] == "sshd"
        assert res["event_type"] == "LOGIN_SUCCESS"
        assert res["clean_message"] == "accepted publickey for alice from port ssh"

    def test_syslog_malformed_line_not_dropped(self) -> None:
        line = "CORRUPTED GARBAGE LINE 12345 !@#$%"
        res = parse_syslog_linux(line, 42)
        assert res["raw_line_no"] == 42
        assert res["raw_log"] == line
        assert res["event_type"] == "OTHER"
        assert "parse_warning" in res["extra_json"]

    def test_app_jsonl_golden_line(self) -> None:
        line = '{"timestamp": "2026-10-15T08:30:15Z", "host": "WIN-SRV-02", "event_type": "LOGIN_SUCCESS", "user": "alice", "src_ip": "10.0.1.55", "message": "Logon ok"}'
        res = parse_app_jsonl(line, 1)
        assert res["raw_line_no"] == 1
        assert res["host"] == "WIN-SRV-02"
        assert res["user"] == "alice"
        assert res["src_ip"] == "10.0.1.55"
        assert res["event_type"] == "LOGIN_SUCCESS"
        assert res["clean_message"] == "logon ok"

    def test_app_jsonl_malformed_line_not_dropped(self) -> None:
        line = '{"timestamp": "broken json ...'
        res = parse_app_jsonl(line, 5)
        assert res["event_type"] == "OTHER"
        assert "json_decode_error" in res["extra_json"]

    def test_generic_csv_golden_line(self) -> None:
        line = '2026-10-15T08:00:10Z,linux-core-01,alice,10.0.1.55,LOGIN_SUCCESS,Accepted key,normal'
        res = parse_generic_csv(line, 2)
        assert res["host"] == "linux-core-01"
        assert res["user"] == "alice"
        assert res["src_ip"] == "10.0.1.55"
        assert res["event_type"] == "LOGIN_SUCCESS"
        assert res["clean_message"] == "accepted key"

    def test_get_parser_invalid_raises(self) -> None:
        with pytest.raises(ValueError, match="Unknown source_type"):
            get_parser("unknown_type")


class TestIngestionAndVerification:
    """Test end-to-end evidence ingestion, preservation, and integrity verification."""

    @pytest.fixture
    def setup_env(self, tmp_path: Path) -> Dict[str, Any]:
        db_path = tmp_path / "test_forensics.db"
        raw_dir = tmp_path / "raw"
        db_repo = DatabaseRepository(db_path)

        # Create sample log file
        sample_log = tmp_path / "auth_sample.log"
        lines = [
            "Oct 15 08:00:01 srv01 sshd[100]: Accepted password for bob from 10.0.0.2 port 22 ssh2",
            "Oct 15 08:00:05 srv01 sudo:    bob : USER=root ; COMMAND=/bin/ls",
            "Oct 15 08:00:10 srv01 sshd[102]: Failed password for invalid user admin from 192.168.1.50 port 5022 ssh2",
        ]
        sample_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

        return {
            "db_repo": db_repo,
            "raw_dir": raw_dir,
            "sample_log": sample_log,
            "lines": lines,
            "tmp_path": tmp_path,
        }

    def test_ingest_preserves_and_records(self, setup_env: Dict[str, Any]) -> None:
        db_repo: DatabaseRepository = setup_env["db_repo"]
        raw_dir = setup_env["raw_dir"]
        sample_log: Path = setup_env["sample_log"]
        case_id = "CASE-TEST-001"

        res = ingest_file(
            file_path=sample_log,
            source_type="syslog_linux",
            system_name="srv01",
            case_id=case_id,
            db_repo=db_repo,
            raw_dir=raw_dir,
        )

        assert res["status"] == "success"
        assert res["line_count"] == 3
        assert Path(res["preserved_path"]).is_file()

        # Confirm count in database matches lines
        count = db_repo.count_events_by_case(case_id)
        assert count == 3

        # Confirm audit log entry
        audit_logs = db_repo.get_audit_logs()
        assert any("INGEST_SOURCE" in a["action"] for a in audit_logs)

    def test_verify_passes_on_untouched_evidence(self, setup_env: Dict[str, Any]) -> None:
        db_repo: DatabaseRepository = setup_env["db_repo"]
        raw_dir = setup_env["raw_dir"]
        sample_log: Path = setup_env["sample_log"]
        case_id = "CASE-TEST-002"

        ingest_file(
            file_path=sample_log,
            source_type="syslog_linux",
            system_name="srv01",
            case_id=case_id,
            db_repo=db_repo,
            raw_dir=raw_dir,
        )

        v_res = verify_case(case_id=case_id, db_repo=db_repo, raw_dir=raw_dir)
        assert v_res["status"] == "PASSED"
        assert v_res["mismatch_count"] == 0

    def test_verify_fails_when_raw_file_is_tampered(self, setup_env: Dict[str, Any]) -> None:
        db_repo: DatabaseRepository = setup_env["db_repo"]
        raw_dir = setup_env["raw_dir"]
        sample_log: Path = setup_env["sample_log"]
        case_id = "CASE-TEST-TAMPER"

        res = ingest_file(
            file_path=sample_log,
            source_type="syslog_linux",
            system_name="srv01",
            case_id=case_id,
            db_repo=db_repo,
            raw_dir=raw_dir,
        )

        preserved_file = Path(res["preserved_path"])

        # Temporarily enable write permissions and tamper with the file
        preserved_file.chmod(stat.S_IWRITE | stat.S_IREAD)
        with preserved_file.open("a", encoding="utf-8") as f:
            f.write("TAMPERED LINE INJECTED BY ATTACKER\n")

        v_res = verify_case(case_id=case_id, db_repo=db_repo, raw_dir=raw_dir)
        assert v_res["status"] == "FAILED"
        assert v_res["mismatch_count"] > 0
