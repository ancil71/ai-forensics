"""
forensics/db/repository.py
==========================
SQLite evidence repository and database access layer (PRD Phase 2).
Enforces forensic integrity:
- Parameterized SQL only (PRD §4.2: no string interpolation).
- Foreign keys enabled.
- Batch inserts for high throughput.
- Audit logging for all actions.
"""

from __future__ import annotations

import logging
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"


class DatabaseRepository:
    """Manages SQLite connections, schema initialization, and parameterized transactions."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._wal_initialized = False
        self._init_db()

    @contextmanager
    def connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Provide a contextual connection with WAL mode and foreign keys enabled."""
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        if not self._wal_initialized:
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
            except sqlite3.OperationalError:
                pass
            self._wal_initialized = True
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Apply schema.sql if tables do not exist."""
        if not SCHEMA_PATH.is_file():
            raise FileNotFoundError(f"Schema file not found at {SCHEMA_PATH}")

        with self.connection() as conn:
            # Check if log_source table exists
            cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='log_source';")
            if not cur.fetchone():
                logger.info("Initializing SQLite database schema from %s at %s", SCHEMA_PATH, self.db_path)
                conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            else:
                # Ensure FK lookup indexes exist on existing DBs so deletes are instant
                conn.executescript(
                    """
                    CREATE INDEX IF NOT EXISTS ix_seq_event_eid ON sequence_event (event_id);
                    CREATE INDEX IF NOT EXISTS ix_ec_event_id ON event_classification (event_id);
                    CREATE INDEX IF NOT EXISTS ix_ec_run_id ON event_classification (run_id);
                    CREATE INDEX IF NOT EXISTS ix_corr_event_a ON correlation_link (event_a);
                    CREATE INDEX IF NOT EXISTS ix_corr_event_b ON correlation_link (event_b);
                    CREATE INDEX IF NOT EXISTS ix_inc_event_eid ON incident_event (event_id);
                    """
                )

    # -------------------------------------------------------------------------
    # Sources and Ingestion
    # -------------------------------------------------------------------------

    def insert_log_source(
        self,
        case_id: str,
        source_type: str,
        system_name: str,
        file_name: str,
        file_sha256: str,
        acquired_at: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> int:
        """Register an imported evidence source file, returning its source_id."""
        imported_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        query = """
            INSERT INTO log_source (
                case_id, source_type, system_name, file_name, file_sha256, acquired_at, imported_at, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """
        with self.connection() as conn:
            cur = conn.execute(
                query,
                (case_id, source_type, system_name, file_name, file_sha256, acquired_at, imported_at, notes),
            )
            source_id = cur.lastrowid
            self.insert_audit_log(
                actor="system",
                action="INGEST_SOURCE",
                detail=f"Imported source_id={source_id} file={file_name} sha256={file_sha256} case={case_id}",
                conn=conn,
            )
            return int(source_id)

    def insert_log_events(self, events: Iterable[Dict[str, Any]]) -> int:
        """
        Batch-insert normalized log events.
        Events must contain:
        source_id, raw_line_no, raw_log, raw_sha256, ts_original, ts_utc,
        host, user, src_ip, dst_ip, dst_port, process, file_path, event_type,
        bytes, message, clean_message, extra_json.
        """
        query = """
            INSERT INTO log_event (
                source_id, raw_line_no, raw_log, raw_sha256, ts_original, ts_utc,
                host, user, src_ip, dst_ip, dst_port, process, file_path, event_type,
                bytes, message, clean_message, extra_json
            ) VALUES (
                :source_id, :raw_line_no, :raw_log, :raw_sha256, :ts_original, :ts_utc,
                :host, :user, :src_ip, :dst_ip, :dst_port, :process, :file_path, :event_type,
                :bytes, :message, :clean_message, :extra_json
            );
        """
        with self.connection() as conn:
            cur = conn.executemany(query, events)
            return cur.rowcount

    def get_log_source(self, source_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve log_source record by ID."""
        with self.connection() as conn:
            cur = conn.execute("SELECT * FROM log_source WHERE source_id = ?;", (source_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def list_log_sources(self, case_id: str) -> List[Dict[str, Any]]:
        """List all log_source records registered under a case_id."""
        with self.connection() as conn:
            cur = conn.execute("SELECT * FROM log_source WHERE case_id = ? ORDER BY source_id ASC;", (case_id,))
            return [dict(r) for r in cur.fetchall()]

    def get_events_for_source(self, source_id: int) -> List[Dict[str, Any]]:
        """Fetch all raw events for a source_id in chronological line order."""
        with self.connection() as conn:
            cur = conn.execute(
                "SELECT * FROM log_event WHERE source_id = ? ORDER BY raw_line_no ASC;",
                (source_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def count_events_by_case(self, case_id: str) -> int:
        """Count total log events associated with a case."""
        query = """
            SELECT COUNT(*) FROM log_event e
            JOIN log_source s ON e.source_id = s.source_id
            WHERE s.case_id = ?;
        """
        with self.connection() as conn:
            cur = conn.execute(query, (case_id,))
            return int(cur.fetchone()[0])

    # -------------------------------------------------------------------------
    # Audit Logging
    # -------------------------------------------------------------------------

    def insert_audit_log(
        self,
        actor: str,
        action: str,
        detail: str,
        conn: Optional[sqlite3.Connection] = None,
    ) -> None:
        """Write an action to audit_log for forensic accountability (PRD §4.3)."""
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        query = "INSERT INTO audit_log (ts, actor, action, detail) VALUES (?, ?, ?, ?);"
        if conn is not None:
            conn.execute(query, (ts, actor, action, detail))
        else:
            with self.connection() as c:
                c.execute(query, (ts, actor, action, detail))

    def get_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Fetch recent audit log entries."""
        with self.connection() as conn:
            cur = conn.execute("SELECT * FROM audit_log ORDER BY audit_id DESC LIMIT ?;", (limit,))
            return [dict(r) for r in cur.fetchall()]
