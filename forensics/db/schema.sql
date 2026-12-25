-- ============================================================
-- forensics/db/schema.sql
-- SQLite schema for AI-Based Digital Forensics platform
-- Matches the ER diagram in the project report (Chapter 8)
-- PRD Section 5.2 – extended schema
-- ============================================================
-- IMPORTANT (PRD §4.3 – forensic integrity):
--   * raw_log is NEVER modified after insert.
--   * Normalised data lives in separate columns/tables.
--   * Every analysis result stores model_version, threshold,
--     config_hash, and run_id for full traceability.
-- ============================================================

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- ------------------------------------------------------------------
-- Log sources (one row per imported file)
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS log_source (
    source_id   INTEGER PRIMARY KEY,
    case_id     TEXT    NOT NULL,
    source_type TEXT    NOT NULL,           -- syslog_linux | app_jsonl | generic_csv | auth_log
    system_name TEXT    NOT NULL,
    file_name   TEXT,
    file_sha256 TEXT,                       -- SHA-256 of the original file
    acquired_at TEXT,                       -- when the evidence was collected (investigator input)
    imported_at TEXT    NOT NULL,           -- UTC ISO-8601 timestamp of ingest
    notes       TEXT
);

-- ------------------------------------------------------------------
-- Raw + normalised log events (one row per original log line)
-- PRD §5.1 canonical event schema (NormalizedEvent)
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS log_event (
    event_id      INTEGER PRIMARY KEY,
    source_id     INTEGER NOT NULL REFERENCES log_source (source_id),
    raw_line_no   INTEGER,                  -- 1-based line number in original file
    raw_log       TEXT    NOT NULL,         -- original line, byte-identical, NEVER modified
    raw_sha256    TEXT    NOT NULL,         -- SHA-256 of raw_log
    ts_original   TEXT,                     -- timestamp as written in the log
    ts_utc        TEXT,                     -- normalised UTC ISO-8601
    host          TEXT,
    user          TEXT,
    src_ip        TEXT,
    dst_ip        TEXT,
    dst_port      INTEGER,
    process       TEXT,
    file_path     TEXT,
    event_type    TEXT,                     -- canonical type (see PRD §5.1)
    bytes         INTEGER,                  -- transfer size, nullable
    message       TEXT,                     -- content field
    clean_message TEXT,                     -- LogDLR preprocessing output (Phase 3)
    extra_json    TEXT                      -- anything else parsed, JSON string
);

-- Indexes for common query patterns (PRD §5.2)
CREATE INDEX IF NOT EXISTS ix_event_ts     ON log_event (ts_utc);
CREATE INDEX IF NOT EXISTS ix_event_user   ON log_event (user);
CREATE INDEX IF NOT EXISTS ix_event_src_ip ON log_event (src_ip);
CREATE INDEX IF NOT EXISTS ix_event_host   ON log_event (host);

-- ------------------------------------------------------------------
-- Sliding-window sequences (Phase 3)
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS log_sequence (
    sequence_id  INTEGER PRIMARY KEY,
    case_id      TEXT    NOT NULL,
    source_id    INTEGER,
    window_start TEXT,                      -- ts_utc of the first event in window
    window_end   TEXT,                      -- ts_utc of the last event in window
    window_size  INTEGER,
    stride       INTEGER,
    split        TEXT                       -- train | val | test
);

-- M:N junction – events may appear in multiple overlapping sequences
CREATE TABLE IF NOT EXISTS sequence_event (
    sequence_id INTEGER NOT NULL REFERENCES log_sequence (sequence_id),
    event_id    INTEGER NOT NULL REFERENCES log_event (event_id),
    position    INTEGER NOT NULL,           -- 0-based position within the window
    PRIMARY KEY (sequence_id, event_id)
);

CREATE INDEX IF NOT EXISTS ix_seq_event_eid ON sequence_event (event_id);

-- ------------------------------------------------------------------
-- Model registry (one row per trained model version)
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS model_registry (
    model_version    TEXT PRIMARY KEY,
    model_type       TEXT,                  -- baseline_iforest | logdlr
    config_json      TEXT,                  -- full config snapshot (JSON)
    config_hash      TEXT,                  -- config_hash() digest
    trained_at       TEXT,
    train_data_desc  TEXT,
    threshold        REAL,
    threshold_method TEXT,                  -- f1_labeled | percentile
    metrics_json     TEXT                   -- val-split metrics JSON
);

-- ------------------------------------------------------------------
-- Anomaly analysis (one row per sequence per run)
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS anomaly_analysis (
    analysis_id    INTEGER PRIMARY KEY,
    run_id         TEXT    NOT NULL,
    sequence_id    INTEGER NOT NULL REFERENCES log_sequence (sequence_id),
    model_version  TEXT    NOT NULL REFERENCES model_registry (model_version),
    anomaly_score  REAL    NOT NULL,
    threshold      REAL    NOT NULL,
    is_anomaly     INTEGER NOT NULL        -- 0 or 1
);

-- ------------------------------------------------------------------
-- Event classification (derived labels – NOT direct model output)
-- PRD §4.5: labels are derived from sequence scores + rules
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS event_classification (
    classification_id INTEGER PRIMARY KEY,
    run_id            TEXT    NOT NULL,
    event_id          INTEGER NOT NULL REFERENCES log_event (event_id),
    analysis_id       INTEGER REFERENCES anomaly_analysis (analysis_id), -- may be NULL
    attributed_score  REAL,                -- score/threshold of the containing sequence(s)
    label             TEXT    NOT NULL
        CHECK (label IN ('normal', 'suspicious', 'potentially_malicious')),
    reason            TEXT    NOT NULL,    -- plain-language mandatory sentence
    rule_hits_json    TEXT                 -- JSON array of fired rule IDs
);

CREATE INDEX IF NOT EXISTS ix_ec_event_id ON event_classification (event_id);
CREATE INDEX IF NOT EXISTS ix_ec_run_id ON event_classification (run_id);

-- ------------------------------------------------------------------
-- Correlation links (Phase 7)
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS correlation_link (
    link_id      INTEGER PRIMARY KEY,
    run_id       TEXT    NOT NULL,
    event_a      INTEGER NOT NULL REFERENCES log_event (event_id),
    event_b      INTEGER NOT NULL REFERENCES log_event (event_id),
    link_type    TEXT    NOT NULL,         -- same_user | same_src_ip | … (PRD §7)
    shared_value TEXT,                     -- the concrete value linking them
    time_gap_s   REAL,
    strength     REAL    NOT NULL,
    reason       TEXT    NOT NULL          -- human-readable explanation
);

CREATE INDEX IF NOT EXISTS ix_corr_link_a ON correlation_link (run_id, event_a);
CREATE INDEX IF NOT EXISTS ix_corr_link_b ON correlation_link (run_id, event_b);
CREATE INDEX IF NOT EXISTS ix_corr_event_a ON correlation_link (event_a);
CREATE INDEX IF NOT EXISTS ix_corr_event_b ON correlation_link (event_b);

-- ------------------------------------------------------------------
-- Incidents (probable interpretations, require human validation)
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incident (
    incident_id      INTEGER PRIMARY KEY,
    run_id           TEXT    NOT NULL,
    case_id          TEXT    NOT NULL,
    title            TEXT,
    start_ts         TEXT,
    end_ts           TEXT,
    severity         TEXT,                 -- low | medium | high | critical
    risk_score       REAL,
    confidence_score REAL,
    summary          TEXT,
    status           TEXT    NOT NULL DEFAULT 'proposed'
        CHECK (status IN ('proposed', 'validated', 'rejected', 'needs_more_evidence')),
    created_at       TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_event (
    incident_id INTEGER NOT NULL REFERENCES incident (incident_id),
    event_id    INTEGER NOT NULL REFERENCES log_event (event_id),
    stage       TEXT,                      -- initial_access | account_compromise | …
    stage_order INTEGER,
    role        TEXT,
    PRIMARY KEY (incident_id, event_id)
);

CREATE INDEX IF NOT EXISTS ix_inc_event_eid ON incident_event (event_id);

CREATE TABLE IF NOT EXISTS incident_asset (
    incident_id INTEGER NOT NULL REFERENCES incident (incident_id),
    asset_type  TEXT    NOT NULL,          -- user | host | ip | file | process
    asset_value TEXT    NOT NULL,
    first_seen  TEXT,
    last_seen   TEXT
);

-- ------------------------------------------------------------------
-- Investigator review (audit trail for validation decisions)
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS investigator_review (
    review_id   INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incident (incident_id),
    event_id    INTEGER REFERENCES log_event (event_id),
    reviewer    TEXT    NOT NULL,
    decision    TEXT    NOT NULL
        CHECK (decision IN ('validated', 'rejected', 'needs_more_evidence')),
    note        TEXT,
    created_at  TEXT    NOT NULL
);

-- ------------------------------------------------------------------
-- Application users and audit log
-- ------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS app_user (
    user_id  INTEGER PRIMARY KEY,
    username TEXT    NOT NULL UNIQUE,
    pw_hash  TEXT    NOT NULL,
    role     TEXT    NOT NULL
        CHECK (role IN ('investigator', 'analyst', 'admin'))
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id INTEGER PRIMARY KEY,
    ts       TEXT    NOT NULL,
    actor    TEXT    NOT NULL,
    action   TEXT    NOT NULL,
    detail   TEXT
);
