"""
tests/test_phase10_web.py
=========================
Unit tests for Phase 10: Investigation Dashboard (Flask) and JSON API.
Tests verify:
  1. Authentication: login with default accounts, invalid password, logout.
  2. Role-based access control: investigator vs admin-only routes (/audit).
  3. XSS prevention (PRD §10.4): a log line with <script>alert(1)</script> renders as inert text.
  4. View endpoints: /overview, /incidents, /incidents/<id>, /events, /events/<id>, /evidence, /models.
  5. JSON API endpoints: /api/overview, /api/events, /api/incidents, /api/incidents/<id>/graph.
  6. Review workflow (PRD acceptance criterion): submit review, verify persistence in DB,
     audit log appearance, and status update on incident.
"""

import json
from pathlib import Path
from typing import Any, Dict
import pytest
from flask import session

from forensics.db.repository import DatabaseRepository
from forensics.web.app import create_app


@pytest.fixture
def populated_app(tmp_path):
    """Create Flask test app backed by a temporary initialized SQLite database."""
    db_path = tmp_path / "web_test.db"
    repo = DatabaseRepository(db_path)

    run_id = "test_run_web"
    case_id = "test_case"

    with repo.connection() as conn:
        # Source
        conn.execute(
            """
            INSERT INTO log_source (source_id, case_id, source_type, system_name, file_name, file_sha256, acquired_at, imported_at)
            VALUES (1, ?, 'syslog_linux', 'System-A', 'test.log', 'hash123', '2026-10-22T00:00:00Z', '2026-10-22T00:00:00Z');
            """,
            (case_id,),
        )
        # Events (including XSS test payload)
        conn.execute(
            """
            INSERT INTO log_event (event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_original, ts_utc, host, user, message, event_type)
            VALUES (1, 1, 1, '<script>alert(1)</script>', '5946e3d231deefb6b0a1d48c909e7c37', '2026-10-22 10:00:00', '2026-10-22T10:00:00Z', 'dc-01', 'attacker', '<script>alert(1)</script>', 'ATTACK'),
                   (2, 1, 2, 'Oct 22 10:05:00 root login', 'abc123', '2026-10-22 10:05:00', '2026-10-22T10:05:00Z', 'dc-01', 'root', 'root login success', 'AUTH_SUCCESS');
            """
        )
        # Classifications
        conn.execute(
            """
            INSERT INTO event_classification (event_id, run_id, label, attributed_score, reason, rule_hits_json)
            VALUES (1, ?, 'potentially_malicious', 2.8, 'malicious script injection', '["SENSITIVE_PATH_ACCESS"]'),
                   (2, ?, 'normal', 0.5, 'normal admin login', '[]');
            """,
            (run_id, run_id),
        )
        # Incident
        conn.execute(
            """
            INSERT INTO incident (incident_id, run_id, case_id, title, start_ts, end_ts, severity, risk_score, confidence_score, status, summary, created_at)
            VALUES (1, ?, ?, 'Probable account takeover on dc-01', '2026-10-22T10:00:00Z', '2026-10-22T10:05:00Z', 'high', 82.5, 68.0, 'proposed', 'Multi-stage compromise', '2026-10-22T10:10:00Z');
            """,
            (run_id, case_id),
        )
        # Incident event
        conn.execute(
            """
            INSERT INTO incident_event (incident_id, event_id, stage, stage_order)
            VALUES (1, 1, 'initial_access', 1),
                   (1, 2, 'privilege_escalation', 2);
            """
        )
        # Incident asset
        conn.execute(
            """
            INSERT INTO incident_asset (incident_id, asset_type, asset_value, first_seen, last_seen)
            VALUES (1, 'host', 'dc-01', '2026-10-22T10:00:00Z', '2026-10-22T10:05:00Z');
            """
        )

    test_cfg = {
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-secret-key-42",
    }
    app = create_app(
        config={"web": {"host": "127.0.0.1", "port": 5000, "debug": False}},
        db_repo=repo,
        test_config=test_cfg,
    )
    return app


@pytest.fixture
def client(populated_app):
    return populated_app.test_client()


def login_client(client, username="investigator", password="Investigate123!"):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


# ===========================================================================
# 1. Authentication & Security Tests
# ===========================================================================

class TestAuthentication:

    def test_unauthenticated_redirects_to_login(self, client):
        res = client.get("/overview")
        assert res.status_code == 302
        assert "/login" in res.location

    def test_login_invalid_password(self, client):
        res = client.post("/login", data={"username": "admin", "password": "WrongPassword!"})
        assert res.status_code == 200
        assert b"Invalid username or password" in res.data

    def test_login_successful_investigator(self, client):
        res = login_client(client, "investigator", "Investigate123!")
        assert res.status_code == 200
        assert b"Forensic Case Overview" in res.data
        assert b"investigator" in res.data

    def test_logout(self, client):
        login_client(client)
        res = client.get("/logout", follow_redirects=True)
        assert res.status_code == 200
        assert b"Investigator Portal" in res.data

    def test_role_restriction_audit_log(self, client):
        """Analyst and investigator cannot access /audit; only admin can."""
        login_client(client, "investigator", "Investigate123!")
        res = client.get("/audit")
        assert res.status_code == 403

        # Logout and login as admin
        client.get("/logout")
        login_client(client, "admin", "Admin123!")
        res_admin = client.get("/audit")
        assert res_admin.status_code == 200
        assert b"Security &amp; Forensic Audit Log" in res_admin.data or b"Security & Forensic Audit Log" in res_admin.data

    def test_xss_protection_inert_raw_log(self, client):
        """PRD acceptance criterion: A log line containing <script>alert(1)</script> renders as inert text."""
        login_client(client)
        res = client.get("/events/1")
        assert res.status_code == 200
        # Verify the raw HTML contains escaped entities, NOT active script tag execution
        assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in res.data
        # Ensure raw <script> does not appear unescaped in raw log container
        assert b"<pre class=\"raw-log-box\">&lt;script&gt;alert(1)&lt;/script&gt;</pre>" in res.data


# ===========================================================================
# 2. View Endpoints Tests
# ===========================================================================

class TestViewRoutes:

    def test_overview_page_content(self, client):
        login_client(client)
        res = client.get("/overview")
        assert res.status_code == 200
        assert b"Total Log Events" in res.data
        assert b"Probable Incidents" in res.data
        assert b"Probable account takeover on dc-01" in res.data

    def test_incidents_list_page(self, client):
        login_client(client)
        res = client.get("/incidents")
        assert res.status_code == 200
        assert b"Probable account takeover on dc-01" in res.data
        assert b"high" in res.data

    def test_incident_detail_page(self, client):
        login_client(client)
        res = client.get("/incidents/1")
        assert res.status_code == 200
        assert b"Probable account takeover on dc-01" in res.data
        assert b"Heuristic Risk Score" in res.data
        assert b"Attack-Path Graph Visualization" in res.data
        assert b"attackGraphCanvas" in res.data

    def test_events_list_page(self, client):
        login_client(client)
        res = client.get("/events")
        assert res.status_code == 200
        assert b"Event Explorer" in res.data
        assert b"dc-01" in res.data

    def test_evidence_page(self, client):
        login_client(client)
        res = client.get("/evidence")
        assert res.status_code == 200
        assert b"Evidence Ingestion &amp; Preservation" in res.data or b"Evidence Ingestion & Preservation" in res.data
        assert b"test.log" in res.data

    def test_models_page(self, client):
        login_client(client)
        res = client.get("/models")
        assert res.status_code == 200
        assert b"LogDLR Model" in res.data
        assert b"Isolation Forest Baseline" in res.data
        assert b"synthetic benchmark data" in res.data


# ===========================================================================
# 3. JSON API Endpoints & Review Workflow Tests
# ===========================================================================

class TestApiRoutes:

    def test_api_overview_json(self, client):
        login_client(client)
        res = client.get("/api/overview")
        assert res.status_code == 200
        data = res.get_json()
        assert data["total_events"] == 2
        assert data["total_incidents"] == 1
        assert "incidents_by_severity" in data

    def test_api_events_paginated(self, client):
        login_client(client)
        res = client.get("/api/events?page=1&limit=10")
        assert res.status_code == 200
        data = res.get_json()
        assert data["total"] == 2
        assert len(data["events"]) == 2

    def test_api_event_detail_with_integrity(self, client):
        login_client(client)
        res = client.get("/api/events/1")
        assert res.status_code == 200
        data = res.get_json()
        assert data["event"]["event_id"] == 1
        assert "integrity_check" in data

    def test_api_incidents_list(self, client):
        login_client(client)
        res = client.get("/api/incidents")
        assert res.status_code == 200
        data = res.get_json()
        assert data["count"] == 1
        assert data["incidents"][0]["incident_id"] == 1

    def test_api_incident_graph(self, client):
        login_client(client)
        res = client.get("/api/incidents/1/graph")
        assert res.status_code == 200
        data = res.get_json()
        assert "nodes" in data
        assert "edges" in data

    def test_api_submit_review_persists(self, client, populated_app):
        """PRD acceptance criterion: Review decisions persist, appear in audit log, and show on incident."""
        login_client(client, "investigator", "Investigate123!")

        review_payload = {
            "decision": "validated",
            "note": "Corroborated with domain controller authentication logs. Valid incident.",
        }
        res = client.post(
            "/api/incidents/1/review",
            data=json.dumps(review_payload),
            content_type="application/json",
        )
        assert res.status_code == 200
        data = res.get_json()
        assert data["success"] is True
        assert data["status"] == "validated"

        # Verify DB persistence directly
        repo = populated_app.extensions["db_repo"]
        with repo.connection() as conn:
            # Check incident status updated
            inc_row = conn.execute("SELECT status FROM incident WHERE incident_id = 1;").fetchone()
            assert inc_row["status"] == "validated"

            # Check investigator_review table row
            rev_row = conn.execute("SELECT * FROM investigator_review WHERE incident_id = 1;").fetchone()
            assert rev_row is not None
            assert rev_row["decision"] == "validated"
            assert rev_row["reviewer"] == "investigator"
            assert "Corroborated" in rev_row["note"]

            # Check audit_log appearance
            audit_row = conn.execute("SELECT * FROM audit_log WHERE action = 'REVIEW_INCIDENT';").fetchone()
            assert audit_row is not None
            assert audit_row["actor"] == "investigator"
            assert "incident #1" in audit_row["detail"].lower()
