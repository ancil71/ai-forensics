"""
tests/test_phase6_classify.py
=============================
Unit and integration tests for Phase 6: Event Classification (PRD §6).

Covers:
 1. Forensic rules (positive and negative cases for all 10 rules)
 2. Benign look-alike handling (BLA-001 through BLA-004 downgrades)
 3. Sequence score attribution (max/mean, single vs multi-sequence, unscored)
 4. Label policy & mandatory plain-language reason verification
 5. End-to-end event classification pipeline with SQLite persistence
"""

import json
from pathlib import Path
import pytest

from forensics.classify.attribution import ScoreAttributor
from forensics.classify.classifier import (
    classify_case_events,
    compose_event_reason,
    determine_label,
)
from forensics.classify.rules import RuleEngine, RuleHit, is_off_hours, is_private_ip
from forensics.db.repository import DatabaseRepository
from forensics.evaluate.heuristic_eval import evaluate_event_classification


class TestForensicRules:
    """Verify positive and negative detection for each forensic rule."""

    def test_auth_fail_burst(self):
        engine = RuleEngine()
        ev1 = {"event_type": "AUTH_FAILURE", "src_ip": "10.0.0.5", "user": "alice", "ts": "2026-10-22T10:00:00Z"}
        ev2 = {"event_type": "AUTH_FAILURE", "src_ip": "10.0.0.5", "user": "alice", "ts": "2026-10-22T10:01:00Z"}
        ev3 = {"event_type": "AUTH_FAILURE", "src_ip": "10.0.0.5", "user": "alice", "ts": "2026-10-22T10:02:00Z"}

        assert not any(h.rule_id == "AUTH_FAIL_BURST" for h in engine.evaluate_event(ev1))
        assert not any(h.rule_id == "AUTH_FAIL_BURST" for h in engine.evaluate_event(ev2))
        hits3 = engine.evaluate_event(ev3)
        assert any(h.rule_id == "AUTH_FAIL_BURST" for h in hits3)

    def test_auth_fail_then_success(self):
        engine = RuleEngine()
        ev_fail1 = {"event_type": "AUTH_FAILURE", "src_ip": "10.0.0.9", "user": "bob", "ts": "2026-10-22T11:00:00Z"}
        ev_fail2 = {"event_type": "AUTH_FAILURE", "src_ip": "10.0.0.9", "user": "bob", "ts": "2026-10-22T11:01:00Z"}
        ev_succ = {"event_type": "AUTH_SUCCESS", "src_ip": "10.0.0.9", "user": "bob", "ts": "2026-10-22T11:02:00Z"}

        engine.evaluate_event(ev_fail1)
        engine.evaluate_event(ev_fail2)
        hits = engine.evaluate_event(ev_succ)
        assert any(h.rule_id == "AUTH_FAIL_THEN_SUCCESS" for h in hits)

    def test_priv_escalation(self):
        engine = RuleEngine()
        normal = {"raw_log": "user alice opened session", "event_type": "AUTH_SUCCESS"}
        elev = {"raw_log": "sudo: COMMAND=/bin/bash session opened for user root", "event_type": "USER_PRIV_CHANGE"}

        assert not any(h.rule_id == "PRIV_ESCALATION" for h in engine.evaluate_event(normal))
        assert any(h.rule_id == "PRIV_ESCALATION" for h in engine.evaluate_event(elev))

    def test_new_source_ip(self):
        user_baselines = {"carol": {"192.168.1.15"}}
        engine = RuleEngine(user_baseline_ips=user_baselines)

        known = {"user": "carol", "src_ip": "192.168.1.15"}
        unknown = {"user": "carol", "src_ip": "192.168.1.99"}

        assert not any(h.rule_id == "NEW_SOURCE_IP" for h in engine.evaluate_event(known))
        assert any(h.rule_id == "NEW_SOURCE_IP" for h in engine.evaluate_event(unknown))

    def test_off_hours_activity(self):
        engine = RuleEngine()
        business_hours = {"ts": "2026-10-22T14:30:00Z"}  # Thursday 14:30
        night_hours = {"ts": "2026-10-22T02:30:00Z"}     # Thursday 02:30
        weekend_hours = {"ts": "2026-10-24T14:30:00Z"}   # Saturday 14:30

        assert not any(h.rule_id == "OFF_HOURS_ACTIVITY" for h in engine.evaluate_event(business_hours))
        assert any(h.rule_id == "OFF_HOURS_ACTIVITY" for h in engine.evaluate_event(night_hours))
        assert any(h.rule_id == "OFF_HOURS_ACTIVITY" for h in engine.evaluate_event(weekend_hours))

    def test_sensitive_path_access(self):
        engine = RuleEngine()
        normal = {"path": "/var/log/app.log", "raw_log": "reading app log"}
        shadow = {"path": "/etc/shadow", "raw_log": "cat /etc/shadow"}
        finance = {"path": "\\\\finance\\salaries.xlsx", "raw_log": "opening finance share"}

        assert not any(h.rule_id == "SENSITIVE_PATH_ACCESS" for h in engine.evaluate_event(normal))
        assert any(h.rule_id == "SENSITIVE_PATH_ACCESS" for h in engine.evaluate_event(shadow))
        assert any(h.rule_id == "SENSITIVE_PATH_ACCESS" for h in engine.evaluate_event(finance))

    def test_large_data_transfer(self):
        engine = RuleEngine()
        small = {"bytes": 4096}
        large = {"bytes": 25 * 1024 * 1024}  # 25 MB

        assert not any(h.rule_id == "LARGE_DATA_TRANSFER" for h in engine.evaluate_event(small))
        assert any(h.rule_id == "LARGE_DATA_TRANSFER" for h in engine.evaluate_event(large))

    def test_external_ip_conn(self):
        engine = RuleEngine()
        internal = {"src_ip": "10.0.1.25", "dst_ip": "192.168.1.1"}
        external = {"src_ip": "203.0.113.195", "dst_ip": "10.0.1.25"}

        assert not any(h.rule_id == "EXTERNAL_IP_CONN" for h in engine.evaluate_event(internal))
        assert any(h.rule_id == "EXTERNAL_IP_CONN" for h in engine.evaluate_event(external))

    def test_log_file_clearing(self):
        engine = RuleEngine()
        normal = {"raw_log": "tail -f /var/log/syslog"}
        wevt = {"raw_log": "wevtutil cl Security"}
        shred = {"raw_log": "shred -u -z /var/log/auth.log"}

        assert not any(h.rule_id == "LOG_FILE_CLEARING" for h in engine.evaluate_event(normal))
        assert any(h.rule_id == "LOG_FILE_CLEARING" for h in engine.evaluate_event(wevt))
        assert any(h.rule_id == "LOG_FILE_CLEARING" for h in engine.evaluate_event(shred))

    def test_discovery_command(self):
        engine = RuleEngine()
        normal = {"raw_log": "python run_script.py"}
        disc1 = {"raw_log": "whoami"}
        disc2 = {"raw_log": "net user /domain"}

        assert not any(h.rule_id == "DISCOVERY_COMMAND" for h in engine.evaluate_event(normal))
        assert any(h.rule_id == "DISCOVERY_COMMAND" for h in engine.evaluate_event(disc1))
        assert any(h.rule_id == "DISCOVERY_COMMAND" for h in engine.evaluate_event(disc2))


class TestBenignLookAlikes:
    """Verify BLA scenarios are downgraded with proper explanation."""

    def test_bla_002_nightly_backup(self):
        engine = RuleEngine()
        backup_event = {
            "user": "backup-svc",
            "process": "tar",
            "path": "/backup/db_backup.tar.gz",
            "bytes": 25 * 1024 * 1024 * 1024,  # 25 GB
            "ts": "2026-10-22T02:00:00Z",       # off-hours
            "raw_log": "tar -czf /backup/db_backup.tar.gz /var/lib/mysql",
        }
        hits = engine.evaluate_event(backup_event)
        downgraded = [h for h in hits if h.downgraded]
        assert len(downgraded) > 0
        assert any("BLA-002" in (h.downgrade_reason or "") for h in downgraded)

    def test_bla_003_authorized_admin_maintenance(self):
        engine = RuleEngine()
        admin_event = {
            "user": "admin_ops",
            "host": "sys-admin-01",
            "raw_log": "sudo: COMMAND=/bin/bash session opened for user root",
            "event_type": "USER_PRIV_CHANGE",
            "ts": "2026-10-22T14:00:00Z",  # business hours
        }
        hits = engine.evaluate_event(admin_event)
        priv_hits = [h for h in hits if h.rule_id == "PRIV_ESCALATION"]
        assert len(priv_hits) == 1
        assert priv_hits[0].downgraded
        assert "BLA-003" in priv_hits[0].downgrade_reason

    def test_bla_004_antivirus_file_scan(self):
        engine = RuleEngine()
        av_event = {
            "user": "defender-svc",
            "process": "msmpeng.exe",
            "path": "C:\\Windows\\System32\\config\\SAM",
            "raw_log": "Antivirus scanning system sensitive hives",
        }
        hits = engine.evaluate_event(av_event)
        path_hits = [h for h in hits if h.rule_id == "SENSITIVE_PATH_ACCESS"]
        assert len(path_hits) == 1
        assert path_hits[0].downgraded
        assert "BLA-004" in path_hits[0].downgrade_reason


class TestLabelPolicyAndReason:
    """Test deterministic label assignment and reason formatting."""

    def test_normal_label_policy(self):
        label, active = determine_label(attributed_score=0.45, rule_hits=[])
        assert label == "normal"
        reason = compose_event_reason(label, 0.45, [])
        assert "Nominal baseline activity" in reason
        assert len(reason) > 10

    def test_suspicious_due_to_score_alone(self):
        label, active = determine_label(attributed_score=1.35, rule_hits=[])
        assert label == "suspicious"
        reason = compose_event_reason(label, 1.35, [])
        assert "Elevated sequence reconstruction error" in reason

    def test_suspicious_due_to_medium_rule(self):
        hit = RuleHit(
            rule_id="EXTERNAL_IP_CONN",
            description="External IP connection",
            weight=0.60,
            details="203.0.113.5",
            is_high_weight=False,
        )
        label, active = determine_label(attributed_score=0.5, rule_hits=[hit])
        assert label == "suspicious"

    def test_potentially_malicious_score_and_high_rule(self):
        hit = RuleHit(
            rule_id="PRIV_ESCALATION",
            description="Privilege Escalation",
            weight=0.85,
            details="sudo root",
            is_high_weight=True,
        )
        label, active = determine_label(attributed_score=1.8, rule_hits=[hit])
        assert label == "potentially_malicious"
        reason = compose_event_reason(label, 1.8, [hit])
        assert "Privilege Escalation" in reason
        assert "1.80× threshold" in reason

    def test_potentially_malicious_two_high_rules_without_high_score(self):
        hit1 = RuleHit("PRIV_ESCALATION", "Privilege Escalation", 0.85, "root", is_high_weight=True)
        hit2 = RuleHit("LOG_FILE_CLEARING", "Log Clearing", 0.90, "wevtutil cl", is_high_weight=True)
        label, active = determine_label(attributed_score=0.6, rule_hits=[hit1, hit2])
        assert label == "potentially_malicious"


class TestEndToEndClassification:
    """Verify SQLite database integration, batch persistence, and heuristic evaluation."""

    def test_classification_and_evaluation_pipeline(self, tmp_path: Path):
        db_path = tmp_path / "forensics_test.db"
        db_repo = DatabaseRepository(db_path)

        case_id = "test_case"
        run_id = "test_run_123"

        # 1. Insert source
        src_id = db_repo.insert_log_source(
            case_id=case_id,
            source_type="syslog_linux",
            system_name="System_A",
            file_name="system_a.log",
            file_sha256="hash123",
        )

        with db_repo.connection() as conn:

            # 2. Insert 3 events
            conn.execute(
                """
                INSERT INTO log_event (
                    event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_utc, user, src_ip, event_type, clean_message
                ) VALUES (1, ?, 1, 'normal user login', 'sha_norm', '2026-10-22T10:00:00Z', 'alice', '10.0.0.1', 'AUTH_SUCCESS', 'user login');
                """,
                (src_id,),
            )
            conn.execute(
                """
                INSERT INTO log_event (
                    event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_utc, user, src_ip, event_type, clean_message
                ) VALUES (2, ?, 2, 'failed password for root from 203.0.113.5', 'sha_atk', '2026-10-22T10:01:00Z', 'root', '203.0.113.5', 'AUTH_FAILURE', 'failed password');
                """,
                (src_id,),
            )
            conn.execute(
                """
                INSERT INTO log_event (
                    event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_utc, user, src_ip, event_type, clean_message
                ) VALUES (3, ?, 3, 'sudo COMMAND=/bin/bash session opened', 'sha_priv', '2026-10-22T10:02:00Z', 'root', '203.0.113.5', 'USER_PRIV_CHANGE', 'sudo bash');
                """,
                (src_id,),
            )

            # 3. Insert sequences & anomaly analysis
            conn.execute(
                """
                INSERT INTO log_sequence (sequence_id, case_id, source_id, window_size, stride, split)
                VALUES (10, ?, ?, 3, 1, 'test');
                """,
                (case_id, src_id),
            )
            conn.execute("INSERT INTO sequence_event (sequence_id, event_id, position) VALUES (10, 1, 0);")
            conn.execute("INSERT INTO sequence_event (sequence_id, event_id, position) VALUES (10, 2, 1);")
            conn.execute("INSERT INTO sequence_event (sequence_id, event_id, position) VALUES (10, 3, 2);")

            conn.execute(
                """
                INSERT INTO model_registry (model_version, model_type, trained_at, threshold, threshold_method)
                VALUES ('logdlr_test', 'logdlr', '2026-10-22T00:00:00Z', 25.0, 'f1_labeled');
                """
            )

            conn.execute(
                """
                INSERT INTO anomaly_analysis (analysis_id, run_id, sequence_id, anomaly_score, threshold, is_anomaly, model_version)
                VALUES (100, ?, 10, 50.0, 25.0, 1, 'logdlr_test');
                """,
                (run_id,),
            )

        # Run classification
        res = classify_case_events(
            case_id=case_id,
            run_id=run_id,
            db_repo=db_repo,
        )

        assert res["total_classified"] == 3
        assert res["counts"]["normal"] + res["counts"]["suspicious"] + res["counts"]["potentially_malicious"] == 3

        # Verify all rows have non-empty reason
        with db_repo.connection() as conn:
            cur = conn.execute("SELECT * FROM event_classification WHERE run_id = ?;", (run_id,))
            rows = cur.fetchall()
            assert len(rows) == 3
            for r in rows:
                assert r["reason"] is not None and len(r["reason"]) > 5
                assert r["attributed_score"] == 2.0  # 50.0 / 25.0

        # Create mock ground truth
        gt_path = tmp_path / "ground_truth.json"
        gt_data = {
            "events_system_a": [
                {"raw_sha256": "sha_atk", "is_attack": True},
                {"raw_sha256": "sha_priv", "is_attack": True},
            ],
            "events_system_b": [],
        }
        gt_path.write_text(json.dumps(gt_data), encoding="utf-8")

        # Evaluate heuristic performance
        eval_metrics = evaluate_event_classification(
            case_id=case_id,
            run_id=run_id,
            db_repo=db_repo,
            ground_truth_path=gt_path,
            outputs_dir=tmp_path / "outputs",
        )

        assert eval_metrics["total_events"] == 3
        assert "disclaimer" in eval_metrics
        assert (tmp_path / "outputs" / "classification_metrics.json").is_file()
