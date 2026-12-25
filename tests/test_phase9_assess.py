"""
tests/test_phase9_assess.py
===========================
Unit tests for Phase 9: Risk, Confidence, and Explainability Assessment.
Tests verify:
  1. Risk score calculation, squash function, asset criticality, and severity bands.
  2. Weight sensitivity and predictability (PRD acceptance criterion).
  3. Confidence score calculation, source diversity, temporal consistency, and evidence gap penalties.
  4. Benign look-alike clusters vs malicious campaigns scoring (PRD acceptance criterion).
  5. Structured explanation generation and alternative benign hypothesis deduction.
  6. End-to-end database pipeline and artifact export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List
import pytest

from forensics.assess.risk import (
    clip,
    squash_norm_anomaly,
    evaluate_asset_criticality,
    determine_severity_band,
    compute_incident_risk,
)
from forensics.assess.confidence import (
    compute_temporal_consistency,
    compute_model_rule_agreement,
    compute_incident_confidence,
)
from forensics.assess.explain import (
    find_alternative_benign_explanations,
    generate_incident_explanation,
)
from forensics.assess.pipeline import assess_case_incidents
from forensics.db.repository import DatabaseRepository


@pytest.fixture
def sample_config() -> Dict[str, Any]:
    return {
        "risk": {
            "weights": {"w1": 0.35, "w2": 0.25, "w3": 0.20, "w4": 0.20},
            "severity_bands": {"low": 25, "medium": 50, "high": 75},
            "asset_criticality": {
                "domain_controller": 1.0,
                "finance_share": 0.9,
                "database_server": 0.8,
                "default": 0.3,
            },
        },
        "confidence": {
            "weights": {
                "c1": 0.25,
                "c2": 0.25,
                "c3": 0.20,
                "c4": 0.20,
                "c5": 0.10,
            },
        },
    }


# ===========================================================================
# 1. Risk Scoring Tests
# ===========================================================================

class TestRiskScoring:

    def test_squash_norm_anomaly_bounds(self):
        assert squash_norm_anomaly(0.0) == 0.0
        assert squash_norm_anomaly(1.0) == 0.5
        assert squash_norm_anomaly(2.0) == 0.75
        assert squash_norm_anomaly(3.0) == 1.0
        assert squash_norm_anomaly(10.0) == 1.0

    def test_asset_criticality_lookup(self, sample_config):
        crit_cfg = sample_config["risk"]["asset_criticality"]
        # Default
        assert evaluate_asset_criticality([], crit_cfg) == 0.3
        assert evaluate_asset_criticality([{"asset_type": "host", "asset_value": "ws-01"}], crit_cfg) == 0.3

        # Domain controller
        dc_assets = [{"asset_type": "host", "asset_value": "primary-dc-01"}]
        assert evaluate_asset_criticality(dc_assets, crit_cfg) == 1.0

        # Finance share
        fin_assets = [{"asset_type": "file", "asset_value": "\\\\finance\\salaries.xlsx"}]
        assert evaluate_asset_criticality(fin_assets, crit_cfg) == 0.9

        # Database
        db_assets = [{"asset_type": "host", "asset_value": "sql-db-server"}]
        assert evaluate_asset_criticality(db_assets, crit_cfg) == 0.8

    def test_severity_bands(self, sample_config):
        bands = sample_config["risk"]["severity_bands"]
        assert determine_severity_band(10.0, bands) == "low"
        assert determine_severity_band(24.9, bands) == "low"
        assert determine_severity_band(25.0, bands) == "medium"
        assert determine_severity_band(49.9, bands) == "medium"
        assert determine_severity_band(50.0, bands) == "high"
        assert determine_severity_band(74.9, bands) == "high"
        assert determine_severity_band(75.0, bands) == "critical"
        assert determine_severity_band(95.0, bands) == "critical"

    def test_risk_score_in_bounds_and_breakdown(self, sample_config):
        events = [
            {"stage": "initial_access", "classification": "potentially_malicious"},
            {"stage": "discovery", "classification": "suspicious"},
            {"stage": "exfiltration", "classification": "potentially_malicious"},
        ]
        assets = [{"asset_type": "host", "asset_value": "dc-srv-01"}]
        res = compute_incident_risk(events, assets, max_norm_anomaly_score=2.0, config=sample_config)

        assert 0.0 <= res["risk_score"] <= 100.0
        assert res["severity"] in ("low", "medium", "high", "critical")
        assert "breakdown" in res
        assert "w1_max_norm_anomaly" in res["breakdown"]
        assert "w2_stage_coverage" in res["breakdown"]
        assert "w3_asset_criticality" in res["breakdown"]
        assert "w4_malicious_ratio" in res["breakdown"]

    def test_risk_weights_change_predictably(self, sample_config):
        """PRD acceptance criterion: changing a weight changes scores predictably."""
        events = [{"stage": "initial_access", "classification": "potentially_malicious"}]
        assets = [{"asset_type": "host", "asset_value": "dc-01"}]

        # Standard config
        base_res = compute_incident_risk(events, assets, max_norm_anomaly_score=2.0, config=sample_config)

        # Config with higher asset criticality weight w3
        mod_config = {
            "risk": {
                "weights": {"w1": 0.10, "w2": 0.10, "w3": 0.60, "w4": 0.20},
                "severity_bands": {"low": 25, "medium": 50, "high": 75},
                "asset_criticality": sample_config["risk"]["asset_criticality"],
            }
        }
        mod_res = compute_incident_risk(events, assets, max_norm_anomaly_score=2.0, config=mod_config)

        # Since dc-01 has criticality 1.0, increasing w3 from 0.20 to 0.60 must increase risk score
        assert mod_res["risk_score"] > base_res["risk_score"]


# ===========================================================================
# 2. Confidence Scoring Tests
# ===========================================================================

class TestConfidenceScoring:

    def test_temporal_consistency_calculation(self):
        # Perfectly ordered: rank 1 -> rank 2 -> rank 4 -> rank 6
        ordered_events = [
            {"event_id": 1, "ts_epoch": 1000.0, "stage": "initial_access"},
            {"event_id": 2, "ts_epoch": 1050.0, "stage": "account_compromise"},
            {"event_id": 3, "ts_epoch": 1100.0, "stage": "discovery"},
            {"event_id": 4, "ts_epoch": 1200.0, "stage": "exfiltration"},
        ]
        score_ordered = compute_temporal_consistency(ordered_events)
        assert score_ordered == 1.0

        # Completely reversed: rank 6 -> rank 4 -> rank 2 -> rank 1
        reversed_events = [
            {"event_id": 1, "ts_epoch": 1000.0, "stage": "exfiltration"},
            {"event_id": 2, "ts_epoch": 1050.0, "stage": "discovery"},
            {"event_id": 3, "ts_epoch": 1100.0, "stage": "account_compromise"},
            {"event_id": 4, "ts_epoch": 1200.0, "stage": "initial_access"},
        ]
        score_rev = compute_temporal_consistency(reversed_events)
        assert score_rev < 0.2

    def test_source_diversity_increases_confidence(self, sample_config):
        # Single source
        single_source_events = [
            {"source_id": 1, "host": "srv-a", "stage": "discovery", "anomaly_score": 1.5, "threshold": 1.0, "classification": "suspicious"}
        ]
        conf_single = compute_incident_confidence(single_source_events, [], sample_config)

        # Multiple sources (Linux + Windows)
        multi_source_events = [
            {"source_id": 1, "host": "srv-linux", "stage": "discovery", "anomaly_score": 1.5, "threshold": 1.0, "classification": "suspicious"},
            {"source_id": 2, "host": "srv-windows", "stage": "discovery", "anomaly_score": 1.5, "threshold": 1.0, "classification": "suspicious"},
            {"source_id": 3, "host": "srv-app", "stage": "discovery", "anomaly_score": 1.5, "threshold": 1.0, "classification": "suspicious"},
        ]
        conf_multi = compute_incident_confidence(multi_source_events, [], sample_config)

        assert conf_multi["confidence_score"] > conf_single["confidence_score"]

    def test_evidence_gap_penalty(self, sample_config):
        # Full consecutive progression (no gap)
        no_gap_events = [
            {"event_id": 1, "ts_epoch": 100, "stage": "initial_access"},
            {"event_id": 2, "ts_epoch": 200, "stage": "account_compromise"},
            {"event_id": 3, "ts_epoch": 300, "stage": "privilege_escalation"},
        ]
        conf_no_gap = compute_incident_confidence(no_gap_events, [], sample_config)

        # Huge gap: initial_access jumping straight to exfiltration
        gap_events = [
            {"event_id": 1, "ts_epoch": 100, "stage": "initial_access"},
            {"event_id": 2, "ts_epoch": 200, "stage": "exfiltration"},
        ]
        conf_gap = compute_incident_confidence(gap_events, [], sample_config)

        assert conf_gap["breakdown"]["c5_evidence_gap_penalty"] > conf_no_gap["breakdown"]["c5_evidence_gap_penalty"]
        assert conf_no_gap["confidence_score"] > conf_gap["confidence_score"]


# ===========================================================================
# 3. Explainability and Benign Look-Alike Tests
# ===========================================================================

class TestExplainability:

    def test_structured_explanation_schema(self):
        events = [
            {"event_id": 1, "user": "admin_ops", "host": "srv-1", "rule_hits": ["PRIV_ESCALATION", "DISCOVERY_COMMAND"]},
            {"event_id": 2, "user": "admin_ops", "host": "srv-1", "rule_hits": ["DISCOVERY_COMMAND"]},
        ]
        links = [
            {"src_event_id": 1, "dst_event_id": 2, "strength": 0.85, "reason": "same_user"}
        ]
        seqs = [
            {"sequence_id": 10, "anomaly_score": 2.5, "threshold": 1.0}
        ]
        gaps = ["account_compromise"]

        res = generate_incident_explanation(
            incident_id=1,
            incident_events=events,
            internal_links=links,
            sequence_anomalies=seqs,
            evidence_gaps=gaps,
        )

        assert res["incident_id"] == 1
        assert len(res["top_contributing_rules"]) > 0
        assert res["top_contributing_rules"][0]["rule_id"] == "DISCOVERY_COMMAND"
        assert len(res["top_anomalous_sequences"]) == 1
        assert len(res["strongest_links"]) == 1
        assert "evidence_gaps" in res
        assert "alternative_benign_explanations" in res
        assert "disclaimer" in res
        assert "PROBABLE INTERPRETATION ONLY" in res["disclaimer"]

    def test_benign_lookalike_scores_lower_than_real_campaign(self, sample_config):
        """PRD acceptance criterion: Benign look-alike clusters score lower than real campaigns."""
        # Benign look-alike: scheduled backup service with no attack stages and 0 potentially_malicious events
        benign_events = [
            {"event_id": 1, "user": "backup-svc", "host": "fs-01", "stage": "unclassified", "classification": "normal", "anomaly_score": 0.8, "threshold": 1.0},
            {"event_id": 2, "user": "backup-svc", "host": "fs-01", "stage": "unclassified", "classification": "normal", "anomaly_score": 0.9, "threshold": 1.0},
        ]
        benign_assets = [{"asset_type": "host", "asset_value": "fs-01"}]
        benign_risk = compute_incident_risk(benign_events, benign_assets, max_norm_anomaly_score=0.9, config=sample_config)

        # Real attack campaign: multi-stage attack on domain controller with high malicious ratio
        attack_events = [
            {"event_id": 10, "user": "compromised_user", "host": "dc-01", "stage": "initial_access", "classification": "potentially_malicious", "anomaly_score": 2.5, "threshold": 1.0},
            {"event_id": 11, "user": "compromised_user", "host": "dc-01", "stage": "privilege_escalation", "classification": "potentially_malicious", "anomaly_score": 2.8, "threshold": 1.0},
            {"event_id": 12, "user": "compromised_user", "host": "dc-01", "stage": "discovery", "classification": "potentially_malicious", "anomaly_score": 2.2, "threshold": 1.0},
            {"event_id": 13, "user": "compromised_user", "host": "dc-01", "stage": "sensitive_access", "classification": "potentially_malicious", "anomaly_score": 3.1, "threshold": 1.0},
            {"event_id": 14, "user": "compromised_user", "host": "dc-01", "stage": "exfiltration", "classification": "potentially_malicious", "anomaly_score": 3.4, "threshold": 1.0},
        ]
        attack_assets = [
            {"asset_type": "host", "asset_value": "dc-01"},
            {"asset_type": "file", "asset_value": "\\\\finance\\salaries.xlsx"},
        ]
        attack_risk = compute_incident_risk(attack_events, attack_assets, max_norm_anomaly_score=3.4, config=sample_config)

        # Assert substantial difference
        assert benign_risk["risk_score"] < 25.0
        assert benign_risk["severity"] == "low"
        assert attack_risk["risk_score"] >= 75.0
        assert attack_risk["severity"] == "critical"
        assert attack_risk["risk_score"] > benign_risk["risk_score"] * 3


# ===========================================================================
# 4. Pipeline and Database Integration Tests
# ===========================================================================

class TestAssessmentPipeline:

    def test_assess_case_incidents_end_to_end(self, tmp_path, sample_config):
        db_path = tmp_path / "test.db"
        repo = DatabaseRepository(db_path)

        run_id = "test_run_123"
        case_id = "test_case"

        # Populate fixture tables
        with repo.connection() as conn:
            # 1. log_source
            conn.execute(
                """
                INSERT INTO log_source (source_id, case_id, source_type, system_name, file_name, file_sha256, acquired_at, imported_at)
                VALUES (1, ?, 'syslog_linux', 'System-A', 'test.log', 'hash123', '2026-10-22T00:00:00Z', '2026-10-22T00:00:00Z');
                """,
                (case_id,),
            )
            # 2. log_event
            conn.execute(
                """
                INSERT INTO log_event (event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_original, ts_utc, host, user, message, event_type)
                VALUES (1, 1, 1, 'raw1', 'h1', '2026-10-22 10:00:00', '2026-10-22T10:00:00Z', 'dc-srv', 'alice', 'sudo su', 'PRIV_ESCALATION'),
                       (2, 1, 2, 'raw2', 'h2', '2026-10-22 10:05:00', '2026-10-22T10:05:00Z', 'dc-srv', 'alice', 'whoami', 'DISCOVERY');
                """
            )
            # 3. event_classification
            conn.execute(
                """
                INSERT INTO event_classification (event_id, run_id, label, attributed_score, reason, rule_hits_json)
                VALUES (1, ?, 'potentially_malicious', 2.5, 'sudo used', '["PRIV_ESCALATION"]'),
                       (2, ?, 'suspicious', 1.8, 'discovery used', '["DISCOVERY_COMMAND"]');
                """,
                (run_id, run_id),
            )
            # 4. incident
            conn.execute(
                """
                INSERT INTO incident (incident_id, run_id, case_id, title, start_ts, end_ts, summary, created_at)
                VALUES (1, ?, ?, 'Probable privilege escalation on dc-srv', '2026-10-22T10:00:00Z', '2026-10-22T10:05:00Z', 'Summary text', '2026-10-22T10:10:00Z');
                """,
                (run_id, case_id),
            )
            # 5. incident_event
            conn.execute(
                """
                INSERT INTO incident_event (incident_id, event_id, stage, stage_order)
                VALUES (1, 1, 'privilege_escalation', 1),
                       (1, 2, 'discovery', 2);
                """
            )
            # 6. incident_asset
            conn.execute(
                """
                INSERT INTO incident_asset (incident_id, asset_type, asset_value, first_seen, last_seen)
                VALUES (1, 'host', 'dc-srv', '2026-10-22T10:00:00Z', '2026-10-22T10:05:00Z');
                """
            )

        # Run assess
        out_dir = tmp_path / "outputs"
        res = assess_case_incidents(
            case_id=case_id,
            run_id=run_id,
            db_repo=repo,
            config=sample_config,
            outputs_dir=out_dir,
        )

        assert res["incidents_assessed"] == 1
        ass = res["assessments"][0]
        assert ass["incident_id"] == 1
        assert ass["severity"] in ("medium", "high", "critical")
        assert ass["risk_score"] > 0
        assert ass["confidence_score"] > 0

        # Check DB update
        with repo.connection() as conn:
            cur = conn.execute("SELECT severity, risk_score, confidence_score FROM incident WHERE incident_id = 1;")
            row = cur.fetchone()
            assert row["severity"] == ass["severity"]
            assert row["risk_score"] == ass["risk_score"]
            assert row["confidence_score"] == ass["confidence_score"]

        # Check artifact file written
        exp_path = out_dir / "assess" / "incident_1" / "explanation.json"
        assert exp_path.is_file()
        data = json.loads(exp_path.read_text(encoding="utf-8"))
        assert data["incident_id"] == 1
        assert "risk_breakdown" in data
        assert "explanation" in data
