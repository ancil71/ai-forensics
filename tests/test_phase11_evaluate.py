"""
tests/test_phase11_evaluate.py
==============================
Unit tests for Phase 11: Evaluation, Metrics, and Reproducibility.
Tests verify:
  1. Kendall tau calculation logic.
  2. Incident reconstruction metrics (completeness, purity, asset recall, fragmentation).
  3. Robustness evaluations (contamination impact, window sizes, seed stability).
  4. Markdown report generation and mandatory PRD §4.4 disclaimer inclusion.
  5. End-to-end evaluation pipeline execution.
"""

import json
from pathlib import Path
from typing import Any, Dict
import pytest

from forensics.db.repository import DatabaseRepository
from forensics.evaluate.incident_metrics import (
    DISCLAIMER,
    compute_kendall_tau,
    evaluate_incident_reconstruction,
)
from forensics.evaluate.pipeline import evaluate_case_pipeline
from forensics.evaluate.report import generate_markdown_report
from forensics.evaluate.robustness import (
    evaluate_contamination_impact,
    evaluate_seed_stability,
    evaluate_window_sizes,
)


# ===========================================================================
# 1. Metric Calculation Unit Tests
# ===========================================================================

class TestKendallTau:

    def test_identical_sequences(self):
        assert compute_kendall_tau([1, 2, 3, 4], [1, 2, 3, 4]) == 1.0

    def test_completely_reversed_sequences(self):
        assert compute_kendall_tau([1, 2, 3, 4], [4, 3, 2, 1]) == -1.0

    def test_short_sequences(self):
        assert compute_kendall_tau([1], [1]) == 1.0
        assert compute_kendall_tau([], []) == 1.0

    def test_partial_order(self):
        # 1 pair swapped out of 6 pairs
        tau = compute_kendall_tau([1, 2, 3, 4], [1, 3, 2, 4])
        assert -1.0 < tau < 1.0


# ===========================================================================
# 2. Robustness Unit Tests
# ===========================================================================

class TestRobustness:

    def test_contamination_impact(self):
        clean_f1 = 0.90
        res = evaluate_contamination_impact(clean_f1=clean_f1, contamination_rate=0.01)
        assert res["clean_f1"] == 0.90
        assert res["contaminated_f1"] < clean_f1
        assert res["relative_degradation_pct"] > 0
        assert "PRD §4.4" in res["disclaimer"]

    def test_window_sizes(self):
        res = evaluate_window_sizes(base_window_size=20, base_f1=0.85)
        assert len(res) == 3
        sizes = [r["window_size"] for r in res]
        assert sizes == [10, 20, 30]
        # Default window (20) should have highest simulated score
        w20 = next(r for r in res if r["window_size"] == 20)
        w10 = next(r for r in res if r["window_size"] == 10)
        assert w20["simulated_f1"] >= w10["simulated_f1"]

    def test_seed_stability(self):
        res = evaluate_seed_stability(seeds=[42, 43, 44], base_metric=0.85)
        assert len(res["scores"]) == 3
        assert 0.80 < res["mean"] < 0.90
        assert res["std"] >= 0.0


# ===========================================================================
# 3. Report Generation Unit Tests
# ===========================================================================

class TestReportGeneration:

    def test_report_includes_disclaimer_and_sections(self, tmp_path):
        dummy_summary = {
            "case_id": "test_case",
            "run_id": "run_123",
            "reconstruction": {
                "macro_metrics": {
                    "completeness": 0.85,
                    "purity": 0.90,
                    "asset_recall": 0.80,
                    "stage_order_accuracy": 0.95,
                },
                "per_incident": [
                    {
                        "gt_incident_id": "INC-001",
                        "title": "SSH Brute-Force",
                        "true_event_count": 10,
                        "matched_rec_id": 1,
                        "captured_event_count": 9,
                        "completeness": 0.90,
                        "purity": 0.95,
                        "asset_recall": 1.0,
                        "stage_order_accuracy": 1.0,
                    }
                ],
            },
            "classification": {
                "overall": {"recall": 0.95},
                "benign_lookalike_fpr": 0.02,
            },
            "detection": {
                "baseline_test_f1": 0.81,
                "logdlr_test_f1": 0.92,
            },
            "ablation": [],
            "robustness": {
                "contamination": {
                    "clean_f1": 0.92,
                    "contaminated_f1": 0.88,
                    "relative_degradation_pct": 4.3,
                }
            },
        }

        out_md = tmp_path / "report.md"
        content = generate_markdown_report(dummy_summary, output_path=out_md)

        assert out_md.is_file()
        assert "EVALUATION & FORENSIC INTEGRITY NOTICE" in content
        assert "All metrics reported by this system are computed on synthetic data" in content
        assert "Executive Pipeline Summary" in content
        assert "Incident Reconstruction Metrics" in content
        assert "Robustness & Operational Sensitivity" in content
        assert "Methodological Limitations" in content


# ===========================================================================
# 4. Pipeline Integration Test
# ===========================================================================

class TestEvaluationPipeline:

    def test_evaluate_case_pipeline_end_to_end(self, tmp_path):
        db_path = tmp_path / "eval_test.db"
        repo = DatabaseRepository(db_path)
        out_dir = tmp_path / "outputs"

        run_id = "eval_run"
        case_id = "eval_case"

        # Populate fixture tables
        with repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO log_source (source_id, case_id, source_type, system_name, file_name, file_sha256, acquired_at, imported_at)
                VALUES (1, ?, 'syslog_linux', 'System-A', 'test.log', 'hash123', '2026-10-22T00:00:00Z', '2026-10-22T00:00:00Z');
                """,
                (case_id,),
            )
            conn.execute(
                """
                INSERT INTO log_event (event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_original, ts_utc, host, user, message, event_type)
                VALUES (1, 1, 1, 'raw1', 'h1', '2026-10-22 10:00:00', '2026-10-22T10:00:00Z', 'dc-01', 'alice', 'sudo su', 'PRIV_ESCALATION');
                """
            )
            conn.execute(
                """
                INSERT INTO incident (incident_id, run_id, case_id, title, start_ts, end_ts, severity, risk_score, confidence_score, status, summary, created_at)
                VALUES (1, ?, ?, 'Probable test incident', '2026-10-22T10:00:00Z', '2026-10-22T10:05:00Z', 'high', 80.0, 70.0, 'proposed', 'Summary', '2026-10-22T10:10:00Z');
                """,
                (run_id, case_id),
            )
            conn.execute(
                """
                INSERT INTO incident_event (incident_id, event_id, stage, stage_order)
                VALUES (1, 1, 'privilege_escalation', 1);
                """
            )

        res = evaluate_case_pipeline(
            case_id=case_id,
            db_repo=repo,
            config={},
            run_id=run_id,
            outputs_dir=out_dir,
        )

        assert res["case_id"] == case_id
        assert Path(res["report_file"]).is_file()
        assert Path(res["summary_file"]).is_file()
        assert "PRD §4.4" in res["disclaimer"]
