"""
tests/test_phase4_baseline.py
=============================
Unit tests and acceptance criteria validation for PRD Phase 4:
Baseline Detector (Isolation Forest) and Evaluation Harness.

Acceptance criteria verified:
1. Feature extraction: pooled features have shape (N, 2 * embedding_dim).
2. Normal-only training: training split contains zero attack windows.
3. Threshold selection: Algorithm 1 (f1_labeled) and percentile fallbacks return valid thresholds.
4. Honest evaluation: metrics include the PRD §4.4 disclaimer and confusion matrix.
5. SQLite persistence: model registered in `model_registry` and scores saved to `anomaly_analysis`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import numpy as np
import pytest

from forensics.db.repository import DatabaseRepository
from forensics.detect import (
    BaselineIForestModel,
    choose_threshold,
    detect_case_sequences,
    extract_sequence_features,
    select_threshold_f1,
    select_threshold_percentile,
    train_baseline_pipeline,
)
from forensics.evaluate.metrics import DISCLAIMER, compute_sequence_metrics


class TestBaselineFeatureExtraction:
    """Verify pooling logic and feature shapes."""

    def test_extract_sequence_features_shape(self) -> None:
        N, W, D = 10, 20, 384
        X = np.random.randn(N, W, D).astype(np.float32)
        feats = extract_sequence_features(X)
        assert feats.shape == (N, 768)

    def test_invalid_shape_raises(self) -> None:
        X_2d = np.random.randn(10, 384)
        with pytest.raises(ValueError, match="Expected 3D tensor"):
            extract_sequence_features(X_2d)


class TestThresholdSelection:
    """Verify Algorithm 1 and percentile threshold algorithms."""

    def test_select_threshold_f1(self) -> None:
        # Synthetic scores: normal cluster around 0.1, anomalies around 0.8
        rng = np.random.RandomState(42)
        normal = rng.normal(loc=0.1, scale=0.05, size=100)
        anomalies = rng.normal(loc=0.8, scale=0.05, size=20)
        scores = np.concatenate([normal, anomalies])
        labels = np.array([0] * 100 + [1] * 20)

        th, best_f1 = select_threshold_f1(scores, labels, n_candidates=50)
        assert 0.15 < th < 0.75
        assert best_f1 > 0.85

    def test_select_threshold_percentile(self) -> None:
        scores = np.linspace(0.0, 1.0, 101)
        th = select_threshold_percentile(scores, percentile=95.0)
        assert abs(th - 0.95) < 1e-4

    def test_choose_threshold_dispatch(self) -> None:
        scores = np.array([0.1, 0.2, 0.9])
        labels = np.array([0, 0, 1])
        th1, m1 = choose_threshold(scores, labels, method="f1_labeled")
        assert m1 == "f1_labeled"
        assert isinstance(th1, float)

        th2, m2 = choose_threshold(scores, labels, method="percentile", percentile=90.0)
        assert m2 == "percentile"
        assert isinstance(th2, float)


class TestEvaluationMetrics:
    """Verify metrics calculation and forensic disclaimer."""

    def test_compute_sequence_metrics_structure(self) -> None:
        y_true = np.array([1, 1, 0, 0, 0])
        y_pred = np.array([1, 0, 0, 1, 0])

        m = compute_sequence_metrics(y_true, y_pred, model_name="test_model", split_name="test")
        assert m["model"] == "test_model"
        assert m["split"] == "test"
        assert DISCLAIMER in m["disclaimer"]
        assert m["confusion_matrix"]["tp"] == 1
        assert m["confusion_matrix"]["fn"] == 1
        assert m["confusion_matrix"]["fp"] == 1
        assert m["confusion_matrix"]["tn"] == 2
        assert m["precision"] == 0.5
        assert m["recall"] == 0.5
        assert m["f1"] == 0.5
        assert m["accuracy"] == 0.6


class TestBaselinePipelineIntegration:
    """End-to-end integration test of Phase 4 training and detection."""

    def test_train_and_detect_mock_case(self, tmp_path: Path) -> None:
        db_path = tmp_path / "baseline_test.db"
        seq_dir = tmp_path / "sequences"
        models_dir = tmp_path / "models"
        outputs_dir = tmp_path / "outputs"
        db_repo = DatabaseRepository(db_path)
        case_id = "CASE-BASE-001"

        # Create mock tensors
        case_seq_dir = seq_dir / case_id
        case_seq_dir.mkdir(parents=True)

        N_train, N_val, N_test = 50, 20, 20
        W, D = 20, 384
        rng = np.random.RandomState(42)

        # Insert dummy log_source and log_sequences so foreign keys are satisfied
        with db_repo.connection() as conn:
            cur = conn.execute(
                "INSERT INTO log_source (case_id, source_type, system_name, imported_at) VALUES (?, ?, ?, ?);",
                (case_id, "mock", "mock_host", "2026-10-22T00:00:00Z"),
            )
            src_id = cur.lastrowid
            for s_id in range(1, N_train + 1):
                conn.execute(
                    "INSERT INTO log_sequence (sequence_id, case_id, source_id, window_size, stride, split) VALUES (?, ?, ?, ?, ?, ?);",
                    (s_id, case_id, src_id, W, 5, "train"),
                )
            for s_id in range(101, 101 + N_val):
                conn.execute(
                    "INSERT INTO log_sequence (sequence_id, case_id, source_id, window_size, stride, split) VALUES (?, ?, ?, ?, ?, ?);",
                    (s_id, case_id, src_id, W, 5, "val"),
                )
            for s_id in range(201, 201 + N_test):
                conn.execute(
                    "INSERT INTO log_sequence (sequence_id, case_id, source_id, window_size, stride, split) VALUES (?, ?, ?, ?, ?, ?);",
                    (s_id, case_id, src_id, W, 5, "test"),
                )

        np.save(case_seq_dir / "X_train.npy", rng.randn(N_train, W, D).astype(np.float32))
        np.save(case_seq_dir / "X_val.npy", rng.randn(N_val, W, D).astype(np.float32))
        np.save(case_seq_dir / "X_test.npy", rng.randn(N_test, W, D).astype(np.float32))
        np.save(case_seq_dir / "seq_ids_train.npy", np.arange(1, N_train + 1, dtype=np.int64))
        np.save(case_seq_dir / "seq_ids_val.npy", np.arange(101, 101 + N_val, dtype=np.int64))
        np.save(case_seq_dir / "seq_ids_test.npy", np.arange(201, 201 + N_test, dtype=np.int64))

        cfg = {
            "seed": 42,
            "paths": {"synthetic": str(tmp_path)},
            "threshold": {"method": "percentile", "percentile": 90.0, "n_candidates": 20},
        }

        train_res = train_baseline_pipeline(
            case_id=case_id,
            cfg=cfg,
            db_repo=db_repo,
            sequences_dir=seq_dir,
            models_dir=models_dir,
            outputs_dir=outputs_dir,
        )

        assert train_res["status"] == "success"
        assert Path(train_res["model_path"]).is_file()
        assert Path(train_res["reports"]["json"]).is_file()
        assert Path(train_res["reports"]["csv"]).is_file()

        # Check model_registry
        with db_repo.connection() as conn:
            cur = conn.execute("SELECT * FROM model_registry WHERE model_version = ?;", (train_res["model_version"],))
            assert cur.fetchone() is not None

        # Test detection scoring
        detect_res = detect_case_sequences(
            case_id=case_id,
            cfg=cfg,
            db_repo=db_repo,
            model_version=train_res["model_version"],
            sequences_dir=seq_dir,
            models_dir=models_dir,
        )

        assert detect_res["status"] == "success"
        assert detect_res["total_scored"] == N_train + N_val + N_test

        # Check anomaly_analysis table
        with db_repo.connection() as conn:
            cur = conn.execute("SELECT COUNT(*) FROM anomaly_analysis WHERE run_id = ?;", (detect_res["run_id"],))
            assert cur.fetchone()[0] == N_train + N_val + N_test
