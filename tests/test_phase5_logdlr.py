"""
tests/test_phase5_logdlr.py
===========================
Unit tests and acceptance criteria validation for PRD Phase 5:
LogDLR Transformer Autoencoder with Domain-Adversarial Training.

Acceptance criteria verified:
1. GRL properties: forward is identity, backward negates and scales gradient by -lambda.
2. Lambda schedule: lambda(0) = 0, lambda(1) ~ 1.
3. Architecture shapes: X in (B, 20, 384) -> X_hat in (B, 20, 384), Z in (B, d_z), domain_logits in (B, 2).
4. Determinism: fixed seed gives identical forward pass.
5. End-to-end integration: training pipeline on GPU/CPU produces weights, model_card.json,
   model_registry entry, and inference populates anomaly_analysis.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import numpy as np
import pytest
import torch

from forensics.db.repository import DatabaseRepository
from forensics.detect.logdlr import (
    GradientReversalLayer,
    LogDLRModel,
    compute_lambda,
    detect_case_logdlr,
    score_sequences_logdlr,
    train_logdlr_pipeline,
)


class TestGradientReversalLayer:
    """Verify GRL autograd behavior and Ganin-Lempitsky schedule."""

    def test_grl_forward_is_identity(self) -> None:
        grl = GradientReversalLayer(lambda_factor=1.0)
        x = torch.randn(4, 16, requires_grad=True)
        out = grl(x)
        assert torch.allclose(out, x)

    def test_grl_backward_reverses_gradient(self) -> None:
        lambda_val = 0.75
        grl = GradientReversalLayer(lambda_factor=lambda_val)
        x = torch.randn(4, 16, requires_grad=True)
        out = grl(x)

        # Upstream gradient
        upstream_grad = torch.ones_like(out) * 2.0
        out.backward(upstream_grad)

        expected_grad = -lambda_val * upstream_grad
        assert torch.allclose(x.grad, expected_grad)

    def test_compute_lambda_schedule(self) -> None:
        assert abs(compute_lambda(0.0) - 0.0) < 1e-4
        assert compute_lambda(1.0) > 0.99
        assert 0.0 < compute_lambda(0.5) < 1.0


class TestLogDLRArchitecture:
    """Verify tensor shapes, reconstruction errors, and determinism."""

    def test_logdlr_forward_shapes(self) -> None:
        B, W, D_E, D_Z = 8, 20, 384, 256
        model = LogDLRModel(w=W, d_e=D_E, d_z=D_Z, n_layers=2, n_heads=8, use_discriminator=True)
        x = torch.randn(B, W, D_E)

        x_hat, z, d_logits = model(x, lambda_factor=0.5)
        assert x_hat.shape == (B, W, D_E)
        assert z.shape == (B, D_Z)
        assert d_logits is not None
        assert d_logits.shape == (B, 2)

    def test_reconstruction_error_shape(self) -> None:
        B, W, D_E = 6, 20, 384
        model = LogDLRModel(w=W, d_e=D_E, d_z=128, n_layers=1, n_heads=4)
        x = torch.randn(B, W, D_E)
        re = model.compute_reconstruction_error(x)
        assert re.shape == (B,)
        assert (re >= 0.0).all()

    def test_determinism_fixed_seed(self) -> None:
        torch.manual_seed(42)
        m1 = LogDLRModel(w=10, d_e=64, d_z=32, n_layers=1, n_heads=2)
        m1.eval()
        x1 = torch.randn(2, 10, 64)

        torch.manual_seed(42)
        m2 = LogDLRModel(w=10, d_e=64, d_z=32, n_layers=1, n_heads=2)
        m2.eval()
        x2 = torch.randn(2, 10, 64)

        out1, _, _ = m1(x1)
        out2, _, _ = m2(x2)
        assert torch.allclose(out1, out2)


class TestLogDLRPipelineIntegration:
    """End-to-end integration test of LogDLR training and detection."""

    def test_train_and_detect_mock_case(self, tmp_path: Path) -> None:
        db_path = tmp_path / "logdlr_test.db"
        seq_dir = tmp_path / "sequences"
        models_dir = tmp_path / "models"
        outputs_dir = tmp_path / "outputs"
        db_repo = DatabaseRepository(db_path)
        case_id = "CASE-LOGDLR-001"

        case_seq_dir = seq_dir / case_id
        case_seq_dir.mkdir(parents=True)

        N_train, N_val, N_test = 30, 10, 10
        W, D = 20, 384
        rng = np.random.RandomState(42)

        # Insert dummy log_sources and log_sequences for foreign keys
        with db_repo.connection() as conn:
            cur1 = conn.execute(
                "INSERT INTO log_source (case_id, source_type, system_name, imported_at) VALUES (?, ?, ?, ?);",
                (case_id, "syslog", "srv-linux", "2026-10-22T00:00:00Z"),
            )
            src_a = cur1.lastrowid
            cur2 = conn.execute(
                "INSERT INTO log_source (case_id, source_type, system_name, imported_at) VALUES (?, ?, ?, ?);",
                (case_id, "app_jsonl", "WIN-SRV", "2026-10-22T00:00:00Z"),
            )
            src_b = cur2.lastrowid

            for s_id in range(1, N_train + 1):
                s_src = src_a if s_id <= 20 else src_b
                conn.execute(
                    "INSERT INTO log_sequence (sequence_id, case_id, source_id, window_size, stride, split) VALUES (?, ?, ?, ?, ?, ?);",
                    (s_id, case_id, s_src, W, 5, "train"),
                )
            for s_id in range(101, 101 + N_val):
                conn.execute(
                    "INSERT INTO log_sequence (sequence_id, case_id, source_id, window_size, stride, split) VALUES (?, ?, ?, ?, ?, ?);",
                    (s_id, case_id, src_a, W, 5, "val"),
                )
            for s_id in range(201, 201 + N_test):
                conn.execute(
                    "INSERT INTO log_sequence (sequence_id, case_id, source_id, window_size, stride, split) VALUES (?, ?, ?, ?, ?, ?);",
                    (s_id, case_id, src_a, W, 5, "test"),
                )

        np.save(case_seq_dir / "X_train.npy", rng.randn(N_train, W, D).astype(np.float32))
        np.save(case_seq_dir / "X_val.npy", rng.randn(N_val, W, D).astype(np.float32))
        np.save(case_seq_dir / "X_test.npy", rng.randn(N_test, W, D).astype(np.float32))
        np.save(case_seq_dir / "seq_ids_train.npy", np.arange(1, N_train + 1, dtype=np.int64))
        np.save(case_seq_dir / "seq_ids_val.npy", np.arange(101, 101 + N_val, dtype=np.int64))
        np.save(case_seq_dir / "seq_ids_test.npy", np.arange(201, 201 + N_test, dtype=np.int64))

        cfg = {
            "seed": 42,
            "window": {"size": W},
            "embedder": {"embedding_dim": D},
            "logdlr": {"d_z": 64, "n_layers": 1, "n_heads": 2, "epochs": 2, "batch_size": 16, "lr": 1e-3},
            "threshold": {"method": "percentile", "percentile": 90.0, "n_candidates": 20},
        }

        train_res = train_logdlr_pipeline(
            case_id=case_id,
            cfg=cfg,
            db_repo=db_repo,
            sequences_dir=seq_dir,
            models_dir=models_dir,
            outputs_dir=outputs_dir,
            sequence_labels={201: 1},  # mock test attack label
        )

        assert train_res["status"] == "success"
        assert Path(train_res["weights_path"]).is_file()
        assert Path(train_res["model_card"]).is_file()

        # Check model_registry
        with db_repo.connection() as conn:
            cur = conn.execute("SELECT * FROM model_registry WHERE model_version = ?;", (train_res["model_version"],))
            assert cur.fetchone() is not None

        # Check detection scoring
        detect_res = detect_case_logdlr(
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
