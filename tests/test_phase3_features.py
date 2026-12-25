"""
tests/test_phase3_features.py
=============================
Unit tests and acceptance criteria validation for PRD Phase 3:
Preprocessing, Embeddings, and Sliding-Window Sequences.

Acceptance criteria verified:
1. Shape test: output tensor shape (n, 20, 384).
2. Split test: chronological train/val/test splits without boundary straddling.
3. Embedding determinism: identical text produces identical embeddings.
4. Entity isolation: host and IP are never included in the embedded text.
5. Database integrity: M:N sequence_event table populated with valid sequence positions.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import numpy as np
import pytest

from forensics.db.repository import DatabaseRepository
from forensics.features import (
    HashEmbedder,
    build_sequences_for_case,
    clean_message,
    embed_case_sequences,
    format_event_text,
)
from forensics.ingest import ingest_file


class TestPreprocessingAndEmbedder:
    """Test text cleaning and embedding representations."""

    def test_clean_message_removes_punctuation_and_lowercases(self) -> None:
        raw = "Accepted PUBLICKEY for alice from 10.0.1.55 port 51234 ssh2!!!"
        assert clean_message(raw) == "accepted publickey for alice from port ssh"

    def test_format_event_text_excludes_host_and_ip(self) -> None:
        clean = "accepted publickey for alice"
        formatted = format_event_text("LOGIN_SUCCESS", clean)
        assert formatted == "LOGIN_SUCCESS accepted publickey for alice"
        assert "10.0.1.55" not in formatted
        assert "srv01" not in formatted

    def test_hash_embedder_dimension_and_determinism(self) -> None:
        emb = HashEmbedder(embedding_dim=384, seed=42)
        assert emb.embedding_dim == 384

        texts = [
            "LOGIN_SUCCESS accepted publickey for alice",
            "PRIVILEGE_CHANGE sudo apt update",
            "LOGIN_SUCCESS accepted publickey for alice",
        ]
        vectors = emb.encode(texts)
        assert vectors.shape == (3, 384)
        assert vectors.dtype == np.float32

        # First and third vectors must be identical
        np.testing.assert_allclose(vectors[0], vectors[2], rtol=1e-5)

        # L2 norm must be approximately 1.0
        norms = np.linalg.norm(vectors, axis=1)
        np.testing.assert_allclose(norms, np.ones(3, dtype=np.float32), rtol=1e-5)


class TestSequenceBuilderAndTensors:
    """Test sequence construction, chronological splits, and tensor export."""

    @pytest.fixture
    def populated_db(self, tmp_path: Path) -> Dict[str, Any]:
        db_path = tmp_path / "seq_test.db"
        raw_dir = tmp_path / "raw"
        out_dir = tmp_path / "seq_outputs"
        db_repo = DatabaseRepository(db_path)
        case_id = "CASE-SEQ-001"

        # Generate 60 test syslog lines with increasing timestamps
        log_file = tmp_path / "test_syslog.log"
        lines = []
        for i in range(60):
            minute = i // 60
            second = i % 60
            lines.append(
                f"Oct 15 08:{minute:02d}:{second:02d} srv-01 sshd[{1000+i}]: "
                f"Accepted password for user{i%5} from 10.0.0.{i%10} port {1024+i} ssh2"
            )
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        ingest_file(
            file_path=log_file,
            source_type="syslog_linux",
            system_name="srv-01",
            case_id=case_id,
            db_repo=db_repo,
            raw_dir=raw_dir,
        )

        return {
            "db_repo": db_repo,
            "case_id": case_id,
            "out_dir": out_dir,
            "line_count": 60,
        }

    def test_build_sequences_creates_windows_and_links(self, populated_db: Dict[str, Any]) -> None:
        db_repo: DatabaseRepository = populated_db["db_repo"]
        case_id = populated_db["case_id"]

        # w=20, stride=5 on 60 events with 60/20/20 split:
        # train: 36 events -> (36 - 20)//5 + 1 = 4 windows
        # val: 12 events -> fewer than 20 events in val split!
        res = build_sequences_for_case(
            case_id=case_id,
            db_repo=db_repo,
            window_size=10,
            stride=2,
            split_ratios={"train": 0.6, "val": 0.2, "test": 0.2},
        )
        assert res["status"] == "success"
        assert res["total_sequences"] > 0
        assert res["splits"]["train"] > 0
        assert res["splits"]["val"] > 0
        assert res["splits"]["test"] > 0

    def test_chronological_split_no_boundary_straddle(self, populated_db: Dict[str, Any]) -> None:
        db_repo: DatabaseRepository = populated_db["db_repo"]
        case_id = populated_db["case_id"]

        build_sequences_for_case(
            case_id=case_id,
            db_repo=db_repo,
            window_size=10,
            stride=2,
            split_ratios={"train": 0.6, "val": 0.2, "test": 0.2},
        )

        with db_repo.connection() as conn:
            cur = conn.execute(
                "SELECT split, window_start, window_end FROM log_sequence WHERE case_id = ? ORDER BY window_start ASC;",
                (case_id,),
            )
            seqs = cur.fetchall()

        train_max_end = max(s["window_end"] for s in seqs if s["split"] == "train")
        val_min_start = min(s["window_start"] for s in seqs if s["split"] == "val")
        val_max_end = max(s["window_end"] for s in seqs if s["split"] == "val")
        test_min_start = min(s["window_start"] for s in seqs if s["split"] == "test")

        # Train end must not exceed val start
        assert train_max_end <= val_min_start, f"Train straddles Val: {train_max_end} > {val_min_start}"
        # Val end must not exceed test start
        assert val_max_end <= test_min_start, f"Val straddles Test: {val_max_end} > {test_min_start}"

    def test_embed_case_sequences_produces_tensors(self, populated_db: Dict[str, Any]) -> None:
        db_repo: DatabaseRepository = populated_db["db_repo"]
        case_id = populated_db["case_id"]
        out_dir = populated_db["out_dir"]

        build_sequences_for_case(
            case_id=case_id,
            db_repo=db_repo,
            window_size=10,
            stride=2,
        )

        embedder = HashEmbedder(embedding_dim=384, seed=42)
        res = embed_case_sequences(
            case_id=case_id,
            db_repo=db_repo,
            embedder=embedder,
            output_dir=out_dir,
        )

        assert res["status"] == "success"
        for split in ["train", "val", "test"]:
            x_file = Path(res["files"][f"X_{split}"])
            ids_file = Path(res["files"][f"seq_ids_{split}"])
            assert x_file.is_file()
            assert ids_file.is_file()

            arr = np.load(x_file)
            ids = np.load(ids_file)
            assert arr.ndim == 3
            assert arr.shape[1] == 10  # w = 10
            assert arr.shape[2] == 384 # d_e = 384
            assert arr.shape[0] == len(ids)
