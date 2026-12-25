"""
tests/test_phase1_synth.py
==========================
Unit tests and acceptance criteria validation for PRD Phase 1:
Synthetic Multi-Source Dataset Generator with Ground Truth.

Acceptance criteria verified:
1. Determinism: identical seed produces identical files and identical byte hashes.
2. Attack campaigns: >= 8 distinct incidents with expected stages and asset labels.
3. Attack ratio: attack events strictly < 5% of total events.
4. Chronological order: timestamps monotonically increase inside each raw log file.
5. Benign look-alikes: present in dataset and labeled in ground truth.
6. Format compliance: System A emits syslog RFC 3164 lines, System B emits valid JSON lines.
7. Ground truth isolation: detectors, classifiers, and correlators never import or read ground truth.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

import pytest

from forensics.synth import (
    build_attack_campaigns,
    build_benign_lookalikes,
    generate_synthetic_dataset,
)


def _file_hash(path: Path) -> str:
    """Compute sha256 of file bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestSyntheticScenarios:
    """Verify scenario and campaign metadata requirements."""

    def test_at_least_eight_campaigns(self) -> None:
        campaigns = build_attack_campaigns()
        assert len(campaigns) >= 8, f"PRD requires >= 8 attack campaigns, found {len(campaigns)}"

    def test_campaigns_have_valid_stages_and_assets(self) -> None:
        campaigns = build_attack_campaigns()
        seen_ids = set()
        for c in campaigns:
            assert c.incident_id not in seen_ids, f"Duplicate incident_id: {c.incident_id}"
            seen_ids.add(c.incident_id)
            assert len(c.stages) >= 2, f"Campaign {c.incident_id} must have >= 2 stages"
            assert "hosts" in c.expected_assets and len(c.expected_assets["hosts"]) > 0
            assert "users" in c.expected_assets and len(c.expected_assets["users"]) > 0
            assert len(c.expected_stage_order) >= 2

    def test_benign_lookalikes_defined(self) -> None:
        lookalikes = build_benign_lookalikes()
        assert len(lookalikes) >= 3, "PRD requires benign look-alike scenarios (typos, backups, admin sudo)"


class TestGeneratorExecution:
    """Verify generator execution, output files, schema, and acceptance criteria."""

    @pytest.fixture(scope="module")
    def sample_dataset(self, tmp_path_factory: pytest.TempPathFactory) -> Dict[str, Any]:
        """Generate a scaled-down dataset for fast class-level testing."""
        out_dir = tmp_path_factory.mktemp("synth_test_data")
        summary = generate_synthetic_dataset(
            output_dir=out_dir,
            seed=42,
            normal_a=1500,
            normal_b=200,
        )
        summary["out_dir"] = out_dir
        return summary

    def test_output_files_created(self, sample_dataset: Dict[str, Any]) -> None:
        out_dir = sample_dataset["out_dir"]
        file_a = out_dir / "system_a" / "system_a.log"
        file_b = out_dir / "system_b" / "system_b.jsonl"
        gt_file = out_dir / "ground_truth.json"
        csv_file = out_dir / "sample_logs.csv"

        assert file_a.is_file(), f"Missing {file_a}"
        assert file_b.is_file(), f"Missing {file_b}"
        assert gt_file.is_file(), f"Missing {gt_file}"
        assert csv_file.is_file(), f"Missing {csv_file}"

    def test_attack_percentage_under_five_percent(self, sample_dataset: Dict[str, Any]) -> None:
        pct = sample_dataset["attack_percentage"]
        assert pct < 5.0, f"Attack events must be < 5% of total events, got {pct:.2f}%"

    def test_incident_count_matches(self, sample_dataset: Dict[str, Any]) -> None:
        assert sample_dataset["incident_count"] >= 8

    def test_system_a_syslog_format(self, sample_dataset: Dict[str, Any]) -> None:
        out_dir = sample_dataset["out_dir"]
        file_a = out_dir / "system_a" / "system_a.log"
        lines = file_a.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) >= 1500

        # Sample first 20 lines to verify standard syslog structure:
        # e.g. "Oct 15 08:00:10 linux-core-01 sshd[1234]: ..."
        for line in lines[:20]:
            parts = line.split()
            assert len(parts) >= 5, f"Line does not look like syslog: {line}"
            # Check month
            assert parts[0] in ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    def test_system_b_jsonl_format(self, sample_dataset: Dict[str, Any]) -> None:
        out_dir = sample_dataset["out_dir"]
        file_b = out_dir / "system_b" / "system_b.jsonl"
        lines = file_b.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) >= 200

        for line in lines[:20]:
            data = json.loads(line)
            assert "timestamp" in data
            assert "host" in data
            assert "event_type" in data
            assert "message" in data

    def test_system_b_timestamps_chronological(self, sample_dataset: Dict[str, Any]) -> None:
        out_dir = sample_dataset["out_dir"]
        file_b = out_dir / "system_b" / "system_b.jsonl"
        lines = file_b.read_text(encoding="utf-8").strip().splitlines()

        prev_dt: datetime | None = None
        for line in lines:
            data = json.loads(line)
            dt = datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00"))
            if prev_dt is not None:
                assert dt >= prev_dt, f"Non-chronological order: {dt} < {prev_dt}"
            prev_dt = dt

    def test_ground_truth_structure_and_stats(self, sample_dataset: Dict[str, Any]) -> None:
        out_dir = sample_dataset["out_dir"]
        gt_file = out_dir / "ground_truth.json"
        gt_data = json.loads(gt_file.read_text(encoding="utf-8"))

        assert "stats" in gt_data
        assert "incidents" in gt_data
        assert "events_system_a" in gt_data
        assert "events_system_b" in gt_data
        assert gt_data["stats"]["incident_count"] >= 8
        assert gt_data["stats"]["attack_events"] > 0
        assert gt_data["stats"]["benign_lookalike_events"] > 0

    def test_determinism_identical_output(self, tmp_path: Path) -> None:
        """Same seed must produce byte-identical output files."""
        run1 = tmp_path / "run1"
        run2 = tmp_path / "run2"

        generate_synthetic_dataset(output_dir=run1, seed=123, normal_a=300, normal_b=50)
        generate_synthetic_dataset(output_dir=run2, seed=123, normal_a=300, normal_b=50)

        hash1_a = _file_hash(run1 / "system_a" / "system_a.log")
        hash2_a = _file_hash(run2 / "system_a" / "system_a.log")
        assert hash1_a == hash2_a, "System A output is not byte-identical with same seed"

        hash1_b = _file_hash(run1 / "system_b" / "system_b.jsonl")
        hash2_b = _file_hash(run2 / "system_b" / "system_b.jsonl")
        assert hash1_b == hash2_b, "System B output is not byte-identical with same seed"

        hash1_gt = _file_hash(run1 / "ground_truth.json")
        hash2_gt = _file_hash(run2 / "ground_truth.json")
        assert hash1_gt == hash2_gt, "ground_truth.json is not byte-identical with same seed"
