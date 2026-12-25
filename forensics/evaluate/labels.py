"""
forensics/evaluate/labels.py
============================
Evaluation ground-truth loading and sequence labeling (PRD Phase 4, task 3, PRD §4.4).

Forensic rule:
This module is isolated within `forensics/evaluate` and is used ONLY by evaluation
and validation threshold tuning harnesses. Detectors and correlators never import
or access ground-truth labels directly.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, Set

from forensics.db.repository import DatabaseRepository

logger = logging.getLogger(__name__)


def load_sequence_attack_labels(
    case_id: str,
    db_repo: DatabaseRepository,
    ground_truth_path: Path | str = "data/synthetic/ground_truth.json",
) -> Dict[int, int]:
    """
    Map sequence_ids to binary labels (1 if sequence contains >=1 attack event, else 0).
    Used strictly for validation threshold selection and final test evaluation.
    """
    gt_file = Path(ground_truth_path)
    if not gt_file.is_file():
        logger.warning("Ground truth file %s not found. Proceeding without attack labels.", gt_file)
        return {}

    with gt_file.open("r", encoding="utf-8") as f:
        gt_data = json.load(f)

    # Collect attack event hashes
    attack_hashes: Set[str] = set()
    for ev in gt_data.get("events_system_a", []):
        if ev.get("is_attack"):
            attack_hashes.add(ev.get("raw_sha256"))
    for ev in gt_data.get("events_system_b", []):
        if ev.get("is_attack"):
            attack_hashes.add(ev.get("raw_sha256"))

    # Query sequences for this case and check events
    seq_labels: Dict[int, int] = {}
    with db_repo.connection() as conn:
        cur = conn.execute(
            """
            SELECT s.sequence_id, e.raw_sha256
            FROM log_sequence s
            JOIN sequence_event se ON s.sequence_id = se.sequence_id
            JOIN log_event e ON se.event_id = e.event_id
            WHERE s.case_id = ?;
            """,
            (case_id,),
        )
        for row in cur.fetchall():
            s_id = row["sequence_id"]
            if s_id not in seq_labels:
                seq_labels[s_id] = 0
            if row["raw_sha256"] in attack_hashes:
                seq_labels[s_id] = 1

    return seq_labels
