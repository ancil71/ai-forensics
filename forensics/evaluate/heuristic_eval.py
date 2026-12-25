"""
forensics/evaluate/heuristic_eval.py
====================================
Event-level heuristic evaluation against ground truth (PRD Phase 6, PRD §4.4).

CRITICAL FORENSIC REQUIREMENT (PRD §4.4):
This module is strictly isolated in `forensics/evaluate/`. Detectors,
classifiers, and correlators NEVER import or inspect ground_truth.json.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path
from typing import Any, Dict, Set

from forensics.db.repository import DatabaseRepository

logger = logging.getLogger(__name__)

DISCLAIMER = (
    "Evaluated on synthetic/benchmark data; not evidence of real-world performance (PRD §4.4)."
)


def evaluate_event_classification(
    case_id: str,
    run_id: str,
    db_repo: DatabaseRepository,
    ground_truth_path: Path | str = "data/synthetic/ground_truth.json",
    outputs_dir: Path | str = "outputs",
) -> Dict[str, Any]:
    """
    Compute event-level precision, recall, and F1 comparing `event_classification`
    labels against ground truth attack events.

    Flagged positive = ('suspicious', 'potentially_malicious')
    Nominal negative = ('normal')
    """
    gt_file = Path(ground_truth_path)
    if not gt_file.is_file():
        logger.warning("Ground truth file %s not found. Skipping heuristic evaluation.", gt_file)
        return {"error": "ground_truth_not_found"}

    with gt_file.open("r", encoding="utf-8") as f:
        gt_data = json.load(f)

    # Collect ground-truth attack hashes
    attack_hashes: Set[str] = set()
    for ev in gt_data.get("events_system_a", []):
        if ev.get("is_attack"):
            attack_hashes.add(ev.get("raw_sha256"))
    for ev in gt_data.get("events_system_b", []):
        if ev.get("is_attack"):
            attack_hashes.add(ev.get("raw_sha256"))

    # Query event classifications joined with raw_sha256
    query = """
        SELECT ec.label, e.raw_sha256
        FROM event_classification ec
        JOIN log_event e ON ec.event_id = e.event_id
        JOIN log_source s ON e.source_id = s.source_id
        WHERE ec.run_id = ? AND s.case_id = ?;
    """

    tp = fp = fn = tn = 0
    label_counts = {"normal": 0, "suspicious": 0, "potentially_malicious": 0}

    with db_repo.connection() as conn:
        cur = conn.execute(query, (run_id, case_id))
        for row in cur:
            lbl = row["label"]
            sha = row["raw_sha256"]
            is_attack = sha in attack_hashes
            label_counts[lbl] = label_counts.get(lbl, 0) + 1

            is_pred_positive = lbl in ("suspicious", "potentially_malicious")

            if is_attack and is_pred_positive:
                tp += 1
            elif not is_attack and is_pred_positive:
                fp += 1
            elif is_attack and not is_pred_positive:
                fn += 1
            else:
                tn += 1

    total = tp + fp + fn + tn
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / total if total > 0 else 0.0

    metrics = {
        "case_id": case_id,
        "run_id": run_id,
        "total_events": total,
        "ground_truth_attacks": len(attack_hashes),
        "label_counts": label_counts,
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "disclaimer": DISCLAIMER,
    }

    # Save reports
    out_dir = Path(outputs_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "classification_metrics.json"
    csv_path = out_dir / "classification_metrics.csv"

    with json_path.open("w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["metric", "value"])
        for k in ["precision", "recall", "f1", "accuracy", "total_events"]:
            writer.writerow([k, metrics[k]])
        writer.writerow(["tp", tp])
        writer.writerow(["fp", fp])
        writer.writerow(["fn", fn])
        writer.writerow(["tn", tn])
        writer.writerow(["disclaimer", DISCLAIMER])

    logger.info("Saved heuristic classification metrics to %s and %s", json_path, csv_path)
    return metrics
