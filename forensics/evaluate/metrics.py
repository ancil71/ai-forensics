"""
forensics/evaluate/metrics.py
=============================
Sequence-level evaluation metrics and reporting (PRD Phase 4, task 4, PRD §4.4).

Forensic & Evaluation Rules:
- Honest reporting: Evaluated on synthetic/benchmark data; not evidence of real-world performance.
- Never hardcode or fabricate numbers.
- Computes Precision, Recall, F1, Accuracy, and full Confusion Matrix.
- Saves structured JSON and CSV reports to `outputs/`.
"""

from __future__ import annotations

import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import numpy as np

logger = logging.getLogger(__name__)

DISCLAIMER = "Evaluated on synthetic/benchmark data; not evidence of real-world performance (PRD §4.4)."


def compute_sequence_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_scores: Optional[np.ndarray] = None,
    model_name: str = "model",
    split_name: str = "test",
) -> Dict[str, Any]:
    """
    Compute binary classification performance metrics at the sequence level.
    """
    y_true = np.asarray(y_true, dtype=np.int32)
    y_pred = np.asarray(y_pred, dtype=np.int32)

    tp = int(np.sum((y_pred == 1) & (y_true == 1)))
    fp = int(np.sum((y_pred == 1) & (y_true == 0)))
    fn = int(np.sum((y_pred == 0) & (y_true == 1)))
    tn = int(np.sum((y_pred == 0) & (y_true == 0)))

    total = len(y_true)
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    acc = (tp + tn) / total if total > 0 else 0.0

    metrics: Dict[str, Any] = {
        "model": model_name,
        "split": split_name,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "disclaimer": DISCLAIMER,
        "total_sequences": total,
        "confusion_matrix": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
        },
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "accuracy": round(acc, 4),
    }

    return metrics


def save_metrics_report(
    metrics: Dict[str, Any],
    output_dir: Path | str = "outputs",
    filename_prefix: str = "baseline_metrics",
) -> Dict[str, Path]:
    """Save metrics to JSON and CSV reports in output_dir."""
    p = Path(output_dir)
    p.mkdir(parents=True, exist_ok=True)

    json_path = p / f"{filename_prefix}.json"
    csv_path = p / f"{filename_prefix}.csv"

    with json_path.open("w", encoding="utf-8") as fj:
        json.dump(metrics, fj, indent=2)

    cm = metrics["confusion_matrix"]
    with csv_path.open("w", encoding="utf-8", newline="") as fc:
        writer = csv.writer(fc)
        writer.writerow(["model", "split", "precision", "recall", "f1", "accuracy", "tp", "fp", "fn", "tn", "disclaimer"])
        writer.writerow([
            metrics["model"],
            metrics["split"],
            metrics["precision"],
            metrics["recall"],
            metrics["f1"],
            metrics["accuracy"],
            cm["tp"],
            cm["fp"],
            cm["fn"],
            cm["tn"],
            metrics["disclaimer"],
        ])

    logger.info("Saved evaluation report to %s and %s", json_path, csv_path)
    return {"json": json_path, "csv": csv_path}
