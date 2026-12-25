"""
forensics.evaluate
==================
Forensic evaluation metrics, ablation studies, and reporting (PRD Phase 4 and Phase 11).

Exposes:
- `compute_sequence_metrics`: Precision, recall, F1, accuracy, and confusion matrix.
- `save_metrics_report`: Structured CSV and JSON reporting with forensic honesty disclaimer.
- `load_sequence_attack_labels`: Loads sequence-level evaluation labels for validation and test evaluation.

IMPORTANT (PRD §1.3): Anomalies are investigation leads, not proof of
an attack. All outputs require human validation.
"""

from forensics.evaluate.heuristic_eval import evaluate_event_classification
from forensics.evaluate.labels import load_sequence_attack_labels
from forensics.evaluate.metrics import (
    DISCLAIMER,
    compute_sequence_metrics,
    save_metrics_report,
)

__all__ = [
    "compute_sequence_metrics",
    "save_metrics_report",
    "load_sequence_attack_labels",
    "evaluate_event_classification",
    "DISCLAIMER",
]
