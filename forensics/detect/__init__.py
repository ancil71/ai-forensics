"""
forensics.detect
================
Log sequence anomaly detection modules (PRD Phase 4 and Phase 5).

Exposes:
- `BaselineIForestModel`: Isolation Forest sequence detector on pooled embeddings.
- `train_baseline_pipeline`: Fits baseline model on normal sequences, tunes threshold, evaluates on test.
- `detect_case_sequences`: Scores case sequences and records results in anomaly_analysis table.
- `extract_sequence_features`: Mean- and max-pooled sequence representation extractor.
- `select_threshold_f1`, `select_threshold_percentile`, `choose_threshold`: Threshold selection algorithms.

IMPORTANT (PRD §1.3): Anomalies are investigation leads, not proof of
an attack. All outputs require human validation.
"""

from forensics.detect.baseline_iforest import (
    BaselineIForestModel,
    detect_case_sequences,
    extract_sequence_features,
    train_baseline_pipeline,
)
from forensics.detect.threshold import (
    choose_threshold,
    select_threshold_f1,
    select_threshold_percentile,
)

__all__ = [
    "BaselineIForestModel",
    "train_baseline_pipeline",
    "detect_case_sequences",
    "extract_sequence_features",
    "select_threshold_f1",
    "select_threshold_percentile",
    "choose_threshold",
]
