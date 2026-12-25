"""
forensics/detect/threshold.py
=============================
Threshold selection algorithms for sequence anomaly detection (PRD Phase 4, task 2).

Implements:
1. `f1_labeled`: The LogDLR paper's Algorithm 1:
   Evaluates candidate thresholds between mean(normal score) and mean(anomalous score)
   on the validation split, selecting the threshold that maximizes validation F1 score.
2. `percentile`: Unsupervised fallback computing the 99th (or configurable) percentile
   on validation normal scores.
"""

from __future__ import annotations

import logging
from typing import Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)


def select_threshold_f1(
    scores: np.ndarray,
    labels: np.ndarray,
    n_candidates: int = 100,
) -> Tuple[float, float]:
    """
    Algorithm 1 from LogDLR (Zhou et al., 2025):
    Selects optimal anomaly threshold delta maximizing F1 on validation split.

    Parameters
    ----------
    scores : np.ndarray
        Continuous anomaly scores for validation sequences (higher = more anomalous).
    labels : np.ndarray
        Ground-truth binary labels (1 = anomaly, 0 = normal).
    n_candidates : int
        Number of candidate thresholds to evaluate.

    Returns
    -------
    best_threshold : float
    best_f1 : float
    """
    scores = np.asarray(scores, dtype=np.float64)
    labels = np.asarray(labels, dtype=np.int32)

    normal_scores = scores[labels == 0]
    anom_scores = scores[labels == 1]

    if len(anom_scores) == 0 or len(normal_scores) == 0:
        logger.warning("Validation set does not contain both normal and anomalous sequences. Falling back to 99th percentile.")
        th = float(np.percentile(scores, 99.0))
        return th, 0.0

    mean_normal = float(np.mean(normal_scores))
    mean_anom = float(np.mean(anom_scores))

    # Search candidates between min and max bounds
    lower_bound = min(mean_normal, float(np.min(scores)))
    upper_bound = max(mean_anom, float(np.max(scores)))

    candidates = np.linspace(lower_bound, upper_bound, n_candidates)

    best_threshold = float(candidates[0])
    best_f1 = -1.0

    for cand in candidates:
        preds = (scores >= cand).astype(np.int32)
        tp = int(np.sum((preds == 1) & (labels == 1)))
        fp = int(np.sum((preds == 1) & (labels == 0)))
        fn = int(np.sum((preds == 0) & (labels == 1)))

        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

        if f1 > best_f1:
            best_f1 = f1
            best_threshold = float(cand)

    logger.info("F1 threshold selection: best_threshold=%.4f (val F1=%.4f)", best_threshold, best_f1)
    return best_threshold, best_f1


def select_threshold_percentile(scores: np.ndarray, percentile: float = 99.0) -> float:
    """
    Unsupervised percentile threshold selection.

    Parameters
    ----------
    scores : np.ndarray
        Validation anomaly scores.
    percentile : float
        Percentile value (e.g. 99.0 for 99th percentile).

    Returns
    -------
    float
        Computed score threshold.
    """
    scores = np.asarray(scores, dtype=np.float64)
    th = float(np.percentile(scores, percentile))
    logger.info("Percentile threshold selection (%.1f%%): %.4f", percentile, th)
    return th


def choose_threshold(
    val_scores: np.ndarray,
    val_labels: Optional[np.ndarray] = None,
    method: str = "f1_labeled",
    percentile: float = 99.0,
    n_candidates: int = 100,
) -> Tuple[float, str]:
    """
    Dispatch threshold selection according to configuration.
    """
    if method == "f1_labeled" and val_labels is not None and np.sum(val_labels) > 0:
        th, _ = select_threshold_f1(val_scores, val_labels, n_candidates=n_candidates)
        return th, "f1_labeled"
    else:
        th = select_threshold_percentile(val_scores, percentile=percentile)
        return th, "percentile"
