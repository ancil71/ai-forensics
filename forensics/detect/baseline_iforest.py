"""
forensics/detect/baseline_iforest.py
===================================
Isolation Forest sequence-level anomaly detection baseline (PRD Phase 4).

Key requirements:
- Sequence-level feature extraction: mean-pooled + max-pooled embeddings (shape: n x 768).
- Standardized with StandardScaler fit on train split only.
- Fit on normal-only training windows (PRD §4.4).
- Threshold selection on validation split using Algorithm 1 (f1_labeled) or percentile.
- Register trained model in SQLite `model_registry` table.
- Score sequences and write results to `anomaly_analysis` table.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from forensics.config import config_hash
from forensics.db.repository import DatabaseRepository
from forensics.detect.threshold import choose_threshold
from forensics.evaluate.metrics import compute_sequence_metrics, save_metrics_report

logger = logging.getLogger(__name__)


def extract_sequence_features(X: np.ndarray) -> np.ndarray:
    """
    Extract sequence-level pooled representations from window tensors.

    Parameters
    ----------
    X : np.ndarray
        Array of shape (N, window_size, embedding_dim).

    Returns
    -------
    np.ndarray
        Feature matrix of shape (N, 2 * embedding_dim) combining mean and max pooling.
    """
    if X.ndim != 3:
        raise ValueError(f"Expected 3D tensor (N, W, D), got shape {X.shape}")
    mean_pool = np.mean(X, axis=1)
    max_pool = np.max(X, axis=1)
    return np.hstack([mean_pool, max_pool])


class BaselineIForestModel:
    """Isolation Forest sequence anomaly detector with training scaler."""

    def __init__(self, n_estimators: int = 100, seed: int = 42) -> None:
        self.n_estimators = n_estimators
        self.seed = seed
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            random_state=self.seed,
            contamination="auto",
        )
        self.threshold = 0.0
        self.threshold_method = "f1_labeled"

    def fit(self, X_train: np.ndarray) -> "BaselineIForestModel":
        feats = extract_sequence_features(X_train)
        feats_scaled = self.scaler.fit_transform(feats)
        self.model.fit(feats_scaled)
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        """
        Compute continuous anomaly scores.
        Isolation forest decision_function: lower means more abnormal.
        We negate so higher score = more anomalous.
        """
        feats = extract_sequence_features(X)
        feats_scaled = self.scaler.transform(feats)
        # Negate decision function: higher value = more anomalous
        scores = -self.model.decision_function(feats_scaled)
        return scores.astype(np.float64)

    def save(self, model_path: Path | str) -> None:
        p = Path(model_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, p)

    @classmethod
    def load(cls, model_path: Path | str) -> "BaselineIForestModel":
        return joblib.load(model_path)


def train_baseline_pipeline(
    case_id: str,
    cfg: Dict[str, Any],
    db_repo: DatabaseRepository,
    sequences_dir: Path | str = "outputs/sequences",
    models_dir: Path | str = "models",
    outputs_dir: Path | str = "outputs",
    sequence_labels: Optional[Dict[int, int]] = None,
) -> Dict[str, Any]:
    """
    Execute Phase 4 baseline training, threshold selection, and test evaluation.
    """
    seq_path = Path(sequences_dir) / case_id
    x_train_file = seq_path / "X_train.npy"
    x_val_file = seq_path / "X_val.npy"
    x_test_file = seq_path / "X_test.npy"
    ids_train_file = seq_path / "seq_ids_train.npy"
    ids_val_file = seq_path / "seq_ids_val.npy"
    ids_test_file = seq_path / "seq_ids_test.npy"

    if not x_train_file.is_file():
        raise FileNotFoundError(f"Missing sequence tensors at {seq_path}. Run 'prepare' and 'embed' first.")

    X_train = np.load(x_train_file)
    X_val = np.load(x_val_file)
    X_test = np.load(x_test_file)
    ids_train = np.load(ids_train_file)
    ids_val = np.load(ids_val_file)
    ids_test = np.load(ids_test_file)

    seed = cfg.get("seed", 42)
    th_cfg = cfg.get("threshold", {})
    th_method = th_cfg.get("method", "f1_labeled")
    th_percentile = th_cfg.get("percentile", 99.0)
    n_candidates = th_cfg.get("n_candidates", 100)

    # Load attack labels for val/test evaluation via evaluate module
    if sequence_labels is not None:
        eval_labels_map = sequence_labels
    else:
        from forensics.evaluate import load_sequence_attack_labels
        eval_labels_map = load_sequence_attack_labels(case_id, db_repo)

    y_train = np.array([eval_labels_map.get(s_id, 0) for s_id in ids_train])
    y_val = np.array([eval_labels_map.get(s_id, 0) for s_id in ids_val])
    y_test = np.array([eval_labels_map.get(s_id, 0) for s_id in ids_test])

    # PRD §4.4: Training uses normal data only
    normal_train_mask = (y_train == 0)
    if not np.all(normal_train_mask):
        logger.warning(
            "Training split contains %d anomalous sequences. Filtering out to enforce normal-only training.",
            int(np.sum(y_train == 1)),
        )
    X_train_normal = X_train[normal_train_mask]

    # Train Isolation Forest
    logger.info("Fitting Isolation Forest on %d normal training sequences...", len(X_train_normal))
    model = BaselineIForestModel(seed=seed)
    model.fit(X_train_normal)

    # Threshold selection on validation split
    val_scores = model.score(X_val)
    threshold, chosen_method = choose_threshold(
        val_scores=val_scores,
        val_labels=y_val,
        method=th_method,
        percentile=th_percentile,
        n_candidates=n_candidates,
    )
    model.threshold = threshold
    model.threshold_method = chosen_method

    # Evaluate on test split
    test_scores = model.score(X_test)
    test_preds = (test_scores >= threshold).astype(np.int32)
    metrics = compute_sequence_metrics(
        y_true=y_test,
        y_pred=test_preds,
        y_scores=test_scores,
        model_name="baseline_iforest",
        split_name="test",
    )
    metrics["threshold"] = threshold
    metrics["threshold_method"] = chosen_method

    # Save metrics report
    report_files = save_metrics_report(metrics, output_dir=outputs_dir, filename_prefix="baseline_metrics")

    # Persist model
    model_version = f"baseline_iforest_{config_hash(cfg)[:8]}"
    model_save_path = Path(models_dir) / f"{model_version}.joblib"
    model.save(model_save_path)
    logger.info("Saved baseline model to %s", model_save_path)

    # Register in SQLite model_registry (PRD §5.2)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with db_repo.connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO model_registry (
                model_version, model_type, config_json, config_hash,
                trained_at, train_data_desc, threshold, threshold_method, metrics_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                model_version,
                "baseline_iforest",
                json.dumps(cfg),
                config_hash(cfg),
                now_iso,
                f"Normal sequences from case '{case_id}' (N={len(X_train_normal)})",
                threshold,
                chosen_method,
                json.dumps(metrics),
            ),
        )

    return {
        "status": "success",
        "model_version": model_version,
        "model_path": str(model_save_path),
        "threshold": threshold,
        "threshold_method": chosen_method,
        "metrics": metrics,
        "reports": {k: str(v) for k, v in report_files.items()},
    }


def detect_case_sequences(
    case_id: str,
    cfg: Dict[str, Any],
    db_repo: DatabaseRepository,
    model_version: Optional[str] = None,
    sequences_dir: Path | str = "outputs/sequences",
    models_dir: Path | str = "models",
) -> Dict[str, Any]:
    """
    Score sequences for a case and record findings in anomaly_analysis table (PRD §5.2).
    """
    run_id = f"run_{uuid.uuid4().hex[:12]}"

    # Fetch registered model
    with db_repo.connection() as conn:
        if model_version:
            cur = conn.execute("SELECT * FROM model_registry WHERE model_version = ?;", (model_version,))
        else:
            cur = conn.execute("SELECT * FROM model_registry WHERE model_type = 'baseline_iforest' ORDER BY trained_at DESC LIMIT 1;")
        m_row = cur.fetchone()

    if not m_row:
        raise ValueError("No baseline model registered in model_registry. Run 'train-baseline' first.")

    m_ver = m_row["model_version"]
    threshold = float(m_row["threshold"])
    model_path = Path(models_dir) / f"{m_ver}.joblib"
    if not model_path.is_file():
        raise FileNotFoundError(f"Model file not found at {model_path}")

    model = BaselineIForestModel.load(model_path)

    seq_path = Path(sequences_dir) / case_id
    total_scored = 0
    anomalies_flagged = 0

    analysis_rows: List[Tuple[str, int, str, float, float, int]] = []

    for split in ["train", "val", "test"]:
        x_file = seq_path / f"X_{split}.npy"
        ids_file = seq_path / f"seq_ids_{split}.npy"
        if not x_file.is_file():
            continue

        X = np.load(x_file)
        ids = np.load(ids_file)
        if len(ids) == 0:
            continue

        scores = model.score(X)
        for s_id, sc in zip(ids, scores):
            is_anom = 1 if sc >= threshold else 0
            if is_anom:
                anomalies_flagged += 1
            analysis_rows.append((run_id, int(s_id), m_ver, float(sc), threshold, is_anom))
            total_scored += 1

    # Batch insert into anomaly_analysis
    with db_repo.connection() as conn:
        conn.executemany(
            """
            INSERT INTO anomaly_analysis (
                run_id, sequence_id, model_version, anomaly_score, threshold, is_anomaly
            ) VALUES (?, ?, ?, ?, ?, ?);
            """,
            analysis_rows,
        )

    logger.info("Scored %d sequences (anomalies flagged: %d, run_id=%s)", total_scored, anomalies_flagged, run_id)

    return {
        "status": "success",
        "case_id": case_id,
        "run_id": run_id,
        "model_version": m_ver,
        "threshold": threshold,
        "total_scored": total_scored,
        "anomalies_flagged": anomalies_flagged,
    }
