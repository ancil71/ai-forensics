"""
forensics/detect/logdlr/infer.py
================================
LogDLR inference and anomaly scoring engine (PRD §5.4).

Inference specifications:
- Evaluates encoder + decoder only (GRL and discriminator not executed).
- Anomaly score: RE(X) = ||X - X_hat||_2^2.
- Sequence flagged as anomalous if RE(X) > threshold.
- Records scores and threshold in SQLite anomaly_analysis table.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import torch
from torch.utils.data import DataLoader, TensorDataset

from forensics.db.repository import DatabaseRepository
from forensics.detect.logdlr.model import LogDLRModel
from forensics.detect.logdlr.train import get_torch_device

logger = logging.getLogger(__name__)


@torch.no_grad()
def score_sequences_logdlr(
    model: LogDLRModel,
    X: np.ndarray,
    batch_size: int = 64,
    device: Optional[torch.device] = None,
) -> np.ndarray:
    """
    Score sequence tensors in batches using reconstruction error RE(X).

    Parameters
    ----------
    model : LogDLRModel
    X : np.ndarray
        Array of shape (N, 20, 384).
    batch_size : int
    device : torch.device

    Returns
    -------
    np.ndarray
        1D array of length N containing continuous reconstruction error scores.
    """
    if len(X) == 0:
        return np.empty((0,), dtype=np.float64)

    if device is None:
        device = get_torch_device()

    model = model.to(device)
    model.eval()

    dataset = TensorDataset(torch.from_numpy(X).float())
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=False)

    all_scores: List[np.ndarray] = []
    for (batch_x,) in loader:
        batch_x = batch_x.to(device)
        re = model.compute_reconstruction_error(batch_x)
        all_scores.append(re.cpu().numpy())

    return np.concatenate(all_scores, axis=0).astype(np.float64)


def detect_case_logdlr(
    case_id: str,
    cfg: Dict[str, Any],
    db_repo: DatabaseRepository,
    model_version: Optional[str] = None,
    sequences_dir: Path | str = "outputs/sequences",
    models_dir: Path | str = "models",
) -> Dict[str, Any]:
    """
    Score sequences for a case using trained LogDLR and write rows to anomaly_analysis table.
    """
    run_id = f"run_{uuid.uuid4().hex[:12]}"

    # Fetch registered LogDLR model
    with db_repo.connection() as conn:
        if model_version:
            cur = conn.execute("SELECT * FROM model_registry WHERE model_version = ?;", (model_version,))
        else:
            cur = conn.execute("SELECT * FROM model_registry WHERE model_type = 'logdlr' ORDER BY trained_at DESC LIMIT 1;")
        m_row = cur.fetchone()

    if not m_row:
        raise ValueError("No LogDLR model registered in model_registry. Run 'train-logdlr' first.")

    m_ver = m_row["model_version"]
    threshold = float(m_row["threshold"])
    weights_path = Path(models_dir) / f"{m_ver}.pt"
    if not weights_path.is_file():
        raise FileNotFoundError(f"Model weights file not found at {weights_path}")

    # Load model
    device = get_torch_device()
    model = LogDLRModel(
        w=cfg.get("window", {}).get("size", 20),
        d_e=cfg.get("embedder", {}).get("embedding_dim", 384),
        d_z=cfg.get("logdlr", {}).get("d_z", 256),
        n_layers=cfg.get("logdlr", {}).get("n_layers", 2),
        n_heads=cfg.get("logdlr", {}).get("n_heads", 8),
        use_discriminator=False, # Not needed in inference
    )
    checkpoint = torch.load(weights_path, map_location=device)
    model.load_state_dict(checkpoint["model_state_dict"], strict=False)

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

        scores = score_sequences_logdlr(model, X, device=device)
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

    logger.info("LogDLR scored %d sequences (anomalies flagged: %d, run_id=%s)", total_scored, anomalies_flagged, run_id)

    return {
        "status": "success",
        "case_id": case_id,
        "run_id": run_id,
        "model_version": m_ver,
        "threshold": threshold,
        "total_scored": total_scored,
        "anomalies_flagged": anomalies_flagged,
    }
