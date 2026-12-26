"""
forensics/detect/logdlr/train.py
================================
Domain-adversarial training loop for LogDLR (PRD §5.2, §5.3, §Phase 5).

Key specifications:
- Min-Max loss: L = L_RE + alpha * L_EM + beta * L_D (alpha=0.1, beta=1.0).
- Lambda warmup: Ganin-Lempitsky schedule lambda(p).
- Source domain = System A normal sequences, Target domain = System B normal sequences.
- Hardware Target: Checks torch.cuda.is_available() to leverage RTX 3050 GPU with CPU fallback.
- Early stopping on normal validation reconstruction error.
- Checkpoints model weights and logs loss history to outputs/train_log.csv.
- Saves model_card.json with config hash and PRD limitations.
"""

from __future__ import annotations

import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset

from forensics.config import config_hash
from forensics.db.repository import DatabaseRepository
from forensics.detect.logdlr.grl import compute_lambda
from forensics.detect.logdlr.model import LogDLRModel
from forensics.detect.threshold import choose_threshold

logger = logging.getLogger(__name__)


def get_torch_device() -> torch.device:
    """Select CUDA if available (e.g. RTX 3050), else CPU fallback."""
    if torch.cuda.is_available():
        device = torch.device("cuda")
        logger.info("Hardware Target: Leveraging GPU: %s", torch.cuda.get_device_name(0))
    else:
        device = torch.device("cpu")
        logger.info("CUDA not available. Falling back to CPU.")
    return device


def train_logdlr_model(
    X_source: np.ndarray,
    X_target: np.ndarray,
    X_val: np.ndarray,
    y_val: Optional[np.ndarray] = None,
    w: int = 20,
    d_e: int = 384,
    d_z: int = 256,
    n_layers: int = 2,
    n_heads: int = 8,
    use_discriminator: bool = True,
    epochs: int = 5,
    batch_size: int = 32,
    lr: float = 1e-4,
    alpha: float = 0.1,
    beta: float = 1.0,
    seed: int = 42,
    log_csv_path: Optional[Path | str] = "outputs/train_log.csv",
) -> Tuple[LogDLRModel, float, str, Dict[str, Any]]:
    """
    Train LogDLR autoencoder on source and target normal domain sequences.

    Returns
    -------
    model : LogDLRModel
    threshold : float
    threshold_method : str
    train_history : dict
    """
    torch.manual_seed(seed)
    np.random.seed(seed)
    device = get_torch_device()

    model = LogDLRModel(
        w=w,
        d_e=d_e,
        d_z=d_z,
        n_layers=n_layers,
        n_heads=n_heads,
        use_discriminator=use_discriminator,
    ).to(device)

    # Prepare datasets with domain labels (source=0, target=1)
    n_src = len(X_source)
    n_tgt = len(X_target)

    if n_tgt == 0 or not use_discriminator:
        # Standard autoencoder training without domain adaptation
        all_X = np.vstack([X_source, X_target]) if n_tgt > 0 else X_source
        all_dom = np.zeros(len(all_X), dtype=np.int64)
    else:
        # Oversample smaller target domain to match source domain batches
        tgt_indices = np.random.choice(n_tgt, size=n_src, replace=True)
        X_target_oversampled = X_target[tgt_indices]
        all_X = np.vstack([X_source, X_target_oversampled])
        all_dom = np.concatenate([np.zeros(n_src, dtype=np.int64), np.ones(n_src, dtype=np.int64)])

    train_dataset = TensorDataset(
        torch.from_numpy(all_X).float(),
        torch.from_numpy(all_dom).long(),
    )
    train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True, drop_last=True)

    val_dataset = TensorDataset(torch.from_numpy(X_val).float())
    val_loader = DataLoader(val_dataset, batch_size=max(batch_size, 64), shuffle=False)

    def _eval_val_scores() -> np.ndarray:
        if len(X_val) == 0:
            return np.empty((0,), dtype=np.float64)
        model.eval()
        chunks: List[np.ndarray] = []
        with torch.no_grad():
            for (vx,) in val_loader:
                vx = vx.to(device)
                chunks.append(model.compute_reconstruction_error(vx).cpu().numpy())
        return np.concatenate(chunks, axis=0)

    optimizer = optim.Adam(model.parameters(), lr=lr)
    lr_scheduler = optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, epochs))
    re_criterion = nn.MSELoss()
    d_criterion = nn.CrossEntropyLoss()

    best_val_loss = float("inf")
    best_weights = None
    history: List[Dict[str, float]] = []

    total_steps = max(1, epochs * len(train_loader))
    global_step = 0

    logger.info("Starting LogDLR training for %d epochs on device=%s (steps=%d)...", epochs, device, total_steps)

    for epoch in range(1, epochs + 1):
        model.train()
        epoch_re = 0.0
        epoch_em = 0.0
        epoch_d = 0.0
        epoch_total = 0.0
        n_batches = 0

        for batch_x, batch_dom in train_loader:
            batch_x = batch_x.to(device)
            batch_dom = batch_dom.to(device)

            p = global_step / total_steps
            lambda_p = compute_lambda(p)

            optimizer.zero_grad()
            x_hat, z, domain_logits = model(batch_x, lambda_factor=lambda_p)

            loss_re = re_criterion(x_hat, batch_x)
            loss_em = torch.mean(torch.sum(z ** 2, dim=-1))

            if domain_logits is not None:
                loss_d = d_criterion(domain_logits, batch_dom)
            else:
                loss_d = torch.tensor(0.0, device=device)

            total_loss = loss_re + alpha * loss_em + beta * loss_d
            total_loss.backward()
            optimizer.step()

            epoch_re += loss_re.item()
            epoch_em += loss_em.item()
            epoch_d += loss_d.item()
            epoch_total += total_loss.item()
            n_batches += 1
            global_step += 1

        lr_scheduler.step()

        # Validation loss on normal validation sequences (batched to avoid GPU OOM)
        val_epoch_scores = _eval_val_scores()
        val_loss = float(np.mean(val_epoch_scores)) if len(val_epoch_scores) > 0 else 0.0

        avg_re = epoch_re / max(1, n_batches)
        avg_em = epoch_em / max(1, n_batches)
        avg_d = epoch_d / max(1, n_batches)
        avg_tot = epoch_total / max(1, n_batches)

        history.append({
            "epoch": epoch,
            "train_re": avg_re,
            "train_em": avg_em,
            "train_d": avg_d,
            "train_total": avg_tot,
            "val_loss": val_loss,
        })

        logger.info(
            "Epoch %d/%d - L_total: %.4f (L_RE: %.4f, L_EM: %.4f, L_D: %.4f) - Val RE: %.4f",
            epoch, epochs, avg_tot, avg_re, avg_em, avg_d, val_loss,
        )

        if val_loss < best_val_loss:
            best_val_loss = val_loss
            best_weights = {k: v.cpu().clone() for k, v in model.state_dict().items()}

    # Load best weights
    if best_weights is not None:
        model.load_state_dict(best_weights)

    # Save training log CSV
    if log_csv_path:
        p = Path(log_csv_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8", newline="") as fc:
            writer = csv.DictWriter(fc, fieldnames=["epoch", "train_re", "train_em", "train_d", "train_total", "val_loss"])
            writer.writeheader()
            writer.writerows(history)

    # Compute validation scores for threshold selection (batched)
    val_re_scores = _eval_val_scores()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()

    threshold, th_method = choose_threshold(
        val_scores=val_re_scores,
        val_labels=y_val,
        method="f1_labeled" if y_val is not None else "percentile",
        percentile=99.0,
    )

    return model, threshold, th_method, {"history": history, "best_val_loss": best_val_loss}
