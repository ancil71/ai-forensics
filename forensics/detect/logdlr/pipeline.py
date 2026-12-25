"""
forensics/detect/logdlr/pipeline.py
==================================
End-to-end training, threshold selection, and model registration for LogDLR (PRD Phase 5).

Responsibilities:
- Partition sequences into source domain (System A) and target domain (System B).
- Filter training sequences to normal-only per PRD §4.4.
- Train with domain-adversarial loss on GPU (RTX 3050).
- Evaluate on test split, generating metrics report with PRD §4.4 disclaimer.
- Persist PyTorch weights and model_card.json.
- Register model in SQLite model_registry table.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import numpy as np
import torch

from forensics.config import config_hash
from forensics.db.repository import DatabaseRepository
from forensics.detect.logdlr.infer import score_sequences_logdlr
from forensics.detect.logdlr.model import LogDLRModel
from forensics.detect.logdlr.train import train_logdlr_model
from forensics.evaluate.labels import load_sequence_attack_labels
from forensics.evaluate.metrics import compute_sequence_metrics, save_metrics_report

logger = logging.getLogger(__name__)


def train_logdlr_pipeline(
    case_id: str,
    cfg: Dict[str, Any],
    db_repo: DatabaseRepository,
    sequences_dir: Path | str = "outputs/sequences",
    models_dir: Path | str = "models",
    outputs_dir: Path | str = "outputs",
    sequence_labels: Optional[Dict[int, int]] = None,
) -> Dict[str, Any]:
    """
    Execute full LogDLR training pipeline.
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

    # Fetch source_id for each sequence from DB
    seq_to_source: Dict[int, int] = {}
    with db_repo.connection() as conn:
        cur = conn.execute("SELECT sequence_id, source_id FROM log_sequence WHERE case_id = ?;", (case_id,))
        for r in cur.fetchall():
            seq_to_source[r["sequence_id"]] = r["source_id"]

    # Load attack labels for validation/test evaluation
    if sequence_labels is not None:
        eval_labels_map = sequence_labels
    else:
        eval_labels_map = load_sequence_attack_labels(case_id, db_repo)

    y_train = np.array([eval_labels_map.get(s_id, 0) for s_id in ids_train])
    y_val = np.array([eval_labels_map.get(s_id, 0) for s_id in ids_val])
    y_test = np.array([eval_labels_map.get(s_id, 0) for s_id in ids_test])

    # PRD §4.4: Training uses normal sequences only
    normal_train_mask = (y_train == 0)
    X_train_normal = X_train[normal_train_mask]
    ids_train_normal = ids_train[normal_train_mask]

    # Partition normal training into source (system A, source_id=1) and target (system B, source_id=2)
    sources = db_repo.list_log_sources(case_id)
    src_id_a = sources[0]["source_id"] if len(sources) > 0 else 1
    src_id_b = sources[1]["source_id"] if len(sources) > 1 else src_id_a

    src_mask = np.array([seq_to_source.get(s_id, src_id_a) == src_id_a for s_id in ids_train_normal])
    tgt_mask = np.array([seq_to_source.get(s_id, src_id_b) == src_id_b for s_id in ids_train_normal])

    X_source = X_train_normal[src_mask]
    X_target = X_train_normal[tgt_mask]

    if len(X_target) == 0:
        # If single source, split normal train 90/10 for source/target
        split_idx = int(len(X_train_normal) * 0.9)
        X_source = X_train_normal[:split_idx]
        X_target = X_train_normal[split_idx:]

    # Model architecture parameters
    w = cfg.get("window", {}).get("size", 20)
    d_e = cfg.get("embedder", {}).get("embedding_dim", 384)
    d_z = cfg.get("logdlr", {}).get("d_z", 256)
    n_layers = cfg.get("logdlr", {}).get("n_layers", 2)
    n_heads = cfg.get("logdlr", {}).get("n_heads", 8)
    epochs = cfg.get("logdlr", {}).get("epochs", 5)
    batch_size = cfg.get("logdlr", {}).get("batch_size", 32)
    lr = cfg.get("logdlr", {}).get("lr", 1e-4)
    seed = cfg.get("seed", 42)

    train_log_file = Path(outputs_dir) / "train_log.csv"

    # Train LogDLR
    model, threshold, th_method, train_info = train_logdlr_model(
        X_source=X_source,
        X_target=X_target,
        X_val=X_val,
        y_val=y_val,
        w=w,
        d_e=d_e,
        d_z=d_z,
        n_layers=n_layers,
        n_heads=n_heads,
        use_discriminator=True,
        epochs=epochs,
        batch_size=batch_size,
        lr=lr,
        seed=seed,
        log_csv_path=train_log_file,
    )

    # Evaluate on test split
    test_scores = score_sequences_logdlr(model, X_test)
    test_preds = (test_scores >= threshold).astype(np.int32)
    metrics = compute_sequence_metrics(
        y_true=y_test,
        y_pred=test_preds,
        y_scores=test_scores,
        model_name="logdlr",
        split_name="test",
    )
    metrics["threshold"] = threshold
    metrics["threshold_method"] = th_method

    # Save metrics report
    report_files = save_metrics_report(metrics, output_dir=outputs_dir, filename_prefix="logdlr_metrics")

    # Persist model weights
    model_version = f"logdlr_{config_hash(cfg)[:8]}"
    weights_path = Path(models_dir) / f"{model_version}.pt"
    weights_path.parent.mkdir(parents=True, exist_ok=True)
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "config": cfg,
            "threshold": threshold,
            "threshold_method": th_method,
            "model_version": model_version,
        },
        weights_path,
    )

    # Save model_card.json (PRD §5.4)
    model_card = {
        "model_version": model_version,
        "model_type": "LogDLR Transformer Autoencoder with Domain Adaptation",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "config_hash": config_hash(cfg),
        "architecture": {
            "w": w,
            "d_e": d_e,
            "d_z": d_z,
            "n_layers": n_layers,
            "n_heads": n_heads,
        },
        "training": {
            "source_normal_samples": len(X_source),
            "target_normal_samples": len(X_target),
            "epochs": epochs,
            "batch_size": batch_size,
            "lr": lr,
            "best_val_loss": train_info["best_val_loss"],
        },
        "threshold": {
            "value": threshold,
            "method": th_method,
        },
        "evaluation_metrics": metrics,
        "limitations": [
            "Evaluated on synthetic and benchmark data; not evidence of real-world performance (PRD §4.4).",
            "Assumes training sequences are predominantly normal.",
            "Reconstruction errors represent statistical deviations, not causal proof of attack.",
        ],
    }
    card_path = Path(models_dir) / f"{model_version}_card.json"
    with card_path.open("w", encoding="utf-8") as fc:
        json.dump(model_card, fc, indent=2)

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
                "logdlr",
                json.dumps(cfg),
                config_hash(cfg),
                now_iso,
                f"Source normal (N={len(X_source)}), Target normal (N={len(X_target)}) from case '{case_id}'",
                threshold,
                th_method,
                json.dumps(metrics),
            ),
        )

    return {
        "status": "success",
        "model_version": model_version,
        "weights_path": str(weights_path),
        "model_card": str(card_path),
        "threshold": threshold,
        "threshold_method": th_method,
        "metrics": metrics,
        "reports": {k: str(v) for k, v in report_files.items()},
    }
