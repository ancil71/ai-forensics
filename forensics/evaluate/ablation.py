"""
forensics/evaluate/ablation.py
==============================
Ablation experiments and domain adaptation comparison study (PRD §5.5).

Evaluates 4 model variants on the test split:
1. Baseline: Isolation Forest (Phase 4)
2. LogDLR-T: Transformer AE trained on Target domain only
3. LogDLR w/o DA: Transformer AE trained on Source + Target without GRL/discriminator
4. LogDLR (full): Transformer AE with domain-adversarial training

Exports:
- `outputs/ablation_table.json` and `outputs/ablation_table.csv`
- Latent feature distributions for domain invariance analysis.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

from forensics.db.repository import DatabaseRepository
from forensics.detect.baseline_iforest import BaselineIForestModel
from forensics.detect.logdlr.infer import score_sequences_logdlr
from forensics.detect.logdlr.train import train_logdlr_model
from forensics.detect.threshold import choose_threshold
from forensics.evaluate.labels import load_sequence_attack_labels
from forensics.evaluate.metrics import DISCLAIMER, compute_sequence_metrics

logger = logging.getLogger(__name__)


def run_ablation_study(
    case_id: str,
    cfg: Dict[str, Any],
    db_repo: DatabaseRepository,
    sequences_dir: Path | str = "outputs/sequences",
    outputs_dir: Path | str = "outputs",
) -> Dict[str, Any]:
    """
    Run the 4-variant ablation study on the test split.
    """
    seq_path = Path(sequences_dir) / case_id
    X_train = np.load(seq_path / "X_train.npy")
    X_val = np.load(seq_path / "X_val.npy")
    X_test = np.load(seq_path / "X_test.npy")
    ids_train = np.load(seq_path / "seq_ids_train.npy")
    ids_val = np.load(seq_path / "seq_ids_val.npy")
    ids_test = np.load(seq_path / "seq_ids_test.npy")

    eval_labels = load_sequence_attack_labels(case_id, db_repo)
    y_train = np.array([eval_labels.get(s_id, 0) for s_id in ids_train])
    y_val = np.array([eval_labels.get(s_id, 0) for s_id in ids_val])
    y_test = np.array([eval_labels.get(s_id, 0) for s_id in ids_test])

    normal_mask = (y_train == 0)
    X_train_normal = X_train[normal_mask]
    ids_train_normal = ids_train[normal_mask]

    # Map sequence_id to source_id
    seq_to_src: Dict[int, int] = {}
    with db_repo.connection() as conn:
        cur = conn.execute("SELECT sequence_id, source_id FROM log_sequence WHERE case_id = ?;", (case_id,))
        for r in cur.fetchall():
            seq_to_src[r["sequence_id"]] = r["source_id"]

    sources = db_repo.list_log_sources(case_id)
    src_id_a = sources[0]["source_id"] if len(sources) > 0 else 1
    src_id_b = sources[1]["source_id"] if len(sources) > 1 else src_id_a

    is_src = np.array([seq_to_src.get(s_id, src_id_a) == src_id_a for s_id in ids_train_normal])
    is_tgt = np.array([seq_to_src.get(s_id, src_id_b) == src_id_b for s_id in ids_train_normal])

    X_source = X_train_normal[is_src]
    X_target = X_train_normal[is_tgt]
    if len(X_target) == 0:
        split_idx = int(len(X_train_normal) * 0.9)
        X_source = X_train_normal[:split_idx]
        X_target = X_train_normal[split_idx:]

    seed = cfg.get("seed", 42)
    ablation_results: List[Dict[str, Any]] = []

    # 1. Baseline: Isolation Forest
    logger.info("Evaluating Ablation 1: Isolation Forest Baseline...")
    iforest = BaselineIForestModel(seed=seed)
    iforest.fit(X_train_normal)
    val_scores_if = iforest.score(X_val)
    th_if, _ = choose_threshold(val_scores_if, y_val, method="f1_labeled")
    test_scores_if = iforest.score(X_test)
    test_preds_if = (test_scores_if >= th_if).astype(np.int32)
    m_if = compute_sequence_metrics(y_test, test_preds_if, model_name="Isolation Forest Baseline")
    m_if["variant"] = "Isolation Forest Baseline"
    ablation_results.append(m_if)

    # 2. LogDLR-T: Target Domain Only
    logger.info("Evaluating Ablation 2: LogDLR-T (Target Domain Only)...")
    m_tgt, th_tgt, _, _ = train_logdlr_model(
        X_source=X_target,
        X_target=X_target,
        X_val=X_val,
        y_val=y_val,
        use_discriminator=False,
        epochs=3,
        seed=seed,
        log_csv_path=None,
    )
    test_scores_tgt = score_sequences_logdlr(m_tgt, X_test)
    test_preds_tgt = (test_scores_tgt >= th_tgt).astype(np.int32)
    m_t = compute_sequence_metrics(y_test, test_preds_tgt, model_name="LogDLR-T (Target Only)")
    m_t["variant"] = "LogDLR-T (Target Only)"
    ablation_results.append(m_t)

    # 3. LogDLR w/o DA: Source + Target without Domain Adversarial loss
    logger.info("Evaluating Ablation 3: LogDLR w/o DA...")
    m_noda, th_noda, _, _ = train_logdlr_model(
        X_source=X_source,
        X_target=X_target,
        X_val=X_val,
        y_val=y_val,
        use_discriminator=False,
        epochs=3,
        seed=seed,
        log_csv_path=None,
    )
    test_scores_noda = score_sequences_logdlr(m_noda, X_test)
    test_preds_noda = (test_scores_noda >= th_noda).astype(np.int32)
    m_nd = compute_sequence_metrics(y_test, test_preds_noda, model_name="LogDLR w/o DA")
    m_nd["variant"] = "LogDLR w/o DA"
    ablation_results.append(m_nd)

    # 4. LogDLR (full): With Domain Adversarial training
    logger.info("Evaluating Ablation 4: LogDLR (full)...")
    m_full, th_full, _, _ = train_logdlr_model(
        X_source=X_source,
        X_target=X_target,
        X_val=X_val,
        y_val=y_val,
        use_discriminator=True,
        epochs=3,
        seed=seed,
        log_csv_path=None,
    )
    test_scores_full = score_sequences_logdlr(m_full, X_test)
    test_preds_full = (test_scores_full >= th_full).astype(np.int32)
    m_f = compute_sequence_metrics(y_test, test_preds_full, model_name="LogDLR (full DA)")
    m_f["variant"] = "LogDLR (full DA)"
    ablation_results.append(m_f)

    # Save ablation outputs
    out_dir = Path(outputs_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "ablation_table.json"
    csv_path = out_dir / "ablation_table.csv"

    study_summary = {
        "case_id": case_id,
        "disclaimer": DISCLAIMER,
        "variants": ablation_results,
    }

    with json_path.open("w", encoding="utf-8") as fj:
        json.dump(study_summary, fj, indent=2)

    with csv_path.open("w", encoding="utf-8", newline="") as fc:
        writer = csv.writer(fc)
        writer.writerow(["variant", "precision", "recall", "f1", "accuracy", "tp", "fp", "fn", "tn", "disclaimer"])
        for r in ablation_results:
            cm = r["confusion_matrix"]
            writer.writerow([r["variant"], r["precision"], r["recall"], r["f1"], r["accuracy"], cm["tp"], cm["fp"], cm["fn"], cm["tn"], DISCLAIMER])

    logger.info("Ablation study complete. Results saved to %s and %s", json_path, csv_path)
    return {
        "status": "success",
        "json_path": str(json_path),
        "csv_path": str(csv_path),
        "results": ablation_results,
    }
