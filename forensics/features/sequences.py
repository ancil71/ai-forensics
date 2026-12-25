"""
forensics/features/sequences.py
===============================
Sliding-window sequence builder and tensor serialization (PRD Phase 3, task 3).

Key requirements:
- Window size w = 20, stride = 5 (from config).
- Sequences built per source system, strictly ordered by ts_utc.
- Chronological train/val/test splits (60% / 20% / 20%).
- Windows assigned to split by timestamp; NO window may span a split boundary (PRD §Phase 3 task 3).
- Persist sequence metadata into `log_sequence` and M:N links into `sequence_event`.
- Produce dense tensors X in R^{n x w x 384} saved as .npy per split.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from forensics.db.repository import DatabaseRepository
from forensics.features.embedder import BaseEmbedder, format_event_text, get_embedder

logger = logging.getLogger(__name__)


def build_sequences_for_case(
    case_id: str,
    db_repo: DatabaseRepository,
    window_size: int = 20,
    stride: int = 5,
    split_ratios: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """
    Construct sliding-window sequences from database events for a given case_id.
    Populates `log_sequence` and `sequence_event` SQLite tables.

    Parameters
    ----------
    case_id : str
        Target case identifier.
    db_repo : DatabaseRepository
        Database repository instance.
    window_size : int
        Window size w (default 20).
    stride : int
        Window stride s (default 5).
    split_ratios : dict
        Dict with keys 'train', 'val', 'test' summing to 1.0.

    Returns
    -------
    dict
        Summary of created sequences per split.
    """
    if split_ratios is None:
        split_ratios = {"train": 0.6, "val": 0.2, "test": 0.2}

    sources = db_repo.list_log_sources(case_id)
    if not sources:
        raise ValueError(f"No log sources found for case '{case_id}'")

    total_created = 0
    split_counts = {"train": 0, "val": 0, "test": 0}

    with db_repo.connection() as conn:
        for src in sources:
            source_id = src["source_id"]
            events = db_repo.get_events_for_source(source_id)
            n_events = len(events)
            if n_events < window_size:
                logger.warning(
                    "Source %d has only %d events, fewer than window_size=%d. Skipping.",
                    source_id, n_events, window_size,
                )
                continue

            # Compute chronological split index boundaries
            train_ratio = split_ratios.get("train", 0.6)
            val_ratio = split_ratios.get("val", 0.2)
            n_train = int(n_events * train_ratio)
            n_val = int(n_events * (train_ratio + val_ratio))

            # Cutoff indices:
            # Events [0, n_train) -> train
            # Events [n_train, n_val) -> val
            # Events [n_val, n_events) -> test

            # Build windows per split without crossing boundaries
            split_ranges = [
                ("train", 0, n_train),
                ("val", n_train, n_val),
                ("test", n_val, n_events),
            ]

            seq_rows: List[Tuple[Any, ...]] = []
            link_rows: List[Tuple[int, int, int]] = []

            for split_name, start_idx, end_idx in split_ranges:
                # Sliding windows within [start_idx, end_idx)
                for w_start in range(start_idx, end_idx - window_size + 1, stride):
                    w_end = w_start + window_size
                    window_events = events[w_start:w_end]

                    ts_start = window_events[0]["ts_utc"]
                    ts_end = window_events[-1]["ts_utc"]

                    cur = conn.execute(
                        """
                        INSERT INTO log_sequence (
                            case_id, source_id, window_start, window_end, window_size, stride, split
                        ) VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        (case_id, source_id, ts_start, ts_end, window_size, stride, split_name),
                    )
                    seq_id = cur.lastrowid
                    split_counts[split_name] += 1
                    total_created += 1

                    # Add M:N links to sequence_event
                    for pos, ev in enumerate(window_events):
                        link_rows.append((int(seq_id), int(ev["event_id"]), pos))

            if link_rows:
                conn.executemany(
                    "INSERT INTO sequence_event (sequence_id, event_id, position) VALUES (?, ?, ?);",
                    link_rows,
                )

    logger.info(
        "Built %d sequences for case '%s' (train=%d, val=%d, test=%d)",
        total_created, case_id, split_counts["train"], split_counts["val"], split_counts["test"],
    )

    return {
        "status": "success",
        "case_id": case_id,
        "total_sequences": total_created,
        "splits": split_counts,
    }


def embed_case_sequences(
    case_id: str,
    db_repo: DatabaseRepository,
    embedder: BaseEmbedder,
    output_dir: Path | str = "outputs/sequences",
) -> Dict[str, Any]:
    """
    Encode all sequences for a case into numpy tensors of shape (N, 20, 384) per split.

    Steps:
    1. Query all sequences and their constituent events from SQLite.
    2. Collect all unique event texts `format_event_text(event_type, clean_message)`.
    3. Batch encode all unique texts with `embedder`.
    4. Assemble (N, 20, 384) float32 arrays for train, val, and test splits.
    5. Save `X_train.npy`, `X_val.npy`, `X_test.npy` and `seq_ids_<split>.npy`.

    Returns
    -------
    dict
        Paths and shapes of generated tensor files.
    """
    out_path = Path(output_dir) / case_id
    out_path.mkdir(parents=True, exist_ok=True)

    # 1. Fetch sequences by split
    with db_repo.connection() as conn:
        cur = conn.execute(
            """
            SELECT s.sequence_id, s.split, se.position, e.event_id, e.event_type, e.clean_message
            FROM log_sequence s
            JOIN sequence_event se ON s.sequence_id = se.sequence_id
            JOIN log_event e ON se.event_id = e.event_id
            WHERE s.case_id = ?
            ORDER BY s.sequence_id ASC, se.position ASC;
            """,
            (case_id,),
        )
        rows = cur.fetchall()

    if not rows:
        raise ValueError(f"No sequences found in DB for case '{case_id}'. Run 'prepare' first.")

    # 2. Group into sequences and collect unique event texts
    sequences_by_split: Dict[str, List[Dict[str, Any]]] = {"train": [], "val": [], "test": []}
    current_seq_id = None
    current_seq: Dict[str, Any] = {}
    unique_texts: Dict[str, int] = {}
    text_list: List[str] = []

    for r in rows:
        seq_id = r["sequence_id"]
        split = r["split"]
        pos = r["position"]
        evt_type = r["event_type"]
        clean_msg = r["clean_message"]
        fmt_text = format_event_text(evt_type, clean_msg)

        if fmt_text not in unique_texts:
            unique_texts[fmt_text] = len(text_list)
            text_list.append(fmt_text)

        if seq_id != current_seq_id:
            if current_seq:
                sequences_by_split[current_seq["split"]].append(current_seq)
            current_seq_id = seq_id
            current_seq = {
                "sequence_id": seq_id,
                "split": split,
                "text_indices": [],
            }

        current_seq["text_indices"].append(unique_texts[fmt_text])

    if current_seq:
        sequences_by_split[current_seq["split"]].append(current_seq)

    # 3. Batch encode all unique texts
    logger.info("Encoding %d unique event texts with %s...", len(text_list), embedder.__class__.__name__)
    text_embeddings = embedder.encode(text_list)  # (U, 384)

    # 4. Construct tensors per split
    tensor_files: Dict[str, str] = {}
    shapes: Dict[str, Tuple[int, ...]] = {}

    for split in ["train", "val", "test"]:
        seq_list = sequences_by_split[split]
        n_seq = len(seq_list)
        if n_seq == 0:
            X = np.empty((0, 20, embedder.embedding_dim), dtype=np.float32)
            seq_ids = np.empty((0,), dtype=np.int64)
        else:
            w_size = len(seq_list[0]["text_indices"])
            X = np.zeros((n_seq, w_size, embedder.embedding_dim), dtype=np.float32)
            seq_ids = np.zeros((n_seq,), dtype=np.int64)

            for i, sq in enumerate(seq_list):
                seq_ids[i] = sq["sequence_id"]
                indices = sq["text_indices"]
                X[i] = text_embeddings[indices]

        x_file = out_path / f"X_{split}.npy"
        ids_file = out_path / f"seq_ids_{split}.npy"

        np.save(x_file, X)
        np.save(ids_file, seq_ids)

        tensor_files[f"X_{split}"] = str(x_file)
        tensor_files[f"seq_ids_{split}"] = str(ids_file)
        shapes[split] = X.shape
        logger.info("Saved %s tensor: shape=%s to %s", split, X.shape, x_file)

    return {
        "status": "success",
        "case_id": case_id,
        "shapes": shapes,
        "files": tensor_files,
    }
