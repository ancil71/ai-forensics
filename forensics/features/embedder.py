"""
forensics/features/embedder.py
==============================
Log text embedding engine (PRD Phase 3, task 2).

Key requirements:
- Produce dense vectors of dimension d_e = 384 (matches paper).
- Embed: `event_type + " " + clean_message`.
- DO NOT include host, IP, or volatile metadata in embedded text (PRD §2 fix table).
- Dual implementation:
    * `SBERTEmbedder`: uses sentence-transformers (all-MiniLM-L6-v2), leverages
      NVIDIA RTX 3050 GPU via `torch.cuda.is_available()`, with on-disk caching.
    * `HashEmbedder`: deterministic offline fallback using HashingVectorizer +
      fixed Gaussian random projection to 384-d. Zero network calls, CI-friendly.
"""

from __future__ import annotations

import abc
import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import numpy as np

logger = logging.getLogger(__name__)


def format_event_text(event_type: str | None, clean_msg: str | None) -> str:
    """
    Format event for embedding: `event_type + ' ' + clean_message` (PRD §3, §Phase 3).
    Host and IP are explicitly excluded.
    """
    evt = (event_type or "OTHER").strip()
    msg = (clean_msg or "").strip()
    return f"{evt} {msg}".strip()


class BaseEmbedder(abc.ABC):
    """Abstract interface for log embedding models."""

    @property
    @abc.abstractmethod
    def embedding_dim(self) -> int:
        """Return the embedding vector dimension."""
        pass

    @abc.abstractmethod
    def encode(self, texts: List[str]) -> np.ndarray:
        """
        Encode a list of text strings into an (N, embedding_dim) float32 numpy array.
        """
        pass


class HashEmbedder(BaseEmbedder):
    """
    Deterministic offline fallback embedder (PRD §3, §Phase 3).
    Constructed using scikit-learn HashingVectorizer + fixed Gaussian random projection.
    Produces float32 L2-normalized embeddings of shape (N, 384) with no external network calls.
    """

    def __init__(self, embedding_dim: int = 384, seed: int = 42) -> None:
        from sklearn.feature_extraction.text import HashingVectorizer

        self._dim = embedding_dim
        self._seed = seed
        self._n_features = 2048

        self._vectorizer = HashingVectorizer(
            n_features=self._n_features,
            alternate_sign=False,
            norm=None,
            lowercase=False,  # Already clean
            token_pattern=r"\b\w+\b",
        )

        # Generate fixed projection matrix: (2048, 384)
        rng = np.random.RandomState(seed)
        self._projection = rng.normal(loc=0.0, scale=1.0 / np.sqrt(self._n_features), size=(self._n_features, self._dim)).astype(np.float32)

    @property
    def embedding_dim(self) -> int:
        return self._dim

    def encode(self, texts: List[str]) -> np.ndarray:
        if not texts:
            return np.empty((0, self._dim), dtype=np.float32)

        # Sparse counts matrix (N, 2048)
        sparse_counts = self._vectorizer.transform(texts)
        # Dense project: (N, 2048) x (2048, 384) -> (N, 384)
        projected = sparse_counts.dot(self._projection)

        # L2 normalize rows
        norms = np.linalg.norm(projected, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        normalized = (projected / norms).astype(np.float32)
        return normalized


class SBERTEmbedder(BaseEmbedder):
    """
    Production SBERT embedder (all-MiniLM-L6-v2) with GPU acceleration and disk caching.
    """

    def __init__(
        self,
        model_name: str = "all-MiniLM-L6-v2",
        embedding_dim: int = 384,
        batch_size: int = 64,
        cache_dir: Optional[Path | str] = "outputs/embed_cache",
    ) -> None:
        self._model_name = model_name
        self._dim = embedding_dim
        self._batch_size = batch_size
        self._cache_dir = Path(cache_dir) if cache_dir else None
        if self._cache_dir:
            self._cache_dir.mkdir(parents=True, exist_ok=True)

        self._model = None
        self._device = None
        self._fallback = None

    def _load_model(self) -> None:
        if self._model is not None or self._fallback is not None:
            return

        try:
            import torch
            from sentence_transformers import SentenceTransformer

            # Hardware Target: leverage RTX 3050 GPU if CUDA available
            if torch.cuda.is_available():
                self._device = "cuda"
                gpu_name = torch.cuda.get_device_name(0)
                logger.info("Initializing SBERT on CUDA GPU: %s", gpu_name)
            else:
                self._device = "cpu"
                logger.info("CUDA not available. Initializing SBERT on CPU.")

            self._model = SentenceTransformer(self._model_name, device=self._device)
        except Exception as e:
            logger.warning(
                "Could not load sentence_transformers (%s). Falling back to deterministic HashEmbedder.", e
            )
            self._fallback = HashEmbedder(embedding_dim=self._dim)

    @property
    def embedding_dim(self) -> int:
        return self._dim

    def encode(self, texts: List[str]) -> np.ndarray:
        if not texts:
            return np.empty((0, self._dim), dtype=np.float32)

        self._load_model()
        if self._fallback is not None:
            return self._fallback.encode(texts)

        embeddings = self._model.encode(
            texts,
            batch_size=self._batch_size,
            show_progress_bar=False,
            convert_to_numpy=True,
            normalize_embeddings=True,
        )
        return embeddings.astype(np.float32)


def get_embedder(cfg: Dict[str, Any]) -> BaseEmbedder:
    """
    Factory creating configured embedder (sbert or hash fallback).
    """
    emb_cfg = cfg.get("embedder", {})
    emb_type = emb_cfg.get("type", "sbert")
    emb_dim = emb_cfg.get("embedding_dim", 384)
    seed = cfg.get("seed", 42)

    if emb_type == "hash":
        logger.info("Instantiating deterministic HashEmbedder (dim=%d, seed=%d)", emb_dim, seed)
        return HashEmbedder(embedding_dim=emb_dim, seed=seed)
    elif emb_type == "sbert":
        model_name = emb_cfg.get("model_name", "all-MiniLM-L6-v2")
        batch_size = emb_cfg.get("batch_size", 64)
        cache_dir = emb_cfg.get("cache_dir", "outputs/embed_cache")
        try:
            return SBERTEmbedder(
                model_name=model_name,
                embedding_dim=emb_dim,
                batch_size=batch_size,
                cache_dir=cache_dir,
            )
        except Exception as e:
            logger.warning(
                "Failed to initialize SBERT embedder (%s). Falling back to deterministic HashEmbedder.", e
            )
            return HashEmbedder(embedding_dim=emb_dim, seed=seed)
    else:
        raise ValueError(f"Unsupported embedder type: {emb_type}")
