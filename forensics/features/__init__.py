"""
forensics.features
==================
Preprocessing, embedding models, and sliding-window sequence construction (PRD Phase 3).

Exposes:
- `clean_message`: LogDLR text preprocessing.
- `BaseEmbedder`, `HashEmbedder`, `SBERTEmbedder`, `get_embedder`: Dense text embedding models.
- `format_event_text`: Formats event text as `event_type + " " + clean_message` (no host/IP).
- `build_sequences_for_case`: Chronological sliding-window sequence builder.
- `embed_case_sequences`: Converts sequences to dense float32 tensors (N, 20, 384).

IMPORTANT (PRD §1.3): Anomalies are investigation leads, not proof of
an attack. All outputs require human validation.
"""

from forensics.features.embedder import (
    BaseEmbedder,
    HashEmbedder,
    SBERTEmbedder,
    format_event_text,
    get_embedder,
)
from forensics.features.preprocess import clean_message
from forensics.features.sequences import build_sequences_for_case, embed_case_sequences

__all__ = [
    "clean_message",
    "BaseEmbedder",
    "HashEmbedder",
    "SBERTEmbedder",
    "get_embedder",
    "format_event_text",
    "build_sequences_for_case",
    "embed_case_sequences",
]
