"""
forensics.detect.logdlr
========================
LogDLR Transformer Autoencoder and domain-adversarial detector (PRD Phase 5).

Exposes:
- `LogDLRModel`: Transformer autoencoder with domain discriminator.
- `GradientReversalLayer`: GRL module implementing min-max adversarial loss.
- `train_logdlr_pipeline`: Cross-domain training pipeline with GPU acceleration.
- `detect_case_logdlr`: Scores case sequences and writes rows to anomaly_analysis.
- `score_sequences_logdlr`: Batched sequence inference.

IMPORTANT (PRD §1.3): Anomalies are investigation leads, not proof of
an attack. All outputs require human validation.
"""

from forensics.detect.logdlr.grl import (
    GradientReversalFunction,
    GradientReversalLayer,
    compute_lambda,
)
from forensics.detect.logdlr.infer import (
    detect_case_logdlr,
    score_sequences_logdlr,
)
from forensics.detect.logdlr.model import (
    DomainDiscriminator,
    LogDLRModel,
    PositionalEncoding,
)
from forensics.detect.logdlr.pipeline import train_logdlr_pipeline
from forensics.detect.logdlr.train import get_torch_device, train_logdlr_model

__all__ = [
    "LogDLRModel",
    "PositionalEncoding",
    "DomainDiscriminator",
    "GradientReversalLayer",
    "GradientReversalFunction",
    "compute_lambda",
    "train_logdlr_pipeline",
    "train_logdlr_model",
    "detect_case_logdlr",
    "score_sequences_logdlr",
    "get_torch_device",
]
