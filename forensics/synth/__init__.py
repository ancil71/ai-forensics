"""
forensics.synth
===============
Synthetic multi-source log generator and ground-truth scenario definitions (PRD Phase 1).

Exposes:
- `generate_synthetic_dataset`: Deterministic generator for System A (Linux syslog)
  and System B (Windows JSONL) with injected attack campaigns and benign look-alikes.
- `build_attack_campaigns`: Attack campaign definitions with stage labels.
- `build_benign_lookalikes`: Benign look-alike scenario definitions.

IMPORTANT (PRD §1.3): Anomalies are investigation leads, not proof of
an attack. All outputs require human validation.
"""

from forensics.synth.generator import generate_synthetic_dataset
from forensics.synth.scenarios import (
    AttackCampaign,
    AttackStage,
    BenignLookalike,
    build_attack_campaigns,
    build_benign_lookalikes,
)

__all__ = [
    "generate_synthetic_dataset",
    "AttackCampaign",
    "AttackStage",
    "BenignLookalike",
    "build_attack_campaigns",
    "build_benign_lookalikes",
]
