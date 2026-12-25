"""
forensics.reconstruct – Incident reconstruction module.

PRD §8:
Converts correlated events into one or more probable incidents with a timeline,
attack stages, affected assets, and an attack-path graph.

CRITICAL FORENSIC REQUIREMENT (PRD §1.3):
All reconstructions are probable interpretations that require human validation.
"""

from forensics.reconstruct.pipeline import reconstruct_case_incidents
from forensics.reconstruct.incidents import group_incidents
from forensics.reconstruct.attack_graph import build_attack_graph
from forensics.reconstruct.stages import (
    assign_stage,
    detect_evidence_gaps,
    get_stage_rank,
    STAGE_TAXONOMY,
    STAGE_NAMES,
)

__all__ = [
    "reconstruct_case_incidents",
    "group_incidents",
    "build_attack_graph",
    "assign_stage",
    "detect_evidence_gaps",
    "get_stage_rank",
    "STAGE_TAXONOMY",
    "STAGE_NAMES",
]
