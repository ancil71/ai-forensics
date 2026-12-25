"""
forensics.correlate – Event correlation module.

PRD §7:
Produces candidate links with evidence, never asserted causality.
Links flagged events across multiple sources by shared entities, pivots,
and temporal proximity with exponential decay and noisy-OR combination.

CRITICAL FORENSIC REQUIREMENT (PRD §4.5):
All links represent plausible investigation hypotheses, not absolute proof.
"""

from forensics.correlate.engine import correlate_case_events
from forensics.correlate.entity_index import EntityIndex, IndexedEvent
from forensics.correlate.links import CorrelationLink, LinkEvaluator

__all__ = [
    "correlate_case_events",
    "EntityIndex",
    "IndexedEvent",
    "CorrelationLink",
    "LinkEvaluator",
]
