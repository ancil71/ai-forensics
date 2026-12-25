"""
forensics.classify – Event classification module.

PRD §6:
Converts sequence-level anomaly scores plus event evidence into reviewable
event labels (normal / suspicious / potentially_malicious) WITHOUT pretending
the model scored events.

CRITICAL ARCHITECTURAL BOUNDARY:
Labels and attributed scores are DERIVED, not direct model outputs (PRD §4.5).
Anomalies are investigation leads, not proof of an attack (PRD §1.3).
"""

from forensics.classify.attribution import EventAttribution, ScoreAttributor
from forensics.classify.classifier import classify_case_events, determine_label, compose_event_reason
from forensics.classify.rules import RuleEngine, RuleHit

__all__ = [
    "EventAttribution",
    "ScoreAttributor",
    "classify_case_events",
    "determine_label",
    "compose_event_reason",
    "RuleEngine",
    "RuleHit",
]
