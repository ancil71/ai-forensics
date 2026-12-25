"""
forensics.assess – Risk scoring, confidence estimation, and structured explainability.

PRD Phase 9:
- Risk score (0 to 100): multi-factor heuristic (anomaly ratio, stage coverage,
  asset criticality, malicious ratio).
- Confidence score (0 to 100): evidence-quality heuristic (link strength,
  source diversity, temporal consistency, model-rule agreement, evidence gap penalty).
- Explainability: top rules, top sequences, strongest links, evidence gaps,
  and alternative benign explanations.

IMPORTANT (PRD §1.3): Both scores are heuristics, not probabilities.
Reconstructions are probable interpretations that require human validation.
"""

from forensics.assess.confidence import (
    compute_incident_confidence,
    compute_model_rule_agreement,
    compute_temporal_consistency,
)
from forensics.assess.explain import (
    find_alternative_benign_explanations,
    generate_incident_explanation,
)
from forensics.assess.pipeline import assess_case_incidents
from forensics.assess.risk import (
    compute_incident_risk,
    determine_severity_band,
    evaluate_asset_criticality,
    squash_norm_anomaly,
)

__all__ = [
    "assess_case_incidents",
    "compute_incident_confidence",
    "compute_incident_risk",
    "compute_model_rule_agreement",
    "compute_temporal_consistency",
    "determine_severity_band",
    "evaluate_asset_criticality",
    "find_alternative_benign_explanations",
    "generate_incident_explanation",
    "squash_norm_anomaly",
]
