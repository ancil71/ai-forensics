"""
forensics.assess.confidence – Evidence-quality heuristic confidence score.

PRD §9:
Confidence score (0 to 100), evidence-quality heuristic:
    confidence = 100 * clip( c1*mean_link_strength
                           + c2*source_diversity     # independent log sources/systems supporting
                           + c3*temporal_consistency # stage order consistent with timestamps
                           + c4*model_rule_agreement # anomaly score and rule hits agree
                           - c5*evidence_gap_penalty , 0, 1)

IMPORTANT (PRD §1.3): Confidence scores are heuristics, not probabilities.
Both risk and confidence are investigative aids requiring human investigator validation.
"""

from typing import Any, Dict, List, Optional
from forensics.assess.risk import clip
from forensics.reconstruct.stages import get_stage_rank, detect_evidence_gaps


def compute_temporal_consistency(incident_events: List[Dict[str, Any]]) -> float:
    """
    Measure consistency between event timestamps and attack stage progression.
    
    Returns a score in [0.0, 1.0]:
      - 1.0: Perfect stage order progression or insufficient events to determine discordance.
      - Lower scores: Significant out-of-order stage transitions (e.g. exfiltration before access).
    """
    staged_events = [
        e for e in incident_events
        if e.get("stage") and e.get("stage") != "unclassified"
    ]
    if len(staged_events) < 2:
        return 1.0

    # Sort strictly by timestamp
    sorted_events = sorted(
        staged_events,
        key=lambda e: (e.get("ts_epoch", 0.0), e.get("event_id", 0))
    )

    pairs_count = 0
    concordant_count = 0

    for i in range(len(sorted_events)):
        rank_i = get_stage_rank(sorted_events[i]["stage"])
        for j in range(i + 1, min(i + 10, len(sorted_events))):
            rank_j = get_stage_rank(sorted_events[j]["stage"])
            pairs_count += 1
            if rank_i <= rank_j:
                concordant_count += 1

    if pairs_count == 0:
        return 1.0

    return concordant_count / float(pairs_count)


def compute_model_rule_agreement(incident_events: List[Dict[str, Any]]) -> float:
    """
    Measure alignment between model anomaly detection and heuristic rule triggers.
    
    Returns a score in [0.0, 1.0]:
      Fraction of events where model and rules agree on anomalous vs normal nature.
    """
    if not incident_events:
        return 0.5

    agreements = 0
    for e in incident_events:
        model_flagged = bool(e.get("anomaly_score", 0.0) >= e.get("threshold", 1.0))
        rule_flagged = bool(e.get("classification") in ("suspicious", "potentially_malicious"))

        # Agreement: both agree anomalous or both agree normal
        if model_flagged == rule_flagged:
            agreements += 1

    return agreements / float(len(incident_events))


def compute_incident_confidence(
    incident_events: List[Dict[str, Any]],
    internal_links: List[Dict[str, Any]],
    config: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Compute heuristic confidence score for an incident per PRD §9.
    
    Returns:
        Dict with:
          - confidence_score: float in [0, 100]
          - breakdown: dict of inputs and weights
    """
    conf_cfg = config.get("confidence", {})
    weights = conf_cfg.get("weights", {"c1": 0.25, "c2": 0.25, "c3": 0.20, "c4": 0.20, "c5": 0.10})
    c1 = float(weights.get("c1", 0.25))
    c2 = float(weights.get("c2", 0.25))
    c3 = float(weights.get("c3", 0.20))
    c4 = float(weights.get("c4", 0.20))
    c5 = float(weights.get("c5", 0.10))

    # 1. mean_link_strength
    if internal_links:
        strengths = [float(link.get("strength", 0.5)) for link in internal_links]
        mean_link_strength = sum(strengths) / float(len(strengths))
    else:
        mean_link_strength = 0.5

    # 2. source_diversity: independent log sources or systems supporting the incident
    sources = {
        e.get("source_id") or e.get("system_name") or e.get("host")
        for e in incident_events
        if e.get("source_id") or e.get("system_name") or e.get("host")
    }
    if len(sources) >= 3:
        source_diversity = 1.0
    elif len(sources) == 2:
        source_diversity = 0.8
    elif len(sources) == 1:
        source_diversity = 0.5
    else:
        source_diversity = 0.3

    # 3. temporal_consistency
    temporal_consistency = compute_temporal_consistency(incident_events)

    # 4. model_rule_agreement
    model_rule_agreement = compute_model_rule_agreement(incident_events)

    # 5. evidence_gap_penalty
    stages_seq = [
        e.get("stage", "unclassified")
        for e in sorted(incident_events, key=lambda x: (x.get("ts_epoch", 0.0), x.get("event_id", 0)))
    ]
    gaps = detect_evidence_gaps(stages_seq)
    # Each missing stage incurs 0.2 penalty, clamped to 1.0
    evidence_gap_penalty = min(1.0, len(gaps) * 0.2)

    # Combined formula
    raw_score = (
        c1 * mean_link_strength
        + c2 * source_diversity
        + c3 * temporal_consistency
        + c4 * model_rule_agreement
        - c5 * evidence_gap_penalty
    )
    clamped_score = clip(raw_score, 0.0, 1.0)
    confidence_score = round(100.0 * clamped_score, 2)

    return {
        "confidence_score": confidence_score,
        "breakdown": {
            "c1_mean_link_strength": round(c1 * mean_link_strength * 100.0, 2),
            "c2_source_diversity": round(c2 * source_diversity * 100.0, 2),
            "c3_temporal_consistency": round(c3 * temporal_consistency * 100.0, 2),
            "c4_model_rule_agreement": round(c4 * model_rule_agreement * 100.0, 2),
            "c5_evidence_gap_penalty": round(c5 * evidence_gap_penalty * 100.0, 2),
            "inputs": {
                "mean_link_strength": round(mean_link_strength, 3),
                "distinct_sources_count": len(sources),
                "source_diversity": round(source_diversity, 3),
                "temporal_consistency": round(temporal_consistency, 3),
                "model_rule_agreement": round(model_rule_agreement, 3),
                "evidence_gaps_count": len(gaps),
                "evidence_gaps": gaps,
                "evidence_gap_penalty": round(evidence_gap_penalty, 3),
            },
            "weights": {
                "c1": c1,
                "c2": c2,
                "c3": c3,
                "c4": c4,
                "c5": c5,
            },
        },
    }
