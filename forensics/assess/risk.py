"""
forensics.assess.risk – Heuristic risk score computation.

PRD §9:
Risk score (0 to 100), documented formula (weights in config):
    risk = 100 * clip( w1*max_norm_anomaly
                     + w2*stage_coverage
                     + w3*asset_criticality
                     + w4*malicious_ratio
                     , 0, 1)

Severity bands:
    Low < 25, Medium < 50, High < 75, Critical >= 75 (configurable).

IMPORTANT (PRD §1.3): Risk scores are heuristics, not probabilities.
Anomalies are investigation leads, not proof of an attack.
"""

from typing import Any, Dict, List, Optional
import math


def clip(val: float, low: float = 0.0, high: float = 1.0) -> float:
    """Clamp value between low and high."""
    return max(low, min(high, val))


def squash_norm_anomaly(norm_score: float) -> float:
    """
    Squash normalized anomaly score (score / threshold) into [0, 1].
    
    A score equal to threshold (norm = 1.0) maps to ~0.5.
    Scores above 2.0 asymptotically saturate towards 1.0.
    """
    if norm_score <= 0.0:
        return 0.0
    # Sigmoidal-style squashing centered near threshold: 2 / (1 + exp(-norm)) - 1
    # or simple piecewise/rational function: norm / (1.0 + norm) * 2.0 clamped
    # A clear, interpretable formula:
    # If norm <= 1.0: 0.5 * norm
    # If norm > 1.0: 0.5 + 0.5 * min(1.0, (norm - 1.0) / 2.0)
    if norm_score <= 1.0:
        return 0.5 * norm_score
    return min(1.0, 0.5 + 0.5 * ((norm_score - 1.0) / 2.0))


def evaluate_asset_criticality(
    assets: List[Dict[str, Any]],
    criticality_config: Dict[str, float],
) -> float:
    """
    Determine the maximum asset criticality score across affected assets.
    
    Criticality config mappings (e.g. domain_controller, finance_share, database_server).
    """
    if not assets:
        return float(criticality_config.get("default", 0.3))

    max_crit = float(criticality_config.get("default", 0.3))

    for asset in assets:
        val = str(asset.get("asset_value", "")).lower()
        atype = str(asset.get("asset_type", "")).lower()

        # Check explicit keywords
        if "dc" in val or "domain" in val or "active_directory" in val or "ad" in val:
            crit = criticality_config.get("domain_controller", 1.0)
        elif "finance" in val or "payroll" in val or "share" in val or "salary" in val:
            crit = criticality_config.get("finance_share", 0.9)
        elif "db" in val or "database" in val or "sql" in val or "postgres" in val:
            crit = criticality_config.get("database_server", 0.8)
        else:
            crit = criticality_config.get("default", 0.3)

        if crit > max_crit:
            max_crit = crit

    return max_crit


def determine_severity_band(
    risk_score: float,
    bands_config: Optional[Dict[str, float]] = None,
) -> str:
    """
    Map risk score (0-100) to severity band: low, medium, high, or critical.
    """
    bands = bands_config or {"low": 25, "medium": 50, "high": 75}
    low_cut = bands.get("low", 25)
    med_cut = bands.get("medium", 50)
    high_cut = bands.get("high", 75)

    if risk_score < low_cut:
        return "low"
    elif risk_score < med_cut:
        return "medium"
    elif risk_score < high_cut:
        return "high"
    else:
        return "critical"


def compute_incident_risk(
    incident_events: List[Dict[str, Any]],
    incident_assets: List[Dict[str, Any]],
    max_norm_anomaly_score: float,
    config: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Compute heuristic risk score for an incident per PRD §9.
    
    Returns:
        Dict with:
          - risk_score: float in [0, 100]
          - severity: 'low' | 'medium' | 'high' | 'critical'
          - breakdown: dict of inputs and weights
    """
    risk_cfg = config.get("risk", {})
    weights = risk_cfg.get("weights", {"w1": 0.35, "w2": 0.25, "w3": 0.20, "w4": 0.20})
    w1 = float(weights.get("w1", 0.35))
    w2 = float(weights.get("w2", 0.25))
    w3 = float(weights.get("w3", 0.20))
    w4 = float(weights.get("w4", 0.20))

    # 1. max_norm_anomaly squashed to [0, 1]
    norm_anomaly_val = squash_norm_anomaly(max_norm_anomaly_score)

    # 2. stage_coverage: distinct attack stages / 7 total taxonomy stages
    taxonomy_stages = {
        "initial_access",
        "account_compromise",
        "privilege_escalation",
        "discovery",
        "sensitive_access",
        "exfiltration",
        "defense_evasion",
    }
    present_stages = {
        e.get("stage")
        for e in incident_events
        if e.get("stage") and e.get("stage") in taxonomy_stages
    }
    stage_coverage = len(present_stages) / float(len(taxonomy_stages))

    # 3. asset_criticality
    crit_cfg = risk_cfg.get("asset_criticality", {})
    asset_criticality = evaluate_asset_criticality(incident_assets, crit_cfg)

    # 4. malicious_ratio: share of events labelled potentially_malicious
    total_events = len(incident_events)
    if total_events > 0:
        mal_count = sum(
            1 for e in incident_events
            if e.get("classification") == "potentially_malicious"
        )
        malicious_ratio = mal_count / float(total_events)
    else:
        malicious_ratio = 0.0

    # Linear combination
    raw_score = (
        w1 * norm_anomaly_val
        + w2 * stage_coverage
        + w3 * asset_criticality
        + w4 * malicious_ratio
    )
    clamped_score = clip(raw_score, 0.0, 1.0)
    risk_score = round(100.0 * clamped_score, 2)

    severity = determine_severity_band(
        risk_score, risk_cfg.get("severity_bands")
    )

    return {
        "risk_score": risk_score,
        "severity": severity,
        "breakdown": {
            "w1_max_norm_anomaly": round(w1 * norm_anomaly_val * 100.0, 2),
            "w2_stage_coverage": round(w2 * stage_coverage * 100.0, 2),
            "w3_asset_criticality": round(w3 * asset_criticality * 100.0, 2),
            "w4_malicious_ratio": round(w4 * malicious_ratio * 100.0, 2),
            "inputs": {
                "max_norm_anomaly_raw": round(max_norm_anomaly_score, 3),
                "max_norm_anomaly_squashed": round(norm_anomaly_val, 3),
                "stages_present": sorted(list(present_stages)),
                "stage_coverage": round(stage_coverage, 3),
                "asset_criticality": round(asset_criticality, 3),
                "malicious_ratio": round(malicious_ratio, 3),
            },
            "weights": {
                "w1": w1,
                "w2": w2,
                "w3": w3,
                "w4": w4,
            },
        },
    }
