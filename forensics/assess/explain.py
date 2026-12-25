"""
forensics.assess.explain – Structured incident explainability module.

PRD §9:
For each incident produce a structured explanation:
  - top contributing rules
  - top sequences (with scores vs threshold)
  - strongest links
  - evidence gaps
  - "alternative benign explanations to rule out" (e.g., scheduled admin task, backup job),
    generated from rule and entity metadata.

IMPORTANT (PRD §1.3): Reconstructions are probable interpretations and require
human investigator validation before any investigative or legal action is taken.
"""

from collections import Counter
from typing import Any, Dict, List, Optional


def find_alternative_benign_explanations(
    incident_events: List[Dict[str, Any]],
    rules_counter: Counter,
) -> List[Dict[str, str]]:
    """
    Generate plausible benign explanations that an investigator should rule out,
    based on entity patterns and rule metadata (PRD §9).
    """
    alternatives = []

    users = {str(e.get("user") or "").lower() for e in incident_events}
    hosts = {str(e.get("host") or "").lower() for e in incident_events}
    messages = " ".join([str(e.get("message") or "").lower() for e in incident_events])

    # 1. Scheduled Backup Activity
    if any("backup" in u for u in users) or "backup" in messages or rules_counter.get("LARGE_DATA_TRANSFER", 0) > 0:
        alternatives.append({
            "hypothesis": "Scheduled Backup / Data Archive Job",
            "reason": "Observed large file transfer or backup service account activity.",
            "verification_step": "Check crontab / Windows Task Scheduler and verify if backup service account (e.g. backup-svc) was scheduled at this time.",
        })

    # 2. Authorized Administrator Maintenance
    if any("admin" in u or "root" in u for u in users) or rules_counter.get("PRIV_ESCALATION", 0) > 0:
        alternatives.append({
            "hypothesis": "Authorized IT Administrator Maintenance",
            "reason": "Administrative commands, sudo elevation, or credential switches detected.",
            "verification_step": "Cross-reference with IT change management tickets or emergency maintenance authorization logs.",
        })

    # 3. Antivirus or Vulnerability Scan
    if any("defender" in u or "scan" in u for u in users) or "antivirus" in messages or rules_counter.get("DISCOVERY_COMMAND", 0) > 0:
        alternatives.append({
            "hypothesis": "Routine Security Engine / Endpoint Antivirus Scan",
            "reason": "Rapid file inspection or host discovery enumeration commands detected.",
            "verification_step": "Verify endpoint security agent (e.g. defender-svc) schedule and scan audit logs.",
        })

    # 4. Routine Off-Hours Remote Work
    if rules_counter.get("OFF_HOURS_ACTIVITY", 0) > 0 and rules_counter.get("NEW_SOURCE_IP", 0) > 0:
        alternatives.append({
            "hypothesis": "Legitimate Off-Hours Remote Worker / VPN Connection",
            "reason": "Logins occurring outside standard business hours from previously unseen remote IP.",
            "verification_step": "Contact the user to confirm whether they connected via remote VPN outside regular office hours.",
        })

    # 5. User Password Typo / Authentication Glitch
    if rules_counter.get("AUTH_FAIL_BURST", 0) > 0 or rules_counter.get("AUTH_FAIL_THEN_SUCCESS", 0) > 0:
        alternatives.append({
            "hypothesis": "Legitimate User Authentication Error / Password Typo",
            "reason": "Transient failed authentication followed by successful logon.",
            "verification_step": "Confirm with employee whether they mistyped their password or recently updated credentials.",
        })

    # Fallback default if no specific pattern matched
    if not alternatives:
        alternatives.append({
            "hypothesis": "Normal Operational Activity / Benign Fluke",
            "reason": "Activity triggered anomalous statistical patterns without clear confirmed malice.",
            "verification_step": "Interview system owner and inspect detailed process command-line arguments.",
        })

    return alternatives


def generate_incident_explanation(
    incident_id: int,
    incident_events: List[Dict[str, Any]],
    internal_links: List[Dict[str, Any]],
    sequence_anomalies: List[Dict[str, Any]],
    evidence_gaps: List[str],
) -> Dict[str, Any]:
    """
    Build a comprehensive structured explanation for an incident (PRD §9).
    """
    # 1. Top contributing rules
    all_rules: List[str] = []
    for e in incident_events:
        rule_hits = e.get("rule_hits")
        if isinstance(rule_hits, list):
            for r in rule_hits:
                if isinstance(r, dict):
                    all_rules.append(r.get("rule_id", "UNKNOWN"))
                elif isinstance(r, str):
                    all_rules.append(r)
        elif isinstance(rule_hits, str) and rule_hits:
            all_rules.extend([r.strip() for r in rule_hits.split(",") if r.strip()])

    rules_counter = Counter(all_rules)
    top_rules = [
        {"rule_id": rule_id, "count": count}
        for rule_id, count in rules_counter.most_common(5)
    ]

    # 2. Top sequences (highest score / threshold)
    sorted_seqs = sorted(
        sequence_anomalies,
        key=lambda s: float(s.get("anomaly_score", 0.0)) / max(float(s.get("threshold", 1.0)), 1e-6),
        reverse=True,
    )
    top_sequences = [
        {
            "sequence_id": s.get("sequence_id"),
            "anomaly_score": round(float(s.get("anomaly_score", 0.0)), 4),
            "threshold": round(float(s.get("threshold", 1.0)), 4),
            "ratio": round(
                float(s.get("anomaly_score", 0.0)) / max(float(s.get("threshold", 1.0)), 1e-6), 2
            ),
        }
        for s in sorted_seqs[:5]
    ]

    # 3. Strongest correlation links
    sorted_links = sorted(
        internal_links,
        key=lambda l: float(l.get("strength", 0.0)),
        reverse=True,
    )
    strongest_links = [
        {
            "event_a": l.get("event_a") or l.get("src_event_id"),
            "event_b": l.get("event_b") or l.get("dst_event_id"),
            "link_type": l.get("link_type", "entity_correlation"),
            "strength": round(float(l.get("strength", 0.0)), 3),
            "reason": l.get("reason", ""),
        }
        for l in sorted_links[:5]
    ]

    # 4. Alternative benign explanations
    alt_explanations = find_alternative_benign_explanations(incident_events, rules_counter)

    return {
        "incident_id": incident_id,
        "top_contributing_rules": top_rules,
        "top_anomalous_sequences": top_sequences,
        "strongest_links": strongest_links,
        "evidence_gaps": evidence_gaps,
        "alternative_benign_explanations": alt_explanations,
        "disclaimer": (
            "PROBABLE INTERPRETATION ONLY — requires human investigator validation (PRD §1.3). "
            "Anomalies are investigation leads, not proof of an attack."
        ),
    }
