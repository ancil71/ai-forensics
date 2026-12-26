"""
forensics.classify.classifier – Core event classification engine.

PRD §6:
Converts sequence-level anomaly scores plus event evidence into reviewable
event labels (normal / suspicious / potentially_malicious) WITHOUT pretending
the model scored events.

Label Policy:
 - normal: low attributed score (< 1.0) and no high-weight rule.
 - suspicious: attributed score >= 1.0 OR one meaningful rule (weight >= 0.5 or >= 1 rule).
 - potentially_malicious: (attributed score >= 1.0 AND >= 1 active high-weight rule)
                          OR >= 2 independent high-weight rules.

Mandatory explanation:
 Every row MUST have a plain-language 'reason' sentence listing contributing
 rules, downgrade notes (if any), and sequence score multiplier.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from typing import Any, Dict, List, Optional, Set, Tuple

from forensics.classify.attribution import ScoreAttributor
from forensics.classify.rules import RuleEngine, RuleHit
from forensics.db.repository import DatabaseRepository

logger = logging.getLogger(__name__)


def build_user_baselines(db_repo: DatabaseRepository, case_id: str) -> Dict[str, Set[str]]:
    """
    Build per-user source IP baseline from early / training events.
    """
    query = """
        SELECT e.user, e.src_ip
        FROM log_event e
        JOIN log_source s ON e.source_id = s.source_id
        WHERE s.case_id = ? AND e.user IS NOT NULL AND e.src_ip IS NOT NULL;
    """
    user_ips: Dict[str, Set[str]] = {}
    with db_repo.connection() as conn:
        cur = conn.execute(query, (case_id,))
        for row in cur.fetchall():
            u = row["user"].strip()
            ip = row["src_ip"].strip()
            if u and ip:
                user_ips.setdefault(u, set()).add(ip)
    return user_ips


def compose_event_reason(
    label: str,
    attributed_score: float,
    rule_hits: List[RuleHit],
) -> str:
    """
    Construct a mandatory, plain-language explanation sentence per PRD §6.
    """
    score_desc = f"sequence anomaly score {attributed_score:.2f}× threshold"

    active_hits = [h for h in rule_hits if not h.downgraded]
    downgraded_hits = [h for h in rule_hits if h.downgraded]

    parts: List[str] = []

    if downgraded_hits:
        reasons = "; ".join(h.downgrade_reason or h.description for h in downgraded_hits)
        parts.append(f"[Downgraded: {reasons}]")

    if active_hits:
        hit_descs = [f"{h.description} ({h.details})" for h in active_hits]
        parts.append("; ".join(hit_descs))

    if not parts:
        if attributed_score >= 1.0:
            return f"Elevated sequence reconstruction error ({score_desc}) without specific rule triggers."
        return f"Nominal baseline activity; {score_desc} within normal limits."

    return f"{'; '.join(parts)}; {score_desc}."


def determine_label(attributed_score: float, rule_hits: List[RuleHit]) -> Tuple[str, List[RuleHit]]:
    """
    Apply deterministic label policy per PRD §6.
    """
    active_hits = [h for h in rule_hits if not h.downgraded]
    high_weight_hits = [h for h in active_hits if h.is_high_weight or h.weight >= 0.70]
    total_active_weight = sum(h.weight for h in active_hits)

    # potentially_malicious condition
    if (attributed_score >= 1.0 and len(high_weight_hits) >= 1) or len(high_weight_hits) >= 2:
        return "potentially_malicious", active_hits

    # suspicious condition
    if attributed_score >= 1.0 or len(active_hits) >= 1 or total_active_weight >= 0.50:
        return "suspicious", active_hits

    return "normal", active_hits


def classify_case_events(
    case_id: str,
    run_id: str,
    db_repo: DatabaseRepository,
    config: Optional[Dict[str, Any]] = None,
    batch_size: int = 5000,
) -> Dict[str, Any]:
    """
    Classify events for a case and detection run.
    Stores rows in the `event_classification` table.

    Returns summary metrics.
    """
    cfg = config or {}
    logger.info("Classifying events for case '%s' and run_id '%s'...", case_id, run_id)

    # 1. Attribute sequence scores to individual events
    attr_method = cfg.get("classify", {}).get("attribution_method", "max")
    attributor = ScoreAttributor(db_repo, method=attr_method)
    attributions = attributor.attribute_case_scores(case_id, run_id)

    # 2. Build user baselines
    user_baselines = build_user_baselines(db_repo, case_id)
    rule_engine = RuleEngine(config=cfg, user_baseline_ips=user_baselines)

    # 3. Fetch all events for the case ordered chronologically
    fetch_query = """
        SELECT 
            e.event_id, e.ts_utc AS ts, e.host, e.process, e.user,
            e.src_ip, e.dst_ip, e.dst_port, e.bytes,
            e.file_path AS path, e.event_type, e.message, e.raw_log, e.clean_message
        FROM log_event e
        JOIN log_source s ON e.source_id = s.source_id
        WHERE s.case_id = ?
        ORDER BY e.ts_utc ASC, e.event_id ASC;
    """

    insert_query = """
        INSERT INTO event_classification (
            run_id, event_id, analysis_id, attributed_score, label, reason, rule_hits_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?);
    """

    counts = {"normal": 0, "suspicious": 0, "potentially_malicious": 0}
    total_classified = 0
    batch_records = []

    with db_repo.connection() as conn:
        # Clear existing classifications for this run_id to ensure idempotency
        conn.execute("DELETE FROM event_classification WHERE run_id = ?;", (run_id,))

        cur = conn.execute(fetch_query, (case_id,))
        for row in cur:
            event_dict = dict(row)
            eid = int(event_dict["event_id"])

            attr = attributions.get(eid)
            analysis_id = attr.analysis_id if attr else None
            attr_score = attr.attributed_score if attr else 0.0

            # Evaluate rules
            rule_hits = rule_engine.evaluate_event(event_dict)

            # Determine label
            label, active_hits = determine_label(attr_score, rule_hits)
            counts[label] += 1

            # Build plain-language reason
            reason = compose_event_reason(label, attr_score, rule_hits)

            # Rule hits JSON
            rule_hits_data = [
                {
                    "rule_id": h.rule_id,
                    "description": h.description,
                    "weight": h.weight,
                    "details": h.details,
                    "is_high_weight": h.is_high_weight,
                    "downgraded": h.downgraded,
                    "downgrade_reason": h.downgrade_reason,
                }
                for h in rule_hits
            ]
            rule_hits_json = json.dumps(rule_hits_data) if rule_hits_data else None

            batch_records.append((
                run_id,
                eid,
                analysis_id,
                round(attr_score, 4),
                label,
                reason,
                rule_hits_json,
            ))

            if len(batch_records) >= batch_size:
                conn.executemany(insert_query, batch_records)
                total_classified += len(batch_records)
                batch_records.clear()

        if batch_records:
            conn.executemany(insert_query, batch_records)
            total_classified += len(batch_records)
            batch_records.clear()

    logger.info(
        "Event classification complete: %d total (%d normal, %d suspicious, %d potentially_malicious)",
        total_classified,
        counts["normal"],
        counts["suspicious"],
        counts["potentially_malicious"],
    )

    return {
        "case_id": case_id,
        "run_id": run_id,
        "total_classified": total_classified,
        "counts": counts,
    }
