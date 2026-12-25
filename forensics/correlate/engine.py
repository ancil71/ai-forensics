"""
forensics.correlate.engine – Orchestrator for event correlation and database persistence.

PRD §7:
1. Index flagged events (suspicious & potentially_malicious).
2. Generate candidate links (same_user, same_src_ip, cross-system pivots, etc.).
3. Dampen high-frequency entities (IDF cap) and cap per-event fan-out.
4. Persist links to correlation_link table in SQLite.

CRITICAL FORENSIC REQUIREMENT (PRD §4.5):
All links represent plausible investigation hypotheses, never asserted causality.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from forensics.correlate.entity_index import EntityIndex, IndexedEvent
from forensics.correlate.links import CorrelationLink, LinkEvaluator
from forensics.db.repository import DatabaseRepository

logger = logging.getLogger(__name__)


def _parse_ts_utc(ts_str: Optional[str]) -> float:
    if not ts_str:
        return 0.0
    try:
        clean = ts_str.replace("Z", "+00:00")
        return datetime.fromisoformat(clean).timestamp()
    except Exception:
        return 0.0


def correlate_case_events(
    case_id: str,
    run_id: str,
    db_repo: DatabaseRepository,
    config: Optional[Dict[str, Any]] = None,
    batch_size: int = 5000,
) -> Dict[str, Any]:
    """
    Build in-memory indexes over flagged events for a given run_id,
    evaluate correlation hypotheses, and persist candidate links.
    """
    cfg = config or {}
    corr_cfg = cfg.get("correlation", {})

    max_gap_s = corr_cfg.get("max_gap_s", 3600.0)
    half_life_s = corr_cfg.get("time_decay_halflife_s", 600.0)
    min_strength = corr_cfg.get("min_strength", 0.15)
    fan_out_cap = corr_cfg.get("fan_out_cap", 50)
    idf_high_freq_cap = corr_cfg.get("idf_high_freq_cap", 100)
    link_weights = corr_cfg.get("link_weights", {})

    logger.info("Correlating events for case '%s' (run_id: %s)...", case_id, run_id)

    # 1. Fetch flagged events (suspicious and potentially_malicious)
    fetch_query = """
        SELECT 
            e.event_id,
            e.ts_utc,
            s.system_name,
            e.host,
            e.user,
            e.src_ip,
            e.dst_ip,
            e.process,
            e.file_path,
            e.event_type,
            e.raw_log,
            ec.label,
            ec.attributed_score
        FROM event_classification ec
        JOIN log_event e ON ec.event_id = e.event_id
        JOIN log_source s ON e.source_id = s.source_id
        WHERE ec.run_id = ? 
          AND ec.label IN ('suspicious', 'potentially_malicious') 
          AND s.case_id = ?
        ORDER BY e.ts_utc ASC, e.event_id ASC;
    """

    entity_index = EntityIndex(high_freq_cap=idf_high_freq_cap)
    event_list: List[IndexedEvent] = []

    with db_repo.connection() as conn:
        cur = conn.execute(fetch_query, (run_id, case_id))
        for row in cur:
            iev = IndexedEvent(
                event_id=int(row["event_id"]),
                ts_epoch=_parse_ts_utc(row["ts_utc"]),
                system_name=str(row["system_name"] or ""),
                host=row["host"],
                user=row["user"],
                src_ip=row["src_ip"],
                dst_ip=row["dst_ip"],
                process=row["process"],
                file_path=row["file_path"],
                event_type=row["event_type"],
                label=row["label"],
                attributed_score=float(row["attributed_score"] or 0.0),
                raw_log=str(row["raw_log"] or ""),
            )
            entity_index.add_event(iev)
            event_list.append(iev)

    total_flagged = len(event_list)
    logger.info("Indexed %d flagged events for case '%s'", total_flagged, case_id)
    if total_flagged < 2:
        return {
            "case_id": case_id,
            "run_id": run_id,
            "total_flagged_events": total_flagged,
            "total_links": 0,
            "link_types": {},
            "max_strength": 0.0,
            "avg_strength": 0.0,
        }

    # 2. Evaluate pairwise links
    evaluator = LinkEvaluator(
        weights=link_weights,
        max_gap_s=max_gap_s,
        half_life_s=half_life_s,
        min_strength=min_strength,
    )

    candidate_links_by_event: Dict[int, List[CorrelationLink]] = defaultdict(list)

    for ev in event_list:
        candidate_ids = entity_index.get_candidate_partner_ids(ev, max_gap_s=max_gap_s)
        for partner_id in candidate_ids:
            # Only consider forward pairs to prevent duplicates
            if partner_id <= ev.event_id:
                continue
            partner_ev = entity_index.events.get(partner_id)
            if not partner_ev:
                continue

            link = evaluator.evaluate_pair(ev, partner_ev, entity_index)
            if link is not None:
                candidate_links_by_event[ev.event_id].append(link)

    # 3. Apply fan-out cap per event (keep top N strongest links)
    final_links: List[CorrelationLink] = []
    type_counts: Dict[str, int] = defaultdict(int)

    for eid, links in candidate_links_by_event.items():
        links.sort(key=lambda x: x.strength, reverse=True)
        pruned = links[:fan_out_cap]
        for l in pruned:
            final_links.append(l)
            type_counts[l.link_type] += 1

    # 4. Batch persist to SQLite
    insert_query = """
        INSERT INTO correlation_link (
            run_id, event_a, event_b, link_type, shared_value, time_gap_s, strength, reason
        ) VALUES (?, ?, ?, ?, ?, ?, ? ,?);
    """

    batch_tuples = [
        (
            run_id,
            l.event_a,
            l.event_b,
            l.link_type,
            l.shared_value,
            l.time_gap_s,
            l.strength,
            l.reason,
        )
        for l in final_links
    ]

    with db_repo.connection() as conn:
        # Clear existing links for idempotency
        conn.execute("DELETE FROM correlation_link WHERE run_id = ?;", (run_id,))

        for i in range(0, len(batch_tuples), batch_size):
            chunk = batch_tuples[i : i + batch_size]
            conn.executemany(insert_query, chunk)

    max_s = max((l.strength for l in final_links), default=0.0)
    avg_s = (sum(l.strength for l in final_links) / len(final_links)) if final_links else 0.0

    logger.info(
        "Correlation complete: %d candidate links created (max strength: %.2f, avg strength: %.2f)",
        len(final_links),
        max_s,
        avg_s,
    )

    db_repo.insert_audit_log(
        actor="system",
        action="CORRELATE_EVENTS",
        detail=f"Generated {len(final_links)} correlation links for run_id={run_id} (case={case_id})",
    )

    return {
        "case_id": case_id,
        "run_id": run_id,
        "total_flagged_events": total_flagged,
        "total_links": len(final_links),
        "link_types": dict(type_counts),
        "max_strength": round(max_s, 4),
        "avg_strength": round(avg_s, 4),
    }
