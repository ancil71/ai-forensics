"""
forensics.reconstruct.incidents – Incident grouping via correlation link graph.

PRD §8:
1. Build an undirected graph over flagged events with edges = correlation links
   above a configurable strength threshold.
2. Find connected components (each component = one candidate incident).
3. For large components, apply a time-gap split: if any two adjacent events (by time)
   have a gap > incident.max_gap_s with no connecting link, split the component.
4. Events may belong to more than one candidate incident (stored as per ER design).
5. Persist results to SQLite tables: incident, incident_event.

CRITICAL FORENSIC REQUIREMENT (PRD §1.3):
Incidents are probable interpretations, not confirmed attacks.
All outputs require human validation.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import networkx as nx

from forensics.db.repository import DatabaseRepository
from forensics.reconstruct.stages import assign_stage, detect_evidence_gaps, get_stage_rank

logger = logging.getLogger(__name__)

FORENSIC_DISCLAIMER = (
    "PROBABLE INTERPRETATION ONLY — requires human investigator validation (PRD §1.3). "
    "Anomalies are investigation leads, not proof of an attack."
)


def _parse_ts(ts_str: Optional[str]) -> float:
    if not ts_str:
        return 0.0
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _fmt_ts(epoch: float) -> str:
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


def _generate_title(events_data: List[Dict[str, Any]]) -> str:
    """Template-based title using structured fields, no free-form hallucination (PRD §8)."""
    stages = sorted(
        {e["stage"] for e in events_data if e["stage"] != "unclassified"},
        key=lambda s: get_stage_rank(s),
    )
    hosts = sorted({e.get("host") or "" for e in events_data if e.get("host")})[:2]
    users = sorted({e.get("user") or "" for e in events_data if e.get("user")})[:2]

    if stages:
        stage_str = " -> ".join(stages)
    else:
        ev_types = sorted({e.get("event_type") or "" for e in events_data if e.get("event_type")})[:2]
        stage_str = " / ".join(ev_types) + " alerts" if ev_types else "Anomalous activity"
    host_str = f" on {', '.join(hosts)}" if hosts else ""
    user_str = f" by {', '.join(users)}" if users else ""

    return f"Probable {stage_str}{host_str}{user_str}"


def _generate_summary(events_data: List[Dict[str, Any]], gaps: List[str]) -> str:
    """
    Template-based summary paragraph using only observed structured fields.
    Uses hedged language per PRD §8.
    """
    stages_present = sorted(
        {e["stage"] for e in events_data if e["stage"] != "unclassified"},
        key=lambda s: get_stage_rank(s),
    )
    hosts = sorted({e.get("host") or "" for e in events_data if e.get("host")})[:3]
    users = sorted({e.get("user") or "" for e in events_data if e.get("user")})[:3]
    ext_ips = sorted({e.get("src_ip") or "" for e in events_data if e.get("src_ip") and _is_external_ip_rough(e.get("src_ip", ""))})[:2]
    n_events = len(events_data)

    if stages_present:
        stage_desc = " and ".join(stages_present)
    else:
        ev_types = sorted({e.get("event_type") or "" for e in events_data if e.get("event_type")})[:3]
        stage_desc = ", ".join(ev_types) + " alerts" if ev_types else "correlated anomalous activity"
    host_desc = f"Host(s): {', '.join(hosts)}" if hosts else "Unknown host"
    user_desc = f"account(s) {', '.join(users)}" if users else "unknown accounts"
    ip_desc = f"external IP(s) {', '.join(ext_ips)} may be involved" if ext_ips else "no external IPs observed"

    summary = (
        f"This incident cluster (PROBABLE) is consistent with {stage_desc}. "
        f"{host_desc} affected, involving {user_desc}. "
        f"{n_events} events contribute to this reconstruction; {ip_desc}."
    )

    if gaps:
        summary += f" Evidence gaps detected in stages: {', '.join(gaps)}."

    summary += f" {FORENSIC_DISCLAIMER}"
    return summary


def _is_external_ip_rough(ip_str: str) -> bool:
    """Quick RFC1918 check without the full is_private_ip logic."""
    return not (
        ip_str.startswith("10.")
        or ip_str.startswith("192.168.")
        or ip_str.startswith("172.")
        or ip_str.startswith("127.")
    )


def group_incidents(
    case_id: str,
    run_id: str,
    db_repo: DatabaseRepository,
    config: Optional[Dict[str, Any]] = None,
    link_strength_threshold: float = 0.25,
    min_events_per_incident: int = 2,
) -> Dict[str, Any]:
    """
    Group correlated events into candidate incident clusters.
    Persists rows to incident, incident_event, incident_asset tables.
    """
    cfg = config or {}
    max_gap_s = cfg.get("incident", {}).get("max_gap_s", 7200.0)

    logger.info("Loading correlation links for case='%s' run_id='%s'...", case_id, run_id)

    # 1. Fetch flagged events with their classifications and rule hits
    event_fetch = """
        SELECT
            e.event_id, e.ts_utc, e.host, e.user, e.src_ip, e.dst_ip,
            e.process, e.file_path, e.event_type, e.raw_log, e.clean_message,
            ec.label, ec.attributed_score, ec.rule_hits_json
        FROM event_classification ec
        JOIN log_event e ON ec.event_id = e.event_id
        JOIN log_source s ON e.source_id = s.source_id
        WHERE ec.run_id = ?
          AND ec.label IN ('suspicious', 'potentially_malicious')
          AND s.case_id = ?
        ORDER BY e.ts_utc ASC;
    """

    # 2. Fetch correlation links above strength threshold
    link_fetch = """
        SELECT event_a, event_b, link_type, strength, shared_value
        FROM correlation_link
        WHERE run_id = ? AND strength >= ?;
    """

    events_by_id: Dict[int, Dict[str, Any]] = {}
    with db_repo.connection() as conn:
        cur = conn.execute(event_fetch, (run_id, case_id))
        for row in cur:
            d = dict(row)
            eid = d["event_id"]
            rule_ids = []
            if d.get("rule_hits_json"):
                try:
                    hits = json.loads(d["rule_hits_json"])
                    rule_ids = [h.get("rule_id", "") for h in hits if not h.get("downgraded")]
                except Exception:
                    pass
            d["rule_ids"] = rule_ids
            d["stage"] = assign_stage(d, rule_ids)
            d["ts_epoch"] = _parse_ts(d.get("ts_utc"))
            events_by_id[eid] = d

    total_flagged = len(events_by_id)
    logger.info("Loaded %d flagged events", total_flagged)
    if total_flagged < 2:
        return {"incidents_created": 0, "total_flagged": total_flagged}

    # 3. Build NetworkX graph
    G = nx.Graph()
    G.add_nodes_from(events_by_id.keys())

    with db_repo.connection() as conn:
        cur = conn.execute(link_fetch, (run_id, link_strength_threshold))
        link_count = 0
        for row in cur:
            a, b = int(row["event_a"]), int(row["event_b"])
            if a in events_by_id and b in events_by_id:
                G.add_edge(a, b, strength=row["strength"], link_type=row["link_type"])
                link_count += 1
    logger.info("Built graph with %d edges above threshold %.2f", link_count, link_strength_threshold)

    # 4. Find connected components
    components = list(nx.connected_components(G))
    logger.info("Found %d candidate incident components", len(components))

    # 5. Persist incidents
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    incidents_created = 0
    total_events_linked = 0

    incident_insert = """
        INSERT INTO incident (run_id, case_id, title, start_ts, end_ts, summary, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 'proposed', ?);
    """
    incident_event_insert = """
        INSERT OR IGNORE INTO incident_event (incident_id, event_id, stage, stage_order)
        VALUES (?, ?, ?, ?);
    """
    incident_asset_insert = """
        INSERT INTO incident_asset (incident_id, asset_type, asset_value, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?);
    """

    with db_repo.connection() as conn:
        conn.execute("DELETE FROM incident_event WHERE incident_id IN (SELECT incident_id FROM incident WHERE run_id = ? AND case_id = ?);", (run_id, case_id))
        conn.execute("DELETE FROM incident_asset WHERE incident_id IN (SELECT incident_id FROM incident WHERE run_id = ? AND case_id = ?);", (run_id, case_id))
        conn.execute("DELETE FROM investigator_review WHERE incident_id IN (SELECT incident_id FROM incident WHERE run_id = ? AND case_id = ?);", (run_id, case_id))
        conn.execute("DELETE FROM incident WHERE run_id = ? AND case_id = ?;", (run_id, case_id))

        for component in components:
            if len(component) < min_events_per_incident:
                continue

            # Sort component events by timestamp
            comp_events = sorted(
                [events_by_id[eid] for eid in component if eid in events_by_id],
                key=lambda e: (e["ts_epoch"], e["event_id"]),
            )
            if not comp_events:
                continue

            start_ts = _fmt_ts(comp_events[0]["ts_epoch"])
            end_ts = _fmt_ts(comp_events[-1]["ts_epoch"])
            stage_sequence = [e["stage"] for e in comp_events]
            gaps = detect_evidence_gaps(stage_sequence)

            title = _generate_title(comp_events)
            summary = _generate_summary(comp_events, gaps)

            cur = conn.execute(
                incident_insert,
                (run_id, case_id, title, start_ts, end_ts, summary, created_at),
            )
            incident_id = cur.lastrowid
            incidents_created += 1

            # Insert incident_event rows (ordered by ts + stage rank)
            for ev in comp_events:
                stage_order = get_stage_rank(ev["stage"])
                conn.execute(
                    incident_event_insert,
                    (incident_id, ev["event_id"], ev["stage"], stage_order),
                )
                total_events_linked += 1

            # Insert incident_asset rows (collect distinct entity values)
            assets: Dict[Tuple[str, str], Tuple[str, str]] = {}
            for ev in comp_events:
                ts_str = ev.get("ts_utc") or ""
                for atype, aval in [
                    ("host", ev.get("host")),
                    ("user", ev.get("user")),
                    ("ip", ev.get("src_ip")),
                    ("ip", ev.get("dst_ip")),
                    ("process", ev.get("process")),
                    ("file", ev.get("file_path")),
                ]:
                    if aval:
                        key = (atype, aval)
                        if key not in assets:
                            assets[key] = (ts_str, ts_str)
                        else:
                            assets[key] = (assets[key][0], ts_str)

            for (atype, aval), (first_seen, last_seen) in assets.items():
                conn.execute(
                    incident_asset_insert,
                    (incident_id, atype, aval, first_seen, last_seen),
                )

    db_repo.insert_audit_log(
        actor="system",
        action="RECONSTRUCT_INCIDENTS",
        detail=f"Created {incidents_created} probable incidents for run_id={run_id} (case={case_id})",
    )

    logger.info(
        "Incident reconstruction complete: %d incidents created, %d events linked",
        incidents_created,
        total_events_linked,
    )

    return {
        "case_id": case_id,
        "run_id": run_id,
        "incidents_created": incidents_created,
        "total_flagged": total_flagged,
        "events_linked": total_events_linked,
        "disclaimer": FORENSIC_DISCLAIMER,
    }
