"""
forensics.assess.pipeline – Pipeline orchestrator for Phase 9 assessment.

Performs risk scoring, confidence scoring, evidence-gap detection, and structured
explainability for each reconstructed incident. Persists updates to the database
and writes artifact reports.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from forensics.assess.confidence import compute_incident_confidence
from forensics.assess.explain import generate_incident_explanation
from forensics.assess.risk import compute_incident_risk
from forensics.db.repository import DatabaseRepository
from forensics.reconstruct.stages import detect_evidence_gaps

logger = logging.getLogger(__name__)


def assess_case_incidents(
    case_id: str,
    run_id: str,
    db_repo: DatabaseRepository,
    config: Dict[str, Any],
    outputs_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Run risk, confidence, and explainability assessment for all incidents in a run.

    Updates table `incident` (severity, risk_score, confidence_score).
    Exports explanations to outputs/assess/incident_<id>/explanation.json.
    """
    logger.info("Starting incident assessment for case='%s', run_id='%s'", case_id, run_id)

    out_base = Path(outputs_dir or "outputs") / "assess"
    out_base.mkdir(parents=True, exist_ok=True)

    with db_repo.connection() as conn:
        # 1. Fetch incidents
        inc_cur = conn.execute(
            """
            SELECT incident_id, run_id, case_id, title, start_ts, end_ts, summary
            FROM incident
            WHERE run_id = ? AND case_id = ?
            ORDER BY incident_id ASC;
            """,
            (run_id, case_id),
        )
        incidents = [dict(r) for r in inc_cur.fetchall()]

        if not incidents:
            logger.warning("No incidents found for case='%s' and run_id='%s'", case_id, run_id)
            return {
                "case_id": case_id,
                "run_id": run_id,
                "incidents_assessed": 0,
                "assessments": [],
                "disclaimer": (
                    "PROBABLE INTERPRETATION ONLY — requires human investigator validation (PRD §1.3)."
                ),
            }

        assessments = []

        for inc in incidents:
            iid = inc["incident_id"]

            # 2. Fetch events for this incident
            ev_cur = conn.execute(
                """
                SELECT ie.event_id, ie.stage, ie.stage_order,
                       le.ts_utc, le.host, le.user, le.src_ip, le.dst_ip,
                       le.message, le.source_id,
                       ec.label AS classification, ec.reason,
                       ec.rule_hits_json AS rule_hits,
                       ec.attributed_score
                FROM incident_event ie
                JOIN log_event le ON ie.event_id = le.event_id
                LEFT JOIN event_classification ec
                       ON ie.event_id = ec.event_id AND ec.run_id = ?
                WHERE ie.incident_id = ?
                ORDER BY le.ts_utc ASC, le.event_id ASC;
                """,
                (run_id, iid),
            )
            raw_events = [dict(r) for r in ev_cur.fetchall()]

            # Parse rule_hits JSON if needed
            events = []
            for ev in raw_events:
                rh = ev.get("rule_hits")
                if isinstance(rh, str) and rh:
                    try:
                        ev["rule_hits"] = json.loads(rh)
                    except Exception:
                        pass
                # Convert ts_utc to ts_epoch for consistency if needed
                ts_str = ev.get("ts_utc")
                if ts_str:
                    try:
                        from datetime import datetime
                        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                        ev["ts_epoch"] = dt.timestamp()
                    except Exception:
                        ev["ts_epoch"] = 0.0
                else:
                    ev["ts_epoch"] = 0.0
                events.append(ev)

            # 3. Fetch assets for this incident
            asset_cur = conn.execute(
                """
                SELECT asset_type, asset_value, first_seen, last_seen
                FROM incident_asset
                WHERE incident_id = ?;
                """,
                (iid,),
            )
            assets = [dict(r) for r in asset_cur.fetchall()]

            # 4. Fetch internal correlation links
            event_ids = [e["event_id"] for e in events]
            internal_links = []
            if len(event_ids) > 1:
                link_cur = conn.execute(
                    """
                    SELECT cl.event_a, cl.event_b, cl.link_type, cl.strength, cl.reason
                    FROM correlation_link cl
                    JOIN incident_event ie1 ON cl.event_a = ie1.event_id AND ie1.incident_id = ?
                    JOIN incident_event ie2 ON cl.event_b = ie2.event_id AND ie2.incident_id = ?
                    WHERE cl.run_id = ?
                    LIMIT 200;
                    """,
                    (iid, iid, run_id),
                )
                internal_links = [dict(lr) for lr in link_cur.fetchall()]

            # 5. Fetch associated sequence anomalies
            sequence_anomalies = []
            if event_ids:
                seq_cur = conn.execute(
                    """
                    SELECT DISTINCT aa.sequence_id, aa.anomaly_score, aa.threshold
                    FROM incident_event ie
                    JOIN sequence_event se ON ie.event_id = se.event_id
                    JOIN anomaly_analysis aa ON se.sequence_id = aa.sequence_id
                    WHERE ie.incident_id = ? AND aa.run_id = ?
                    LIMIT 200;
                    """,
                    (iid, run_id),
                )
                sequence_anomalies = [dict(r) for r in seq_cur.fetchall()]

            # Calculate max normalized anomaly score
            max_norm = 1.0
            if sequence_anomalies:
                ratios = [
                    float(s.get("anomaly_score", 0.0)) / max(float(s.get("threshold", 1.0)), 1e-6)
                    for s in sequence_anomalies
                ]
                if ratios:
                    max_norm = max(ratios)

            # 6. Compute Risk Score & Severity
            risk_result = compute_incident_risk(
                incident_events=events,
                incident_assets=assets,
                max_norm_anomaly_score=max_norm,
                config=config,
            )

            # 7. Compute Confidence Score
            conf_result = compute_incident_confidence(
                incident_events=events,
                internal_links=internal_links,
                config=config,
            )

            # 8. Compute Evidence Gaps & Structured Explanation
            stages_seq = [e.get("stage", "unclassified") for e in events]
            gaps = detect_evidence_gaps(stages_seq)

            explanation = generate_incident_explanation(
                incident_id=iid,
                incident_events=events,
                internal_links=internal_links,
                sequence_anomalies=sequence_anomalies,
                evidence_gaps=gaps,
            )

            full_assessment = {
                "incident_id": iid,
                "title": inc.get("title"),
                "severity": risk_result["severity"],
                "risk_score": risk_result["risk_score"],
                "confidence_score": conf_result["confidence_score"],
                "risk_breakdown": risk_result["breakdown"],
                "confidence_breakdown": conf_result["breakdown"],
                "explanation": explanation,
                "disclaimer": (
                    "PROBABLE INTERPRETATION ONLY — requires human investigator validation (PRD §1.3)."
                ),
            }

            # 9. Update SQLite incident row
            conn.execute(
                """
                UPDATE incident
                SET severity = ?, risk_score = ?, confidence_score = ?
                WHERE incident_id = ?;
                """,
                (risk_result["severity"], risk_result["risk_score"], conf_result["confidence_score"], iid),
            )

            # 10. Save explanation artifact JSON
            inc_dir = out_base / f"incident_{iid}"
            inc_dir.mkdir(parents=True, exist_ok=True)
            exp_file = inc_dir / "explanation.json"
            exp_file.write_text(json.dumps(full_assessment, indent=2), encoding="utf-8")

            assessments.append(full_assessment)

        # 11. Record audit log
        db_repo.insert_audit_log(
            actor="system",
            action="ASSESS_INCIDENTS",
            detail=f"Assessed {len(assessments)} incidents for case '{case_id}', run '{run_id}'",
            conn=conn,
        )

    # 12. Save batch summary JSON
    summary_file = out_base / f"assessments_{case_id}_{run_id}.json"
    summary_file.write_text(json.dumps(assessments, indent=2), encoding="utf-8")

    logger.info(
        "Assessment complete: %d incidents assessed -> %s",
        len(assessments),
        summary_file,
    )

    return {
        "case_id": case_id,
        "run_id": run_id,
        "incidents_assessed": len(assessments),
        "assessments": assessments,
        "summary_file": str(summary_file),
        "disclaimer": (
            "PROBABLE INTERPRETATION ONLY — requires human investigator validation (PRD §1.3)."
        ),
    }
