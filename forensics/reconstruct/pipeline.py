"""
forensics.reconstruct.pipeline – Orchestrator for Phase 8 incident reconstruction.

PRD §8:
1. Group correlated events into incident clusters (connected components).
2. Assign attack stages to events.
3. Build attack-path graphs per incident (exported as JSON + GraphML).
4. Collect affected assets and evidence gaps.
5. Persist to incident, incident_event, incident_asset tables.

CRITICAL FORENSIC REQUIREMENT (PRD §1.3):
All reconstructions are probable interpretations, not verified facts.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from forensics.db.repository import DatabaseRepository
from forensics.reconstruct.attack_graph import build_attack_graph
from forensics.reconstruct.incidents import group_incidents

logger = logging.getLogger(__name__)


def reconstruct_case_incidents(
    case_id: str,
    run_id: str,
    db_repo: DatabaseRepository,
    config: Optional[Dict[str, Any]] = None,
    outputs_dir: Optional[Path] = None,
    top_n_graphs: int = 10,
) -> Dict[str, Any]:
    """
    Run the full Phase 8 reconstruction pipeline.

    1. Group flagged events into candidate incidents.
    2. Build attack-path graphs for the top N largest incidents.
    """
    cfg = config or {}
    out_dir = Path(outputs_dir) if outputs_dir else Path("outputs") / "reconstruct"
    out_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Starting incident reconstruction for case='%s', run_id='%s'", case_id, run_id)

    # Step 1: Group incidents
    grouping_result = group_incidents(
        case_id=case_id,
        run_id=run_id,
        db_repo=db_repo,
        config=cfg,
    )

    incidents_created = grouping_result.get("incidents_created", 0)
    if incidents_created == 0:
        logger.info("No incidents created; skipping graph generation.")
        return {**grouping_result, "graphs_built": 0}

    # Step 2: Fetch top N largest incidents (by event count)
    top_incidents_query = """
        SELECT i.incident_id, i.title, count(ie.event_id) AS ev_count
        FROM incident i
        JOIN incident_event ie ON i.incident_id = ie.incident_id
        WHERE i.run_id = ? AND i.case_id = ?
        GROUP BY i.incident_id
        ORDER BY ev_count DESC
        LIMIT ?;
    """
    graphs_built = []
    with db_repo.connection() as conn:
        cur = conn.execute(top_incidents_query, (run_id, case_id, top_n_graphs))
        top = cur.fetchall()

    for row in top:
        iid = row["incident_id"]
        g_res = build_attack_graph(
            incident_id=iid,
            run_id=run_id,
            db_repo=db_repo,
            outputs_dir=out_dir,
        )
        graphs_built.append(g_res)
        logger.info(
            "Graph for incident %d: %d nodes, %d edges -> %s",
            iid, g_res["nodes"], g_res["edges"], g_res["json_path"],
        )

    return {
        **grouping_result,
        "graphs_built": len(graphs_built),
        "graph_outputs": [{"incident_id": g["incident_id"], "nodes": g["nodes"], "edges": g["edges"], "json": g["json_path"]} for g in graphs_built],
    }
