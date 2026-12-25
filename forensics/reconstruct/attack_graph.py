"""
forensics.reconstruct.attack_graph – NetworkX attack-path graph builder and exporter.

PRD §8:
- Nodes: IP, user account, host, process, file/resource, external endpoint.
- Directed edges: observed actions with supporting event_ids and timestamps.
- Every edge labelled with evidence_ids; 'probable: true' attribute on the graph.
- Export as JSON (for UI) and GraphML (for external tools).

CRITICAL FORENSIC REQUIREMENT (PRD §1.3):
All graph edges and nodes represent probable relationships, not confirmed facts.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

import networkx as nx

from forensics.db.repository import DatabaseRepository

logger = logging.getLogger(__name__)

FORENSIC_DISCLAIMER = (
    "PROBABLE INTERPRETATION ONLY — requires human investigator validation (PRD §1.3)."
)


def _node_type(event: Dict[str, Any]) -> str:
    """Determine best entity node representation for an event."""
    if event.get("src_ip"):
        return "ip"
    if event.get("user"):
        return "user"
    if event.get("host"):
        return "host"
    return "unknown"


def build_attack_graph(
    incident_id: int,
    run_id: str,
    db_repo: DatabaseRepository,
    outputs_dir: Path,
) -> Dict[str, Any]:
    """
    Build a directed attack-path graph for a single incident and export to JSON + GraphML.

    Node types: ip | user | host | process | file
    Edge attributes: event_id, ts, action (event_type), stage
    """
    # Fetch incident events ordered by timestamp
    query = """
        SELECT
            e.event_id, e.ts_utc, e.host, e.user, e.src_ip, e.dst_ip,
            e.process, e.file_path, e.event_type, ie.stage
        FROM incident_event ie
        JOIN log_event e ON ie.event_id = e.event_id
        WHERE ie.incident_id = ?
        ORDER BY e.ts_utc ASC, e.event_id ASC;
    """

    with db_repo.connection() as conn:
        cur = conn.execute(query, (incident_id,))
        rows = [dict(r) for r in cur.fetchall()]

    if not rows:
        return {"nodes": [], "edges": [], "probable": True, "disclaimer": FORENSIC_DISCLAIMER}

    G = nx.DiGraph()
    G.graph["probable"] = True
    G.graph["disclaimer"] = FORENSIC_DISCLAIMER
    G.graph["incident_id"] = incident_id

    for ev in rows:
        eid = ev["event_id"]

        # Build source and destination nodes per event
        src_node_id = None
        dst_node_id = None

        if ev.get("src_ip"):
            src_node_id = f"ip:{ev['src_ip']}"
            if not G.has_node(src_node_id):
                G.add_node(src_node_id, node_type="ip", value=ev["src_ip"], label=ev["src_ip"])

        if ev.get("user"):
            user_node_id = f"user:{ev['user']}"
            if not G.has_node(user_node_id):
                G.add_node(user_node_id, node_type="user", value=ev["user"], label=ev["user"])
            # Connect source IP -> user
            if src_node_id and src_node_id != user_node_id:
                if not G.has_edge(src_node_id, user_node_id):
                    G.add_edge(
                        src_node_id, user_node_id,
                        event_ids=[eid], ts=ev["ts_utc"],
                        action=ev["event_type"], stage=ev["stage"]
                    )
                else:
                    G[src_node_id][user_node_id]["event_ids"].append(eid)
            src_node_id = user_node_id

        if ev.get("host"):
            host_node_id = f"host:{ev['host']}"
            if not G.has_node(host_node_id):
                G.add_node(host_node_id, node_type="host", value=ev["host"], label=ev["host"])
            if src_node_id and src_node_id != host_node_id:
                if not G.has_edge(src_node_id, host_node_id):
                    G.add_edge(
                        src_node_id, host_node_id,
                        event_ids=[eid], ts=ev["ts_utc"],
                        action=ev["event_type"], stage=ev["stage"]
                    )
                else:
                    G[src_node_id][host_node_id]["event_ids"].append(eid)
            dst_node_id = host_node_id

        if ev.get("process"):
            proc_node_id = f"process:{ev['process']}"
            if not G.has_node(proc_node_id):
                G.add_node(proc_node_id, node_type="process", value=ev["process"], label=ev["process"])
            anchor = dst_node_id or src_node_id
            if anchor and anchor != proc_node_id:
                if not G.has_edge(anchor, proc_node_id):
                    G.add_edge(
                        anchor, proc_node_id,
                        event_ids=[eid], ts=ev["ts_utc"],
                        action=ev["event_type"], stage=ev["stage"]
                    )
                else:
                    G[anchor][proc_node_id]["event_ids"].append(eid)

        if ev.get("file_path"):
            file_node_id = f"file:{ev['file_path']}"
            if not G.has_node(file_node_id):
                G.add_node(file_node_id, node_type="file", value=ev["file_path"], label=ev["file_path"][-40:])
            anchor = dst_node_id or src_node_id
            if anchor and anchor != file_node_id:
                if not G.has_edge(anchor, file_node_id):
                    G.add_edge(
                        anchor, file_node_id,
                        event_ids=[eid], ts=ev["ts_utc"],
                        action=ev["event_type"], stage=ev["stage"]
                    )
                else:
                    G[anchor][file_node_id]["event_ids"].append(eid)

        if ev.get("dst_ip"):
            dst_ip_node = f"ip:{ev['dst_ip']}"
            if not G.has_node(dst_ip_node):
                G.add_node(dst_ip_node, node_type="ip", value=ev["dst_ip"], label=ev["dst_ip"])
            anchor = dst_node_id or src_node_id
            if anchor and anchor != dst_ip_node:
                if not G.has_edge(anchor, dst_ip_node):
                    G.add_edge(
                        anchor, dst_ip_node,
                        event_ids=[eid], ts=ev["ts_utc"],
                        action=ev["event_type"], stage=ev["stage"]
                    )
                else:
                    G[anchor][dst_ip_node]["event_ids"].append(eid)

    # Build JSON output
    graph_data: Dict[str, Any] = {
        "probable": True,
        "disclaimer": FORENSIC_DISCLAIMER,
        "incident_id": incident_id,
        "nodes": [
            {"id": nid, **G.nodes[nid]}
            for nid in G.nodes()
        ],
        "edges": [
            {
                "source": u,
                "target": v,
                "event_ids": G[u][v].get("event_ids", []),
                "ts": G[u][v].get("ts", ""),
                "action": G[u][v].get("action", ""),
                "stage": G[u][v].get("stage", "unclassified"),
            }
            for u, v in G.edges()
        ],
    }

    # Write outputs
    out_dir = outputs_dir / f"incident_{incident_id}"
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "attack_graph.json"
    graphml_path = out_dir / "attack_graph.graphml"

    with json_path.open("w", encoding="utf-8") as f:
        json.dump(graph_data, f, indent=2)

    # Serialize event_ids list as string for GraphML compatibility
    G_export = G.copy()
    for u, v in G_export.edges():
        eids = G_export[u][v].get("event_ids", [])
        G_export[u][v]["event_ids"] = json.dumps(eids)

    nx.write_graphml(G_export, str(graphml_path))

    logger.info(
        "Attack graph for incident %d: %d nodes, %d edges -> %s",
        incident_id, G.number_of_nodes(), G.number_of_edges(), json_path,
    )

    return {
        "incident_id": incident_id,
        "nodes": len(G.nodes()),
        "edges": len(G.edges()),
        "json_path": str(json_path),
        "graphml_path": str(graphml_path),
        "graph_data": graph_data,
    }
