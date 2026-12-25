"""
forensics.web.queries – Case- and run-scoped query helpers for the Investigation Dashboard.

Prevents multi-run row duplication (e.g., 5x stacked event_classification or
repeated incidents across runs) and enables clean case switching in the UI.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Optional


def list_cases(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Return all distinct cases with event counts and latest import timestamp."""
    rows = conn.execute(
        """
        SELECT ls.case_id,
               COUNT(DISTINCT ls.source_id) AS source_count,
               COUNT(le.event_id) AS event_count,
               MAX(ls.imported_at) AS last_imported
        FROM log_source ls
        LEFT JOIN log_event le ON le.source_id = ls.source_id
        GROUP BY ls.case_id
        ORDER BY MAX(ls.imported_at) DESC, ls.case_id ASC;
        """
    ).fetchall()
    return [dict(r) for r in rows]


def get_latest_run_for_case(conn: sqlite3.Connection, case_id: Optional[str]) -> Optional[str]:
    """Return the most recent run_id that produced classifications/incidents for a case."""
    if case_id:
        row = conn.execute(
            """
            SELECT i.run_id
            FROM incident i
            WHERE i.case_id = ?
            ORDER BY i.created_at DESC, i.incident_id DESC
            LIMIT 1;
            """,
            (case_id,),
        ).fetchone()
        if row:
            return row["run_id"]

        row = conn.execute(
            """
            SELECT ec.run_id
            FROM event_classification ec
            JOIN log_event le ON ec.event_id = le.event_id
            JOIN log_source ls ON le.source_id = ls.source_id
            WHERE ls.case_id = ?
            ORDER BY ec.classification_id DESC
            LIMIT 1;
            """,
            (case_id,),
        ).fetchone()
        if row:
            return row["run_id"]
        return None

    row = conn.execute(
        "SELECT run_id FROM incident ORDER BY created_at DESC, incident_id DESC LIMIT 1;"
    ).fetchone()
    if row:
        return row["run_id"]

    row = conn.execute(
        "SELECT run_id FROM event_classification ORDER BY classification_id DESC LIMIT 1;"
    ).fetchone()
    return row["run_id"] if row else None


def resolve_case_and_run(
    conn: sqlite3.Connection,
    requested_case: Optional[str] = None,
    requested_run: Optional[str] = None,
    session_case: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve active case_id, active run_id, and available cases/runs."""
    cases = list_cases(conn)
    case_ids = [c["case_id"] for c in cases]

    active_case: Optional[str] = None
    if requested_case and requested_case != "all" and requested_case in case_ids:
        active_case = requested_case
    elif requested_case == "all":
        active_case = None
    elif session_case and session_case in case_ids:
        active_case = session_case
    elif case_ids:
        active_case = case_ids[0]

    # Available runs for active_case
    if active_case:
        run_rows = conn.execute(
            """
            SELECT run_id, MAX(created_at) AS ts, COUNT(*) AS incident_count
            FROM incident
            WHERE case_id = ?
            GROUP BY run_id
            ORDER BY MAX(created_at) DESC, MAX(incident_id) DESC;
            """,
            (active_case,),
        ).fetchall()
    else:
        run_rows = conn.execute(
            """
            SELECT run_id, MAX(created_at) AS ts, COUNT(*) AS incident_count
            FROM incident
            GROUP BY run_id
            ORDER BY MAX(created_at) DESC, MAX(incident_id) DESC;
            """
        ).fetchall()

    runs = [dict(r) for r in run_rows]
    run_ids = [r["run_id"] for r in runs]

    if requested_run and requested_run in run_ids:
        active_run = requested_run
    else:
        active_run = get_latest_run_for_case(conn, active_case)

    return {
        "cases": cases,
        "active_case": active_case,
        "runs": runs,
        "active_run": active_run,
    }


def get_case_analytics(
    conn: sqlite3.Connection,
    case_id: Optional[str],
    run_id: Optional[str],
) -> Dict[str, Any]:
    """Compute timeline distribution, top hosts/users, and top fired rules for charts."""
    import json

    conds = []
    params: List[Any] = []
    if case_id:
        conds.append("ls.case_id = ?")
        params.append(case_id)
    where_ev = ("WHERE " + " AND ".join(conds)) if conds else ""

    run_join = "LEFT JOIN event_classification ec ON le.event_id = ec.event_id"
    run_params: List[Any] = []
    if run_id:
        run_join += " AND ec.run_id = ?"
        run_params.append(run_id)

    # 1. Timeline buckets (by YYYY-MM-DDTHH:MM or HH:00 depending on span)
    bucket_rows = conn.execute(
        f"""
        SELECT substr(le.ts_utc, 1, 13) AS bucket,
               SUM(CASE WHEN ec.label = 'potentially_malicious' THEN 1 ELSE 0 END) AS malicious,
               SUM(CASE WHEN ec.label = 'suspicious' THEN 1 ELSE 0 END) AS suspicious,
               SUM(CASE WHEN ec.label = 'normal' OR ec.label IS NULL THEN 1 ELSE 0 END) AS normal
        FROM log_event le
        JOIN log_source ls ON le.source_id = ls.source_id
        {run_join}
        {where_ev}
        GROUP BY bucket
        ORDER BY bucket ASC
        LIMIT 48;
        """,
        run_params + params,
    ).fetchall()
    timeline = [dict(r) for r in bucket_rows]

    # 2. Top flagged hosts
    flag_conds = ["ec.label IN ('suspicious', 'potentially_malicious')"] + conds
    flag_where = "WHERE " + " AND ".join(flag_conds)
    host_rows = conn.execute(
        f"""
        SELECT COALESCE(le.host, 'unknown') AS name, COUNT(*) AS count
        FROM log_event le
        JOIN log_source ls ON le.source_id = ls.source_id
        {run_join}
        {flag_where}
        GROUP BY name
        ORDER BY count DESC
        LIMIT 6;
        """,
        run_params + params,
    ).fetchall()

    # 3. Top flagged users
    user_rows = conn.execute(
        f"""
        SELECT le.user AS name, COUNT(*) AS count
        FROM log_event le
        JOIN log_source ls ON le.source_id = ls.source_id
        {run_join}
        {flag_where} AND le.user IS NOT NULL AND le.user != ''
        GROUP BY le.user
        ORDER BY count DESC
        LIMIT 6;
        """,
        run_params + params,
    ).fetchall()

    # 4. Top fired rules (sample up to 2000 flagged rows for speed)
    rule_counts: Dict[str, int] = {}
    rule_rows = conn.execute(
        f"""
        SELECT ec.rule_hits_json
        FROM log_event le
        JOIN log_source ls ON le.source_id = ls.source_id
        {run_join}
        {flag_where} AND ec.rule_hits_json IS NOT NULL
        LIMIT 2000;
        """,
        run_params + params,
    ).fetchall()
    for r in rule_rows:
        try:
            hits = json.loads(r["rule_hits_json"])
            for h in hits:
                rid = h.get("rule_id") if isinstance(h, dict) else str(h)
                if rid:
                    rule_counts[rid] = rule_counts.get(rid, 0) + 1
        except Exception:
            pass

    top_rules = [
        {"name": k, "count": v}
        for k, v in sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:7]
    ]

    return {
        "timeline": timeline,
        "top_hosts": [dict(r) for r in host_rows],
        "top_users": [dict(r) for r in user_rows],
        "top_rules": top_rules,
    }
