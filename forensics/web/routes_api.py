"""
forensics.web.routes_api – REST API Blueprint.

PRD §10.2 API:
- GET /api/overview
- GET /api/events
- GET /api/events/<id>
- GET /api/incidents
- GET /api/incidents/<id>
- GET /api/incidents/<id>/graph
- POST /api/incidents/<id>/review
- POST /api/evidence
- POST /api/runs
- GET /api/runs/<id>
- GET /api/incidents/<id>/export

All inputs parameterized; literal substring search only (no regex, preventing ReDoS).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    request,
    session,
)
from werkzeug.utils import secure_filename

from forensics.config import resolve_path
from forensics.ingest.ingester import ingest_file
from forensics.ingest.live_collector import capture_windows_event_logs, ingest_local_path
from forensics.reconstruct.attack_graph import build_attack_graph
from forensics.web.auth import login_required, role_required
from forensics.web.queries import resolve_case_and_run
from forensics.web.runner import (
    _DB_WRITE_LOCK,
    delete_case_completely,
    execute_case_pipeline,
    get_run_job,
    load_real_world_preset,
    start_background_run,
)

api_bp = Blueprint("api", __name__)


def _get_repo():
    return current_app.extensions["db_repo"]


def _get_cfg():
    return current_app.config.get("FORENSICS_CONFIG", {})


# ---------------------------------------------------------------------------
# Overview Summary Counters
# ---------------------------------------------------------------------------

@api_bp.route("/overview", methods=["GET"])
@login_required
def get_overview():
    repo = _get_repo()
    req_case = request.args.get("case_id")

    with repo.connection() as conn:
        ctx = resolve_case_and_run(
            conn,
            requested_case=req_case,
            requested_run=request.args.get("run_id"),
            session_case=session.get("active_case_id"),
        )
        case_id = ctx["active_case"]
        run_id = ctx["active_run"]

        where_clause = "WHERE ls.case_id = ?" if case_id else ""
        params: tuple = (case_id,) if case_id else ()

        cur = conn.execute(
            f"""
            SELECT COUNT(le.event_id) AS total_events
            FROM log_event le
            JOIN log_source ls ON le.source_id = ls.source_id
            {where_clause};
            """,
            params,
        )
        total_events = cur.fetchone()["total_events"]

        cls_conds = []
        cls_params: List[Any] = []
        if case_id:
            cls_conds.append("ls.case_id = ?")
            cls_params.append(case_id)
        if run_id:
            cls_conds.append("ec.run_id = ?")
            cls_params.append(run_id)
        cls_where = ("WHERE " + " AND ".join(cls_conds)) if cls_conds else ""

        cur = conn.execute(
            f"""
            SELECT ec.label, COUNT(DISTINCT ec.event_id) AS count
            FROM event_classification ec
            JOIN log_event le ON ec.event_id = le.event_id
            JOIN log_source ls ON le.source_id = ls.source_id
            {cls_where}
            GROUP BY ec.label;
            """,
            cls_params,
        )
        class_counts = {r["label"]: r["count"] for r in cur.fetchall()}

        inc_conds = []
        inc_params: List[Any] = []
        if case_id:
            inc_conds.append("case_id = ?")
            inc_params.append(case_id)
        if run_id:
            inc_conds.append("run_id = ?")
            inc_params.append(run_id)
        inc_where = ("WHERE " + " AND ".join(inc_conds)) if inc_conds else ""

        cur = conn.execute(
            f"""
            SELECT severity, COUNT(*) AS count
            FROM incident
            {inc_where}
            GROUP BY severity;
            """,
            inc_params,
        )
        severity_counts = {r["severity"]: r["count"] for r in cur.fetchall() if r["severity"]}
        total_incidents = sum(severity_counts.values())

        cur = conn.execute(
            f"""
            SELECT COUNT(DISTINCT ia.asset_value) AS total_assets
            FROM incident_asset ia
            JOIN incident i ON ia.incident_id = i.incident_id
            {inc_where.replace('case_id', 'i.case_id').replace('run_id', 'i.run_id')};
            """,
            inc_params,
        )
        total_assets = cur.fetchone()["total_assets"]

        cur = conn.execute(
            f"SELECT COUNT(*) AS total_sources FROM log_source ls {where_clause};",
            params,
        )
        total_sources = cur.fetchone()["total_sources"]

    return jsonify({
        "case_id": case_id or "all",
        "run_id": run_id,
        "total_events": total_events,
        "suspicious_count": class_counts.get("suspicious", 0),
        "potentially_malicious_count": class_counts.get("potentially_malicious", 0),
        "normal_count": class_counts.get("normal", 0),
        "total_incidents": total_incidents,
        "incidents_by_severity": {
            "critical": severity_counts.get("critical", 0),
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
        },
        "total_assets": total_assets,
        "total_sources": total_sources,
        "disclaimer": (
            "INVESTIGATION LEADS ONLY — requires human validation (PRD §1.3)."
        ),
    })


# ---------------------------------------------------------------------------
# Filtered & Paginated Events
# ---------------------------------------------------------------------------

@api_bp.route("/events", methods=["GET"])
@login_required
def list_events():
    repo = _get_repo()
    page = max(1, int(request.args.get("page", 1)))
    limit = min(200, max(10, int(request.args.get("limit", 50))))
    offset = (page - 1) * limit

    case_id = request.args.get("case_id")
    host = request.args.get("host")
    user = request.args.get("user")
    ip = request.args.get("ip")
    classification = request.args.get("classification")
    event_type = request.args.get("event_type")
    incident_id = request.args.get("incident_id")
    search = request.args.get("search")
    start_ts = request.args.get("start_ts")
    end_ts = request.args.get("end_ts")

    conditions = []
    params: List[Any] = []

    if case_id:
        conditions.append("ls.case_id = ?")
        params.append(case_id)
    if host:
        conditions.append("le.host = ?")
        params.append(host)
    if user:
        conditions.append("le.user = ?")
        params.append(user)
    if ip:
        conditions.append("(le.src_ip = ? OR le.dst_ip = ?)")
        params.extend([ip, ip])
    if classification:
        conditions.append("ec.label = ?")
        params.append(classification)
    if event_type:
        conditions.append("le.event_type = ?")
        params.append(event_type)
    if incident_id:
        conditions.append("ie.incident_id = ?")
        params.append(int(incident_id))
    if search:
        # PRD §10.4: Literal match (escaped), no regex to prevent ReDoS
        conditions.append("(le.message LIKE ? OR le.raw_log LIKE ?)")
        search_pattern = f"%{search}%"
        params.extend([search_pattern, search_pattern])
    if start_ts:
        conditions.append("le.ts_utc >= ?")
        params.append(start_ts)
    if end_ts:
        conditions.append("le.ts_utc <= ?")
        params.append(end_ts)

    where_sql = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    join_ie = "LEFT JOIN incident_event ie ON le.event_id = ie.event_id" if incident_id else ""

    with repo.connection() as conn:
        ctx = resolve_case_and_run(
            conn,
            requested_case=case_id,
            requested_run=request.args.get("run_id"),
            session_case=session.get("active_case_id"),
        )
        active_run = ctx["active_run"]
        ec_join = "LEFT JOIN event_classification ec ON le.event_id = ec.event_id"
        ec_params: List[Any] = []
        if active_run:
            ec_join += " AND ec.run_id = ?"
            ec_params.append(active_run)

        # Count total matching rows
        count_query = f"""
            SELECT COUNT(DISTINCT le.event_id) AS total
            FROM log_event le
            JOIN log_source ls ON le.source_id = ls.source_id
            {ec_join}
            {join_ie}
            {where_sql};
        """
        total = conn.execute(count_query, ec_params + params).fetchone()["total"]

        # Fetch page rows
        data_query = f"""
            SELECT le.event_id, le.source_id, le.raw_line_no, le.ts_utc,
                   le.host, le.user, le.src_ip, le.dst_ip, le.event_type,
                   le.message, ec.label AS classification, ec.reason,
                   ec.attributed_score, ls.system_name
            FROM log_event le
            JOIN log_source ls ON le.source_id = ls.source_id
            {ec_join}
            {join_ie}
            {where_sql}
            GROUP BY le.event_id
            ORDER BY le.ts_utc ASC, le.event_id ASC
            LIMIT ? OFFSET ?;
        """
        rows = conn.execute(data_query, ec_params + params + [limit, offset]).fetchall()
        events = [dict(r) for r in rows]

    return jsonify({
        "events": events,
        "page": page,
        "limit": limit,
        "total": total,
        "pages": (total + limit - 1) // limit,
    })


@api_bp.route("/events/<int:event_id>", methods=["GET"])
@login_required
def get_event_detail(event_id: int):
    repo = _get_repo()
    with repo.connection() as conn:
        row = conn.execute(
            """
            SELECT le.*, ls.case_id, ls.system_name, ls.source_type, ls.file_name,
                   ec.label AS classification, ec.reason AS classification_reason,
                   ec.rule_hits_json, ec.attributed_score
            FROM log_event le
            JOIN log_source ls ON le.source_id = ls.source_id
            LEFT JOIN event_classification ec ON le.event_id = ec.event_id
            WHERE le.event_id = ?
            ORDER BY ec.classification_id DESC
            LIMIT 1;
            """,
            (event_id,),
        ).fetchone()

        if not row:
            return jsonify({"error": f"Event {event_id} not found"}), 404

        ev = dict(row)

        # Integrity verification check
        raw_log = ev.get("raw_log", "")
        computed_hash = hashlib.sha256(raw_log.encode("utf-8")).hexdigest()
        stored_hash = ev.get("raw_sha256", "")
        hash_valid = (computed_hash == stored_hash)

        # Containing incident if any
        inc_row = conn.execute(
            """
            SELECT i.incident_id, i.title, i.severity, ie.stage
            FROM incident_event ie
            JOIN incident i ON ie.incident_id = i.incident_id
            WHERE ie.event_id = ?
            ORDER BY i.incident_id DESC
            LIMIT 1;
            """,
            (event_id,),
        ).fetchone()

    rule_hits = []
    if ev.get("rule_hits_json"):
        try:
            rule_hits = json.loads(ev["rule_hits_json"])
        except Exception:
            pass

    return jsonify({
        "event": ev,
        "rule_hits": rule_hits,
        "integrity_check": {
            "valid": hash_valid,
            "stored_sha256": stored_hash,
            "recomputed_sha256": computed_hash,
        },
        "incident": dict(inc_row) if inc_row else None,
    })


# ---------------------------------------------------------------------------
# Incidents List & Detail
# ---------------------------------------------------------------------------

@api_bp.route("/incidents", methods=["GET"])
@login_required
def list_incidents():
    repo = _get_repo()
    case_id = request.args.get("case_id")
    run_id = request.args.get("run_id")
    severity = request.args.get("severity")
    status = request.args.get("status")

    with repo.connection() as conn:
        ctx = resolve_case_and_run(
            conn,
            requested_case=case_id,
            requested_run=run_id,
            session_case=session.get("active_case_id"),
        )
        active_case = ctx["active_case"]
        active_run = ctx["active_run"] if run_id != "all" else None

        conditions = []
        params: List[Any] = []

        if active_case:
            conditions.append("case_id = ?")
            params.append(active_case)
        if active_run:
            conditions.append("run_id = ?")
            params.append(active_run)
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if status:
            conditions.append("status = ?")
            params.append(status)

        where_sql = ("WHERE " + " AND ".join(conditions)) if conditions else ""

        cur = conn.execute(
            f"""
            SELECT incident_id, run_id, case_id, title, start_ts, end_ts,
                   severity, risk_score, confidence_score, status, summary, created_at
            FROM incident
            {where_sql}
            ORDER BY
                CASE severity
                    WHEN 'critical' THEN 1
                    WHEN 'high' THEN 2
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 4
                    ELSE 5
                END ASC,
                risk_score DESC;
            """,
            params,
        )
        incidents = [dict(r) for r in cur.fetchall()]

    return jsonify({
        "incidents": incidents,
        "count": len(incidents),
        "case_id": active_case,
        "run_id": active_run,
    })


@api_bp.route("/incidents/<int:incident_id>", methods=["GET"])
@login_required
def get_incident_detail(incident_id: int):
    repo = _get_repo()
    cfg = _get_cfg()

    with repo.connection() as conn:
        inc_row = conn.execute(
            "SELECT * FROM incident WHERE incident_id = ?;",
            (incident_id,),
        ).fetchone()

        if not inc_row:
            return jsonify({"error": f"Incident {incident_id} not found"}), 404

        inc = dict(inc_row)

        # Timeline events
        events_cur = conn.execute(
            """
            SELECT ie.stage, ie.stage_order, le.event_id, le.ts_utc, le.host,
                   le.user, le.src_ip, le.dst_ip, le.event_type, le.message,
                   ec.label AS classification, ec.reason
            FROM incident_event ie
            JOIN log_event le ON ie.event_id = le.event_id
            LEFT JOIN event_classification ec ON ie.event_id = ec.event_id
            WHERE ie.incident_id = ?
            ORDER BY le.ts_utc ASC, le.event_id ASC;
            """,
            (incident_id,),
        )
        timeline = [dict(r) for r in events_cur.fetchall()]

        # Assets
        assets_cur = conn.execute(
            """
            SELECT asset_type, asset_value, first_seen, last_seen
            FROM incident_asset
            WHERE incident_id = ?
            ORDER BY asset_type ASC;
            """,
            (incident_id,),
        )
        assets = [dict(r) for r in assets_cur.fetchall()]

        # Reviews
        rev_cur = conn.execute(
            """
            SELECT review_id, reviewer, decision, note, created_at
            FROM investigator_review
            WHERE incident_id = ?
            ORDER BY created_at DESC;
            """,
            (incident_id,),
        )
        reviews = [dict(r) for r in rev_cur.fetchall()]

    # Load assessment / explanation JSON artifact if available
    exp_path = Path("outputs/assess") / f"incident_{incident_id}" / "explanation.json"
    explanation_data = {}
    if exp_path.is_file():
        try:
            explanation_data = json.loads(exp_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    return jsonify({
        "incident": inc,
        "timeline": timeline,
        "assets": assets,
        "reviews": reviews,
        "assessment": explanation_data,
        "disclaimer": (
            "PROBABLE INTERPRETATION ONLY — requires human validation (PRD §1.3)."
        ),
    })


@api_bp.route("/incidents/<int:incident_id>/graph", methods=["GET"])
@login_required
def get_incident_graph(incident_id: int):
    """Retrieve NetworkX attack-path graph JSON for the incident."""
    repo = _get_repo()
    graph_path = Path("outputs/reconstruct") / f"incident_{incident_id}" / "attack_graph.json"

    if graph_path.is_file():
        try:
            data = json.loads(graph_path.read_text(encoding="utf-8"))
            return jsonify(data)
        except Exception:
            pass

    # If file not found, generate dynamically
    with repo.connection() as conn:
        row = conn.execute("SELECT run_id FROM incident WHERE incident_id = ?;", (incident_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Incident {incident_id} not found"}), 404
        run_id = row["run_id"]

    try:
        res = build_attack_graph(
            incident_id=incident_id,
            run_id=run_id,
            db_repo=repo,
            outputs_dir=Path("outputs/reconstruct"),
        )
        graph_data = json.loads(Path(res["json_path"]).read_text(encoding="utf-8"))
        return jsonify(graph_data)
    except Exception as e:
        return jsonify({"error": f"Failed to build graph: {str(e)}"}), 500


# ---------------------------------------------------------------------------
# Investigator Review Submission
# ---------------------------------------------------------------------------

@api_bp.route("/incidents/<int:incident_id>/review", methods=["POST"])
@login_required
@role_required(["investigator", "analyst", "admin"])
def submit_review(incident_id: int):
    """
    Submit an investigator review decision.
    Allowed decisions: 'validated', 'rejected', 'needs_more_evidence'.
    """
    repo = _get_repo()
    data = request.get_json() or {}

    decision = data.get("decision")
    note = data.get("note", "").strip()
    reviewer = session.get("username", "anonymous")

    if decision not in ("validated", "rejected", "needs_more_evidence"):
        return jsonify({"error": "Invalid decision value"}), 400

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    with repo.connection() as conn:
        # 1. Verify incident exists
        inc = conn.execute(
            "SELECT incident_id, title FROM incident WHERE incident_id = ?;",
            (incident_id,),
        ).fetchone()
        if not inc:
            return jsonify({"error": f"Incident {incident_id} not found"}), 404

        # 2. Insert investigator_review row
        conn.execute(
            """
            INSERT INTO investigator_review (incident_id, reviewer, decision, note, created_at)
            VALUES (?, ?, ?, ?, ?);
            """,
            (incident_id, reviewer, decision, note, now_iso),
        )

        # 3. Update incident status (rejected incidents stay visible, never deleted per PRD §10.3)
        conn.execute(
            "UPDATE incident SET status = ? WHERE incident_id = ?;",
            (decision, incident_id),
        )

        # 4. Insert audit_log record
        repo.insert_audit_log(
            actor=reviewer,
            action="REVIEW_INCIDENT",
            detail=f"Reviewed incident #{incident_id}: decision={decision}, note='{note[:80]}'",
            conn=conn,
        )

    return jsonify({
        "success": True,
        "incident_id": incident_id,
        "status": decision,
        "reviewer": reviewer,
        "created_at": now_iso,
    })


# ---------------------------------------------------------------------------
# Evidence Upload & Ingestion
# ---------------------------------------------------------------------------

@api_bp.route("/evidence", methods=["POST"])
@login_required
@role_required(["investigator", "admin"])
def upload_evidence():
    """Upload evidence file, preserve with SHA-256, and ingest."""
    repo = _get_repo()
    cfg = _get_cfg()

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"error": "Empty file provided"}), 400

    case_id = request.form.get("case_id", "default_case").strip() or "default_case"
    source_type = request.form.get("source_type", "auto").strip() or "auto"
    system_name = request.form.get("system_name", "Target-System").strip() or "Target-System"

    filename = secure_filename(file.filename)
    base_raw = resolve_path(cfg, "raw_data") if cfg and "paths" in cfg else Path("data/raw")
    upload_dir = base_raw / "uploads" / case_id
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest_path = upload_dir / filename

    file.save(str(dest_path))

    try:
        res = ingest_file(
            file_path=dest_path,
            case_id=case_id,
            source_type=source_type,
            system_name=system_name,
            db_repo=repo,
            raw_dir=base_raw,
        )
        session["active_case_id"] = case_id
        return jsonify({
            "success": True,
            "source_id": res["source_id"],
            "file_name": res["file_name"],
            "file_sha256": res["file_sha256"],
            "lines_ingested": res["line_count"],
            "case_id": case_id,
        })
    except Exception as e:
        return jsonify({"error": f"Ingestion failed: {str(e)}"}), 500


# ---------------------------------------------------------------------------
# Live Pipeline Execution & Real-World Presets
# ---------------------------------------------------------------------------

@api_bp.route("/runs", methods=["POST"])
@login_required
@role_required(["investigator", "admin"])
def trigger_run():
    """Start end-to-end LogDLR / Baseline analysis for a case directly from the UI."""
    repo = _get_repo()
    cfg = _get_cfg()
    data = request.get_json(silent=True) or {}

    case_id = (data.get("case_id") or session.get("active_case_id") or "").strip()
    if not case_id:
        return jsonify({"error": "case_id is required"}), 400

    model_choice = data.get("model_choice", "logdlr")
    embed_mode = data.get("embed_mode", "fast")
    replace_previous = bool(data.get("replace_previous", True))
    sync = bool(data.get("sync", False))
    actor = session.get("username", "investigator")

    session["active_case_id"] = case_id

    if sync:
        try:
            res = execute_case_pipeline(
                case_id=case_id,
                db_repo=repo,
                cfg=cfg,
                model_choice=model_choice,
                embed_mode=embed_mode,
                replace_previous=replace_previous,
                actor=actor,
            )
            return jsonify({"success": True, "result": res})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    job_id = start_background_run(
        case_id=case_id,
        db_repo=repo,
        cfg=cfg,
        model_choice=model_choice,
        embed_mode=embed_mode,
        replace_previous=replace_previous,
        actor=actor,
    )
    return jsonify({"success": True, "job_id": job_id, "case_id": case_id}), 202


@api_bp.route("/runs/<job_id>", methods=["GET"])
@login_required
def get_run_status(job_id: str):
    """Poll background analysis job status."""
    job = get_run_job(job_id)
    if not job:
        return jsonify({"error": f"Job '{job_id}' not found"}), 404
    return jsonify(job)


@api_bp.route("/presets/<preset_id>", methods=["POST"])
@login_required
@role_required(["investigator", "admin"])
def load_preset_case(preset_id: str):
    """Load and immediately analyze a real-world practical scenario."""
    repo = _get_repo()
    cfg = _get_cfg()
    actor = session.get("username", "investigator")

    try:
        res = load_real_world_preset(preset_id=preset_id, db_repo=repo, cfg=cfg, actor=actor)
        session["active_case_id"] = res["case_id"]
        return jsonify({"success": True, "result": res})
    except ValueError as ve:
        return jsonify({"error": str(ve)}), 400
    except Exception as e:
        return jsonify({"error": f"Preset load failed: {str(e)}"}), 500


@api_bp.route("/cases/<case_id>/delete", methods=["POST"])
@login_required
@role_required(["investigator", "admin"])
def delete_case_route(case_id: str):
    """Delete a case and all its derived artifacts."""
    repo = _get_repo()
    try:
        delete_case_completely(repo, case_id)
        if session.get("active_case_id") == case_id:
            session.pop("active_case_id", None)
        return jsonify({"success": True, "deleted_case": case_id})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@api_bp.route("/live/windows", methods=["POST"])
@login_required
@role_required(["investigator", "admin"])
def capture_live_windows():
    """Capture real Windows Event Logs from this machine and analyze them with LogDLR."""
    repo = _get_repo()
    cfg = _get_cfg()
    data = request.get_json(silent=True) or {}

    channels = data.get("channels") or None
    max_events = int(data.get("max_events", 150))
    case_id = (data.get("case_id") or "").strip() or None
    model_choice = data.get("model_choice", "logdlr")
    auto_run = bool(data.get("auto_run", True))
    actor = session.get("username", "investigator")
    raw_dir = resolve_path(cfg, "raw_data") if cfg and "paths" in cfg else Path("data/raw")

    try:
        with _DB_WRITE_LOCK:
            if case_id:
                delete_case_completely(repo, case_id)
            cap = capture_windows_event_logs(
                channels=channels,
                max_events=max_events,
                case_id=case_id,
                db_repo=repo,
                raw_dir=raw_dir,
            )
            final_case = cap["case_id"]
            session["active_case_id"] = final_case

        if not auto_run:
            return jsonify({"success": True, "capture": cap})

        job_id = start_background_run(
            case_id=final_case,
            db_repo=repo,
            cfg=cfg,
            model_choice=model_choice,
            embed_mode="fast",
            replace_previous=True,
            actor=actor,
        )
        return jsonify({"success": True, "case_id": final_case, "capture": cap, "job_id": job_id}), 202
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@api_bp.route("/live/path", methods=["POST"])
@login_required
@role_required(["investigator", "admin"])
def ingest_from_local_path():
    """Ingest real log file(s) from a local disk path and optionally run LogDLR."""
    repo = _get_repo()
    cfg = _get_cfg()
    data = request.get_json(silent=True) or {}

    local_path = (data.get("path") or "").strip()
    case_id = (data.get("case_id") or "").strip()
    source_type = (data.get("source_type") or "auto").strip()
    system_name = (data.get("system_name") or "").strip() or None
    model_choice = data.get("model_choice", "logdlr")
    auto_run = bool(data.get("auto_run", True))
    actor = session.get("username", "investigator")

    if not local_path or not case_id:
        return jsonify({"error": "Both 'path' and 'case_id' are required"}), 400

    raw_dir = resolve_path(cfg, "raw_data") if cfg and "paths" in cfg else Path("data/raw")
    try:
        res = ingest_local_path(
            target_path=local_path,
            case_id=case_id,
            db_repo=repo,
            source_type=source_type,
            system_name=system_name,
            raw_dir=raw_dir,
        )
        session["active_case_id"] = case_id

        if not auto_run:
            return jsonify({"success": True, "ingest": res})

        job_id = start_background_run(
            case_id=case_id,
            db_repo=repo,
            cfg=cfg,
            model_choice=model_choice,
            embed_mode="fast",
            replace_previous=True,
            actor=actor,
        )
        return jsonify({"success": True, "case_id": case_id, "ingest": res, "job_id": job_id}), 202
    except FileNotFoundError as fnf:
        return jsonify({"error": str(fnf)}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@api_bp.route("/samples/<sample_name>", methods=["GET"])
@login_required
def download_sample_log(sample_name: str):
    """Generate a clean downloadable sample log file for users without local log files."""
    from datetime import timedelta

    base_dt = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    if sample_name == "sample_nginx.log":
        lines = [
            f'10.1.0.{10 + (i % 4)} - - [{(base_dt + timedelta(seconds=i * 20)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /api/items?id={i} HTTP/1.1" 200 1240 "-" "Mozilla/5.0"'
            for i in range(28)
        ]
        atk = base_dt + timedelta(minutes=12)
        lines.extend([
            f'185.220.101.45 - - [{atk.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /.env HTTP/1.1" 404 162 "-" "curl/8.4.0"',
            f'185.220.101.45 - - [{(atk + timedelta(seconds=4)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /api/download?file=../../etc/shadow HTTP/1.1" 500 512 "-" "sqlmap/1.7"',
            f'185.220.101.45 - - [{(atk + timedelta(seconds=9)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] "POST /api/export HTTP/1.1" 200 15400000 "-" "curl/8.4.0"',
        ])
        content = "\n".join(lines) + "\n"
    elif sample_name == "sample_api_errors.jsonl":
        lines = [
            json.dumps({
                "timestamp": (base_dt + timedelta(seconds=i * 15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "host": "orders-api-01", "user": "svc-orders", "src_ip": "10.20.1.5",
                "event_type": "NETWORK_CONNECTION", "message": f"POST /orders status=200 latency_ms={18 + i % 6}",
            })
            for i in range(28)
        ]
        t = base_dt + timedelta(minutes=10)
        lines.extend([
            json.dumps({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "orders-api-01", "user": "svc-orders", "src_ip": "10.20.1.5", "event_type": "SERVICE_ERROR", "message": "FATAL: deadlock detected status=500"}),
            json.dumps({"timestamp": (t + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "orders-api-01", "user": "svc-orders", "src_ip": "10.20.1.5", "event_type": "SERVICE_ERROR", "message": "POST /orders status=503 connection refused pool exhausted"}),
            json.dumps({"timestamp": (t + timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "orders-api-01", "user": "svc-orders", "src_ip": "10.20.1.5", "event_type": "SERVICE_ERROR", "message": "OOMKilled container orders-api-01 CrashLoopBackOff"}),
        ])
        content = "\n".join(lines) + "\n"
    elif sample_name == "sample_payments.csv":
        lines = ["timestamp,host,user,src_ip,event_type,message"]
        for i in range(28):
            ts = (base_dt + timedelta(seconds=i * 20)).strftime("%Y-%m-%dT%H:%M:%SZ")
            lines.append(f"{ts},pay-gateway,cust_{200 + i % 5},10.50.1.{10 + i % 5},LOGIN_SUCCESS,Normal mobile wallet login")
        t = base_dt + timedelta(minutes=14)
        lines.extend([
            f"{t.strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway,cust_202,198.51.100.77,AUTH_FAILURE,Failed password for cust_202",
            f"{(t + timedelta(seconds=4)).strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway,cust_202,198.51.100.77,AUTH_FAILURE,Failed password for cust_202",
            f"{(t + timedelta(seconds=8)).strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway,cust_202,198.51.100.77,AUTH_SUCCESS,Login succeeded for cust_202 from 198.51.100.77",
            f"{(t + timedelta(seconds=15)).strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway,cust_202,198.51.100.77,DATA_TRANSFER,high_value_transfer wire_transfer bytes=25000000",
        ])
        content = "\n".join(lines) + "\n"
    else:
        return jsonify({"error": "Unknown sample"}), 404

    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment; filename={sample_name}"},
    )


# ---------------------------------------------------------------------------
# Incident Report Export
# ---------------------------------------------------------------------------

@api_bp.route("/incidents/<int:incident_id>/export", methods=["GET"])
@login_required
def export_incident(incident_id: int):
    """Export reviewable incident report."""
    repo = _get_repo()
    with repo.connection() as conn:
        inc = conn.execute("SELECT * FROM incident WHERE incident_id = ?;", (incident_id,)).fetchone()
        if not inc:
            return jsonify({"error": "Not found"}), 404

        events = conn.execute(
            """
            SELECT ie.stage, le.ts_utc, le.host, le.user, le.message,
                   ec.label AS classification, ec.reason
            FROM incident_event ie
            JOIN log_event le ON ie.event_id = le.event_id
            LEFT JOIN event_classification ec ON ie.event_id = ec.event_id
            WHERE ie.incident_id = ?
            ORDER BY le.ts_utc ASC;
            """,
            (incident_id,),
        ).fetchall()

        assets = conn.execute(
            "SELECT * FROM incident_asset WHERE incident_id = ?;",
            (incident_id,),
        ).fetchall()

    return jsonify({
        "incident": dict(inc),
        "events": [dict(e) for e in events],
        "assets": [dict(a) for a in assets],
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "disclaimer": (
            "PROBABLE INTERPRETATION ONLY — requires human investigator validation (PRD §1.3)."
        ),
    })
