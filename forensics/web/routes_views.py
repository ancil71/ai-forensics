"""
forensics.web.routes_views – HTML View routes for Investigation Dashboard.

PRD §10.1:
- Login / Logout
- Case Overview
- Evidence Import
- Incidents List
- Incident Detail (interactive timeline + attack-path graph)
- Event Explorer (pagination, literal search)
- Event Detail (raw log, hash check, sequence info)
- Model Info
- Audit Log (admin only)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from forensics.web.auth import login_required, role_required
from forensics.ingest.live_collector import discover_real_local_logs
from forensics.web.queries import get_case_analytics, resolve_case_and_run

views_bp = Blueprint("views", __name__)


def _get_repo():
    return current_app.extensions["db_repo"]


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

@views_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("views.overview"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        repo = _get_repo()
        with repo.connection() as conn:
            cur = conn.execute(
                "SELECT user_id, username, pw_hash, role FROM app_user WHERE username = ?;",
                (username,),
            )
            user = cur.fetchone()

        if user and check_password_hash(user["pw_hash"], password):
            session.clear()
            session["user_id"] = user["user_id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            # Record login in audit_log
            with repo.connection() as conn:
                repo.insert_audit_log(
                    actor=username,
                    action="USER_LOGIN",
                    detail=f"User '{username}' logged in successfully with role '{user['role']}'",
                    conn=conn,
                )

            next_page = request.args.get("next")
            return redirect(next_page or url_for("views.overview"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@views_bp.route("/logout")
def logout():
    username = session.get("username", "anonymous")
    repo = _get_repo()
    try:
        with repo.connection() as conn:
            repo.insert_audit_log(
                actor=username,
                action="USER_LOGOUT",
                detail=f"User '{username}' logged out",
                conn=conn,
            )
    except Exception:
        pass

    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("views.login"))


# ---------------------------------------------------------------------------
# Case Switching & Dashboard Overview
# ---------------------------------------------------------------------------

@views_bp.route("/switch-case")
@login_required
def switch_case():
    case_id = request.args.get("case_id", "").strip()
    if case_id:
        session["active_case_id"] = case_id
    next_url = request.args.get("next") or url_for("views.overview")
    return redirect(next_url)


@views_bp.route("/")
@views_bp.route("/overview")
@login_required
def overview():
    repo = _get_repo()
    req_case = request.args.get("case_id")
    if req_case:
        session["active_case_id"] = req_case

    with repo.connection() as conn:
        ctx = resolve_case_and_run(
            conn,
            requested_case=req_case,
            requested_run=request.args.get("run_id"),
            session_case=session.get("active_case_id"),
        )
        active_case = ctx["active_case"]
        active_run = ctx["active_run"]
        if active_case:
            session["active_case_id"] = active_case

        case_where = "WHERE ls.case_id = ?" if active_case else ""
        case_params: List[Any] = [active_case] if active_case else []

        total_events = conn.execute(
            f"""
            SELECT COUNT(*) AS c
            FROM log_event le
            JOIN log_source ls ON le.source_id = ls.source_id
            {case_where};
            """,
            case_params,
        ).fetchone()["c"]

        # Classification counts strictly scoped to active_case & active_run
        cls_conds: List[str] = []
        cls_params: List[Any] = []
        if active_case:
            cls_conds.append("ls.case_id = ?")
            cls_params.append(active_case)
        if active_run:
            cls_conds.append("ec.run_id = ?")
            cls_params.append(active_run)
        cls_where = ("WHERE " + " AND ".join(cls_conds)) if cls_conds else ""

        cls_rows = conn.execute(
            f"""
            SELECT ec.label, COUNT(DISTINCT ec.event_id) AS c
            FROM event_classification ec
            JOIN log_event le ON ec.event_id = le.event_id
            JOIN log_source ls ON le.source_id = ls.source_id
            {cls_where}
            GROUP BY ec.label;
            """,
            cls_params,
        ).fetchall()
        cls_map = {r["label"]: r["c"] for r in cls_rows}
        suspicious = cls_map.get("suspicious", 0)
        malicious = cls_map.get("potentially_malicious", 0)

        # Incidents strictly scoped to active_case & active_run
        inc_conds: List[str] = []
        inc_params: List[Any] = []
        if active_case:
            inc_conds.append("case_id = ?")
            inc_params.append(active_case)
        if active_run:
            inc_conds.append("run_id = ?")
            inc_params.append(active_run)
        inc_where = ("WHERE " + " AND ".join(inc_conds)) if inc_conds else ""

        inc_rows = conn.execute(
            f"SELECT severity, COUNT(*) AS c FROM incident {inc_where} GROUP BY severity;",
            inc_params,
        ).fetchall()
        severity_counts = {r["severity"]: r["c"] for r in inc_rows if r["severity"]}
        total_incidents = sum(severity_counts.values())

        recent_incidents = conn.execute(
            f"""
            SELECT i.incident_id, i.title, i.severity, i.risk_score, i.confidence_score,
                   i.status, i.start_ts, i.end_ts, COUNT(ie.event_id) AS event_count
            FROM incident i
            LEFT JOIN incident_event ie ON i.incident_id = ie.incident_id
            {inc_where.replace('case_id', 'i.case_id').replace('run_id', 'i.run_id')}
            GROUP BY i.incident_id
            ORDER BY i.risk_score DESC
            LIMIT 8;
            """,
            inc_params,
        ).fetchall()

        sources = conn.execute(
            f"""
            SELECT ls.*, COUNT(le.event_id) AS event_count
            FROM log_source ls
            LEFT JOIN log_event le ON ls.source_id = le.source_id
            {case_where}
            GROUP BY ls.source_id
            ORDER BY ls.imported_at DESC;
            """,
            case_params,
        ).fetchall()

        analytics = get_case_analytics(conn, active_case, active_run)

    return render_template(
        "overview.html",
        total_events=total_events,
        suspicious_count=suspicious,
        malicious_count=malicious,
        total_incidents=total_incidents,
        severity_counts=severity_counts,
        recent_incidents=[dict(r) for r in recent_incidents],
        sources=[dict(s) for s in sources],
        active_case=active_case,
        active_run=active_run,
        cases=ctx["cases"],
        runs=ctx["runs"],
        analytics=analytics,
    )


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

@views_bp.route("/incidents")
@login_required
def incidents():
    repo = _get_repo()
    severity = request.args.get("severity")
    status = request.args.get("status")
    search = request.args.get("search", "").strip()
    req_case = request.args.get("case_id")
    req_run = request.args.get("run_id")

    with repo.connection() as conn:
        ctx = resolve_case_and_run(
            conn,
            requested_case=req_case,
            requested_run=req_run,
            session_case=session.get("active_case_id"),
        )
        active_case = ctx["active_case"]
        active_run = ctx["active_run"] if req_run != "all" else None

        conditions = []
        params: List[Any] = []
        if active_case:
            conditions.append("i.case_id = ?")
            params.append(active_case)
        if active_run:
            conditions.append("i.run_id = ?")
            params.append(active_run)
        if severity:
            conditions.append("i.severity = ?")
            params.append(severity)
        if status:
            conditions.append("i.status = ?")
            params.append(status)
        if search:
            conditions.append("(i.title LIKE ? OR i.summary LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%"])

        where_sql = ("WHERE " + " AND ".join(conditions)) if conditions else ""

        rows = conn.execute(
            f"""
            SELECT i.incident_id, i.run_id, i.case_id, i.title, i.start_ts, i.end_ts,
                   i.severity, i.risk_score, i.confidence_score, i.status, i.summary,
                   COUNT(ie.event_id) AS event_count
            FROM incident i
            LEFT JOIN incident_event ie ON i.incident_id = ie.incident_id
            {where_sql}
            GROUP BY i.incident_id
            ORDER BY
                CASE i.severity
                    WHEN 'critical' THEN 1
                    WHEN 'high' THEN 2
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 4
                    ELSE 5
                END ASC,
                i.risk_score DESC;
            """,
            params,
        ).fetchall()

    return render_template(
        "incidents.html",
        incidents=[dict(r) for r in rows],
        current_severity=severity,
        current_status=status,
        search=search,
        active_case=active_case,
        active_run=active_run,
        runs=ctx["runs"],
    )


@views_bp.route("/incidents/<int:incident_id>")
@login_required
def incident_detail(incident_id: int):
    repo = _get_repo()
    with repo.connection() as conn:
        inc = conn.execute("SELECT * FROM incident WHERE incident_id = ?;", (incident_id,)).fetchone()
        if not inc:
            flash("Incident not found", "error")
            return redirect(url_for("views.incidents"))

        # Timeline (join classification strictly by the incident's own run_id)
        timeline = conn.execute(
            """
            SELECT ie.stage, ie.stage_order, le.event_id, le.ts_utc, le.host,
                   le.user, le.src_ip, le.dst_ip, le.event_type, le.message,
                   ec.label AS classification, ec.reason
            FROM incident_event ie
            JOIN log_event le ON ie.event_id = le.event_id
            LEFT JOIN event_classification ec
                   ON ie.event_id = ec.event_id AND ec.run_id = ?
            WHERE ie.incident_id = ?
            ORDER BY le.ts_utc ASC, le.event_id ASC;
            """,
            (inc["run_id"], incident_id),
        ).fetchall()

        # Assets
        assets = conn.execute(
            "SELECT * FROM incident_asset WHERE incident_id = ? ORDER BY asset_type;",
            (incident_id,),
        ).fetchall()

        # Reviews
        reviews = conn.execute(
            "SELECT * FROM investigator_review WHERE incident_id = ? ORDER BY created_at DESC;",
            (incident_id,),
        ).fetchall()

    # Load structured explanation artifact if available
    exp_file = Path("outputs/assess") / f"incident_{incident_id}" / "explanation.json"
    assessment = {}
    if exp_file.is_file():
        try:
            assessment = json.loads(exp_file.read_text(encoding="utf-8"))
        except Exception:
            pass

    return render_template(
        "incident_detail.html",
        incident=dict(inc),
        timeline=[dict(t) for t in timeline],
        assets=[dict(a) for a in assets],
        reviews=[dict(r) for r in reviews],
        assessment=assessment,
    )


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

@views_bp.route("/events")
@login_required
def events():
    repo = _get_repo()
    page = max(1, int(request.args.get("page", 1)))
    limit = 50
    offset = (page - 1) * limit

    search = request.args.get("search", "").strip()
    classification = request.args.get("classification")
    host = request.args.get("host")
    user = request.args.get("user")
    anomalies_only = request.args.get("anomalies_only") == "1"

    with repo.connection() as conn:
        ctx = resolve_case_and_run(
            conn,
            requested_case=request.args.get("case_id"),
            requested_run=request.args.get("run_id"),
            session_case=session.get("active_case_id"),
        )
        active_case = ctx["active_case"]
        active_run = ctx["active_run"]

        conditions = []
        params: List[Any] = []

        if active_case:
            conditions.append("ls.case_id = ?")
            params.append(active_case)
        if search:
            conditions.append("(le.message LIKE ? OR le.raw_log LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%"])
        if classification:
            conditions.append("ec.label = ?")
            params.append(classification)
        elif anomalies_only:
            conditions.append("ec.label IN ('suspicious', 'potentially_malicious')")
        if host:
            conditions.append("le.host = ?")
            params.append(host)
        if user:
            conditions.append("le.user = ?")
            params.append(user)

        where_sql = ("WHERE " + " AND ".join(conditions)) if conditions else ""

        ec_join = "LEFT JOIN event_classification ec ON le.event_id = ec.event_id"
        ec_params: List[Any] = []
        if active_run:
            ec_join += " AND ec.run_id = ?"
            ec_params.append(active_run)

        count_q = f"""
            SELECT COUNT(DISTINCT le.event_id) AS total
            FROM log_event le
            JOIN log_source ls ON le.source_id = ls.source_id
            {ec_join}
            {where_sql};
        """
        total = conn.execute(count_q, ec_params + params).fetchone()["total"]

        data_q = f"""
            SELECT le.event_id, le.ts_utc, le.host, le.user, le.src_ip,
                   le.event_type, le.message, ls.system_name,
                   ec.label AS classification, ec.reason, ec.attributed_score
            FROM log_event le
            JOIN log_source ls ON le.source_id = ls.source_id
            {ec_join}
            {where_sql}
            GROUP BY le.event_id
            ORDER BY le.ts_utc ASC, le.event_id ASC
            LIMIT ? OFFSET ?;
        """
        rows = conn.execute(data_q, ec_params + params + [limit, offset]).fetchall()

    return render_template(
        "events.html",
        events=[dict(r) for r in rows],
        page=page,
        total=total,
        pages=max(1, (total + limit - 1) // limit),
        search=search,
        current_classification=classification,
        anomalies_only=anomalies_only,
        active_case=active_case,
        active_run=active_run,
    )


@views_bp.route("/events/<int:event_id>")
@login_required
def event_detail(event_id: int):
    repo = _get_repo()
    with repo.connection() as conn:
        ev = conn.execute(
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

        if not ev:
            flash("Event not found", "error")
            return redirect(url_for("views.events"))

        ev_dict = dict(ev)

        # Integrity verification
        import hashlib
        raw_log = ev_dict.get("raw_log", "")
        computed = hashlib.sha256(raw_log.encode("utf-8")).hexdigest()
        is_valid = (computed == ev_dict.get("raw_sha256"))

        # Incident link
        inc = conn.execute(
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
    if ev_dict.get("rule_hits_json"):
        try:
            rule_hits = json.loads(ev_dict["rule_hits_json"])
        except Exception:
            pass

    return render_template(
        "event_detail.html",
        event=ev_dict,
        rule_hits=rule_hits,
        integrity_valid=is_valid,
        computed_sha256=computed,
        incident=dict(inc) if inc else None,
    )


# ---------------------------------------------------------------------------
# Evidence Import
# ---------------------------------------------------------------------------

@views_bp.route("/evidence")
@login_required
def evidence():
    repo = _get_repo()
    with repo.connection() as conn:
        ctx = resolve_case_and_run(
            conn,
            requested_case=request.args.get("case_id"),
            session_case=session.get("active_case_id"),
        )
        sources = conn.execute(
            """
            SELECT ls.*, COUNT(le.event_id) AS event_count
            FROM log_source ls
            LEFT JOIN log_event le ON ls.source_id = le.source_id
            GROUP BY ls.source_id
            ORDER BY ls.imported_at DESC;
            """
        ).fetchall()
    return render_template(
        "evidence.html",
        sources=[dict(s) for s in sources],
        cases=ctx["cases"],
        active_case=ctx["active_case"],
        local_paths=discover_real_local_logs(),
    )


# ---------------------------------------------------------------------------
# Models & Limitations
# ---------------------------------------------------------------------------

@views_bp.route("/models")
@login_required
def models():
    repo = _get_repo()
    with repo.connection() as conn:
        models_list = conn.execute(
            "SELECT * FROM model_registry ORDER BY trained_at DESC;"
        ).fetchall()

    return render_template(
        "models.html",
        models=[dict(m) for m in models_list],
    )


# ---------------------------------------------------------------------------
# Audit Log (Admin Only)
# ---------------------------------------------------------------------------

@views_bp.route("/audit")
@login_required
@role_required(["admin"])
def audit():
    repo = _get_repo()
    with repo.connection() as conn:
        logs = conn.execute(
            "SELECT * FROM audit_log ORDER BY ts DESC LIMIT 200;"
        ).fetchall()
    return render_template("audit.html", logs=[dict(l) for l in logs])


# ---------------------------------------------------------------------------
# Report Export
# ---------------------------------------------------------------------------

@views_bp.route("/incidents/<int:incident_id>/export_html")
@login_required
def export_html(incident_id: int):
    repo = _get_repo()
    with repo.connection() as conn:
        inc = conn.execute("SELECT * FROM incident WHERE incident_id = ?;", (incident_id,)).fetchone()
        if not inc:
            flash("Incident not found", "error")
            return redirect(url_for("views.incidents"))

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

        reviews = conn.execute(
            "SELECT * FROM investigator_review WHERE incident_id = ? ORDER BY created_at DESC;",
            (incident_id,),
        ).fetchall()

    exp_file = Path("outputs/assess") / f"incident_{incident_id}" / "explanation.json"
    assessment = {}
    if exp_file.is_file():
        try:
            assessment = json.loads(exp_file.read_text(encoding="utf-8"))
        except Exception:
            pass

    return render_template(
        "report_export.html",
        incident=dict(inc),
        events=[dict(e) for e in events],
        assets=[dict(a) for a in assets],
        reviews=[dict(r) for r in reviews],
        assessment=assessment,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )
