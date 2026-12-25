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
# Dashboard Overview
# ---------------------------------------------------------------------------

@views_bp.route("/")
@views_bp.route("/overview")
@login_required
def overview():
    repo = _get_repo()
    with repo.connection() as conn:
        # Counters
        total_events = conn.execute("SELECT COUNT(*) AS c FROM log_event;").fetchone()["c"]
        suspicious = conn.execute("SELECT COUNT(*) AS c FROM event_classification WHERE label = 'suspicious';").fetchone()["c"]
        malicious = conn.execute("SELECT COUNT(*) AS c FROM event_classification WHERE label = 'potentially_malicious';").fetchone()["c"]

        # Incidents by severity
        inc_rows = conn.execute("SELECT severity, COUNT(*) AS c FROM incident GROUP BY severity;").fetchall()
        severity_counts = {r["severity"]: r["c"] for r in inc_rows if r["severity"]}
        total_incidents = sum(severity_counts.values())

        # Recent incidents
        recent_incidents = conn.execute(
            """
            SELECT incident_id, title, severity, risk_score, confidence_score, status, start_ts, end_ts
            FROM incident
            ORDER BY risk_score DESC
            LIMIT 5;
            """
        ).fetchall()

        # Sources
        sources = conn.execute("SELECT * FROM log_source ORDER BY imported_at DESC;").fetchall()

    return render_template(
        "overview.html",
        total_events=total_events,
        suspicious_count=suspicious,
        malicious_count=malicious,
        total_incidents=total_incidents,
        severity_counts=severity_counts,
        recent_incidents=[dict(r) for r in recent_incidents],
        sources=[dict(s) for s in sources],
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

    conditions = []
    params: List[Any] = []
    if severity:
        conditions.append("severity = ?")
        params.append(severity)
    if status:
        conditions.append("status = ?")
        params.append(status)

    where_sql = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    with repo.connection() as conn:
        rows = conn.execute(
            f"""
            SELECT incident_id, run_id, case_id, title, start_ts, end_ts,
                   severity, risk_score, confidence_score, status, summary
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
        ).fetchall()

    return render_template(
        "incidents.html",
        incidents=[dict(r) for r in rows],
        current_severity=severity,
        current_status=status,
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

        # Timeline
        timeline = conn.execute(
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

    conditions = []
    params: List[Any] = []

    if search:
        conditions.append("(le.message LIKE ? OR le.raw_log LIKE ?)")
        params.extend([f"%{search}%", f"%{search}%"])
    if classification:
        conditions.append("ec.label = ?")
        params.append(classification)
    if host:
        conditions.append("le.host = ?")
        params.append(host)
    if user:
        conditions.append("le.user = ?")
        params.append(user)

    where_sql = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    with repo.connection() as conn:
        count_q = f"""
            SELECT COUNT(*) AS total
            FROM log_event le
            LEFT JOIN event_classification ec ON le.event_id = ec.event_id
            {where_sql};
        """
        total = conn.execute(count_q, params).fetchone()["total"]

        data_q = f"""
            SELECT le.event_id, le.ts_utc, le.host, le.user, le.src_ip,
                   le.event_type, le.message, ec.label AS classification,
                   ec.reason, ec.attributed_score
            FROM log_event le
            LEFT JOIN event_classification ec ON le.event_id = ec.event_id
            {where_sql}
            ORDER BY le.ts_utc ASC, le.event_id ASC
            LIMIT ? OFFSET ?;
        """
        rows = conn.execute(data_q, params + [limit, offset]).fetchall()

    return render_template(
        "events.html",
        events=[dict(r) for r in rows],
        page=page,
        total=total,
        pages=(total + limit - 1) // limit,
        search=search,
        current_classification=classification,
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
            WHERE le.event_id = ?;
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
            WHERE ie.event_id = ?;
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
        sources = conn.execute(
            "SELECT * FROM log_source ORDER BY imported_at DESC;"
        ).fetchall()
    return render_template("evidence.html", sources=[dict(s) for s in sources])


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
