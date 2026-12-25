"""
forensics.web.app – Flask application factory.

PRD Phase 10:
Investigation Dashboard and JSON API.
- Local, investigator-facing platform.
- Role-based security (investigator, analyst, admin).
- Autoescaped Jinja templates (never render raw attacker log text as HTML).
- Parameterized SQL only.
- Strict session cookie flags (HttpOnly, SameSite='Lax').
"""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Optional

from flask import Flask, g, session
from forensics.config import load_config, resolve_path
from forensics.db.repository import DatabaseRepository
from forensics.web.auth import get_current_user, init_default_users


def create_app(
    config: Optional[Dict[str, Any]] = None,
    db_repo: Optional[DatabaseRepository] = None,
    test_config: Optional[Dict[str, Any]] = None,
) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(
        __name__,
        static_folder="static",
        template_folder="templates",
    )

    # 1. Configuration loading
    if config is None:
        try:
            config = load_config("configs/default.yaml")
        except Exception:
            config = {}

    web_cfg = config.get("web", {})
    secret_key_env = web_cfg.get("secret_key_env", "FORENSICS_SECRET_KEY")
    secret_key = os.environ.get(secret_key_env) or config.get("secret_key") or "dev-insecure-forensic-key-384"

    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,  # Localhost HTTP
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=100 * 1024 * 1024,  # 100 MB upload limit
        TEMPLATES_AUTO_RELOAD=True,
        FORENSICS_CONFIG=config,
    )

    if test_config:
        app.config.update(test_config)

    # 2. Database Repository setup
    if db_repo is None:
        db_path = resolve_path(config, "db") if config else Path("forensics/db/forensics.db")
        db_repo = DatabaseRepository(db_path)

    app.extensions["db_repo"] = db_repo

    # Initialize default administrative and investigator accounts
    init_default_users(db_repo)

    # 3. CSRF Protection
    @app.before_request
    def ensure_csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(24)

    # 4. Context Processors & Template Helpers
    @app.context_processor
    def inject_template_globals():
        # Model info for persistent banner
        model_version = "LogDLR-T (Transformer Autoencoder + GRL)"
        threshold_info = "Adaptive Thresholding"
        cases_list = []
        active_case = session.get("active_case_id")
        try:
            from forensics.web.queries import list_cases
            with db_repo.connection() as conn:
                cases_list = list_cases(conn)
                if (not active_case or active_case not in {c["case_id"] for c in cases_list}) and cases_list:
                    active_case = cases_list[0]["case_id"]
                m_row = conn.execute(
                    "SELECT model_version, model_type, threshold FROM model_registry ORDER BY trained_at DESC LIMIT 1;"
                ).fetchone()
                if m_row:
                    model_version = f"{m_row['model_type']} ({m_row['model_version']})"
                    if m_row["threshold"] is not None:
                        threshold_info = f"Threshold = {m_row['threshold']:.4f}"
        except Exception:
            pass

        return {
            "current_user": get_current_user(db_repo),
            "csrf_token": session.get("csrf_token", ""),
            "model_version": model_version,
            "threshold_info": threshold_info,
            "all_cases": cases_list,
            "active_case_id": active_case,
            "forensic_notice": (
                "INVESTIGATION LEAD ONLY — NOT PROOF OF AN ATTACK (PRD §1.3). "
                "Human investigator validation required."
            ),
        }

    # 5. Register Blueprints
    from forensics.web.routes_views import views_bp
    from forensics.web.routes_api import api_bp

    app.register_blueprint(views_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    return app
