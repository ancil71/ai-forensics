"""
forensics.web.auth – User authentication, password hashing, and role-based access control.

PRD §10.4 Security:
- Password hashing with werkzeug.security (scrypt/pbkdf2).
- Session cookies with HttpOnly, SameSite='Lax'.
- Roles: 'investigator', 'analyst', 'admin'.
- Audit logging for login events.
"""

from __future__ import annotations

import functools
import logging
from typing import Any, Callable, Dict, List, Optional

from flask import (
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

logger = logging.getLogger(__name__)


def init_default_users(db_repo) -> None:
    """
    Ensure default administrative and investigator accounts exist.
    Default credentials for initial setup:
      - admin / Admin123! (role: admin)
      - investigator / Investigate123! (role: investigator)
      - analyst / Analyst123! (role: analyst)
    """
    default_accounts = [
        ("admin", "Admin123!", "admin"),
        ("investigator", "Investigate123!", "investigator"),
        ("analyst", "Analyst123!", "analyst"),
    ]

    with db_repo.connection() as conn:
        for username, password, role in default_accounts:
            cur = conn.execute(
                "SELECT user_id FROM app_user WHERE username = ?;",
                (username,),
            )
            if not cur.fetchone():
                pw_hash = generate_password_hash(password)
                conn.execute(
                    "INSERT INTO app_user (username, pw_hash, role) VALUES (?, ?, ?);",
                    (username, pw_hash, role),
                )
                logger.info("Initialized default user '%s' with role '%s'", username, role)


def get_current_user(db_repo) -> Optional[Dict[str, Any]]:
    """Retrieve the currently authenticated user from the database."""
    user_id = session.get("user_id")
    if not user_id:
        return None

    with db_repo.connection() as conn:
        cur = conn.execute(
            "SELECT user_id, username, role FROM app_user WHERE user_id = ?;",
            (user_id,),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def login_required(view_func: Callable) -> Callable:
    """Decorator ensuring the user is logged in."""
    @functools.wraps(view_func)
    def wrapped_view(*args: Any, **kwargs: Any):
        if not session.get("user_id"):
            if request.path.startswith("/api/"):
                return {"error": "Authentication required"}, 401
            return redirect(url_for("views.login", next=request.path))
        return view_func(*args, **kwargs)
    return wrapped_view


def role_required(allowed_roles: List[str]) -> Callable:
    """Decorator restricting view access to specific roles."""
    def decorator(view_func: Callable) -> Callable:
        @functools.wraps(view_func)
        def wrapped_view(*args: Any, **kwargs: Any):
            if not session.get("user_id"):
                if request.path.startswith("/api/"):
                    return {"error": "Authentication required"}, 401
                return redirect(url_for("views.login", next=request.path))

            user_role = session.get("role")
            if user_role not in allowed_roles:
                if request.path.startswith("/api/"):
                    return {"error": "Forbidden: insufficient permissions"}, 403
                abort(403)
            return view_func(*args, **kwargs)
        return wrapped_view
    return decorator
