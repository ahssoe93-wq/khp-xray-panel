"""KHP Xray Panel — login sessions, password hashing, roles.

Flask session (signed cookie) based. Roles: admin / reseller / viewer.
First-run setup is done when no user exists at all.
"""
from __future__ import annotations

from functools import wraps

from flask import session, jsonify, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

ROLES = ("admin", "reseller", "viewer")


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    if not password_hash or not password:
        return False
    try:
        return check_password_hash(password_hash, password)
    except (ValueError, TypeError):
        return False


def is_setup_done(conn) -> bool:
    """True once at least one user (the setup admin) exists."""
    from . import db as dbmod
    return dbmod.count_users(conn) > 0


def login_user(user: dict) -> None:
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user.get("role", "viewer")


def logout_user() -> None:
    session.clear()


def current_user(conn):
    """Return the logged-in user dict, or None."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    from . import db as dbmod
    user = dbmod.get_user_by_id(conn, user_id)
    if user is None:
        session.clear()
    return user


def _unauthorised():
    return jsonify({"ok": False, "error": "login required"}), 401


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            # API callers get JSON; page loads get a redirect.
            from flask import request
            if request.path.startswith("/api/"):
                return _unauthorised()
            return redirect(url_for("login_page"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if session.get("role") not in roles:
                from flask import request
                if request.path.startswith("/api/"):
                    return jsonify({"ok": False, "error": "forbidden"}), 403
                return redirect(url_for("login_page"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


def can_write_keys(role: str) -> bool:
    return role in ("admin", "reseller")


def can_admin(role: str) -> bool:
    return role == "admin"
