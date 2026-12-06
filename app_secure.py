"""Security wrapper for the legacy Platform B Flask application.

This module hardens the deployed runtime without rewriting the historical app.py
provenance file. Production startup should target: app_secure:app
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

import app as app_module
from azure.identity import DefaultAzureCredential
from azure.storage.blob import BlobServiceClient
from flask import abort, redirect, render_template_string, request, session
from werkzeug.security import check_password_hash

app = app_module.app


def _required_secret(name: str, min_length: int) -> str:
    value = os.environ.get(name, "").strip()
    blocked = {
        "temporary-dev-secret-change-me",
        "ChangeMeNow123",
        "changeme",
        "password",
        "secret",
    }
    if not value or len(value) < min_length or value in blocked:
        raise RuntimeError(
            f"{name} must be explicitly configured with a non-default value "
            f"of at least {min_length} characters."
        )
    return value


# Fail closed on session-secret configuration.
app.secret_key = _required_secret("FLASK_SECRET_KEY", 32)
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
    PREFERRED_URL_SCHEME="https",
)

# Prefer password hashes over raw shared passwords during the migration to Entra.
_SITE_PASSWORD_HASH = os.environ.get("COBITCHAIN_SITE_PASSWORD_HASH", "").strip()
_SITE_PASSWORD_RAW = os.environ.get("COBITCHAIN_SITE_PASSWORD", "").strip()
if not _SITE_PASSWORD_HASH:
    _SITE_PASSWORD_RAW = _required_secret("COBITCHAIN_SITE_PASSWORD", 20)

# Prefer managed identity for Blob Storage. The historical connection-string path
# remains temporarily supported while the Azure role assignment is migrated.
_STORAGE_ACCOUNT_URL = os.environ.get("AZURE_STORAGE_ACCOUNT_URL", "").strip()
_CONTAINER_NAME = os.environ.get("AZURE_STORAGE_CONTAINER", "cobitchain-evidence")
_IS_AZURE = bool(os.environ.get("WEBSITE_HOSTNAME") or os.environ.get("WEBSITE_INSTANCE_ID"))

if _STORAGE_ACCOUNT_URL:
    credential = DefaultAzureCredential(exclude_interactive_browser_credential=True)
    blob_service_client = BlobServiceClient(
        account_url=_STORAGE_ACCOUNT_URL,
        credential=credential,
    )
    app_module.blob_service_client = blob_service_client
    app_module.container_client = blob_service_client.get_container_client(_CONTAINER_NAME)
elif _IS_AZURE and not os.environ.get("AZURE_STORAGE_CONNECTION_STRING", "").strip():
    raise RuntimeError(
        "Azure runtime has no storage authentication configured. Set "
        "AZURE_STORAGE_ACCOUNT_URL for managed identity (preferred), or retain an "
        "approved connection string only during the migration."
    )


_ACCESS_TEMPLATE = """
<!doctype html>
<html>
<head>
    <title>Platform B Private Access</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {margin:0;min-height:100vh;font-family:Arial,sans-serif;background:#050b16;
              color:white;display:flex;align-items:center;justify-content:center}
        .card {width:410px;max-width:92%;background:#081426;border:1px solid #58a6ff;
               border-radius:20px;padding:34px}
        input,button {width:100%;box-sizing:border-box;padding:14px;border-radius:10px;
                      margin-top:12px}
        input {background:#07111f;color:white;border:1px solid #284766}
        button {border:0;background:#1f6feb;color:white;font-weight:700;cursor:pointer}
        .error {color:#ff7b72;margin-top:12px}
        .note {color:#8ea3ba;font-size:12px;margin-top:18px}
    </style>
</head>
<body>
<div class="card">
    <h1>Platform B</h1>
    <p>Private research/prototype access.</p>
    <form method="POST">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
        <input type="password" name="password" autocomplete="current-password"
               placeholder="Access password" autofocus>
        <button type="submit">Enter</button>
    </form>
    {% if error %}<div class="error">{{ error }}</div>{% endif %}
    <div class="note">Access is restricted. Microsoft Entra authentication is the target state.</div>
</div>
</body>
</html>
"""


def _csrf_token() -> str:
    token = session.get("_login_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_login_csrf"] = token
    return token


def _password_ok(candidate: str) -> bool:
    if _SITE_PASSWORD_HASH:
        return check_password_hash(_SITE_PASSWORD_HASH, candidate)
    return secrets.compare_digest(candidate, _SITE_PASSWORD_RAW)


# Transitional in-memory brute-force protection until Entra/Easy Auth is enabled.
# This is intentionally conservative and does not claim distributed rate limiting.
_LOGIN_FAILURES = defaultdict(deque)
_LOGIN_FAILURES_LOCK = threading.Lock()
_LOGIN_WINDOW_SECONDS = 15 * 60
_LOGIN_MAX_FAILURES = 5


def _login_key() -> str:
    return request.remote_addr or "unknown"


def _prune_failures(key: str, now: float) -> deque:
    failures = _LOGIN_FAILURES[key]
    cutoff = now - _LOGIN_WINDOW_SECONDS
    while failures and failures[0] < cutoff:
        failures.popleft()
    return failures


def _login_blocked(key: str) -> bool:
    now = time.monotonic()
    with _LOGIN_FAILURES_LOCK:
        return len(_prune_failures(key, now)) >= _LOGIN_MAX_FAILURES


def _record_login_failure(key: str) -> None:
    now = time.monotonic()
    with _LOGIN_FAILURES_LOCK:
        failures = _prune_failures(key, now)
        failures.append(now)


def _clear_login_failures(key: str) -> None:
    with _LOGIN_FAILURES_LOCK:
        _LOGIN_FAILURES.pop(key, None)


def secure_site_access():
    error = None
    token = _csrf_token()
    if request.method == "POST":
        key = _login_key()
        if _login_blocked(key):
            return render_template_string(
                _ACCESS_TEMPLATE,
                error="Too many failed attempts. Try again later.",
                csrf_token=token,
            ), 429

        supplied = request.form.get("csrf_token", "")
        expected = session.get("_login_csrf", "")
        if not expected or not secrets.compare_digest(supplied, expected):
            abort(400)
        if _password_ok(request.form.get("password", "")):
            _clear_login_failures(key)
            session.clear()
            session.permanent = True
            # Keep the historical session key because app.py's before_request gate
            # uses it; the authentication implementation is replaced here.
            session["cobitchain_authenticated"] = True
            return redirect("/")
        _record_login_failure(key)
        error = "Invalid password."

    return render_template_string(_ACCESS_TEMPLATE, error=error, csrf_token=token)


# Replace only the legacy login handler; preserve route identity and the rest of
# the historical application for provenance.
app.view_functions["cobitchain_site_access"] = secure_site_access


@app.after_request
def security_headers(response):
    response.headers.setdefault(
        "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
    )
    if not request.path.startswith("/static"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response
