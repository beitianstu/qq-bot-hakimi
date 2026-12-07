"""Pure-stdlib HTTP client for ``hakimi-core`` Control API (127.0.0.1:9820).

Used by ``webui/services.py`` when ``CORE_ENGINE=native``. Reads Bearer token from
``CORE_API_TOKEN`` or ``data/run/core.token`` (0o600) and never proxies through HTTP_PROXY.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

from hakimi.infra import env as _infra_env

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TOKEN_PATH = (
    os.path.abspath(os.path.expanduser(os.environ.get("CORE_API_TOKEN_PATH", "").strip()))
    if os.environ.get("CORE_API_TOKEN_PATH", "").strip()
    else os.path.join(PROJECT_DIR, "data", "run", "core.token")
)
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB response cap


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP 3xx redirects to prevent redirect-based SSRF / token leakage."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect blocked ({code})",
            headers,
            fp,
        )


_NO_PROXY_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def is_native_engine(env: Optional[Dict[str, Any]] = None) -> bool:
    merged = dict(os.environ)
    if isinstance(env, dict):
        for k, v in env.items():
            if v is not None and str(v).strip() != "":
                merged[k] = str(v)
    return _infra_env.resolve_core_engine(env=merged) == "native"


def _resolve_endpoint(env: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
    e = env if isinstance(env, dict) else {}
    port = int(str(e.get("CORE_API_PORT") or os.environ.get("CORE_API_PORT") or "9820").strip() or "9820")
    token = str(e.get("CORE_API_TOKEN") or os.environ.get("CORE_API_TOKEN") or "").strip()
    if not token and os.path.isfile(DEFAULT_TOKEN_PATH):
        try:
            with open(DEFAULT_TOKEN_PATH, "r", encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            token = ""
    return f"http://127.0.0.1:{port}", token


def request(
    method: str,
    path: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    env: Optional[Dict[str, Any]] = None,
    timeout: float = 4.0,
) -> Tuple[bool, Dict[str, Any]]:
    base_url, token = _resolve_endpoint(env)
    if not token:
        return False, {"error": "missing_core_token"}
    url = base_url + path
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    elif method.upper() in ("POST", "PUT"):
        headers["Content-Type"] = "application/json"
        data = b"{}"

    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with _NO_PROXY_OPENER.open(req, timeout=max(0.5, float(timeout))) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return False, {"error": "response_too_large"}
            payload = json.loads(raw.decode("utf-8", errors="replace")) if raw else {"ok": True}
            return (200 <= resp.status < 300), payload if isinstance(payload, dict) else {"ok": True, "data": payload}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_RESPONSE_BYTES + 1)
        except Exception:
            raw = b""
        if len(raw) > MAX_RESPONSE_BYTES:
            return False, {"error": "response_too_large"}
        if 300 <= int(getattr(exc, "code", 0) or 0) < 400:
            return False, {"error": "redirect_blocked", "status": int(exc.code)}
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        except Exception:
            payload = {}
        if isinstance(payload, dict) and payload:
            payload.setdefault("status", int(exc.code))
            return False, payload
        return False, {"error": f"http_{exc.code}", "status": int(exc.code)}
    except Exception as exc:
        return False, {"error": type(exc).__name__}


def get_status(env: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any]]:
    return request("GET", "/api/core/status", env=env, timeout=2.5)


def list_sessions(env: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any]]:
    return request("GET", "/api/core/sessions", env=env, timeout=3.0)


def delete_session(chat_key: str, env: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any]]:
    enc = urllib.parse.quote(str(chat_key or ""), safe="")
    return request("DELETE", f"/api/core/sessions/{enc}", env=env, timeout=8.0)


def send_message(payload: Dict[str, Any], env: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any]]:
    return request("POST", "/api/core/send", body=payload, env=env, timeout=10.0)


def send_voice(payload: Dict[str, Any], env: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any]]:
    return request("POST", "/api/core/send-voice", body=payload, env=env, timeout=26.0)


def reload_core(env: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any]]:
    return request("POST", "/api/core/reload", env=env, timeout=8.0)


def get_jobs(
    *,
    status: str = "",
    job_type: str = "",
    limit: int = 100,
    env: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    qs = urllib.parse.urlencode(
        {k: v for k, v in (("status", status), ("job_type", job_type), ("limit", str(limit))) if v}
    )
    path = f"/api/core/jobs?{qs}" if qs else "/api/core/jobs"
    return request("GET", path, env=env, timeout=3.0)
