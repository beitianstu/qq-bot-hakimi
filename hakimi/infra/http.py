"""Layer 0 Keep-Alive HTTP connection pool & IP-pinned SSRF-safe downloader.

Python 3.9+ stdlib only. Zero business dependencies.
"""
from __future__ import annotations

import collections
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.parse
from typing import Any, Deque, Dict, Optional, Tuple

_QQ_MEDIA_HOST_SUFFIXES = (".qpic.cn", ".qq.com", ".qq.com.cn", ".gtimg.cn")
_DEFAULT_MAX_REDIRECTS = 5
_DEFAULT_MAX_BYTES = 16 * 1024 * 1024


def _is_public_ip(ip_str: str, *, allow_fake_ip_qq_media: bool = False, host: str = "") -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if allow_fake_ip_qq_media and isinstance(ip, ipaddress.IPv4Address):
        # Clash / Mihomo Fake-IP 198.18.0.0/15 allowed ONLY for verified QQ CDN hosts
        if ip in ipaddress.ip_network("198.18.0.0/15"):
            hl = str(host or "").strip().lower().rstrip(".")
            if any(hl == s.lstrip(".") or hl.endswith(s) for s in _QQ_MEDIA_HOST_SUFFIXES):
                return True
    return bool(ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    ))


def resolve_safe_public_ips(
    url: str,
    *,
    allow_fake_ip_qq_media: bool = False,
) -> Tuple[Optional[urllib.parse.SplitResult], list[str], str]:
    """Validate URL scheme/host and resolve strictly public IP addresses (blocks SSRF)."""
    raw = str(url or "").strip()
    if not raw or any(c in raw for c in ("\r", "\n", "\x00")):
        return None, [], "invalid_url"
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None, [], "unsupported_scheme"
    host = (parsed.hostname or "").strip().rstrip(".")
    if not host or host.lower() in ("localhost", "localhost.localdomain"):
        return None, [], "blocked_host"
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None, [], "invalid_port"
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None, [], "dns_failed"
    ips: list[str] = []
    for _fam, _st, _proto, _canon, sockaddr in infos:
        ip_s = str(sockaddr[0]).split("%", 1)[0]
        if not _is_public_ip(ip_s, allow_fake_ip_qq_media=allow_fake_ip_qq_media, host=host):
            return None, [], "private_or_reserved_ip"
        if ip_s not in ips:
            ips.append(ip_s)
    if not ips:
        return None, [], "no_ip"
    return parsed, ips, ""


def is_safe_public_url(url: str, *, allow_fake_ip_qq_media: bool = False) -> bool:
    _p, ips, err = resolve_safe_public_ips(url, allow_fake_ip_qq_media=allow_fake_ip_qq_media)
    return bool(ips and not err)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting directly to a pre-validated IP while preserving SNI/cert hostname."""

    def __init__(self, pinned_ip: str, hostname: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_hostname = hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_hostname)


def download_public_bytes(
    url: str,
    *,
    timeout: float = 8.0,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    max_redirects: int = _DEFAULT_MAX_REDIRECTS,
    allow_fake_ip_qq_media: bool = False,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[bytes], str, str]:
    """Download public URL via IP-pinned connection (immune to DNS rebinding).

    Returns ``(data_bytes_or_None, content_type, error_str)``.
    """
    cur_url = str(url or "").strip()
    ssl_ctx = ssl.create_default_context()
    req_hdrs = {"User-Agent": "HakimiBot/2.0", "Connection": "close"}
    if headers:
        req_hdrs.update(headers)

    for _hop in range(max(1, int(max_redirects)) + 1):
        parsed, ips, err = resolve_safe_public_ips(cur_url, allow_fake_ip_qq_media=allow_fake_ip_qq_media)
        if not parsed or not ips:
            return None, "", err or "ssrf_blocked"
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        pinned_ip = ips[0]

        conn: Optional[http.client.HTTPConnection] = None
        try:
            if scheme == "https":
                conn = _PinnedHTTPSConnection(pinned_ip, host, port, timeout=float(timeout), context=ssl_ctx)
            else:
                conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=float(timeout))
            hdrs = dict(req_hdrs)
            hdrs["Host"] = f"{host}:{port}" if (scheme == "http" and port != 80) or (scheme == "https" and port != 443) else host
            conn.request("GET", path, headers=hdrs)
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location") or ""
                if not loc:
                    return None, "", f"redirect_no_location_{resp.status}"
                cur_url = urllib.parse.urljoin(cur_url, loc)
                continue
            if not (200 <= resp.status < 300):
                return None, "", f"http_{resp.status}"
            clen = resp.getheader("Content-Length")
            if clen and clen.isdigit() and int(clen) > max_bytes:
                return None, "", "too_large"
            buf = bytearray()
            while True:
                chunk = resp.read(min(65536, (max_bytes + 1) - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    return None, "", "too_large"
            ctype = str(resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            return bytes(buf), ctype, ""
        except Exception as exc:
            return None, "", f"download_error:{type(exc).__name__}"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return None, "", "too_many_redirects"


class KeepAliveHTTPPool:
    """Thread-safe bounded HTTP/1.1 Keep-Alive connection pool (stdlib http.client)."""

    def __init__(self, *, max_per_origin: int = 8, idle_ttl: float = 45.0) -> None:
        self._max_per_origin = max(1, int(max_per_origin))
        self._idle_ttl = max(5.0, float(idle_ttl))
        self._lock = threading.Lock()
        self._pools: Dict[Tuple[str, str, int], Deque[Tuple[http.client.HTTPConnection, float]]] = {}
        self._ssl_ctx = ssl.create_default_context()

    def _acquire(self, scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
        key = (scheme, host, port)
        now = time.monotonic()
        with self._lock:
            dq = self._pools.get(key)
            while dq:
                conn, ts = dq.pop()
                if (now - ts) <= self._idle_ttl and conn.sock is not None:
                    conn.timeout = timeout
                    return conn
                try:
                    conn.close()
                except Exception:
                    pass
        if scheme == "https":
            return http.client.HTTPSConnection(host, port=port, timeout=timeout, context=self._ssl_ctx)
        return http.client.HTTPConnection(host, port=port, timeout=timeout)

    def _release(self, scheme: str, host: str, port: int, conn: http.client.HTTPConnection) -> None:
        key = (scheme, host, port)
        now = time.monotonic()
        with self._lock:
            dq = self._pools.setdefault(key, collections.deque())
            if len(dq) < self._max_per_origin:
                dq.append((conn, now))
                return
        try:
            conn.close()
        except Exception:
            pass

    def request(
        self,
        method: str,
        url: str,
        *,
        body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
        max_response_bytes: int = 4 * 1024 * 1024,
    ) -> Tuple[int, bytes, Dict[str, str]]:
        """Execute an HTTP request reusing keep-alive sockets (auto-retries once on stale socket)."""
        parsed = urllib.parse.urlsplit(url)
        scheme = (parsed.scheme or "http").lower()
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        req_headers = {"Connection": "keep-alive"}
        if headers:
            req_headers.update(headers)
        if body is not None:
            req_headers.setdefault("Content-Length", str(len(body)))

        last_exc: Optional[Exception] = None
        for attempt in (1, 2):
            conn = self._acquire(scheme, host, port, timeout)
            try:
                conn.request(method.upper(), path, body=body, headers=req_headers)
                resp = conn.getresponse()
                raw = resp.read(max_response_bytes + 1)
                if len(raw) > max_response_bytes:
                    raise ValueError("response_too_large")
                status = int(resp.status)
                resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
                should_close = resp_hdrs.get("connection", "").lower() == "close" or resp.will_close
                if should_close:
                    conn.close()
                else:
                    self._release(scheme, host, port, conn)
                return status, raw, resp_hdrs
            except (http.client.RemoteDisconnected, http.client.BadStatusLine, ConnectionResetError, BrokenPipeError) as exc:
                last_exc = exc
                try:
                    conn.close()
                except Exception:
                    pass
                if attempt == 2:
                    raise
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                raise
        assert last_exc is not None
        raise last_exc

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
    ) -> Tuple[int, Any]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        status, raw, _ = self.request("POST", url, body=body, headers=hdrs, timeout=timeout)
        try:
            data = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        except Exception:
            data = {"raw": raw.decode("utf-8", errors="replace")}
        return status, data

    def get_json(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
    ) -> Tuple[int, Any]:
        hdrs = {"Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        status, raw, _ = self.request("GET", url, headers=hdrs, timeout=timeout)
        try:
            data = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        except Exception:
            data = {"raw": raw.decode("utf-8", errors="replace")}
        return status, data

    def close_all(self) -> None:
        with self._lock:
            pools = list(self._pools.values())
            self._pools.clear()
        for dq in pools:
            while dq:
                conn, _ = dq.popleft()
                try:
                    conn.close()
                except Exception:
                    pass


DEFAULT_HTTP_POOL = KeepAliveHTTPPool()
