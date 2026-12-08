"""Layer 0 Keep-Alive HTTP connection pool & IP-pinned SSRF-safe downloader.

Python 3.9+ stdlib only. Zero business dependencies.
"""
from __future__ import annotations

import collections
import http.client
import ipaddress
import json
import select
import socket
import ssl
import threading
import time
import urllib.parse
from typing import Any, Deque, Dict, Optional, Tuple

_QQ_MEDIA_HOST_SUFFIXES = (
    ".qpic.cn",
    ".gtimg.cn",
    "multimedia.nt.qq.com.cn",
    "gchat.qpic.cn",
    "c2cpicdw.qpic.cn",
    "p.qlogo.cn",
    "gxh.vip.qq.com",
)
_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_USE_NET = ipaddress.ip_network("64:ff9b:1::/48")
_SIIT_TRANSLATED_NET = ipaddress.ip_network("::ffff:0:0:0/96")
_IPV4_COMPAT_NET = ipaddress.ip_network("::/96")
_IPV6_UNSPECIFIED = ipaddress.IPv6Address("::")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_BLOCKED_PUBLIC_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain")
_BLOCKED_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.tencentyun.com",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
})
_BLOCKED_METADATA_IP_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),      # IPv4 link-local / AWS/GCP/Azure IMDS
    ipaddress.ip_network("fe80::/10"),           # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),           # Unspecified / current network
    ipaddress.ip_network("::/128"),              # IPv6 unspecified
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud IMDS
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IPv6 IMDS
    ipaddress.ip_network("64:ff9b:1::/48"),      # RFC 8215 Local-Use NAT64 (all RFC 6052 prefix lengths)
    ipaddress.ip_network("224.0.0.0/4"),         # IPv4 multicast
    ipaddress.ip_network("ff00::/8"),            # IPv6 multicast
)
_SENSITIVE_REDIRECT_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DEFAULT_MAX_REDIRECTS = 5
_DEFAULT_MAX_BYTES = 16 * 1024 * 1024


def _is_qq_media_host(host: str) -> bool:
    hl = str(host or "").strip().lower().rstrip(".")
    if not hl:
        return False
    for suffix in _QQ_MEDIA_HOST_SUFFIXES:
        if suffix.startswith("."):
            if hl == suffix[1:] or hl.endswith(suffix):
                return True
        elif hl == suffix:
            return True
    return False


def _iter_unwrapped_ips(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Recursively collect ``ip`` and any IPv4 addresses embedded via ipv4_mapped/6to4/Teredo/NAT64/IPv4-compat."""
    seen: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    stack: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        out.append(cur)
        if isinstance(cur, ipaddress.IPv6Address):
            if cur.ipv4_mapped is not None:
                stack.append(cur.ipv4_mapped)
            if cur.sixtofour is not None:
                stack.append(cur.sixtofour)
            if cur.teredo is not None:
                for t_ip in cur.teredo:
                    if t_ip is not None:
                        stack.append(t_ip)
            if cur in _NAT64_WELL_KNOWN_NET or cur in _NAT64_LOCAL_USE_NET or cur in _SIIT_TRANSLATED_NET:
                stack.append(ipaddress.IPv4Address(int(cur) & 0xFFFFFFFF))
            elif cur in _IPV4_COMPAT_NET and cur not in (_IPV6_UNSPECIFIED, _IPV6_LOOPBACK):
                stack.append(ipaddress.IPv4Address(int(cur) & 0xFFFFFFFF))
    return out


def _is_non_canonical_ipv4(host: str) -> bool:
    """Return True if ``host`` parses as a legacy/non-canonical IPv4 literal (e.g. octal/hex/decimal/short)."""
    if not host or ":" in host:
        return False
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return False
    return str(ipaddress.IPv4Address(packed)) != host


def _is_public_ip(
    ip_obj: Any,
    *,
    allow_fake_ip_qq_media: bool = False,
    host: str = "",
) -> bool:
    if isinstance(ip_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip = ip_obj
    else:
        try:
            ip = ipaddress.ip_address(str(ip_obj or "").strip().split("%", 1)[0])
        except ValueError:
            return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_LOCAL_USE_NET:
            return False
        if ip.ipv4_mapped is not None:
            return _is_public_ip(
                ip.ipv4_mapped,
                allow_fake_ip_qq_media=allow_fake_ip_qq_media,
                host=host,
            )
        if ip.sixtofour is not None:
            if not _is_public_ip(ip.sixtofour, allow_fake_ip_qq_media=False, host=host):
                return False
        if ip.teredo is not None:
            for teredo_ip in ip.teredo:
                if not _is_public_ip(teredo_ip, allow_fake_ip_qq_media=False, host=host):
                    return False
        if ip in _NAT64_WELL_KNOWN_NET or ip in _SIIT_TRANSLATED_NET:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if not _is_public_ip(embedded, allow_fake_ip_qq_media=False, host=host):
                return False
        elif ip in _IPV4_COMPAT_NET and ip not in (_IPV6_UNSPECIFIED, _IPV6_LOOPBACK):
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if not _is_public_ip(embedded, allow_fake_ip_qq_media=False, host=host):
                return False

    if allow_fake_ip_qq_media and isinstance(ip, ipaddress.IPv4Address):
        # Clash / Mihomo Fake-IP 198.18.0.0/15 allowed ONLY for verified QQ CDN hosts
        if ip in _FAKE_IP_NET and _is_qq_media_host(host):
            return True

    return bool(ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    ))


def _is_metadata_or_blocked_ip(ip_obj: Any) -> bool:
    """Return True if ``ip_obj`` (or any embedded IPv4 via ipv4_mapped/6to4/Teredo) is metadata/link-local/unspecified/multicast."""
    if isinstance(ip_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip = ip_obj
    else:
        try:
            ip = ipaddress.ip_address(str(ip_obj or "").strip().split("%", 1)[0])
        except ValueError:
            return True
    for cand in _iter_unwrapped_ips(ip):
        if cand.is_link_local or cand.is_unspecified or cand.is_multicast:
            return True
        for net in _BLOCKED_METADATA_IP_NETS:
            if cand.version == net.version and cand in net:
                return True
    return False


def _is_loopback_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return bool(ip_obj.ipv4_mapped.is_loopback)
    return bool(ip_obj.is_loopback)


def _format_host_header(scheme: str, host: str, port: int) -> str:
    host_fmt = f"[{host}]" if ":" in host else host
    if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
        return f"{host_fmt}:{port}"
    return host_fmt


def _drop_headers_ci(hdrs: Dict[str, str], names_lower: frozenset[str] | set[str]) -> None:
    for k in [k for k in hdrs if str(k).strip().lower() in names_lower]:
        hdrs.pop(k, None)


def _has_auth_header(headers: Optional[Dict[str, str]]) -> bool:
    if not headers:
        return False
    for k, v in headers.items():
        if str(k or "").strip().lower() in ("authorization", "proxy-authorization") and str(v or "").strip():
            return True
    return False


def _has_valid_netloc_port(netloc: str) -> bool:
    """Enforce strict ASCII decimal port ``^[0-9]+$`` on raw netloc (blocks ``:+80``, ``:8_0``, ``:``)."""
    if netloc.startswith("["):
        rb = netloc.find("]")
        if rb == -1:
            return False
        after_host = netloc[rb + 1 :]
        if after_host:
            if not after_host.startswith(":"):
                return False
            raw_port = after_host[1:]
            if not raw_port or not raw_port.isascii() or not raw_port.isdigit():
                return False
    elif ":" in netloc:
        if netloc.count(":") != 1:
            return False
        _, raw_port = netloc.rsplit(":", 1)
        if not raw_port or not raw_port.isascii() or not raw_port.isdigit():
            return False
    return True


def resolve_safe_public_ips(
    url: str,
    *,
    allow_fake_ip_qq_media: bool = False,
) -> Tuple[Optional[urllib.parse.SplitResult], list[str], str]:
    """Validate URL scheme/host/port and resolve strictly public IP addresses (blocks SSRF)."""
    raw = str(url or "")
    if not raw or any(ord(c) <= 0x20 or ord(c) == 0x7F or c.isspace() for c in raw):
        return None, [], "invalid_url"
    if "\\" in raw.split("?", 1)[0].split("#", 1)[0]:
        return None, [], "invalid_url"
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return None, [], "invalid_url"
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None, [], "unsupported_scheme"
    netloc = parsed.netloc or ""
    if parsed.username is not None or parsed.password is not None or "@" in netloc:
        return None, [], "userinfo_blocked"
    if not netloc or not netloc.isascii() or "\\" in netloc:
        return None, [], "invalid_url"
    if not _has_valid_netloc_port(netloc):
        return None, [], "invalid_port"
    host = (parsed.hostname or "").strip().rstrip(".")
    hl = host.lower()
    if (
        not hl
        or "%" in host
        or not host.isascii()
        or hl == "localhost"
        or hl in _BLOCKED_METADATA_HOSTS
        or any(hl.endswith(suf) for suf in _BLOCKED_PUBLIC_HOST_SUFFIXES)
    ):
        return None, [], "blocked_host"
    if _is_non_canonical_ipv4(host):
        return None, [], "non_canonical_ip"
    try:
        raw_port = parsed.port
    except ValueError:
        return None, [], "invalid_port"
    if raw_port is not None and not (1 <= raw_port <= 65535):
        return None, [], "invalid_port"
    port = raw_port if raw_port is not None else (443 if scheme == "https" else 80)
    if port not in (80, 443):
        return None, [], "blocked_port"
    if ":" in host:
        try:
            ip_lit = ipaddress.ip_address(host)
        except ValueError:
            return None, [], "invalid_ip"
        if not _is_public_ip(ip_lit, allow_fake_ip_qq_media=allow_fake_ip_qq_media, host=host):
            return None, [], "private_or_reserved_ip"
        return parsed, [str(ip_lit)], ""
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


def validate_target_ip_pinned(
    url: str,
    *,
    allow_local_no_metadata: bool = True,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[bool, str, Optional[dict]]:
    """Validate and resolve a target URL for IP-pinned requests.

    When ``allow_local_no_metadata=True``, allows loopback and RFC1918 LAN targets while
    strictly blocking cloud metadata hosts/IPs, link-local, unspecified, and multicast ranges
    (with recursive IPv4-mapped / 6to4 / Teredo unwrapping). Plaintext ``http://`` requests
    carrying ``Authorization`` credentials are allowed ONLY when ALL resolved IPs are loopback.
    """
    raw = str(url or "")
    if not raw or any(ord(c) <= 0x20 or ord(c) == 0x7F or c.isspace() for c in raw):
        return False, "invalid_url", None
    if "\\" in raw.split("?", 1)[0].split("#", 1)[0]:
        return False, "invalid_url", None
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return False, "invalid_url", None

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        return False, "unsupported_scheme", None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, "userinfo_blocked", None
    if not parsed.netloc.isascii() or "\\" in parsed.netloc:
        return False, "invalid_url", None
    if not _has_valid_netloc_port(parsed.netloc):
        return False, "invalid_port", None
    try:
        port = parsed.port
    except ValueError:
        return False, "invalid_port", None

    host = (parsed.hostname or "").strip().rstrip(".")
    hl = host.lower()
    if not hl or "%" in host or not host.isascii():
        return False, "blocked_host", None
    if _is_non_canonical_ipv4(host):
        return False, "non_canonical_ip", None
    if port is not None and not (1 <= port <= 65535):
        return False, "invalid_port", None
    eff_port = port if port is not None else (443 if scheme == "https" else 80)

    ips_str: list[str] = []
    ip_objs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []

    if not allow_local_no_metadata:
        parsed_pub, pub_ips, pub_err = resolve_safe_public_ips(raw)
        if not parsed_pub or not pub_ips:
            return False, pub_err or "ssrf_blocked", None
        for ip_s in pub_ips:
            try:
                ip_objs.append(ipaddress.ip_address(ip_s))
                ips_str.append(ip_s)
            except ValueError:
                return False, "invalid_ip", None
    else:
        if hl in _BLOCKED_METADATA_HOSTS or hl.endswith(".internal"):
            return False, "metadata_host_blocked", None
        ip_literal: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = None
        if ":" in host:
            try:
                ip_literal = ipaddress.ip_address(host)
            except ValueError:
                return False, "invalid_ip", None
        else:
            try:
                ip_literal = ipaddress.ip_address(host)
            except ValueError:
                ip_literal = None

        if ip_literal is not None:
            if _is_metadata_or_blocked_ip(ip_literal):
                return False, "blocked_ip", None
            ip_objs.append(ip_literal)
            ips_str.append(str(ip_literal))
        else:
            try:
                infos = socket.getaddrinfo(host, eff_port, type=socket.SOCK_STREAM)
            except OSError:
                return False, "dns_failed", None
            if not infos:
                return False, "no_ip", None
            for _fam, _st, _proto, _canon, sockaddr in infos:
                if not sockaddr:
                    continue
                ip_s = str(sockaddr[0]).split("%", 1)[0]
                try:
                    ip_o = ipaddress.ip_address(ip_s)
                except ValueError:
                    return False, "invalid_ip", None
                if _is_metadata_or_blocked_ip(ip_o):
                    return False, "blocked_ip", None
                if ip_s not in ips_str:
                    ips_str.append(ip_s)
                    ip_objs.append(ip_o)

    if not ips_str or not ip_objs:
        return False, "no_ip", None

    is_loopback = all(_is_loopback_ip(ip_o) for ip_o in ip_objs)
    if scheme == "http" and _has_auth_header(headers) and not is_loopback:
        return False, "plaintext_auth_blocked", None

    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return True, "", {
        "url": raw,
        "scheme": scheme,
        "host": host,
        "port": eff_port,
        "path": path,
        "ips": ips_str,
        "pinned_ip": ips_str[0],
        "is_loopback": is_loopback,
    }


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting directly to a pre-validated IP while preserving SNI/cert hostname."""

    def __init__(self, pinned_ip: str, hostname: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_hostname = hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_hostname)
        except BaseException:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


def post_json_pinned(
    url: str,
    payload: Any,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
    allow_local_no_metadata: bool = True,
    max_bytes: int = 4 * 1024 * 1024,
) -> Tuple[int, bytes, dict]:
    """Execute an IP-pinned HTTP(S) JSON POST with SNI/cert verification and zero redirects.

    Raises ``ValueError`` on SSRF block, plaintext auth violation, 3xx redirect, or oversized response.
    Returns ``(status_code, body_bytes, lowercased_headers_dict)``.
    """
    req_hdrs: Dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Connection": "close",
    }
    if headers:
        req_hdrs.update(headers)

    ok, err, info = validate_target_ip_pinned(
        url,
        allow_local_no_metadata=allow_local_no_metadata,
        headers=req_hdrs,
    )
    if not ok or info is None:
        raise ValueError(err or "ssrf_blocked")

    body = bytes(payload) if isinstance(payload, (bytes, bytearray)) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    _drop_headers_ci(req_hdrs, {"host", "content-length"})
    req_hdrs["Host"] = _format_host_header(info["scheme"], info["host"], int(info["port"]))
    req_hdrs["Content-Length"] = str(len(body))

    deadline = time.monotonic() + max(0.05, float(timeout))
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise TimeoutError("request_timeout")

    conn: Optional[http.client.HTTPConnection] = None
    try:
        if info["scheme"] == "https":
            ssl_ctx = ssl.create_default_context()
            conn = _PinnedHTTPSConnection(
                info["pinned_ip"],
                info["host"],
                int(info["port"]),
                timeout=remaining,
                context=ssl_ctx,
            )
        else:
            conn = http.client.HTTPConnection(info["pinned_ip"], port=int(info["port"]), timeout=remaining)

        conn.request("POST", info["path"], body=body, headers=req_hdrs)
        resp = conn.getresponse()
        if resp.status in _REDIRECT_STATUSES:
            raise ValueError("redirects_blocked")

        clen = (resp.getheader("Content-Length") or "").strip()
        if clen and clen.isascii() and clen.isdigit() and int(clen) > max_bytes:
            raise ValueError("response_too_large")

        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError("request_timeout")
            sock = getattr(conn, "sock", None)
            if sock is not None and hasattr(sock, "settimeout"):
                try:
                    sock.settimeout(remaining)
                except (OSError, ValueError):
                    pass
            to_read = min(65536, (max_bytes + 1) - len(buf))
            if to_read <= 0:
                raise ValueError("response_too_large")
            chunk = resp.read(to_read)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError("response_too_large")

        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), bytes(buf), resp_hdrs
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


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
    cur_url = str(url or "")
    ssl_ctx = ssl.create_default_context()
    req_hdrs = {"User-Agent": "HakimiBot/2.0", "Connection": "close"}
    if headers:
        req_hdrs.update(headers)

    deadline = time.monotonic() + max(0.05, float(timeout))
    max_hops = max(0, int(max_redirects))
    prev_origin: Optional[Tuple[str, str, int]] = None

    for hop in range(max_hops + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return None, "", "timeout"

        parsed, ips, err = resolve_safe_public_ips(cur_url, allow_fake_ip_qq_media=allow_fake_ip_qq_media)
        if not parsed or not ips:
            return None, "", err or "ssrf_blocked"
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
        cur_origin = (scheme, host.lower(), port)
        if prev_origin is not None and cur_origin != prev_origin:
            _drop_headers_ci(req_hdrs, _SENSITIVE_REDIRECT_HEADERS)
        prev_origin = cur_origin

        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        cand_ips = ips[:3]

        conn: Optional[http.client.HTTPConnection] = None
        try:
            resp = None
            last_conn_err = ""
            for ip_idx, pinned_ip in enumerate(cand_ips):
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return None, "", "timeout"
                has_more_ips = ip_idx < (len(cand_ips) - 1)
                attempt_timeout = (
                    min(remaining, max(1.0, remaining / float(len(cand_ips) - ip_idx)))
                    if has_more_ips
                    else remaining
                )
                try:
                    if scheme == "https":
                        conn = _PinnedHTTPSConnection(pinned_ip, host, port, timeout=attempt_timeout, context=ssl_ctx)
                    else:
                        conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=attempt_timeout)
                    hdrs = dict(req_hdrs)
                    _drop_headers_ci(hdrs, {"host"})
                    hdrs["Host"] = _format_host_header(scheme, host, port)
                    conn.request("GET", path, headers=hdrs)
                    resp = conn.getresponse()
                    break
                except (socket.timeout, TimeoutError, OSError) as exc:
                    last_conn_err = "timeout" if isinstance(exc, (socket.timeout, TimeoutError)) else f"download_error:{type(exc).__name__}"
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
                    if has_more_ips and (deadline - time.monotonic()) > 0.2:
                        continue
                    return None, "", last_conn_err
            if resp is None:
                return None, "", last_conn_err or "timeout"
            if resp.status in _REDIRECT_STATUSES:
                if hop >= max_hops:
                    return None, "", "too_many_redirects"
                loc = resp.getheader("Location") or ""
                if not loc:
                    return None, "", f"redirect_no_location_{resp.status}"
                cur_url = urllib.parse.urljoin(cur_url, loc)
                continue
            if not (200 <= resp.status < 300):
                return None, "", f"http_{resp.status}"
            clen = (resp.getheader("Content-Length") or "").strip()
            if clen and clen.isascii() and clen.isdigit() and int(clen) > max_bytes:
                return None, "", "too_large"
            buf = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return None, "", "timeout"
                sock = getattr(conn, "sock", None)
                if sock is not None and hasattr(sock, "settimeout"):
                    try:
                        sock.settimeout(remaining)
                    except (OSError, ValueError):
                        pass
                chunk = resp.read(min(65536, (max_bytes + 1) - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    return None, "", "too_large"
            ctype = str(resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            return bytes(buf), ctype, ""
        except (socket.timeout, TimeoutError):
            return None, "", "timeout"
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
                sock = getattr(conn, "sock", None)
                if (now - ts) <= self._idle_ttl and sock is not None:
                    stale = False
                    try:
                        if isinstance(sock, ssl.SSLSocket) and sock.pending() > 0:
                            stale = True
                        elif select.select([sock], [], [], 0.0)[0]:
                            stale = True
                        else:
                            sock.settimeout(timeout)
                    except (OSError, ValueError):
                        stale = True
                    if not stale:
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
        idempotent: bool = False,
    ) -> Tuple[int, bytes, Dict[str, str]]:
        """Execute an HTTP request reusing keep-alive sockets.

        Auto-retries once on stale-socket disconnects ONLY for inherently idempotent methods
        (GET/HEAD/OPTIONS) or when ``idempotent=True``.
        """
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

        method_u = method.upper()
        can_retry = method_u in ("GET", "HEAD", "OPTIONS") or bool(idempotent)
        attempts = (1, 2) if can_retry else (1,)
        last_exc: Optional[Exception] = None
        for attempt in attempts:
            conn = self._acquire(scheme, host, port, timeout)
            try:
                conn.request(method_u, path, body=body, headers=req_headers)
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
                if not can_retry or attempt == attempts[-1]:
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
        idempotent: bool = False,
    ) -> Tuple[int, Any]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        status, raw, _ = self.request("POST", url, body=body, headers=hdrs, timeout=timeout, idempotent=idempotent)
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
