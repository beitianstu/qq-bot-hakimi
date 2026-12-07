"""Safe numeric coercion, env flags, code-fence splitting, UDP IPC, and bounded caches.

Strictly Python 3.9+ stdlib only.
"""

from __future__ import annotations

from bisect import bisect_right
import collections
import hashlib
import hmac
import math
import os
import re
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple

_TRUTHY_STRS = frozenset({"1", "true", "yes", "on", "y"})
_FALSY_STRS = frozenset({"0", "false", "no", "off", "n"})

_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}(?=[^`\r\n]*$)|~{3,}(?=[^~\r\n]*$))")


def is_ascii_digits(value: Any) -> bool:
    """Return True iff ``value`` is a non-empty string of ASCII digits '0'-'9'."""
    s = str(value or "")
    return bool(s) and s.isascii() and s.isdigit()


def safe_int(
    value: Any,
    default: int = 0,
    *,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
) -> int:
    """Parse ``value`` into a bounded finite int; never raises OverflowError/ValueError."""
    if value is None or isinstance(value, bool):
        res = int(default)
    else:
        try:
            if isinstance(value, int):
                res = value
            else:
                s = str(value).strip()
                if not s:
                    res = int(default)
                else:
                    try:
                        res = int(s)
                    except ValueError:
                        f = float(s)
                        if not math.isfinite(f):
                            res = int(default)
                        else:
                            res = int(f)
        except (TypeError, ValueError, OverflowError):
            res = int(default)
    if min_val is not None and res < min_val:
        res = min_val
    if max_val is not None and res > max_val:
        res = max_val
    return res


def safe_float(
    value: Any,
    default: float = 0.0,
    *,
    min_val: Optional[float] = None,
    max_val: Optional[float] = None,
) -> float:
    """Parse ``value`` into a bounded finite float; never raises OverflowError/ValueError."""
    if value is None or isinstance(value, bool):
        res = float(default)
    else:
        try:
            if isinstance(value, (int, float)):
                f = float(value)
            else:
                s = str(value).strip()
                f = float(default) if not s else float(s)
            res = f if math.isfinite(f) else float(default)
        except (TypeError, ValueError, OverflowError):
            res = float(default)
    if min_val is not None and res < min_val:
        res = min_val
    if max_val is not None and res > max_val:
        res = max_val
    return res


def env_bool(
    name: str,
    default: bool = False,
    env: Optional[Mapping[str, Any]] = None,
) -> bool:
    """Parse boolean env variable accepting 1/true/yes/on/y and 0/false/no/off/n."""
    src = os.environ if env is None else env
    raw = src.get(name)
    if raw is None:
        return bool(default)
    if isinstance(raw, bool):
        return raw
    low = str(raw).strip().lower()
    if not low:
        return bool(default)
    if low in _TRUTHY_STRS:
        return True
    if low in _FALSY_STRS:
        return False
    return bool(default)


def env_int(
    name: str,
    default: int = 0,
    *,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
    env: Optional[Mapping[str, Any]] = None,
) -> int:
    src = os.environ if env is None else env
    return safe_int(src.get(name), default, min_val=min_val, max_val=max_val)


def env_float(
    name: str,
    default: float = 0.0,
    *,
    min_val: Optional[float] = None,
    max_val: Optional[float] = None,
    env: Optional[Mapping[str, Any]] = None,
) -> float:
    src = os.environ if env is None else env
    return safe_float(src.get(name), default, min_val=min_val, max_val=max_val)


def split_code_fences(text: str) -> List[str]:
    """Strictly O(N log N) CommonMark splitter into alternating [prose, fenced_block, prose, ...].

    Even indices are non-code prose; odd indices are Markdown fenced code blocks.
    """
    s = str(text or "")
    if not s or ("```" not in s and "~~~" not in s):
        return [s]
    lines = s.splitlines(keepends=True)
    # Only split on \n (keep \r-only lines intact if any)
    by_char: Dict[str, Tuple[List[int], List[int]]] = {"`": ([], []), "~": ([], [])}
    for idx_l, ln in enumerate(lines):
        st = ln.rstrip("\r\n").strip(" \t")
        if len(st) >= 3 and (st[0] == "`" or st[0] == "~") and all(c == st[0] for c in st):
            by_char[st[0]][0].append(idx_l)
            by_char[st[0]][1].append(len(st))

    trees: Dict[str, Tuple[List[int], List[int], int, int]] = {}
    for ch, (pos_l, len_l) in by_char.items():
        m = len(pos_l)
        if not m:
            continue
        sz = 1 << (m - 1).bit_length()
        tr = [0] * (2 * sz)
        for k, fl in enumerate(len_l):
            tr[sz + k] = fl
        for p in range(sz - 1, 0, -1):
            a, b = tr[p << 1], tr[(p << 1) | 1]
            tr[p] = a if a >= b else b
        trees[ch] = (pos_l, tr, sz, m)

    def _first_close(ch: str, open_i: int, open_len: int) -> int:
        ent = trees.get(ch)
        if ent is None:
            return -1
        pos_l, tr, sz, m = ent
        sk = bisect_right(pos_l, open_i)
        if sk >= m or tr[1] < open_len:
            return -1
        node = sz + sk
        while True:
            if tr[node] >= open_len:
                while node < sz:
                    lf = node << 1
                    node = lf if tr[lf] >= open_len else (lf | 1)
                rk = node - sz
                return pos_l[rk] if rk < m else -1
            if (node & (node + 1)) == 0:
                return -1
            while node & 1:
                node >>= 1
            node += 1

    out: List[str] = []
    prose_buf: List[str] = []
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        m = _FENCE_OPEN_RE.match(ln.rstrip("\r\n")) if ln.endswith("\n") else None
        if m:
            tok = m.group(1)
            j = _first_close(tok[0], i, len(tok))
            if j != -1:
                out.append("".join(prose_buf))
                prose_buf = []
                out.append("".join(lines[i : j + 1]))
                i = j + 1
                continue
        prose_buf.append(ln)
        i += 1
    out.append("".join(prose_buf))
    return out


def transform_outside_code_fences(text: str, fn: Callable[[str], str]) -> str:
    """Apply ``fn`` only to prose segments outside fenced Markdown code blocks."""
    parts = split_code_fences(text)
    for idx in range(0, len(parts), 2):
        parts[idx] = fn(parts[idx])
    return "".join(parts)


# ---------------------------------------------------------------------------
# Shared ws-guard <-> agy-acp-wrapper UDP HMAC IPC helpers
# ---------------------------------------------------------------------------

def udp_hmac_secret(token: Optional[str] = None) -> bytes:
    """Derive per-deployment HMAC key for ws-guard <-> wrapper UDP control messages."""
    tok = os.environ.get("NAPCAT_TOKEN", "") if token is None else str(token)
    if not tok:
        return b""
    return hashlib.sha256(("hajimi-guard-udp-v1:" + tok).encode("utf-8")).digest()


def sign_udp_payload(payload_bytes: bytes, token: Optional[str] = None) -> bytes:
    """Sign ``payload_bytes`` with HMAC-SHA256 when ``NAPCAT_TOKEN`` is configured."""
    key = udp_hmac_secret(token)
    if not key:
        return payload_bytes
    sig = hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()[:32].encode("ascii")
    return b"hmac:" + sig + b":" + payload_bytes


def verify_udp_payload(raw_bytes: bytes, token: Optional[str] = None) -> Optional[bytes]:
    """Verify signed UDP payload; returns inner bytes or None on authentication failure."""
    key = udp_hmac_secret(token)
    if not key:
        return raw_bytes
    if not raw_bytes.startswith(b"hmac:"):
        return None
    parts = raw_bytes.split(b":", 2)
    if len(parts) != 3:
        return None
    _, sig_b, body = parts
    expected = hmac.new(key, body, hashlib.sha256).hexdigest()[:32].encode("ascii")
    if not hmac.compare_digest(sig_b, expected):
        return None
    return body


def resolve_guard_notify_host(env: Optional[Mapping[str, Any]] = None) -> str:
    """Return the host IP where ws-guard's UDP control socket can be reached."""
    src = os.environ if env is None else env
    raw = str(src.get("GUARD_LISTEN_HOST") or "").strip()
    if not raw:
        return "127.0.0.1"
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1].strip()
    if raw in ("0.0.0.0", ""):
        return "127.0.0.1"
    if raw == "::":
        return "::1"
    return raw


def format_host_port_url(scheme: str, host: str, port: int) -> str:
    """Format ``scheme://host:port`` safely wrapping bare IPv6 literals in brackets."""
    h = str(host or "127.0.0.1").strip()
    if ":" in h and not (h.startswith("[") and h.endswith("]")):
        h = f"[{h}]"
    return f"{scheme}://{h}:{int(port)}"


# ---------------------------------------------------------------------------
# Bounded LRU + optional TTL dictionary for long-running daemon caches
# ---------------------------------------------------------------------------

class BoundedTTLDict:
    """Thread-safe bounded dict with LRU eviction and optional per-entry TTL."""

    def __init__(self, maxsize: int = 512, ttl_secs: float = 0.0):
        self._maxsize = max(1, int(maxsize))
        self._ttl = max(0.0, float(ttl_secs))
        self._lock = threading.Lock()
        self._data: "collections.OrderedDict[Any, Tuple[float, Any]]" = collections.OrderedDict()

    def _evict_expired_locked(self, now: float) -> None:
        if self._ttl <= 0.0:
            return
        cutoff = now - self._ttl
        expired = [k for k, (ts, _v) in self._data.items() if ts < cutoff]
        for k in expired:
            self._data.pop(k, None)

    def get(self, key: Any, default: Any = None) -> Any:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return default
            ts, val = entry
            if self._ttl > 0.0 and (now - ts) > self._ttl:
                self._data.pop(key, None)
                return default
            self._data.move_to_end(key)
            return val

    def set(self, key: Any, value: Any) -> None:
        now = time.monotonic()
        with self._lock:
            self._data[key] = (now, value)
            self._data.move_to_end(key)
            if len(self._data) > self._maxsize:
                self._evict_expired_locked(now)
                while len(self._data) > self._maxsize:
                    self._data.popitem(last=False)

    def pop(self, key: Any, default: Any = None) -> Any:
        with self._lock:
            entry = self._data.pop(key, None)
            return default if entry is None else entry[1]

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def keys_snapshot(self) -> List[Any]:
        with self._lock:
            return list(self._data.keys())
