"""Browser origin policy shared by the server and the ``--jit`` router.

Stdlib only: ``jit_router`` must never import the server module (and with
it FastAPI and MLX), yet it has to refuse exactly the origins the server
would. Keeping the rules here means the two cannot drift apart.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Iterable

BROWSER_AUTH_PATH = "/mtplx/browser-auth"

# Cross-origin browser pages never reach these, not even from an origin the
# operator allowlisted with --cors-origin: they change or expose server
# state that only the operator's own pages (and non-browser clients) own.
SAME_ORIGIN_ONLY_ROOTS = ("/admin", BROWSER_AUTH_PATH)

_ORIGIN_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")


def path_is_same_origin_only(path: str) -> bool:
    return any(path == root or path.startswith(root + "/") for root in SAME_ORIGIN_ONLY_ROOTS)


def origin_default_port(scheme: str) -> int:
    """80 and 443 for the web schemes; 0 (no port) for app schemes such as tauri://."""

    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return 0


def normalize_origin(value: str) -> tuple[str, str, int]:
    """Return (scheme, host, port) for an origin string, or raise ValueError.

    Any RFC 3986 scheme is an origin scheme (RFC 6454): desktop web views
    present ``tauri://localhost``, ``app://obsidian.md`` or
    ``capacitor://localhost``, and an operator must be able to allowlist
    them. A wildcard, a bare host, a path, a query, or credentials are
    still refused.
    """

    text = str(value or "").strip().rstrip("/")
    parts = urllib.parse.urlsplit(text)
    scheme = (parts.scheme or "").lower()
    if not _ORIGIN_SCHEME_RE.match(scheme) or not parts.hostname:
        raise ValueError(f"not an origin (expected scheme://host[:port]): {value!r}")
    if parts.path or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError(f"an origin has no path, query, or credentials: {value!r}")
    port = parts.port if parts.port is not None else origin_default_port(scheme)
    return scheme, parts.hostname.lower(), int(port)


def parse_cors_origins(values: Iterable[str] | None, env_value: str | None = None) -> tuple[str, ...]:
    """Merge --cors-origin flags and MTPLX_CORS_ORIGINS into normalized origins."""

    raw: list[str] = [str(v) for v in (values or [])]
    for item in str(env_value or "").split(","):
        if item.strip():
            raw.append(item)
    normalized: list[str] = []
    for item in raw:
        for piece in str(item).split(","):
            piece = piece.strip()
            if not piece:
                continue
            scheme, host, port = normalize_origin(piece)
            default_port = origin_default_port(scheme)
            hostname = f"[{host}]" if ":" in host else host
            origin = f"{scheme}://{hostname}" + ("" if port == default_port else f":{port}")
            if origin not in normalized:
                normalized.append(origin)
    return tuple(normalized)


def request_origin_is_own(origin: str, *, scheme: str, host_header: str | None) -> bool:
    """True when ``Origin`` names the very origin the client used to reach us.

    The comparison is against the request's own Host and scheme rather
    than a fixed list, so localhost, 127.0.0.1, [::1], a LAN bind, and a
    TLS proxy that preserves Host all count as same-origin.
    """

    if not host_header:
        return False
    try:
        return normalize_origin(origin) == normalize_origin(f"{scheme}://{host_header.strip()}")
    except ValueError:
        return False


def origin_is_allowlisted(origin: str, allowlist: Iterable[str]) -> bool:
    try:
        wanted = normalize_origin(origin)
    except ValueError:
        return False
    for allowed in allowlist:
        try:
            if normalize_origin(allowed) == wanted:
                return True
        except ValueError:
            continue
    return False
