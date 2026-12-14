"""Admin web UI (Work ID UAO-X05-001, ADR-0013, ADR-0025).

A static single-page application served by the control plane itself from ``/ui/``. The assets contain no
data and no secrets, so they are served without authentication; every action goes through API v1 with the
operator's bearer token, and authorization stays on the server (RBAC/ABAC). Only an allowlist of files is
served (no filesystem paths from the request), with a strict Content-Security-Policy: no inline script or
style, same-origin connections only, no framing.
"""
from __future__ import annotations

from importlib import resources
from typing import Any

from ..distributed.http import HTTPError, Raw

ASSETS: dict[str, str] = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "i18n.js": "text/javascript; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
}

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}


def read_asset(name: str) -> bytes:
    if name not in ASSETS:
        raise HTTPError(404, "not_found")
    return resources.files(__package__).joinpath("static", name).read_bytes()


def install(router: Any) -> None:
    """Register ``GET /ui``, ``GET /ui/`` and ``GET /ui/<asset>`` on a control-plane router."""
    cache: dict[str, bytes] = {}

    def asset(name: str) -> Raw:
        if name not in cache:
            cache[name] = read_asset(name)  # raises 404 for anything outside the allowlist
        return Raw(cache[name], ASSETS[name], headers=dict(SECURITY_HEADERS))

    router.add("GET", "/ui", lambda q: Raw(b"", "text/plain; charset=utf-8", 308, {"Location": "/ui/"}))
    router.add("GET", "/ui/", lambda q: asset("index.html"))
    router.add("GET", "/ui/{name}", lambda q: asset(q.params["name"]))
