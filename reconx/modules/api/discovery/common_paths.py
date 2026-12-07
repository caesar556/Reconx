"""Conservative common-path candidates for black-box discovery.

A small, fixed list -- this is *not* directory brute-forcing with a
wordlist. The HTTP client's request budget bounds the actual probes.
"""

from __future__ import annotations

from reconx.modules.api.scope import normalize_path

# Resource roots probed under each version prefix (conservative).
COMMON_RESOURCES = (
    "users", "user", "me", "profile", "auth/me", "auth/profile",
    "products", "items", "orders", "posts", "comments", "health",
    "status", "version", "ping", "accounts", "customers", "tickets",
    "notifications", "messages", "search", "config", "settings",
)

# Version/API prefixes tried in order; "" means the base path itself.
VERSION_PREFIXES = ("", "/api", "/api/v1", "/api/v2", "/v1", "/v2")

# Documentation locations relative to the API base (see documentation.py
# for the full ordered list; this mirrors the required set).
DOCUMENTATION_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/docs",
    "/redoc",
    "/swagger",
    "/api/docs",
    "/api/swagger.json",
    "/api/v1/openapi.json",
    "/openapi.yaml",
    "/swagger.yaml",
)


def build_candidate_paths(base_path: str = "/",
                          prefixes: tuple[str, ...] = VERSION_PREFIXES,
                          resources: tuple[str, ...] = COMMON_RESOURCES) -> list[str]:
    """Candidate paths under the authorized base path, deduplicated.

    Prefixes already present in the base path are not doubled
    (e.g. base ``/api/v1`` + prefix ``/api/v1`` -> ``/api/v1/users``).
    """
    base = normalize_path(base_path or "/")
    candidates: list[str] = []
    seen: set[str] = set()

    def add(prefix: str) -> None:
        for resource in resources:
            combined = (base.rstrip("/") if base != "/" else "") \
                + prefix + "/" + resource
            path = normalize_path(combined)
            if path not in seen:
                seen.add(path)
                candidates.append(path)

    if base == "/":
        for prefix in prefixes:
            add(prefix)
    else:
        # A non-root base already encodes its mount point: probing
        # base+"/api/v1"+"/api/v2"+... would waste the request budget
        # on nonsense paths. Try the base itself, plus /v1//v2 when
        # the base carries no version segment yet.
        import re as _re

        add("")
        if not _re.search(r"/v\d+$", base):
            for extra in ("/v1", "/v2"):
                add(extra)
    return candidates
