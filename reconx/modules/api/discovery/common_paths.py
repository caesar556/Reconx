"""Conservative common-path candidates for black-box discovery.

A small, categorized, fixed list -- this is *not* directory
brute-forcing with a wordlist. The HTTP client's request budget
bounds the actual probes, and candidates are ordered resource-major
(signal-first resources across every version prefix first) so a
small budget reaches high-value paths instead of exhausting itself
on the first prefix. Operators may extend the resources with their
own file via ``load_paths_file`` (see the API ``--paths-file`` flag).
"""

from __future__ import annotations

import re
from pathlib import Path

from reconx.modules.api.scope import normalize_path

# Resource roots probed under each version prefix, categorized.
# Order is signal-first within and across categories: health/ops and
# identity probes are the most commonly present, so they are tried
# first under every prefix before the budget runs out.
RESOURCE_CATEGORIES = (
    ("ops", (
        "health", "status", "ping", "version", "healthz", "readyz",
        "metrics",
    )),
    ("identity", (
        "me", "profile", "user", "users", "auth/me", "auth/profile",
        "auth", "login", "logout", "register", "session", "account",
        "accounts",
    )),
    ("admin_config", (
        "config", "settings", "admin", "roles", "permissions",
        "groups", "teams", "organizations",
    )),
    ("data", (
        "products", "items", "orders", "customers", "tickets",
        "posts", "comments", "messages", "notifications", "files",
        "uploads", "documents", "projects", "tasks", "payments",
        "invoices", "subscriptions", "webhooks",
    )),
    ("query", (
        "search", "graphql",
    )),
)

# resource -> category, for reporting/tests without changing the
# candidate tuple shape.
RESOURCE_CATEGORY = {
    resource: category
    for category, resources in RESOURCE_CATEGORIES
    for resource in resources
}

# Flattened, prioritized resource tuple (conservative, fixed size).
COMMON_RESOURCES = tuple(
    resource
    for _category, resources in RESOURCE_CATEGORIES
    for resource in resources
)

# Version/API prefixes tried in order; "" means the base path itself.
VERSION_PREFIXES = ("", "/api", "/api/v1", "/api/v2", "/v1", "/v2")

# Documentation locations relative to the API base (see documentation.py
# for the full ordered list; this mirrors the required set). Ordered by
# framework likelihood; the sweep stops at the first usable spec, so
# later entries only cost budget when no earlier location served one.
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
    # Versioned/prefixed variants and YAML forms (FastAPI/Spring/.NET).
    "/api/v1/swagger.json",
    "/api/v1/api-docs",
    "/api/v2/openapi.json",
    "/api/v2/swagger.json",
    "/v1/openapi.json",
    "/v1/swagger.json",
    "/api/openapi.yaml",
    "/api/v1/openapi.yaml",
    "/v3/api-docs.yaml",
    "/swagger-ui.html",
    "/api/swagger-ui.html",
    "/openapi",
)


def load_paths_file(path) -> tuple[tuple[str, ...], dict[str, int]]:
    """Load operator-supplied resource paths from a text file.

    One resource per line (same grammar as ``COMMON_RESOURCES``,
    slashes allowed, e.g. ``admin/users``); blank lines and ``#``
    comments are skipped. Returns ``(resources, stats)`` where stats
    counts ``read``/``accepted``/``skipped`` lines. Lines that cannot
    be resources (whitespace, absolute URLs) are skipped, never
    probed. Raises ``OSError`` for unreadable files so the caller can
    record the failure without aborting discovery.
    """
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    resources: list[str] = []
    seen: set[str] = set()
    read = 0
    skipped = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        read += 1
        if not line or line.startswith("#"):
            skipped += 1
            continue
        if any(ch.isspace() for ch in line) or "://" in line:
            skipped += 1
            continue
        resource = normalize_path("/" + line.lstrip("/")).lstrip("/")
        if not resource or resource in seen:
            skipped += 1
            continue
        seen.add(resource)
        resources.append(resource)
    stats = {"read": read, "accepted": len(resources), "skipped": skipped}
    return tuple(resources), stats


def build_candidate_paths(base_path: str = "/",
                          prefixes: tuple[str, ...] = VERSION_PREFIXES,
                          resources: tuple[str, ...] = COMMON_RESOURCES) -> list[str]:
    """Candidate paths under the authorized base path, deduplicated.

    Prefixes already present in the base path are not doubled
    (e.g. base ``/api/v1`` + prefix ``/api/v1`` -> ``/api/v1/users``).

    Ordering is resource-major: each resource is tried under every
    prefix before moving to the next resource. With a bounded
    request budget this guarantees the highest-signal resources
    (``health``, ``me``, ...) are probed in all common locations
    instead of the budget dying in the first prefix's tail.
    """
    base = normalize_path(base_path or "/")
    candidates: list[str] = []
    seen: set[str] = set()

    if base == "/":
        order_prefixes = tuple(prefixes)
    else:
        # A non-root base already encodes its mount point: probing
        # base+"/api/v1"+"/api/v2"+... would waste the request budget
        # on nonsense paths. Try the base itself, plus /v1//v2 when
        # the base carries no version segment yet.
        order_prefixes = ("",)
        if not re.search(r"/v\d+$", base):
            order_prefixes += ("/v1", "/v2")

    stem = base.rstrip("/") if base != "/" else ""
    for resource in resources:
        for prefix in order_prefixes:
            combined = stem + prefix + "/" + resource
            path = normalize_path(combined)
            if path not in seen:
                seen.add(path)
                candidates.append(path)
    return candidates
