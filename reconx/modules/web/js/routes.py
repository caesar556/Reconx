"""Frontend/application route extraction from JavaScript patterns."""

from __future__ import annotations

import re
from typing import Any, Optional

from reconx.modules.web.js.text import snippet
from reconx.modules.web.urls import (
    classify_path_tags,
    is_static_asset,
    path_pattern,
)

_ROUTE_PATTERNS = (
    (re.compile(
        r"""\bpath\s*:\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "high"),
    (re.compile(
        r"""\brouter\s*\.\s*push\s*\(\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "high"),
    (re.compile(
        r"""\bnavigate\s*\(\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "high"),
    (re.compile(
        r"""\b(?:router\s*\.\s*)?navigateByUrl\s*\(\s*(["'`])"""
        r"""([^"'`\n]{1,512})\1"""
    ), "high"),
    (re.compile(
        r"""\bredirect\s*\(\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "medium"),
    (re.compile(
        r"""\bredirectTo\s*:\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "medium"),
    (re.compile(
        r"""<Route[^>]{0,300}\bpath\s*=\s*(?:\{\s*)?["']([^"']{1,512})["']"""
    ), "high"),
    (re.compile(
        r"""<(?:Link|NavLink)\b[^>]{0,300}\bto\s*=\s*(?:\{\s*)?"""
        r"""(["'`])([^"'`{}]{1,512})\1"""
    ), "high"),
    (re.compile(
        r"""\bto\s*:\s*(["'`])(/[^"'`\n]{1,512})\1"""
    ), "medium"),
)

# Angular-style array navigation: navigate(["/admin", "users"]),
# [routerLink]="['/admin', 'users']" -- segments join with "/".
_ARRAY_NAV_RE = re.compile(
    r"""(?:\bnavigate\s*\(\s*\[|\[?routerLink\]?\s*=\s*(?:\{\s*)?\[)"""
    r"""([^\]]{1,512})\]"""
)
_QUOTED_SEGMENT_RE = re.compile(r"""["']([^"']{1,256})["']""")
_TEMPLATE_PARAM_RE = re.compile(r"\$\{([^}]{1,80})\}")


def extract_routes(
    text: str,
    source_file: Optional[str] = None,
    source_url: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Extract frontend/application routes from framework patterns."""
    if not text:
        return []
    store: dict[str, dict[str, Any]] = {}

    def record_route(value: str, confidence: str, match: Any) -> None:
        value = (value or "").strip()
        if not value or len(value) > 512:
            return
        if any(char in value for char in (" ", "\t", "\n", "<", ">")):
            return
        lowered = value.lower()
        if lowered.startswith(("http://", "https://", "mailto:",
                               "tel:", "javascript:", "data:")):
            return
        if not value.startswith("/"):
            # Relative framework paths (Angular ``admin/users``) are
            # legitimate route definitions; ``..`` segments are not.
            if ".." in value.split("/"):
                return
            if not re.match(r"^[A-Za-z0-9_\-\[\]:./]+$", value):
                return
            value = "/" + value
        if value in ("/", "/*", "/#"):
            return
        if is_static_asset(value):
            return
        parameters = sorted(
            name.strip() for name in _TEMPLATE_PARAM_RE.findall(value)
        )
        dynamic = bool(parameters)
        tags = classify_path_tags(value)
        occurrence = {
            "source_file": source_file,
            "source_url": source_url,
            "discovery_method": "js_static",
            "confidence": confidence,
            "context": snippet(text, match.start(), match.end()),
        }
        existing = store.get(value)
        if existing is None:
            store[value] = {
                "value": value,
                "path": value,
                "pattern": path_pattern(value),
                "tags": tags,
                "route_kind": "api" if "api" in tags else "frontend",
                "auth_related": bool(
                    {"auth", "registration", "password_reset"} & set(tags)
                ),
                "admin_related": "admin" in tags,
                "confidence": confidence,
                "dynamic": dynamic,
                "resolved": not dynamic,
                "parameters": parameters,
                "occurrences": [occurrence],
                "source_file": source_file,
                "source_url": source_url,
            }
        else:
            existing["occurrences"].append(occurrence)
            existing["tags"] = sorted(set(existing["tags"]) | set(tags))
            existing["parameters"] = sorted(
                set(existing.get("parameters") or []) | set(parameters)
            )
            existing["dynamic"] = bool(
                existing.get("dynamic") or dynamic)
            existing["resolved"] = not existing["dynamic"]

    # Array-form navigation first (segments joined into one path).
    for match in _ARRAY_NAV_RE.finditer(text):
        segments = [
            segment.strip()
            for segment in _QUOTED_SEGMENT_RE.findall(match.group(1))
        ]
        segments = [s for s in segments if s]
        if not segments:
            continue
        joined = segments[0].rstrip("/")
        for segment in segments[1:]:
            joined += "/" + segment.strip("/")
        record_route(joined, "high", match)

    for pattern, confidence in _ROUTE_PATTERNS:
        for match in pattern.finditer(text):
            groups = match.groups()
            value = groups[-1] if groups else ""
            record_route(value, confidence, match)
    routes = list(store.values())
    for route in routes:
        route["route_kind"] = "api" if "api" in route["tags"] else "frontend"
        route["auth_related"] = bool(
            {"auth", "registration", "password_reset"} & set(route["tags"])
        )
        route["admin_related"] = "admin" in route["tags"]
    routes.sort(key=lambda item: (
        not item["auth_related"], item["path"]
    ))
    return routes
