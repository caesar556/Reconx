"""robots.txt intelligence.

Parses the *de facto* REP (Robots Exclusion Protocol) syntax used by
real sites: multiple user-agent groups, Allow/Disallow, Crawl-delay,
Sitemap declarations, comments and a UTF-8 BOM.  Unknown directives are
counted, not interpreted.

Disallowed paths are evidence of intent, never vulnerability claims.
Duplicate directives and Allow/Disallow conflicts are reported so an
operator can see when a file is inconsistent.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any, Optional
from urllib.parse import urljoin

from reconx.modules.web.findings import make_finding
from reconx.modules.web.urls import (
    classify_path_tags,
    normalize_url,
    path_confidence,
)

_DIRECTIVES = ("allow", "disallow", "crawl-delay", "sitemap")

_UNRESERVED_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


def normalize_robots_path(value: str) -> str:
    """Normalize one Allow/Disallow rule path for dedup/reporting.

    Rules are root-relative prefixes: a missing leading slash is
    added, duplicate slashes and dot segments collapse, and
    percent-encoded *unreserved* characters are decoded so spelling
    variants (``admin``, ``//admin//``, ``/%61dmin``) dedupe to one
    entry.  REP wildcards are preserved: a trailing ``/*`` or a
    trailing ``$`` end-anchor survives normalization.  The raw rule
    stays available to callers via finding context when it differs.
    """
    path = (value or "").strip()
    if not path:
        return ""
    if path in ("/", "/*"):
        return path

    def _decode(match: re.Match) -> str:
        char = chr(int(match.group(1), 16))
        return char if char in _UNRESERVED else match.group(0)

    path = _UNRESERVED_PCT_RE.sub(_decode, path)
    suffix = ""
    if path.endswith("/*"):
        suffix = "/*"
        path = path[:-2] or "/"
    elif path.endswith("$"):
        suffix = "$"
        path = path[:-1] or "/"
    # Collapse any run of leading slashes (posixpath.normpath would
    # otherwise preserve a leading exactly-double slash).
    path = "/" + path.lstrip("/")
    trailing_slash = path.endswith("/") and len(path) > 1
    normalized = posixpath.normpath(path)
    if trailing_slash and not normalized.endswith("/"):
        normalized += "/"
    return normalized + suffix


def robots_url(origin: str) -> str:
    return origin.rstrip("/") + "/robots.txt"


def parse_robots(
    text: str,
    source_url: str = "robots.txt",
    *,
    timestamp: Optional[str] = None,
) -> dict[str, Any]:
    """Parse robots.txt content into groups, findings and diagnostics."""
    if not isinstance(text, str):
        text = ""
    text = text.lstrip("\ufeff")

    groups: list[dict[str, Any]] = []
    sitemaps: list[dict[str, Any]] = []
    unknown_directives: list[dict[str, str]] = []
    parse_errors: list[str] = []
    stats = {
        "lines": 0,
        "directives": 0,
        "comments": 0,
        "invalid_lines": 0,
        "empty_disallow": 0,
        "blocks_all": False,
    }

    current: Optional[dict[str, Any]] = None
    raw_forms: dict[tuple[str, str], str] = {}

    def new_group() -> dict[str, Any]:
        nonlocal current
        current = {
            "user_agents": [],
            "allow": [],
            "disallow": [],
            "crawl_delay": None,
            "has_directives": False,
        }
        groups.append(current)
        return current

    for raw_line in text.splitlines():
        stats["lines"] += 1
        line = raw_line
        if "#" in line:
            stats["comments"] += 1
            line = line.split("#", 1)[0]
        line = line.strip()
        if not line:
            continue
        if ":" not in line:
            stats["invalid_lines"] += 1
            parse_errors.append(f"line {stats['lines']}: missing ':'")
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        stats["directives"] += 1

        if key == "user-agent":
            if current is None or current["has_directives"]:
                new_group()
            current["user_agents"].append(value)
            continue

        if key in ("allow", "disallow"):
            if current is None:
                new_group()
                parse_errors.append(
                    f"line {stats['lines']}: {key} before any user-agent"
                )
            current["has_directives"] = True
            normalized = normalize_robots_path(value)
            current[key].append(normalized)
            if normalized:
                raw_forms.setdefault((key, normalized), value)
            if key == "disallow":
                if value == "":
                    stats["empty_disallow"] += 1
                elif normalized in ("/", "/*"):
                    stats["blocks_all"] = True
            continue

        if key == "crawl-delay":
            if current is None:
                new_group()
            current["has_directives"] = True
            try:
                current["crawl_delay"] = float(value)
            except (TypeError, ValueError):
                parse_errors.append(
                    f"line {stats['lines']}: invalid crawl-delay"
                )
            continue

        if key == "sitemap":
            if value:
                sitemaps.append({
                    "value": value,
                    "url": normalize_url(urljoin(source_url, value)),
                })
            continue

        unknown_directives.append({"directive": key, "value": value})

    # -- duplicates and conflicts -------------------------------------
    duplicates: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for index, group in enumerate(groups):
        for directive in ("allow", "disallow"):
            seen: set[str] = set()
            for value in group[directive]:
                if value == "":
                    continue
                if value in seen:
                    duplicates.append({
                        "directive": directive,
                        "value": value,
                        "group": index,
                        "user_agents": list(group["user_agents"]),
                    })
                seen.add(value)
        both = (set(group["allow"]) & set(group["disallow"])) - {""}
        for value in sorted(both):
            conflicts.append({
                "value": value,
                "group": index,
                "user_agents": list(group["user_agents"]),
                "detail": "same path is both allowed and disallowed",
            })

    # -- findings ------------------------------------------------------
    findings: list[dict[str, Any]] = []
    deduped: dict[tuple[str, str], dict[str, Any]] = {}

    for group in groups:
        agents = [agent for agent in group["user_agents"] if agent]
        for directive in ("disallow", "allow"):
            for value in group[directive]:
                if not value:
                    continue
                tags = classify_path_tags(value)
                key = (directive, value)
                if key in deduped:
                    existing = deduped[key]
                    existing["context"]["user_agents"] = sorted(
                        set(existing["context"].get("user_agents") or [])
                        | set(agents)
                    )
                    continue
                raw_value = raw_forms.get((directive, value), value)
                finding = make_finding(
                    f"robots.{directive}",
                    value,
                    discovery_method="robots_txt",
                    source_url=source_url,
                    confidence=path_confidence(tags),
                    context={
                        "directive": directive.title(),
                        "user_agents": sorted(set(agents)),
                        "tags": tags,
                        "evidence_only": True,
                        "verified": False,
                        **({"raw_value": raw_value}
                           if raw_value != value else {}),
                        "conflicting": value in (set(group["allow"])
                                                 & set(group["disallow"])),
                    },
                    tags=tags + ["robots"],
                    timestamp=timestamp,
                )
                deduped[key] = finding
                findings.append(finding)

    for entry in sitemaps:
        findings.append(make_finding(
            "robots.sitemap",
            entry["url"] or entry["value"],
            discovery_method="robots_txt",
            source_url=source_url,
            confidence="high" if entry["url"] else "low",
            context={
                "raw_value": entry["value"],
                "declared_on": source_url,
                "evidence_only": True,
                "verified": False,
            },
            tags=["robots", "sitemap"],
            timestamp=timestamp,
        ))

    for duplicate in duplicates:
        findings.append(make_finding(
            "robots.duplicate_directive",
            duplicate["value"],
            discovery_method="robots_txt",
            source_url=source_url,
            confidence="high",
            context=duplicate,
            tags=["robots", "diagnostic"],
            timestamp=timestamp,
        ))

    for conflict in conflicts:
        findings.append(make_finding(
            "robots.conflict",
            conflict["value"],
            discovery_method="robots_txt",
            source_url=source_url,
            confidence="high",
            context=conflict,
            tags=["robots", "diagnostic"],
            timestamp=timestamp,
        ))

    interesting = [
        finding for finding in findings
        if finding["type"] in ("robots.allow", "robots.disallow")
        and finding["tags"] != ["robots"]
        and finding["confidence"] in ("high", "medium")
    ]

    return {
        "source_url": source_url,
        "groups": groups,
        "sitemaps": sitemaps,
        "findings": findings,
        "interesting_paths": interesting,
        "duplicates": duplicates,
        "conflicts": conflicts,
        "unknown_directives": unknown_directives,
        "parse_errors": parse_errors,
        "stats": stats,
    }


def summarize_robots(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate one or more parsed robots.txt files."""
    files = len(results)
    sitemaps: list[str] = []
    disallow_paths: set[str] = set()
    allow_paths: set[str] = set()
    interesting: list[dict[str, Any]] = []
    duplicates = 0
    conflicts = 0
    failed = 0
    user_agents: set[str] = set()
    group_count = 0
    for result in results:
        if result.get("error"):
            failed += 1
            continue
        for group in result.get("groups") or []:
            group_count += 1
            user_agents.update(
                agent for agent in group.get("user_agents") or [] if agent
            )
        for entry in result.get("sitemaps") or []:
            value = entry.get("url") or entry.get("value")
            if value and value not in sitemaps:
                sitemaps.append(value)
        for finding in result.get("findings") or []:
            if finding["type"] == "robots.disallow":
                disallow_paths.add(finding["value"])
            elif finding["type"] == "robots.allow":
                allow_paths.add(finding["value"])
        interesting.extend(result.get("interesting_paths") or [])
        duplicates += len(result.get("duplicates") or [])
        conflicts += len(result.get("conflicts") or [])
    interesting.sort(key=lambda f: (f["confidence"] != "high",
                                     f["value"]))
    return {
        "files": files,
        "failed": failed,
        "sitemaps": sitemaps,
        "disallow_paths": sorted(disallow_paths),
        "allow_paths": sorted(allow_paths),
        "interesting_paths": interesting,
        "duplicates": duplicates,
        "conflicts": conflicts,
        "user_agents": sorted(user_agents),
        "groups": group_count,
    }
