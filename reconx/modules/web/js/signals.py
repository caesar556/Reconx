"""Framework, domain and source-map signals from JavaScript."""

from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import urljoin

from reconx.modules.web.js.endpoints import NAMESPACE_HOSTS

_FRAMEWORK_MARKERS = {
    "Next.js": ("__next_data__", "next/router", "next/link", "next/head",
                "/_next/"),
    "React": ("react", "reactdom", "createelement", "usestate",
              "useeffect", "jsx"),
    "Vue": ("vue", "createapp", "definecomponent", "vue-router",
            "__vue__"),
    "Angular": ("@angular", "platformbrowser", "ngmodule", "ngoninit",
                "ng-version"),
}

_DOMAIN = re.compile(
    r"""\b(?:https?|wss?)://([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)"""
    r"""(?::\d{1,5})?""",
    re.IGNORECASE,
)
_SOURCE_MAP = re.compile(
    r"""//[#@]\s*sourceMappingURL=([^\s'"]{1,1024})"""
)


def extract_frameworks_from_js(text: str) -> dict[str, Any]:
    lowered = (text or "").lower()
    evidence: dict[str, list[str]] = {}
    for name, markers in _FRAMEWORK_MARKERS.items():
        for marker in markers:
            if marker in lowered:
                evidence.setdefault(name, []).append(marker)
    return {
        "names": sorted(evidence),
        "evidence": {name: sorted(set(items))
                     for name, items in evidence.items()},
    }


def extract_domains(text: str) -> dict[str, dict[str, Any]]:
    if not text:
        return {}
    domains: dict[str, dict[str, Any]] = {}
    for match in _DOMAIN.finditer(text):
        host = (match.group(1) or "").lower().rstrip(".")
        if not host or host in NAMESPACE_HOSTS:
            continue
        scheme = match.group(0).split(":", 1)[0].lower()
        entry = domains.setdefault(host, {"count": 0, "schemes": []})
        entry["count"] += 1
        if scheme not in entry["schemes"]:
            entry["schemes"].append(scheme)
    for entry in domains.values():
        entry["schemes"].sort()
    return domains


def extract_source_maps(
    text: str,
    source_url: Optional[str] = None,
) -> list[dict[str, str]]:
    maps: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _SOURCE_MAP.finditer(text or ""):
        reference = match.group(1).strip()
        if not reference or reference in seen:
            continue
        seen.add(reference)
        resolved = None
        if source_url:
            try:
                resolved = urljoin(source_url, reference)
            except ValueError:
                resolved = None
        maps.append({
            "reference": reference,
            "url": resolved,
            "source_url": source_url or "",
        })
    return maps
