"""HTML asset extraction (stdlib ``html.parser`` only).

Extracts script references, inline scripts, crawlable links, form
actions and framework hints.  Collected JavaScript is never executed;
inline text is only stored as untrusted input for static analysis.
"""

from __future__ import annotations

import hashlib
import json
from html.parser import HTMLParser
from typing import Any, Iterable, Optional

from reconx.modules.web.urls import (
    is_javascript_url,
    is_static_asset,
    resolve_reference,
)

_JSON_SCRIPT_TYPES = {
    "application/json", "application/ld+json", "importmap",
}
_TEMPLATE_SCRIPT_TYPES = {
    "text/template", "text/x-handlebars-template", "text/ng-template",
}
_JS_SCRIPT_TYPES = {
    "", "module", "text/javascript", "application/javascript",
    "application/ecmascript", "text/ecmascript", "text/jscript",
}


class _PageParser(HTMLParser):
    def __init__(self, max_inline_chars: int) -> None:
        super().__init__(convert_charrefs=True)
        self.max_inline_chars = max_inline_chars
        self.scripts: list[dict[str, Any]] = []
        self.anchors: list[str] = []
        self.links: list[str] = []
        self.iframes: list[str] = []
        self.forms: list[dict[str, str]] = []
        self.meta: dict[str, str] = {}
        self.base_href: Optional[str] = None
        self.title = ""
        self._script: Optional[dict[str, Any]] = None
        self._buffer: list[str] = []
        self._in_title = False
        self._title_buffer: list[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        values = {key.lower(): (value or "") for key, value in attrs}
        tag = tag.lower()
        if tag == "script":
            self._script = {"attrs": values, "text": ""}
            self._buffer = []
        elif tag == "a" and values.get("href"):
            self.anchors.append(values["href"])
        elif tag == "link" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "iframe" and values.get("src"):
            self.iframes.append(values["src"])
        elif tag == "form":
            self.forms.append({
                "action": values.get("action", ""),
                "method": values.get("method", "get").lower(),
            })
        elif tag == "base" and values.get("href"):
            self.base_href = values["href"]
        elif tag == "meta":
            key = values.get("name") or values.get("property")
            if key and values.get("content"):
                self.meta[key.lower()] = values["content"]
        elif tag == "title":
            self._in_title = True
            self._title_buffer = []

    def handle_startendtag(self, tag: str, attrs: list) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() == "script":
            self._finish_script()

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            self._buffer.append(data)
        if self._in_title:
            self._title_buffer.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "script":
            self._finish_script()
        elif tag == "title":
            self._in_title = False
            self.title = "".join(self._title_buffer).strip()

    def _finish_script(self) -> None:
        if self._script is None:
            return
        text = "".join(self._buffer)
        self._script["text"] = text[: self.max_inline_chars]
        self._script["truncated"] = len(text) > self.max_inline_chars
        self.scripts.append(self._script)
        self._script = None
        self._buffer = []


def parse_html(html: str, max_inline_chars: int = 200_000) -> dict[str, Any]:
    parser = _PageParser(max_inline_chars)
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        # HTMLParser is tolerant, but malformed input must never abort
        # a scan.  Whatever was collected is still returned.
        pass
    return {
        "scripts": parser.scripts,
        "anchors": parser.anchors,
        "links": parser.links,
        "iframes": parser.iframes,
        "forms": parser.forms,
        "meta": parser.meta,
        "base_href": parser.base_href,
        "title": parser.title,
    }


def _script_type(attrs: dict[str, str]) -> str:
    return (attrs.get("type") or "").split(";")[0].strip().lower()


def _is_json_script(attrs: dict[str, str]) -> bool:
    script_type = _script_type(attrs)
    if script_type in _JSON_SCRIPT_TYPES:
        return True
    return (attrs.get("id") or "").lower() == "__next_data__"


def parse_next_data(raw: str) -> Optional[dict[str, Any]]:
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    page = data.get("page")
    route = None
    if isinstance(page, str) and page:
        route = page if page.startswith("/") else "/" + page
        if route.endswith("/index"):
            route = route[: -len("/index")] or "/"
        elif route == "/index":
            route = "/"
    query = data.get("query")
    return {
        "page": page if isinstance(page, str) else None,
        "route": route,
        "query_keys": sorted(query) if isinstance(query, dict) else [],
        "build_id": data.get("buildId"),
        "asset_prefix": data.get("assetPrefix"),
    }


def detect_frameworks(
    html: str,
    script_urls: Iterable[str] = (),
    meta: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    haystack = (html or "").lower()
    script_text = " ".join(script_urls).lower()
    meta = meta or {}
    evidence: dict[str, list[str]] = {}

    def mark(name: str, reason: str) -> None:
        evidence.setdefault(name, [])
        if reason not in evidence[name]:
            evidence[name].append(reason)

    if "__next_data__" in haystack or "/_next/" in haystack \
            or "/_next/" in script_text:
        mark("Next.js", "next.js asset markers")
    if ("data-reactroot" in haystack or "__react" in haystack
            or "react-dom" in script_text or "/react." in script_text
            or "react.production" in script_text):
        mark("React", "react markers")
    if ("__vue__" in haystack or "data-v-" in haystack
            or "vue-router" in script_text or "/vue." in script_text
            or "createapp(" in haystack):
        mark("Vue", "vue markers")
    if ("ng-version" in haystack or "ng-app" in haystack
            or "platformbrowser" in haystack
            or "/angular." in script_text or "_nghost" in haystack):
        mark("Angular", "angular markers")
    generator = (meta.get("generator") or "").lower()
    for name, marker in (
        ("Next.js", "next.js"), ("React", "react"), ("Vue", "vue"),
        ("Angular", "angular"),
    ):
        if marker in generator:
            mark(name, f"generator meta: {meta.get('generator')}")

    return {
        "names": sorted(evidence),
        "evidence": evidence,
    }


def extract_page_assets(
    html: str,
    page_url: str,
    scope: Any,
    *,
    max_inline_chars: int = 200_000,
) -> dict[str, Any]:
    """Extract in-scope scripts/links/inline scripts from one page."""
    parsed = parse_html(html, max_inline_chars=max_inline_chars)
    base_url = page_url
    if parsed["base_href"]:
        resolved_base = resolve_reference(page_url, parsed["base_href"])
        if resolved_base:
            base_url = resolved_base

    scripts: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    seen_inline: set[str] = set()

    for script in parsed["scripts"]:
        attrs = script["attrs"]
        script_type = _script_type(attrs)
        src = attrs.get("src", "").strip()
        text = script.get("text") or ""

        if _is_json_script(attrs):
            if attrs.get("id", "").lower() == "__next_data__":
                next_data = parse_next_data(text)
                if next_data:
                    parsed["next_data"] = next_data
            continue
        if not src and script_type in _TEMPLATE_SCRIPT_TYPES:
            continue

        if src:
            resolved = resolve_reference(base_url, src)
            if resolved is None or not scope.validate_url(resolved):
                continue
            if resolved in seen_urls:
                continue
            seen_urls.add(resolved)
            scripts.append({
                "url": resolved,
                "inline": False,
                "type": script_type or "text/javascript",
                "discovery_method": "html_script_tag",
                "source_page": page_url,
            })
            continue

        if not text.strip() or script_type in _JSON_SCRIPT_TYPES:
            continue
        digest = hashlib.sha1(
            text.encode("utf-8", errors="ignore")
        ).hexdigest()[:12]
        if digest in seen_inline:
            continue
        seen_inline.add(digest)
        scripts.append({
            "inline": True,
            "text": text,
            "script_id": digest,
            "type": script_type or "text/javascript",
            "discovery_method": "inline_script",
            "source_page": page_url,
            "truncated": bool(script.get("truncated")),
        })

    # <link rel="modulepreload" href="app.js"> is a script reference.
    for href in parsed["links"]:
        if not is_javascript_url(href):
            continue
        resolved = resolve_reference(base_url, href)
        if resolved is None or not scope.validate_url(resolved):
            continue
        if resolved in seen_urls:
            continue
        seen_urls.add(resolved)
        scripts.append({
            "url": resolved,
            "inline": False,
            "type": "modulepreload",
            "discovery_method": "html_modulepreload",
            "source_page": page_url,
        })

    links: list[str] = []
    assets: list[str] = []
    seen_links: set[str] = set()
    for raw in parsed["anchors"] + parsed["iframes"]:
        resolved = resolve_reference(base_url, raw)
        if resolved is None or not scope.validate_url(resolved):
            continue
        if resolved in seen_links:
            continue
        seen_links.add(resolved)
        if is_static_asset(resolved) or is_javascript_url(resolved):
            assets.append(resolved)
        else:
            links.append(resolved)
    for form in parsed["forms"]:
        if not form.get("action"):
            continue
        resolved = resolve_reference(base_url, form["action"])
        if resolved and scope.validate_url(resolved) and resolved not in seen_links:
            seen_links.add(resolved)
            links.append(resolved)

    frameworks = detect_frameworks(
        html, [script.get("url") for script in scripts if script.get("url")],
        parsed["meta"],
    )
    return {
        "page_url": page_url,
        "final_url": page_url,
        "base_url": base_url,
        "title": parsed["title"],
        "meta": parsed["meta"],
        "scripts": scripts,
        "inline_scripts": [s for s in scripts if s["inline"]],
        "links": links,
        "assets": assets,
        "form_actions": [
            {"action": form["action"], "method": form["method"]}
            for form in parsed["forms"]
        ],
        "next_data": parsed.get("next_data"),
        "frameworks": frameworks,
    }


def is_html_response(content_type: str, body: str) -> bool:
    if content_type in ("text/html", "application/xhtml+xml",
                        "application/xml", "text/xml"):
        return content_type in ("text/html", "application/xhtml+xml") or False
    if content_type:
        return False
    head = (body or "").lstrip().lower()[:512]
    return head.startswith(("<!doctype html", "<html", "<?xml"))
