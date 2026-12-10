"""Endpoint extraction and merging from JavaScript source.

Pattern-based static analysis: values built from runtime expressions are
marked unresolved (``${id}`` / ``EXPR``) and never presented as
confirmed URLs.  Nothing extracted here is requested.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from reconx.modules.web.js.text import snippet
from reconx.modules.web.urls import (
    classify_path_tags,
    is_javascript_url,
    is_static_asset,
    normalize_url,
    path_pattern,
)

_STRING = re.compile(r"""(["'`])([^"'`\\\n]{1,2048})\1""")
_TEMPLATE_PARAM = re.compile(r"\$\{([^}]{1,80})\}")
_VERSIONED = re.compile(r"/v\d+(?:/|$)", re.IGNORECASE)
_API_SEGMENT = re.compile(
    r"/(?:api|rest|graphql|gql|rpc|ajax|services?|v\d+)(?:/|$)",
    re.IGNORECASE,
)
_API_EXTENSION = re.compile(
    r"\.(?:json|php|aspx?|jsp|do|cgi|action)$", re.IGNORECASE
)
_CONCAT_AFTER = re.compile(r"^\s*\+")
_METHOD_CONTEXT = re.compile(
    r"""\b(?:method|type)\s*[:=]\s*["']"""
    r"""(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']""",
    re.IGNORECASE,
)
_METHOD_KEY = re.compile(r"\bmethod\s*:", re.IGNORECASE)
_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
UNKNOWN_METHOD = "UNKNOWN"

# Paths that are framework machinery, content navigation or static
# assets, not application API surface.  They stay in the data set but are
# categorized (and confidence-capped) so the endpoint list is actionable.
_FRAMEWORK_INTERNAL = re.compile(
    r"^/(?:_next|_app|_document|_error|_not-found|_global-error)(?:/|$)",
    re.IGNORECASE,
)
_CONTENT_PATH = re.compile(
    r"^/(?:articles?|categories?|hc|blog|stories|news|resources|guides?|"
    r"docs?|help|support|community|forum|topics?|tags?)(?:/|$)",
    re.IGNORECASE,
)
_STATIC_PATH_HINTS = ("/theming_assets/", "/vendor/", "/static/")
_PLACEHOLDER_SEGMENT = re.compile(
    r"^(?:EXPR[A-Z]*|SENTRY_OPTIONAL_PREFIX|ROOT|YOUR_[A-Z0-9_]+|"
    r"[A-Z][A-Z0-9]*_[A-Z0-9_]+)$"
)
_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_EVIDENCE_WEIGHTS = {
    "fetch_call": 40,
    "axios_call": 40,
    "xhr_open": 40,
    "jquery_ajax": 35,
    "send_beacon": 40,
    "websocket_call": 45,
    "config_base_url": 20,
    "bare_string": 10,
    "jsluice_strong": 35,
    "jsluice_weak": 15,
    "external_extractor": 15,
}

NAMESPACE_HOSTS = {
    "www.w3.org", "w3.org", "schema.org", "json-schema.org",
    "ns.adobe.com", "purl.org", "xmlns.com", "ogp.me",
}

_CALL_PATTERNS = (
    {
        "regex": re.compile(
            r"""\bfetch\s*\(\s*(["'`])([^"'`\n]{1,1024})\1"""
        ),
        "kind": "rest", "method_group": None, "value_group": 2,
        "confidence": "high", "default_method": "GET",
        "method_after": True, "evidence": "fetch_call",
    },
    {
        "regex": re.compile(
            r"""\baxios\s*\.\s*(get|post|put|patch|delete|head|options)"""
            r"""\s*\(\s*(["'`])([^"'`\n]{1,1024})\2""",
            re.IGNORECASE,
        ),
        "kind": "rest", "method_group": 1, "value_group": 3,
        "confidence": "high", "evidence": "axios_call",
    },
    {
        "regex": re.compile(
            r"""\.open\s*\(\s*(["'])([A-Za-z]+)\1\s*,"""
            r"""\s*(["'`])([^"'`\n]{1,1024})\3""",
        ),
        "kind": "rest", "method_group": 2, "value_group": 4,
        "confidence": "high", "evidence": "xhr_open",
    },
    {
        "regex": re.compile(
            r"""\b(?:jQuery|\$)\.(get|post|getJSON|getScript|ajax)"""
            r"""\s*\(\s*(["'`])([^"'`\n]{1,1024})\2""",
            re.IGNORECASE,
        ),
        "kind": "rest", "method_group": 1, "value_group": 3,
        "confidence": "high", "evidence": "jquery_ajax",
    },
    {
        "regex": re.compile(
            r"""\bnavigator\s*\.\s*sendBeacon\s*\(\s*(["'`])"""
            r"""([^"'`\n]{1,1024})\1"""
        ),
        "kind": "rest", "method_group": None, "value_group": 2,
        "confidence": "high", "default_method": "POST",
        "evidence": "send_beacon",
    },
    {
        "regex": re.compile(
            r"""\bnew\s+(?:WebSocket|EventSource)\s*\(\s*(["'`])"""
            r"""([^"'`\n]{1,1024})\1"""
        ),
        "kind": "websocket", "method_group": None, "value_group": 2,
        "confidence": "high", "evidence": "websocket_call",
    },
)

_CONFIG_PATTERN = re.compile(
    r"""(?P<key>base[_-]?url|api[_-]?(?:url|base|endpoint|path)|"""
    r"""endpoint|url|uri|path|host)\s*[:=]\s*"""
    r"""(?P<quote>["'`])(?P<value>[^"'`\n]{1,1024})(?P=quote)""",
    re.IGNORECASE,
)


def _find_matching(
    text: str, start: int, open_char: str, close_char: str
) -> int | None:
    """Index of the delimiter matching ``text[start]``, or None.

    Quotes (including template literals) are honoured so parentheses or
    braces inside strings do not end the scan early.
    """
    depth = 0
    quote: str | None = None
    escaped = False
    index = start
    while index < len(text):
        char = text[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in "\"'`":
            quote = char
        elif char == open_char:
            depth += 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _method_in_call(text: str, match: Any) -> str:
    """HTTP method for one call site, from that call's own arguments.

    ``fetch(url)`` defaults to GET; ``fetch(url, {method: ...})`` uses the
    literal method when statically known.  A non-literal method value is
    UNKNOWN -- never a default and never a neighbour's method.
    """
    open_index = text.find("(", match.start(), match.end())
    if open_index == -1:
        return UNKNOWN_METHOD
    close_index = _find_matching(text, open_index, "(", ")")
    if close_index is None:
        return UNKNOWN_METHOD
    arguments = text[match.end():close_index]
    if _METHOD_KEY.search(arguments):
        found = _METHOD_CONTEXT.search(arguments)
        return found.group(1).upper() if found else UNKNOWN_METHOD
    return "GET"


def _brace_opens_object_literal(text: str, index: int) -> bool:
    """Whether the brace at ``index`` opens an expression object literal.

    Function bodies, class bodies and control blocks also use braces.
    Treating those as config objects would let a URL string inherit the
    method of an unrelated call elsewhere in the same block.
    """
    cursor = index - 1
    while cursor >= 0 and text[cursor] in " \t\r\n":
        cursor -= 1
    if cursor < 0:
        return False
    char = text[cursor]
    if char in "=([,:?":
        return True
    if char == ">":
        # ``=> {`` opens an arrow-function body, not an object.
        return not (cursor > 0 and text[cursor - 1] == "=")
    if char.isalnum() or char in "_$":
        word_end = cursor + 1
        while cursor >= 0 and (text[cursor].isalnum() or text[cursor] in "_$"):
            cursor -= 1
        word = text[cursor + 1:word_end]
        # A bare ``{`` after these keywords starts an expression.
        return word in ("return", "yield", "await", "typeof", "in", "of")
    return False


def _method_in_object(text: str, open_index: int, close_index: int) -> str:
    """Literal method owned by this object, ignoring nested objects.

    ``_METHOD_CONTEXT`` alone would match a ``method`` key inside a
    child object, which describes that child -- not the URL field being
    examined.  Only keys at the object's own depth count.
    """
    depth = 0
    index = open_index + 1
    while index < close_index:
        char = text[index]
        if char in "\"'`":
            quote = char
            index += 1
            while index < close_index:
                if text[index] == "\\":
                    index += 2
                    continue
                if text[index] == quote:
                    index += 1
                    break
                index += 1
            continue
        if text.startswith("//", index):
            newline = text.find("\n", index, close_index)
            index = close_index if newline == -1 else newline + 1
            continue
        if text.startswith("/*", index):
            comment_end = text.find("*/", index + 2, close_index)
            index = close_index if comment_end == -1 else comment_end + 2
            continue
        if char in "{[(":
            depth += 1
        elif char in "}])":
            depth -= 1
        elif depth == 0 and (char.isalpha() or char in "_$"):
            found = _METHOD_CONTEXT.match(text, index)
            if found:
                return found.group(1).upper()
            while index < close_index and (
                text[index].isalnum() or text[index] in "_$"
            ):
                index += 1
            continue
        index += 1
    return UNKNOWN_METHOD


def _method_from_enclosing_object(text: str, position: int) -> str:
    """Literal method declared in the same object literal, if any.

    The enclosing braces are found by balancing delimiters, so a method
    from a previous, already-closed object is never inherited.  The
    nearest brace must also open an object literal: a block/function
    body is not a config object, so a URL inside it stays UNKNOWN
    instead of inheriting a nearby ``fetch`` call's method.
    """
    depth = 0
    open_index: int | None = None
    index = position - 1
    while index >= 0:
        char = text[index]
        if char == "}":
            depth += 1
        elif char == "{":
            if depth == 0:
                open_index = index
                break
            depth -= 1
        index -= 1
    if open_index is None or not _brace_opens_object_literal(text, open_index):
        return UNKNOWN_METHOD
    close_index = _find_matching(text, open_index, "{", "}")
    if close_index is None or not open_index < position < close_index:
        return UNKNOWN_METHOD
    if ";" in text[open_index:position]:
        return UNKNOWN_METHOD
    found = _METHOD_CONTEXT.search(text[open_index:close_index + 1])
    return found.group(1).upper() if found else UNKNOWN_METHOD


def _is_dynamic(value: str, text: str, end: int) -> tuple[bool, list[str]]:
    parameters = []
    dynamic = False
    if "${" in value:
        dynamic = True
        parameters.extend(
            name.strip() for name in _TEMPLATE_PARAM.findall(value)
        )
    if "EXPR" in value or "{{" in value:
        dynamic = True
    if _CONCAT_AFTER.match(text[end:end + 20]):
        dynamic = True
    return dynamic, parameters


def _api_like(path: str) -> bool:
    lowered = path.lower()
    return bool(
        _API_SEGMENT.search(lowered)
        or _API_EXTENSION.search(lowered)
        or "graphql" in lowered
        or lowered.endswith((".json", ".xml"))
    )


def _looks_like_endpoint(value: str) -> bool:
    if not value or len(value) > 1024:
        return False
    if any(char in value for char in (" ", "\t", "\n", "<", ">", "'", '"')):
        return False
    if value.startswith("//"):
        value = "https:" + value
    lowered = value.lower()
    if lowered.startswith(("http://", "https://", "ws://", "wss://")):
        normalized = normalize_url(value)
        if normalized is None:
            return False
        host = urlsplit(normalized).hostname or ""
        if host.lower() in NAMESPACE_HOSTS:
            return False
        return not (
            is_static_asset(normalized) or is_javascript_url(normalized)
        )
    if not value.startswith("/"):
        return False
    if value in ("/", "/.", "/.."):
        return False
    if is_static_asset(value) or is_javascript_url(value):
        return False
    return True


def _endpoint_key(value: str) -> str:
    candidate = value
    if candidate.startswith("//"):
        candidate = "https:" + candidate
    lowered = candidate.lower()
    if lowered.startswith(("http://", "https://", "ws://", "wss://")):
        normalized = normalize_url(candidate)
        if normalized is None:
            return candidate
        parsed = urlsplit(normalized)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    path = candidate.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    return path.rstrip("/") or "/"


def _kind_rank(kind: str) -> int:
    return {
        "path": 0, "absolute": 1, "rest": 2, "graphql": 3,
        "websocket": 4,
    }.get(kind, 0)


def _classify_kind(value: str, base_kind: str) -> str:
    lowered = value.lower()
    if lowered.startswith(("ws://", "wss://")) or base_kind == "websocket":
        return "websocket"
    if "graphql" in lowered or "/gql" in lowered:
        return "graphql"
    if base_kind in ("rest", "absolute"):
        return base_kind
    if lowered.startswith(("http://", "https://", "//")):
        return "absolute"
    if _API_SEGMENT.search(lowered):
        return "rest"
    return "path"


def _path_of_value(value: str) -> str:
    if "://" in value or value.startswith("//"):
        candidate = value if not value.startswith("//") else "https:" + value
        parsed = urlsplit(candidate)
        return parsed.path or "/"
    return value.split("?", 1)[0] or "/"


def _has_placeholder(value: str) -> bool:
    path = _path_of_value(value)
    return any(
        _PLACEHOLDER_SEGMENT.match(segment)
        for segment in path.split("/") if segment
    )


def _categorize(path: str, kind: str) -> str:
    lowered = (path or "/").lower()
    if _FRAMEWORK_INTERNAL.match(path):
        return "framework_internal"
    if kind == "websocket":
        return "websocket"
    if kind == "graphql" or "graphql" in lowered:
        return "graphql"
    if any(hint in lowered for hint in _STATIC_PATH_HINTS):
        return "static"
    if _CONTENT_PATH.match(path) and not _API_SEGMENT.search(lowered):
        return "content"
    if _api_like(path) or kind in ("rest", "absolute"):
        return "api"
    return "other"


def _score(record: dict[str, Any]) -> int:
    weights = [
        _EVIDENCE_WEIGHTS.get(item, 5)
        for item in record.get("evidence") or []
    ]
    score = max(weights) if weights else 0
    if record.get("methods"):
        score += 5
    if len(record.get("occurrences") or []) > 1:
        score += 5
    return min(100, score)


def _apply_confidence_rules(record: dict[str, Any]) -> dict[str, Any]:
    """Attach category/score and cap confidence by what the path proves."""
    path = record.get("path") or "/"
    category = _categorize(path, record.get("kind") or "path")
    record["category"] = category
    cap = "high"
    reasons: list[str] = []
    if category == "framework_internal":
        cap = "low"
        reasons.append("framework-internal path")
    elif category == "static":
        cap = "low"
        reasons.append("static asset path")
    elif category == "content":
        cap = "medium"
        reasons.append("content/navigation path")
    if _has_placeholder(record.get("value") or path):
        cap = "low"
        reasons.append("unresolved placeholder segment")
    confidence = record.get("confidence") or "low"
    if _CONFIDENCE_RANK.get(confidence, 0) > _CONFIDENCE_RANK.get(cap, 0):
        confidence = cap
        reasons.append(f"capped at {cap}")
    record["confidence"] = confidence
    record["confidence_reasons"] = reasons
    record["score"] = _score(record)
    return record


def _merge_occurrence(
    store: dict[str, dict[str, Any]],
    value: str,
    *,
    base_kind: str,
    method: Optional[str],
    confidence: str,
    context: str,
    dynamic: bool,
    parameters: Iterable[str],
    source_file: Optional[str],
    source_url: Optional[str],
    scope: Any = None,
    evidence: str = "unknown",
) -> None:
    key = _endpoint_key(value)
    kind = _classify_kind(value, base_kind)
    absolute_like = (
        kind in ("absolute", "websocket")
        or value.startswith("//")
        or value.lower().startswith(("http://", "https://", "ws://", "wss://"))
    )
    if absolute_like:
        normalized = normalize_url(
            value if not value.startswith("//") else "https:" + value
        )
        url = normalized or value
        parsed = urlsplit(url)
        path = parsed.path or "/"
    else:
        url = None
        path = value.split("?", 1)[0]
    if not path:
        path = "/"
    occurrence = {
        "source_file": source_file,
        "source_url": source_url,
        "discovery_method": "js_static",
        "confidence": confidence,
        "context": context,
        "method": method or UNKNOWN_METHOD,
    }
    known_method = (
        method.upper()
        if isinstance(method, str) and method.upper() in _HTTP_METHODS
        else None
    )
    existing = store.get(key)
    if existing is None:
        existing = {
            "value": value[:1024],
            "path": path,
            "url": url,
            "key": key,
            "kind": kind,
            "methods": [known_method] if known_method else [],
            "confidence": confidence,
            "resolved": not dynamic,
            "dynamic": dynamic,
            "parameters": sorted(set(parameters)),
            "tags": sorted(set(classify_path_tags(path))),
            "pattern": path_pattern(path),
            "versioned": bool(_VERSIONED.search(path)),
            "occurrences": [occurrence],
            "source_file": source_file,
            "source_url": source_url,
            "evidence": [evidence] if evidence else [],
        }
        if scope is not None and url:
            existing["in_scope"] = bool(scope.validate_url(url))
        store[key] = existing
        return

    if known_method and known_method not in existing["methods"]:
        existing["methods"].append(known_method)
    existing["occurrences"].append(occurrence)
    if evidence:
        existing["evidence"] = sorted(
            set(existing.get("evidence") or []) | {evidence}
        )
    existing["parameters"] = sorted(
        set(existing["parameters"]) | set(parameters)
    )
    rank = {"low": 0, "medium": 1, "high": 2}
    if rank.get(confidence, 0) > rank.get(existing["confidence"], 0):
        existing["confidence"] = confidence
    if _kind_rank(kind) > _kind_rank(existing["kind"]):
        existing["kind"] = kind
    existing["dynamic"] = existing["dynamic"] or dynamic
    existing["resolved"] = not existing["dynamic"]
    existing["versioned"] = existing["versioned"] or bool(
        _VERSIONED.search(path)
    )


def extract_endpoints(
    text: str,
    source_file: Optional[str] = None,
    source_url: Optional[str] = None,
    *,
    scope: Any = None,
) -> list[dict[str, Any]]:
    """Extract API endpoints from JavaScript source text."""
    if not text:
        return []
    store: dict[str, dict[str, Any]] = {}

    for pattern in _CALL_PATTERNS:
        for match in pattern["regex"].finditer(text):
            groups = match.groups()
            value_index = pattern["value_group"] - 1
            if value_index >= len(groups):
                continue
            value = groups[value_index]
            method = None
            if pattern["method_group"]:
                method = groups[pattern["method_group"] - 1].upper()
                if method == "GETJSON":
                    method = "GET"
            else:
                if pattern.get("method_after"):
                    method = _method_in_call(text, match)
                if method is None:
                    method = pattern.get("default_method")
            if not _looks_like_endpoint(value):
                continue
            dynamic, parameters = _is_dynamic(value, text, match.end())
            _merge_occurrence(
                store, value,
                base_kind=pattern["kind"],
                method=method,
                confidence=pattern["confidence"],
                context=snippet(text, match.start(), match.end()),
                dynamic=dynamic,
                parameters=parameters,
                source_file=source_file,
                source_url=source_url,
                scope=scope,
                evidence=pattern.get("evidence") or "call_site",
            )

    for match in _CONFIG_PATTERN.finditer(text):
        key = match.group("key").lower()
        value = match.group("value")
        if key == "host" and re.match(
            r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d{1,5})?$", value
        ):
            value = "https://" + value
        if not _looks_like_endpoint(value):
            continue
        is_base = any(token in key for token in ("base", "api", "endpoint"))
        method = _method_from_enclosing_object(text, match.start())
        if not is_base and not _api_like(value) and not method:
            continue
        dynamic, parameters = _is_dynamic(value, text, match.end())
        _merge_occurrence(
            store, value,
            base_kind="path",
            method=method,
            confidence="medium" if is_base else "low",
            context=snippet(text, match.start(), match.end()),
            dynamic=dynamic,
            parameters=parameters,
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence="config_base_url",
        )

    for match in _STRING.finditer(text):
        value = match.group(2)
        if not _looks_like_endpoint(value):
            continue
        method = _method_from_enclosing_object(text, match.start())
        if not _api_like(value) and method == UNKNOWN_METHOD:
            continue
        dynamic, parameters = _is_dynamic(value, text, match.end())
        _merge_occurrence(
            store, value,
            base_kind="path",
            method=method,
            confidence="medium" if _api_like(value) else "low",
            context=snippet(text, match.start(), match.end()),
            dynamic=dynamic,
            parameters=parameters,
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence="bare_string",
        )

    endpoints = [_apply_confidence_rules(item) for item in store.values()]
    endpoints.sort(key=lambda item: (
        {"high": 0, "medium": 1, "low": 2}.get(item["confidence"], 3),
        item["path"],
    ))
    return endpoints


def merge_endpoint_observations(
    observations: Iterable[dict[str, Any]],
    *,
    scope: Any = None,
) -> list[dict[str, Any]]:
    """Build endpoint records from normalized observations.

    Used by external extractors (jsluice) so their output shares the
    exact schema produced by :func:`extract_endpoints`.
    """
    store: dict[str, dict[str, Any]] = {}
    for observation in observations or []:
        value = observation.get("value")
        if not value or not _looks_like_endpoint(value):
            continue
        _merge_occurrence(
            store,
            value,
            base_kind=observation.get("base_kind") or "path",
            method=observation.get("method"),
            confidence=observation.get("confidence") or "medium",
            context=observation.get("context") or "",
            dynamic=bool(observation.get("dynamic")),
            parameters=observation.get("parameters") or [],
            source_file=observation.get("source_file"),
            source_url=observation.get("source_url"),
            scope=scope,
            evidence=observation.get("evidence") or "external_extractor",
        )
    endpoints = [_apply_confidence_rules(item) for item in store.values()]
    endpoints.sort(key=lambda item: (
        {"high": 0, "medium": 1, "low": 2}.get(item["confidence"], 3),
        item["path"],
    ))
    return endpoints


def merge_endpoint_sets(
    groups: Iterable[Iterable[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Merge endpoint lists produced for different JavaScript files."""
    merged: dict[str, dict[str, Any]] = {}
    rank = {"low": 0, "medium": 1, "high": 2}
    for group in groups or []:
        for endpoint in group or []:
            key = endpoint.get("key") or endpoint.get("path")
            if not key:
                continue
            existing = merged.get(key)
            if existing is None:
                copy = dict(endpoint)
                copy["occurrences"] = list(endpoint.get("occurrences") or [])
                merged[key] = copy
                continue
            for occurrence in endpoint.get("occurrences") or []:
                signature = (
                    occurrence.get("source_file"),
                    occurrence.get("source_url"),
                    occurrence.get("context"),
                )
                if all((
                    (item.get("source_file"), item.get("source_url"),
                     item.get("context")) != signature
                ) for item in existing["occurrences"]):
                    existing["occurrences"].append(occurrence)
            existing["methods"] = sorted(
                set(existing.get("methods") or [])
                | set(endpoint.get("methods") or [])
            )
            existing["parameters"] = sorted(
                set(existing.get("parameters") or [])
                | set(endpoint.get("parameters") or [])
            )
            existing["tags"] = sorted(
                set(existing.get("tags") or [])
                | set(endpoint.get("tags") or [])
            )
            if rank.get(endpoint.get("confidence"), 0) > \
                    rank.get(existing.get("confidence"), 0):
                existing["confidence"] = endpoint.get("confidence")
            if _kind_rank(endpoint.get("kind", "")) > \
                    _kind_rank(existing.get("kind", "")):
                existing["kind"] = endpoint.get("kind")
            existing["dynamic"] = bool(
                existing.get("dynamic") or endpoint.get("dynamic")
            )
            existing["resolved"] = not existing["dynamic"]
            existing["versioned"] = bool(
                existing.get("versioned") or endpoint.get("versioned")
            )
            existing["evidence"] = sorted(
                set(existing.get("evidence") or [])
                | set(endpoint.get("evidence") or [])
            )
    result = [_apply_confidence_rules(item) for item in merged.values()]
    result.sort(key=lambda item: (
        {"high": 0, "medium": 1, "low": 2}.get(item["confidence"], 3),
        item["path"],
    ))
    return result
