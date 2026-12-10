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
_EXPR = (
    r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*"
    r"(?:\[[^\]\n]{1,40}\])*"
)
_CONST_LITERAL_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"""
    r"""(["'`])([^"'`\n]{1,512})\2"""
)
_CONST_EXPR_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(" + _EXPR + r")"
)
_CONCAT_SEGMENT_RE = re.compile(
    r"""\s*\+\s*(?:(?P<q>["'`])(?P<lit>[^"'`\n]{1,1024})(?P=q)"""
    r"""|(?P<expr>""" + _EXPR + r"""))"""
)
_EXPR_CALL_RE = re.compile(
    r"""\b(?P<fn>fetch|axios|api|client|http|service|"""
    r"""this\s*\.\s*\$?http|this\s*\.\s*api)"""
    r"""(?:\s*\.\s*(?P<verb>get|post|put|patch|delete|head|options))?"""
    r"""\s*\(\s*(?P<expr>""" + _EXPR + r""")(?=\s*\+)""",
    re.IGNORECASE,
)
_EXPR_WS_RE = re.compile(
    r"""\bnew\s+(?:WebSocket|EventSource)\s*\(\s*"""
    r"""(?P<expr>""" + _EXPR + r""")(?=\s*\+)"""
)
_TEMPLATE_FIRST_RE = re.compile(
    r"""\b(?P<fn>fetch|axios|api|client|http|service)"""
    r"""(?:\s*\.\s*(?P<verb>get|post|put|patch|delete|head|options))?"""
    r"""\s*\(\s*`(?P<content>[^`]{1,1024})`"""
)
_TEMPLATE_WS_RE = re.compile(
    r"""\bnew\s+(?:WebSocket|EventSource)\s*\(\s*`(?P<content>[^`]{1,1024})`"""
)
_INSTANCE_VERB_RE = re.compile(
    r"""(?P<recv>\bapi\b|\bclient\b|\bhttp\b|\bservice\b|\bsvc\b|"""
    r"""\bthis\s*\.\s*\$?http\b|\bthis\s*\.\s*api\b)"""
    r"""\s*\.\s*(?P<method>get|post|put|patch|delete|head|options)"""
    r"""\s*\(\s*(?P<q>["'`])(?P<value>[^"'`\n]{1,1024})(?P=q)""",
    re.IGNORECASE,
)
_INSTANCE_CREATE_RE = re.compile(
    r"""(?P<name>[A-Za-z_$][\w$]*)\s*=\s*axios\s*\.\s*create\s*\(\s*\{([^{}]*)\}"""
)
_OBJECT_CALL_RE = re.compile(
    r"""(?P<fn>\baxios\s*\(\s*\{|\baxios\s*\.\s*request\s*\(\s*\{|"""
    r"""(?:\bjQuery|(?<![\w$])\$)\s*\.\s*ajax\s*\(\s*\{)"""
)
_IO_CALL_RE = re.compile(
    r"""\bio\s*\(\s*(["'`])([^"'`\n]{1,512})\1"""
)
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
    r"""\b(?:method|type)\s*[:=]\s*["'`]"""
    r"""(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]""",
    re.IGNORECASE,
)
_METHOD_KEY_AT = re.compile(r"\b(?:method|type)\s*[:=]", re.IGNORECASE)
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
    "variable_url": 35,
    "instance_call": 35,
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
        # NOTE: ``\b`` before ``$`` never matches (``$`` after a space
        # or ``=`` is non-word to non-word), which silently disabled
        # every ``$.get``/``$.ajax`` call. The lookbehind form matches
        # jQuery globals without swallowing identifiers ending in $.
        "regex": re.compile(
            r"""(?:\bjQuery|(?<![\w$])\$)\.(get|post|getJSON|getScript|ajax)"""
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
    UNKNOWN -- never a default and never a neighbour's method.  Only the
    options object's own keys count: a ``method`` inside a nested
    ``headers`` object describes that child, not this call.  A second
    argument that is a variable (``fetch(url, opts)``) is UNKNOWN, since
    its method (if any) cannot be seen statically.
    """
    open_index = text.find("(", match.start(), match.end())
    if open_index == -1:
        return UNKNOWN_METHOD
    close_index = _find_matching(text, open_index, "(", ")")
    if close_index is None:
        return UNKNOWN_METHOD
    arguments = text[match.end():close_index]
    brace_index = arguments.find("{")
    if brace_index == -1:
        # No options object: a lone URL argument keeps the GET
        # default; any second argument is an opaque expression.
        return UNKNOWN_METHOD if "," in arguments else "GET"
    object_open = match.end() + brace_index
    object_close = _find_matching(text, object_open, "{", "}")
    if object_close is None or object_close > close_index:
        return UNKNOWN_METHOD
    literal, has_key = _top_level_method_scan(text, object_open, object_close)
    if literal is not None:
        return literal
    if has_key:
        return UNKNOWN_METHOD
    # Options object without a method key: fetch/$.ajax defaults apply.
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


def _top_level_method_scan(
    text: str, open_index: int, close_index: int
) -> tuple[Optional[str], bool]:
    """(literal method, has method/type key) at this object's own depth.

    ``_METHOD_CONTEXT`` alone would match a ``method`` key inside a
    child object, which describes that child -- not the URL field being
    examined.  Only keys at the object's own depth count.
    """
    depth = 0
    has_key = False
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
                return found.group(1).upper(), True
            if _METHOD_KEY_AT.match(text, index):
                has_key = True
            while index < close_index and (
                text[index].isalnum() or text[index] in "_$"
            ):
                index += 1
            continue
        index += 1
    return None, has_key


def _method_in_object(text: str, open_index: int, close_index: int) -> str:
    """Literal method owned by this object, ignoring nested objects."""
    literal, _has_key = _top_level_method_scan(text, open_index, close_index)
    return literal if literal is not None else UNKNOWN_METHOD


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
    return _method_in_object(text, open_index, close_index)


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


def _normalize_expr(expr: str) -> str:
    return re.sub(r"\s*\.\s*", ".", (expr or "").strip())


def _collect_consts(text: str) -> dict[str, tuple[str, str]]:
    """Per-file ``const NAME = "literal" | some.expr`` bindings.

    Used to resolve ``BASE + "/users"`` / `` `${BASE}/users` `` style
    URL construction when the base is a plain literal in the same
    file, and to keep ``NAME`` symbolic (dynamic) when it is not.
    Cross-file propagation is deliberately out of scope.
    """
    consts: dict[str, tuple[str, str]] = {}
    for match in _CONST_LITERAL_RE.finditer(text):
        literal = match.group(3)
        if "${" not in literal:
            consts[match.group(1)] = ("literal", literal)
    for match in _CONST_EXPR_RE.finditer(text):
        name = match.group(1)
        if name not in consts:
            consts[name] = ("expr", _normalize_expr(match.group(2)))
    return consts


def _resolve_expr_segment(
    expr: str, consts: dict[str, tuple[str, str]]
) -> tuple[str, bool, Optional[str]]:
    """Segment text for one ``+ expr`` piece: (text, dynamic, parameter)."""
    normalized = _normalize_expr(expr)
    binding = consts.get(normalized)
    if binding is not None and binding[0] == "literal":
        return binding[1], False, None
    if binding is not None and binding[0] == "expr":
        return "${" + binding[1] + "}", True, binding[1]
    return "${" + normalized + "}", True, normalized


def _parse_concat_chain(
    text: str, pos: int, consts: dict[str, tuple[str, str]]
) -> tuple[str, list[str], list[tuple[int, int]], int]:
    """Consume ``+ segment`` pieces starting at ``pos``.

    Returns (suffix text with variables substituted or marked
    ``${...}``, parameter names, literal spans consumed, end pos).
    """
    suffix_parts: list[str] = []
    parameters: list[str] = []
    spans: list[tuple[int, int]] = []
    cursor = pos
    while True:
        segment = _CONCAT_SEGMENT_RE.match(text, cursor)
        if segment is None:
            break
        if segment.group("lit") is not None:
            literal = segment.group("lit")
            suffix_parts.append(literal)
            parameters.extend(
                name.strip() for name in _TEMPLATE_PARAM.findall(literal)
            )
            spans.append((segment.start("q"), segment.end()))
        else:
            resolved, dynamic, parameter = _resolve_expr_segment(
                segment.group("expr"), consts
            )
            suffix_parts.append(resolved)
            if dynamic and parameter:
                parameters.append(parameter)
        cursor = segment.end()
        if cursor - pos > 2048:
            break
    return "".join(suffix_parts), parameters, spans, cursor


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
            # A placeholder host (``https://${HOST}/api``) cannot be
            # normalized, but the path is still statically visible;
            # it stays dynamic/unresolved via ``${...}`` handling.
            if "${" not in value:
                return False
            path = urlsplit(value).path or "/"
            return not (is_static_asset(path) or is_javascript_url(path))
        host = urlsplit(normalized).hostname or ""
        if host.lower() in NAMESPACE_HOSTS:
            return False
        return not (
            is_static_asset(normalized) or is_javascript_url(normalized)
        )
    if value.startswith("${"):
        # ``${BASE}/users`` style: unresolved leading expression with
        # a statically known path suffix.
        close = value.find("}")
        rest = value[close + 1:] if close != -1 else ""
        if not rest.startswith("/"):
            return False
        return not (is_static_asset(rest) or is_javascript_url(rest))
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


_URL_KEY_AT = re.compile(r"\b(?:url|uri)\s*[:=]", re.IGNORECASE)


def _top_level_string_value(
    text: str, open_index: int, close_index: int
) -> Optional[str]:
    """Literal ``url: "..."`` value at this object's own depth, if any."""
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
        if char in "{[(":
            depth += 1
        elif char in "}])":
            depth -= 1
        elif depth == 0 and (char.isalpha() or char in "_$"):
            key_match = _URL_KEY_AT.match(text, index)
            if key_match:
                cursor = key_match.end()
                while cursor < close_index and text[cursor] in " \t\r\n":
                    cursor += 1
                if cursor < close_index and text[cursor] in "\"'`":
                    quote = text[cursor]
                    end = cursor + 1
                    chars: list[str] = []
                    while end < close_index and text[end] != quote:
                        if text[end] == "\\" and end + 1 < close_index:
                            end += 1
                        chars.append(text[end])
                        end += 1
                    return "".join(chars)
                return None
            while index < close_index and (
                text[index].isalnum() or text[index] in "_$"
            ):
                index += 1
            continue
        index += 1
    return None


def _collect_instance_bases(text: str) -> dict[str, tuple[str, str]]:
    """``name = axios.create({baseURL: ...})`` bindings, per file."""
    bases: dict[str, tuple[str, str]] = {}
    for match in _INSTANCE_CREATE_RE.finditer(text):
        name = match.group("name")
        body = match.group(2)
        literal = re.search(
            r"""baseURL\s*:\s*(["'`])([^"'`\n]{1,1024})\1""", body
        )
        if literal:
            bases[name] = ("literal", literal.group(2))
            continue
        expr_match = re.search(
            r"baseURL\s*:\s*(" + _EXPR + r")", body
        )
        if expr_match:
            bases[name] = ("expr", _normalize_expr(expr_match.group(1)))
    return bases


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
    consts = _collect_consts(text)
    # Literal spans already consumed as part of a larger expression
    # (concat chains, template-first calls). The bare-string pass
    # must not re-record a chain suffix as a standalone endpoint.
    consumed_spans: list[tuple[int, int]] = []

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
                if method in ("GETJSON", "GETSCRIPT"):
                    method = "GET"
                elif method == "AJAX":
                    # $.ajax(url, {type: "PUT"}) -- the method lives in
                    # the options object, type: or method: alike.
                    method = _method_in_call(text, match)
            else:
                if pattern.get("method_after"):
                    method = _method_in_call(text, match)
                if method is None:
                    method = pattern.get("default_method")
            # Template-first values (${BASE}/...) are handled by the
            # dedicated pass below, which can resolve same-file
            # consts; recording them here too would duplicate the
            # endpoint as both resolved and unresolved.
            if value.startswith("${"):
                continue
            if not _looks_like_endpoint(value):
                continue
            dynamic, parameters = _is_dynamic(value, text, match.end())
            context_end = match.end()
            parameters = list(parameters)
            # ``fetch("/api/items/" + id + "/detail")``: keep the
            # whole chain (variables as ${...}) instead of truncating
            # at the first literal and losing the suffix.
            suffix, chain_params, spans, chain_end = _parse_concat_chain(
                text, match.end(), consts
            )
            if suffix:
                value = value + suffix
                parameters.extend(chain_params)
                consumed_spans.extend(spans)
                # The first literal is consumed by the chain too:
                # without this span the bare-string pass would
                # re-record the truncated prefix as its own endpoint.
                value_start, value_end = match.span(
                    pattern["value_group"]
                )
                consumed_spans.append((value_start - 1, value_end + 1))
                context_end = chain_end
                if "${" in value:
                    dynamic = True
            _merge_occurrence(
                store, value,
                base_kind=pattern["kind"],
                method=method,
                confidence=pattern["confidence"],
                context=snippet(text, match.start(), context_end),
                dynamic=dynamic,
                parameters=parameters,
                source_file=source_file,
                source_url=source_url,
                scope=scope,
                evidence=pattern.get("evidence") or "call_site",
            )

    # -- Variable-first URL expressions: fetch(BASE + "/x"), --------
    # fetch(process.env.API + "/x"), new WebSocket(url + "/socket").
    # The literal suffix is statically known; the leading expression
    # is resolved from a same-file const when possible and otherwise
    # kept symbolic (dynamic/unresolved, never presented as a
    # confirmed URL).
    def _expr_call_method(match: Any, verb: Optional[str],
                          fn: str) -> Optional[str]:
        if verb:
            return verb.upper()
        found = _method_in_call(text, match)
        if fn.strip().lower().startswith("fetch"):
            return found
        # Generic axios(...) / instance(...): only a literal method
        # in the options object counts; the GET default would invent
        # evidence for a call shape that has none.
        return found if found != "GET" else UNKNOWN_METHOD

    for match in _EXPR_CALL_RE.finditer(text):
        fn = re.sub(r"\s+", "", match.group("fn")).lower()
        verb = match.group("verb")
        first, _dyn, _param = _resolve_expr_segment(
            match.group("expr"), consts
        )
        suffix, chain_params, spans, chain_end = _parse_concat_chain(
            text, match.end(), consts
        )
        value = first + suffix
        if not _looks_like_endpoint(value):
            continue
        consumed_spans.extend(spans)
        parameters = list(chain_params)
        parameters.extend(
            name.strip() for name in _TEMPLATE_PARAM.findall(value)
        )
        _merge_occurrence(
            store, value,
            base_kind="rest",
            method=_expr_call_method(match, verb, fn),
            confidence="high",
            context=snippet(text, match.start(), chain_end),
            dynamic="${" in value,
            parameters=parameters,
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence="variable_url",
        )

    for match in _EXPR_WS_RE.finditer(text):
        first, _dyn, _param = _resolve_expr_segment(
            match.group("expr"), consts
        )
        suffix, chain_params, spans, chain_end = _parse_concat_chain(
            text, match.end(), consts
        )
        value = first + suffix
        if not _looks_like_endpoint(value):
            continue
        consumed_spans.extend(spans)
        parameters = list(chain_params)
        parameters.extend(
            name.strip() for name in _TEMPLATE_PARAM.findall(value)
        )
        _merge_occurrence(
            store, value,
            base_kind="websocket",
            method=None,
            confidence="high",
            context=snippet(text, match.start(), chain_end),
            dynamic="${" in value,
            parameters=parameters,
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence="websocket_call",
        )

    # -- Template-first calls: fetch(`${BASE}/users`) ----------------
    def _template_first_value(content: str) -> Optional[str]:
        if not content.startswith("${"):
            return None
        parts: list[str] = []
        cursor = 0
        for param_match in _TEMPLATE_PARAM.finditer(content):
            parts.append(content[cursor:param_match.start()])
            expr = param_match.group(1).strip()
            resolved, _dynamic, _p = _resolve_expr_segment(expr, consts)
            parts.append(resolved)
            cursor = param_match.end()
        parts.append(content[cursor:])
        return "".join(parts)

    for match in _TEMPLATE_FIRST_RE.finditer(text):
        value = _template_first_value(match.group("content"))
        if value is None or not _looks_like_endpoint(value):
            continue
        consumed_spans.append((match.start(), match.end()))
        fn = match.group("fn").lower()
        _merge_occurrence(
            store, value,
            base_kind="rest",
            method=_expr_call_method(match, match.group("verb"), fn),
            confidence="high",
            context=snippet(text, match.start(), match.end()),
            dynamic="${" in value,
            parameters=[
                n.strip() for n in _TEMPLATE_PARAM.findall(value)
            ],
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence="variable_url",
        )

    for match in _TEMPLATE_WS_RE.finditer(text):
        value = _template_first_value(match.group("content"))
        if value is None or not _looks_like_endpoint(value):
            continue
        consumed_spans.append((match.start(), match.end()))
        _merge_occurrence(
            store, value,
            base_kind="websocket",
            method=None,
            confidence="high",
            context=snippet(text, match.start(), match.end()),
            dynamic="${" in value,
            parameters=[
                n.strip() for n in _TEMPLATE_PARAM.findall(value)
            ],
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence="websocket_call",
        )

    # -- Instance clients: api.get(...), axios.create() bases -------
    instance_bases = _collect_instance_bases(text)
    for match in _INSTANCE_VERB_RE.finditer(text):
        # ``axios.get`` is already covered by the call patterns; the
        # receiver alternatives here never include axios.
        value = match.group("value")
        recv = re.sub(r"\s+", "", match.group("recv")).lower()
        short_name = recv.rsplit(".", 1)[-1].lstrip("$")
        base = instance_bases.get(short_name) or instance_bases.get(recv)
        dynamic = False
        parameters: list[str] = []
        if base is not None and value.startswith("/"):
            if base[0] == "literal":
                joined = base[1].rstrip("/") + value
                if _looks_like_endpoint(joined):
                    value = joined
            else:
                value = "${" + base[1] + "}" + value
                dynamic = True
                parameters.append(base[1])
        if not _looks_like_endpoint(value):
            continue
        suffix, chain_params, spans, chain_end = _parse_concat_chain(
            text, match.end(), consts
        )
        context_end = match.end()
        if suffix:
            value = value + suffix
            parameters.extend(chain_params)
            consumed_spans.extend(spans)
            context_end = chain_end
            if "${" in value:
                dynamic = True
        _merge_occurrence(
            store, value,
            base_kind="rest",
            method=match.group("method").upper(),
            confidence="high",
            context=snippet(text, match.start(), context_end),
            dynamic=dynamic or "${" in value,
            parameters=parameters,
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence="instance_call",
        )

    # -- Object-form calls: axios({url, ...}), $.ajax({url, ...}) ---
    for match in _OBJECT_CALL_RE.finditer(text):
        open_index = match.end() - 1
        close_index = _find_matching(text, open_index, "{", "}")
        if close_index is None:
            continue
        value = _top_level_string_value(text, open_index, close_index)
        if not value or not _looks_like_endpoint(value):
            continue
        fn_text = match.group("fn")
        _merge_occurrence(
            store, value,
            base_kind="rest",
            method=_method_in_object(text, open_index, close_index),
            confidence="high",
            context=snippet(text, match.start(), close_index + 1),
            dynamic="${" in value,
            parameters=[
                n.strip() for n in _TEMPLATE_PARAM.findall(value)
            ],
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence=("jquery_ajax" if "$" in fn_text or "jQuery" in fn_text
                      else "axios_call"),
        )

    # -- Socket.IO entry points --------------------------------------
    for match in _IO_CALL_RE.finditer(text):
        value = match.group(2)
        if not _looks_like_endpoint(value):
            continue
        _merge_occurrence(
            store, value,
            base_kind="websocket",
            method=None,
            confidence="high",
            context=snippet(text, match.start(), match.end()),
            dynamic="${" in value,
            parameters=[
                n.strip() for n in _TEMPLATE_PARAM.findall(value)
            ],
            source_file=source_file,
            source_url=source_url,
            scope=scope,
            evidence="websocket_call",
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
        # A literal already consumed as part of a concat chain or a
        # template-first expression is not also a standalone endpoint.
        if any(start <= match.start() < end
               for start, end in consumed_spans):
            continue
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
