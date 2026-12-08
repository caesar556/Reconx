"""Conservative URL helpers for web asset discovery.

Normalization deliberately preserves path and query semantics: only the
scheme/host are lowercased, default ports and fragments are dropped.  A
path is never ``normpath``-ed here, because ``/a/../b`` may mean
different things to different servers.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable, Optional
from urllib.parse import urljoin, urlsplit

_HTTP_SCHEMES = ("http", "https")
_ALL_SCHEMES = ("http", "https", "ws", "wss")
_AMBIGUOUS_PATH = re.compile(r"%2e|%2f|%5c", re.IGNORECASE)
_SENSITIVE_QUERY_KEYS = re.compile(
    r"(?i)(token|key|secret|password|passwd|pwd|auth|session|sig|signature)"
)
_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEXISH = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_JS_EXTENSIONS = (".js", ".mjs", ".cjs")
_STATIC_EXTENSIONS = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3",
    ".wav", ".avif", ".bmp", ".tif", ".tiff", ".map",
)

_TAG_RULES = (
    ("admin", ("admin", "administrator", "manage", "dashboard", "console")),
    ("api", ("/api", "rest", "graphql", "gql")),
    ("auth", ("auth", "login", "signin", "sign-in", "oauth", "sso",
              "logout", "session")),
    ("registration", ("register", "signup", "sign-up", "invite")),
    ("password_reset", ("password", "passwd", "forgot", "reset",
                        "recovery")),
    ("upload", ("upload", "attachment", "media", "file")),
    ("download", ("download", "export", "backup", "dump")),
    ("environment", ("dev", "develop", "staging", "stage", "test", "qa",
                     "uat", "sandbox", "demo")),
    ("internal", ("internal", "private", "intranet", "corp", "local")),
    ("legacy", ("old", "legacy", "deprecated", "archive", "bak")),
    ("config", ("config", "settings", "setup", "install")),
    ("debug", ("debug", "trace", "phpinfo", "actuator", "metrics",
               "health", "status")),
    ("identity", ("user", "account", "profile")),
    ("payment", ("payment", "billing", "invoice", "checkout")),
    ("sensitive", ("secret", "credential", "key", "vault")),
)
_SENSITIVE_EXTENSIONS = (
    ".env", ".sql", ".bak", ".old", ".zip", ".tar", ".gz", ".log",
    ".ini", ".conf", ".config", ".yml", ".yaml", ".dump", ".swp",
)


_CSP_HOST = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$"
)
_CSP_IGNORED = {
    "self", "none", "unsafe-inline", "unsafe-eval", "strict-dynamic",
    "unsafe-hashes", "report-sample", "wasm-unsafe-eval",
}


def extract_csp_hosts(header: Optional[str]) -> list[str]:
    """Hostnames referenced by a Content-Security-Policy header.

    CSP often names internal or non-public services (``connect-src``,
    ``script-src``) that never appear in DNS enumeration.  Returns bare
    lowercase hostnames, in first-seen order, with wildcards stripped.
    """
    if not isinstance(header, str) or not header.strip():
        return []
    hosts: list[str] = []
    for token in re.split(r"[;\s]+", header):
        token = token.strip().strip("'\"").lower()
        if not token or token in _CSP_IGNORED:
            continue
        if "://" in token:
            token = token.split("://", 1)[1]
        elif token.startswith("//"):
            token = token[2:]
        token = token.split("/", 1)[0].split("?", 1)[0]
        if token.startswith("*."):
            token = token[2:]
        if ":" in token:
            token = token.split(":", 1)[0]
        if not _CSP_HOST.match(token):
            continue
        if token not in hosts:
            hosts.append(token)
    return hosts


def has_ambiguous_path(path: Optional[str]) -> bool:
    if not isinstance(path, str):
        return False
    return "\\" in path or bool(_AMBIGUOUS_PATH.search(path))


def normalize_host(host: Optional[str]) -> Optional[str]:
    if not isinstance(host, str):
        return None
    value = host.strip().lower().rstrip(".")
    return value or None


def is_ip_literal(host: Optional[str]) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def split_url(url: str):
    """Return a SplitResult or ``None`` for malformed input."""
    if not isinstance(url, str):
        return None
    raw = url.strip()
    if not raw or has_ambiguous_path(raw.split("?", 1)[0]):
        return None
    try:
        return urlsplit(raw)
    except ValueError:
        return None


def normalize_url(url: str) -> Optional[str]:
    """Return a canonical http(s)/ws(s) URL, or ``None`` if invalid.

    Scheme and host are lowercased, the fragment is removed, and
    default ports are omitted.  Path and query are otherwise untouched.
    """
    if not isinstance(url, str):
        return None
    raw = url.strip()
    if raw.startswith("//"):
        raw = "https:" + raw
    parsed = split_url(raw)
    if parsed is None or not parsed.hostname:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in _ALL_SCHEMES:
        return None
    if parsed.username or parsed.password:
        return None
    host = normalize_host(parsed.hostname)
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if ":" in host:
        netloc = f"[{host}]"
    else:
        netloc = host
    default_port = (
        (scheme in ("http", "ws") and port == 80)
        or (scheme in ("https", "wss") and port == 443)
    )
    if port and not default_port:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def resolve_reference(base_url: str, reference: str) -> Optional[str]:
    """Resolve a relative/protocol-relative reference; http(s) only."""
    if not isinstance(reference, str):
        return None
    ref = reference.strip()
    if not ref or ref.startswith("#"):
        return None
    lowered = ref.lower()
    if lowered.startswith(("data:", "javascript:", "mailto:", "tel:",
                           "blob:", "about:", "file:")):
        return None
    try:
        resolved = urljoin(base_url, ref)
    except ValueError:
        return None
    normalized = normalize_url(resolved)
    if normalized is None:
        return None
    if urlsplit(normalized).scheme not in _HTTP_SCHEMES:
        return None
    return normalized


def origin_of(url: str) -> Optional[str]:
    parsed = split_url(url)
    if parsed is None or not parsed.hostname:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in _HTTP_SCHEMES:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host = normalize_host(parsed.hostname)
    if ":" in host:
        host = f"[{host}]"
    if port and not (
        (scheme == "http" and port == 80)
        or (scheme == "https" and port == 443)
    ):
        host = f"{host}:{port}"
    return f"{scheme}://{host}"


def url_path(url: str) -> str:
    parsed = split_url(url)
    if parsed is None:
        return "/"
    return parsed.path or "/"


def is_javascript_url(url: str) -> bool:
    parsed = split_url(url)
    if parsed is None:
        return False
    path = (parsed.path or "").lower()
    return path.endswith(_JS_EXTENSIONS)


def is_static_asset(url: str) -> bool:
    path = url_path(url).lower()
    return path.endswith(_STATIC_EXTENSIONS)


def redact_url(url: str) -> str:
    """Strip userinfo and sensitive query values from a URL."""
    parsed = split_url(url)
    if parsed is None:
        return url
    if parsed.username or parsed.password:
        return "<redacted-url>"
    if not parsed.query:
        return url
    parts = []
    for pair in parsed.query.split("&"):
        key, sep, value = pair.partition("=")
        if sep and _SENSITIVE_QUERY_KEYS.search(key):
            parts.append(f"{key}=REDACTED")
        else:
            parts.append(pair)
    base = url.split("?", 1)[0]
    return f"{base}?{'&'.join(parts)}" if parts else base


def classify_path_tags(path: str) -> list[str]:
    """Heuristic, non-vulnerability tags for a URL path."""
    if not isinstance(path, str):
        return []
    lowered = path.lower()
    tags: set[str] = set()
    for tag, needles in _TAG_RULES:
        for needle in needles:
            if needle in lowered:
                tags.add(tag)
                break
    if lowered.endswith(_SENSITIVE_EXTENSIONS):
        tags.add("sensitive_file")
    return sorted(tags)


def path_confidence(tags: Iterable[str]) -> str:
    tags = set(tags)
    if tags & {"sensitive", "sensitive_file", "config", "internal",
               "admin", "environment", "legacy"}:
        return "high"
    if tags:
        return "medium"
    return "low"


def path_pattern(path: str) -> str:
    """Collapse dynamic path segments into stable patterns."""
    if not isinstance(path, str) or not path:
        return "/"
    segments = path.split("/")
    result = []
    for segment in segments:
        if not segment:
            result.append(segment)
            continue
        if segment.isdigit():
            result.append("{id}")
        elif _UUID.match(segment):
            result.append("{uuid}")
        elif _HEXISH.match(segment):
            result.append("{hash}")
        elif _DATE.match(segment):
            result.append("{date}")
        else:
            result.append(segment)
    return "/".join(result) or "/"


def first_segments(path: str, count: int = 2) -> str:
    parts = [part for part in (path or "/").split("/") if part]
    return "/" + "/".join(parts[:count]) if parts else "/"
