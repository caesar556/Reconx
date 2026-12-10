"""Secret indicators in JavaScript.

Pattern-based and context-aware, never authenticated or validated
against a provider.  Values are redacted before they enter findings or
logs; a stable fingerprint allows correlation of the *same* indicator
across bundles without exposing it.  Public identifiers (publishable
keys, account SIDs, storage buckets) are labelled separately from
credentials.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any, Iterable, Optional

from reconx.modules.web.findings import make_finding

_PROVIDER_PATTERNS = (
    {
        "kind": "aws_access_key_id",
        "regex": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "confidence": "high", "category": "credential",
        "tags": ["aws"],
    },
    {
        "kind": "google_api_key",
        "regex": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "confidence": "medium", "category": "public_identifier",
        "tags": ["google", "firebase", "verify_key_restrictions"],
    },
    {
        "kind": "github_token",
        "regex": re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|"
            r"github_pat_[A-Za-z0-9_]{22,255})\b"
        ),
        "confidence": "high", "category": "credential",
        "tags": ["github"],
    },
    {
        "kind": "gitlab_token",
        "regex": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
        "confidence": "high", "category": "credential",
        "tags": ["gitlab"],
    },
    {
        "kind": "slack_token",
        "regex": re.compile(
            r"\b(?:xox[baprs]-[0-9A-Za-z-]{10,}|"
            r"xapp-\d-[A-Z0-9]{10,}-[0-9A-Za-z-]{10,}-[0-9a-f]{32,})\b"
        ),
        "confidence": "high", "category": "credential",
        "tags": ["slack"],
    },
    {
        "kind": "slack_webhook_url",
        "regex": re.compile(
            r"\bhttps://hooks\.slack\.com/services/"
            r"T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}\b"
        ),
        "confidence": "high", "category": "credential",
        "tags": ["slack", "webhook"],
    },
    {
        "kind": "pypi_token",
        "regex": re.compile(r"\bpypi-AgEIcHlwaS5vcm[A-Za-z0-9_-]{20,}\b"),
        "confidence": "high", "category": "credential",
        "tags": ["pypi"],
    },
    {
        "kind": "stripe_webhook_secret",
        "regex": re.compile(r"\bwhsec_[0-9A-Za-z]{24,}\b"),
        "confidence": "high", "category": "credential",
        "tags": ["stripe", "payment", "webhook"],
    },
    {
        "kind": "google_oauth_client_secret",
        "regex": re.compile(r"\bGOCSPX-[0-9A-Za-z_-]{20,}\b"),
        "confidence": "high", "category": "credential",
        "tags": ["google", "oauth"],
    },
    {
        "kind": "google_oauth_access_token",
        "regex": re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}\b"),
        "confidence": "medium", "category": "credential",
        "tags": ["google", "oauth"],
    },
    {
        "kind": "stripe_secret_key",
        "regex": re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b"),
        "confidence": "high", "category": "credential",
        "tags": ["stripe", "payment"],
    },
    {
        "kind": "stripe_publishable_key",
        "regex": re.compile(r"\bpk_(?:live|test)_[0-9A-Za-z]{24,}\b"),
        "confidence": "low", "category": "public_identifier",
        "tags": ["stripe", "payment"],
    },
    {
        "kind": "sendgrid_api_key",
        "regex": re.compile(
            r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"
        ),
        "confidence": "high", "category": "credential",
        "tags": ["sendgrid"],
    },
    {
        "kind": "twilio_account_sid",
        "regex": re.compile(r"\bAC[0-9a-f]{32}\b"),
        "confidence": "low", "category": "public_identifier",
        "tags": ["twilio"],
    },
    {
        "kind": "twilio_api_key_sid",
        "regex": re.compile(r"\bSK[0-9a-f]{32}\b"),
        "confidence": "low", "category": "public_identifier",
        "tags": ["twilio"],
    },
    {
        "kind": "jwt",
        "regex": re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
            r"[A-Za-z0-9_-]{10,}\b"
        ),
        "confidence": "medium", "category": "credential",
        "tags": ["jwt"],
    },
    {
        "kind": "private_key",
        "regex": re.compile(
            r"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"
            r"(?: BLOCK)?|ENCRYPTED PRIVATE KEY)-----"
        ),
        "confidence": "high", "category": "credential",
        "tags": ["private_key"],
    },
    {
        "kind": "azure_storage_key",
        "regex": re.compile(r"\bAccountKey=[A-Za-z0-9+/=]{40,}\b"),
        "confidence": "high", "category": "credential",
        "tags": ["azure"],
    },
    {
        "kind": "npm_token",
        "regex": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        "confidence": "high", "category": "credential",
        "tags": ["npm"],
    },
    # Client-side identifiers that are designed to be public.
    {
        "kind": "recaptcha_site_key",
        "regex": re.compile(r"\b6L[0-9A-Za-z_-]{38}\b"),
        "confidence": "low", "category": "public_identifier",
        "tags": ["recaptcha", "captcha"],
    },
    {
        "kind": "google_tag_manager_id",
        "regex": re.compile(r"\bGTM-[A-Z0-9]{4,}\b"),
        "confidence": "low", "category": "public_identifier",
        "tags": ["google", "gtm", "analytics"],
    },
    {
        "kind": "segment_write_key",
        "regex": re.compile(
            r"""(?<=\banalytics\.load\(")"""
            r"""[A-Za-z0-9]{32}(?="\))"""
        ),
        "confidence": "low", "category": "public_identifier",
        "tags": ["segment", "analytics"],
    },
)

_GENERIC = re.compile(
    r"""(?P<keyq>["']?)(?P<key>aws[_-]?secret[_-]?access[_-]?key|"""
    r"""secret[_-]?access[_-]?key|api[_-]?secret|api[_-]?key|apikey|"""
    r"""access[_-]?token|auth[_-]?token|refresh[_-]?token|"""
    r"""client[_-]?secret|secret[_-]?key|private[_-]?key|password|"""
    r"""passwd|pwd|token|secret|bearer)(?P=keyq)\s*[:=]\s*"""
    r"""(?P<quote>["'`])(?P<value>[^"'`\n]{8,256})(?P=quote)""",
    re.IGNORECASE,
)

_PLACEHOLDER = re.compile(
    r"(?i)(example|sample|dummy|changeme|change[_-]?me|your[_-]?|"
    r"placeholder|xxxx|replace|redacted|fake|not[_-]?real|lorem|"
    r"foobar|process\.env|import\.meta|window\.|<[^>]+>|\{\{|\}\})"
)

_HASH_LIKE = re.compile(r"^(?:[0-9a-f]{32,128})$", re.IGNORECASE)
_URL_LIKE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|/|\.\.?/)", re.IGNORECASE)
_NUMERIC_LIKE = re.compile(r"^[\d.:%+-]+$")
_REPEATED = re.compile(r"^(.)\1{7,}$")
# How much a key name itself proves "this is a credential".
_KEY_WEIGHTS = {
    "password": 3, "passwd": 3, "pwd": 3,
    "secret": 3, "secret_key": 3, "private_key": 3, "client_secret": 3,
    "aws_secret_access_key": 3, "secret_access_key": 3, "api_secret": 3,
    "api_key": 2, "apikey": 2, "access_token": 2, "auth_token": 2,
    "refresh_token": 2, "bearer": 1, "token": 1,
}

_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"127\.0\.0\.1)\b"
)
_INTERNAL_HOST = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:internal|local|corp|lan|intranet|svc|cluster\.local)\b"
    r"|\blocalhost\b",
    re.IGNORECASE,
)
_DEV_URL = re.compile(
    r"\bhttps?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|"
    r"[a-z0-9-]+\.(?:dev|staging|stage|test|qa|uat|sandbox|preprod)"
    r"\.[a-z0-9.-]+)(?::\d{1,5})?",
    re.IGNORECASE,
)
_CLOUD_STORAGE = re.compile(
    r"\b(?:https?://)?[a-z0-9.-]+\.(?:"
    r"s3[.-][a-z0-9-]+\.amazonaws\.com|s3\.amazonaws\.com|"
    r"storage\.googleapis\.com|blob\.core\.windows\.net|"
    r"digitaloceanspaces\.com|r2\.cloudflarestorage\.com)\b"
    r"|\bs3://[a-z0-9.-]+\b",
    re.IGNORECASE,
)
_DEBUG_CONFIG = re.compile(
    r"\b(?:debug|devtools|verbose)\s*[:=]\s*true\b"
    r"|NODE_ENV\s*[:=]\s*[\"']development[\"']",
    re.IGNORECASE,
)
_SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]{1,1024})")


def _snippet(text: str, start: int, end: int, radius: int = 70) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return " ".join(text[left:right].split())[:240]


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _character_classes(value: str) -> int:
    return sum((
        any(char.islower() for char in value),
        any(char.isupper() for char in value),
        any(char.isdigit() for char in value),
        any(not char.isalnum() for char in value),
    ))


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value or ""))


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:16]


def make_tool_finding(
    kind: str,
    raw_value: str,
    *,
    severity: str = "medium",
    context: str = "",
    source_file: Optional[str] = None,
    source_url: Optional[str] = None,
    timestamp: Optional[str] = None,
    category: Optional[str] = None,
    tags: Iterable[str] = (),
) -> dict[str, Any]:
    """Normalize a finding produced by an external extractor (jsluice).

    The raw value is never returned; only a redacted display value and
    a stable fingerprint leave this function.
    """
    confidence = severity if severity in ("high", "medium", "low") else "medium"
    resolved_category = category
    if resolved_category is None:
        resolved_category = (
            "public_identifier"
            if kind.lower() in ("firebaseconfig", "googleapikey",
                                "stripepublishablekey", "twilioaccountsid")
            else "credential"
        )
    finding = _secret_finding(
        kind=kind,
        category=resolved_category,
        raw_value=raw_value,
        confidence=confidence,
        source_file=source_file,
        source_url=source_url,
        context=redact_text(context or "")[:240],
        tags=list(tags) + ["external_extractor"],
        timestamp=timestamp,
        extractor="jsluice",
    )
    return finding


def merge_secret_findings(
    findings: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Merge findings from multiple files by fingerprint.

    The same indicator found in several bundles stays one finding with
    its sources recorded, instead of flooding the report.
    """
    merged: dict[tuple, dict[str, Any]] = {}
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        # Fingerprint first: the same raw value found by the native
        # scanner and by jsluice must merge even when their kind labels
        # differ, so multi-extractor agreement can be detected.
        key = (
            finding.get("type"),
            finding.get("fingerprint")
            or (finding.get("kind"), finding.get("value")),
        )
        existing = merged.get(key)
        if existing is None:
            copy = dict(finding)
            copy["tags"] = sorted(set(finding.get("tags") or []))
            context = dict(finding.get("context") or {})
            context["source_files"] = sorted({
                str(finding.get("source_file"))
            } - {"None"})
            context["source_urls"] = sorted({
                str(finding.get("source_url"))
            } - {"None"})
            context["extractors"] = sorted(
                {str(finding.get("context", {}).get("extractor"))} - {"None"}
            )
            copy["context"] = context
            merged[key] = copy
            continue
        context = existing.setdefault("context", {})
        context["source_files"] = sorted(
            set(context.get("source_files") or [])
            | ({str(finding.get("source_file"))} - {"None"})
        )
        context["source_urls"] = sorted(
            set(context.get("source_urls") or [])
            | ({str(finding.get("source_url"))} - {"None"})
        )
        context["extractors"] = sorted(
            set(context.get("extractors") or [])
            | ({str(finding.get("context", {}).get("extractor"))} - {"None"})
        )
        existing["tags"] = sorted(
            set(existing.get("tags") or []) | set(finding.get("tags") or [])
        )
        rank = {"low": 0, "medium": 1, "high": 2}
        if rank.get(finding.get("confidence"), 0) > \
                rank.get(existing.get("confidence"), 0):
            existing["confidence"] = finding.get("confidence")
    result = list(merged.values())
    levels = ["low", "medium", "high"]
    for item in result:
        extractors = (item.get("context") or {}).get("extractors") or []
        if "native" in extractors and "jsluice" in extractors:
            item["tags"] = sorted(
                set(item.get("tags") or []) | {"multi_extractor_agreement"}
            )
            level = item.get("confidence")
            if level in levels[:-1]:
                item["confidence"] = levels[levels.index(level) + 1]
    result.sort(key=lambda item: (
        {"high": 0, "medium": 1, "low": 2}.get(item.get("confidence"), 3),
        str(item.get("kind")),
        str(item.get("value")),
    ))
    return result


def redact_secret(value: str, kind: str = "generic") -> str:
    """Return a non-reversible-enough display form of a secret."""
    if not value:
        return "****"
    if kind == "private_key":
        return "-----BEGIN PRIVATE KEY----- [redacted]"
    if kind == "jwt":
        return f"{value[:6]}... [redacted {len(value)} chars]"
    if kind == "generic_credential":
        return f"**** [redacted {len(value)} chars]"
    if kind in ("google_api_key", "stripe_publishable_key",
                "twilio_account_sid", "twilio_api_key_sid",
                "public_identifier"):
        return value[:8] + "..." if len(value) > 12 else value
    prefix = value[:4]
    return f"{prefix}**** [redacted {len(value)} chars]"


def redact_text(text: str) -> str:
    """Scrub provider and generic secret values from a context string."""
    if not text:
        return text
    redacted = text
    for pattern in _PROVIDER_PATTERNS:
        redacted = pattern["regex"].sub(
            lambda match, kind=pattern["kind"]: redact_secret(
                match.group(0), kind
            ),
            redacted,
        )

    def replace_generic(match: re.Match) -> str:
        value = match.group("value")
        return match.group(0).replace(
            value, redact_secret(value, "generic_credential")
        )

    redacted = _GENERIC.sub(replace_generic, redacted)
    return redacted


def _looks_benign(value: str, key: str) -> bool:
    """Reject values that cannot be credentials regardless of key name."""
    if not value:
        return True
    lowered = value.lower()
    if lowered in ("undefined", "null", "true", "false", "nan", "none"):
        return True
    if _URL_LIKE.match(value) or _NUMERIC_LIKE.match(value):
        return True
    if _REPEATED.match(value):
        return True
    if _HASH_LIKE.match(value) and _KEY_WEIGHTS.get(key, 1) <= 1:
        # A bare hash under a weak key is an integrity hash, not a secret.
        return True
    return False


def _credential_confidence(value: str, key: str = "") -> tuple[str, list[str]]:
    entropy = _entropy(value)
    classes = _character_classes(value)
    weight = _KEY_WEIGHTS.get(key, 1)
    if len(value) >= 20 and entropy >= 3.5 and classes >= 3:
        confidence = "high"
    elif len(value) >= 12 and entropy >= 2.5 and classes >= 2:
        confidence = "medium"
    else:
        confidence = "low"
    reasons = [
        f"key={key or 'unknown'}",
        f"key_weight={weight}",
        f"entropy={entropy:.2f}",
        f"classes={classes}",
        f"length={len(value)}",
    ]
    if weight >= 3 and confidence == "medium" and entropy >= 3.0:
        confidence = "high"
        reasons.append("promoted: strong key name")
    if weight <= 1 and confidence == "high":
        confidence = "medium"
        reasons.append("demoted: weak key name")
    return confidence, reasons


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _secret_finding(
    *,
    kind: str,
    category: str,
    raw_value: str,
    confidence: str,
    source_file: Optional[str],
    source_url: Optional[str],
    context: str,
    tags: Iterable[str],
    timestamp: Optional[str],
    extractor: str = "native",
    line_number: Optional[int] = None,
) -> dict[str, Any]:
    display = redact_secret(raw_value, kind)
    # ``context`` is the caller's already-redacted snippet around the
    # match; it is preserved (truncated) as detection evidence.  The
    # raw value itself never appears here -- only its redacted form,
    # its fingerprint, and the snippet scrubbed by ``redact_text``.
    finding_context: dict[str, Any] = {
        "kind": kind,
        "redacted": True,
        "extractor": extractor,
        "snippet": (context or "")[:240] or None,
    }
    if line_number is not None:
        finding_context["line"] = line_number
    finding = make_finding(
        "js.secret" if category == "credential" else "js.public_identifier",
        display,
        discovery_method="js_static",
        source_file=source_file,
        source_url=source_url,
        confidence=confidence,
        context=finding_context,
        tags=list(tags) + [kind, category, "redacted"],
        timestamp=timestamp,
    )
    finding["kind"] = kind
    finding["category"] = category
    finding["fingerprint"] = _fingerprint(raw_value)
    if line_number is not None:
        finding["line_number"] = line_number
    return finding


def scan_secrets(
    text: str,
    source_file: Optional[str] = None,
    source_url: Optional[str] = None,
    *,
    timestamp: Optional[str] = None,
) -> dict[str, Any]:
    """Scan one JavaScript resource for credentials and indicators."""
    if not text:
        return {"findings": [], "secrets": [], "indicators": [],
                "stats": {"secrets": 0, "indicators": 0}}
    findings: list[dict[str, Any]] = []
    provider_spans: list[tuple[int, int]] = []

    for pattern in _PROVIDER_PATTERNS:
        for match in pattern["regex"].finditer(text):
            raw_value = match.group(0)
            provider_spans.append((match.start(), match.end()))
            if _is_placeholder(raw_value):
                continue
            findings.append(_secret_finding(
                kind=pattern["kind"],
                category=pattern["category"],
                raw_value=raw_value,
                confidence=pattern["confidence"],
                source_file=source_file,
                source_url=source_url,
                context=redact_text(
                    _snippet(text, match.start(), match.end())
                ),
                tags=pattern["tags"],
                timestamp=timestamp,
                line_number=_line_number(text, match.start()),
            ))

    for match in _GENERIC.finditer(text):
        start, end = match.start(), match.end()
        # True interval overlap: the generic match starts at the key,
        # the provider span covers only the value, so comparing the
        # generic start against the provider span never suppressed
        # the duplicate (previously masked by fingerprint merging).
        if any(start < right and left < end
               for left, right in provider_spans):
            continue
        value = match.group("value")
        key = match.group("key").lower().replace("-", "_")
        if _is_placeholder(value) or _looks_benign(value, key):
            continue
        confidence, reasons = _credential_confidence(value, key)
        if confidence == "low":
            continue
        finding = _secret_finding(
            kind="generic_credential",
            category="credential",
            raw_value=value,
            confidence=confidence,
            source_file=source_file,
            source_url=source_url,
            context=redact_text(_snippet(text, start, end)),
            tags=[key],
            timestamp=timestamp,
            line_number=_line_number(text, match.start("value")),
        )
        finding["context"].update({
            "matched_key": key,
            "reasons": reasons,
        })
        findings.append(finding)

    # -- non-secret indicators ----------------------------------------
    indicators: list[dict[str, Any]] = []

    def add_indicator(kind: str, value: str, confidence: str,
                      start: int, end: int,
                      tags: Iterable[str]) -> None:
        line_number = _line_number(text, start)
        finding = make_finding(
            "js.indicator",
            value,
            discovery_method="js_static",
            source_file=source_file,
            source_url=source_url,
            confidence=confidence,
            context={
                "snippet": redact_text(_snippet(text, start, end)),
                "line": line_number,
            },
            tags=list(tags) + [kind],
            timestamp=timestamp,
        )
        finding["kind"] = kind
        finding["fingerprint"] = _fingerprint(value)
        finding["line_number"] = line_number
        indicators.append(finding)

    for match in _PRIVATE_IP.finditer(text):
        add_indicator("private_ip", match.group(0), "medium",
                      match.start(), match.end(), ["network", "internal"])
    for match in _INTERNAL_HOST.finditer(text):
        add_indicator("internal_hostname", match.group(0), "medium",
                      match.start(), match.end(), ["network", "internal"])
    for match in _DEV_URL.finditer(text):
        add_indicator("development_url", match.group(0), "low",
                      match.start(), match.end(), ["environment"])
    for match in _CLOUD_STORAGE.finditer(text):
        add_indicator("cloud_storage", match.group(0), "medium",
                      match.start(), match.end(),
                      ["cloud", "public_identifier"])
    for match in _DEBUG_CONFIG.finditer(text):
        add_indicator("debug_config", match.group(0), "low",
                      match.start(), match.end(), ["configuration"])
    for match in _SOURCE_MAP.finditer(text):
        add_indicator("source_map", match.group(1), "low",
                      match.start(1), match.end(1),
                      ["source_disclosure"])

    findings = _dedupe(findings)
    indicators = _dedupe(indicators)
    for finding in findings:
        finding["tags"] = sorted(set(finding["tags"]))
    for indicator in indicators:
        indicator["tags"] = sorted(set(indicator["tags"]))
    return {
        "findings": findings + indicators,
        "secrets": [
            finding for finding in findings
            if finding["category"] == "credential"
        ],
        "public_identifiers": [
            finding for finding in findings
            if finding["category"] == "public_identifier"
        ],
        "indicators": indicators,
        "stats": {
            "secrets": len([
                f for f in findings if f["category"] == "credential"
            ]),
            "public_identifiers": len([
                f for f in findings if f["category"] == "public_identifier"
            ]),
            "indicators": len(indicators),
        },
    }


def _dedupe(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple] = set()
    result: list[dict[str, Any]] = []
    for item in items:
        key = (
            item.get("type"), item.get("kind"), item.get("fingerprint"),
            item.get("source_file"),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result
