"""RFC 9116 security.txt discovery and validation.

Only ``/.well-known/security.txt`` and ``/security.txt`` are checked,
in that order.  Contact values are normalized and then redacted before
they reach findings, logs or reports; the raw contact string never
leaves this module.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

from reconx.modules.web.findings import make_finding
from reconx.modules.web.urls import normalize_url, redact_url

SECURITY_TXT_PATHS = ("/.well-known/security.txt", "/security.txt")
_MULTI_FIELDS = {
    "contact", "acknowledgments", "encryption", "hiring", "policy",
    "preferred-languages",
}
_EMAIL = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+"
    r"(?:\.[A-Za-z0-9-]+)+$"
)


def security_txt_urls(origin: str) -> list[str]:
    base = origin.rstrip("/")
    return [base + path for path in SECURITY_TXT_PATHS]


def parse_iso_datetime(value: str):
    """Parse an ISO 8601 timestamp; return ``(datetime, had_timezone)``."""
    if not isinstance(value, str) or not value.strip():
        return None, False
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None, False
    had_timezone = parsed.tzinfo is not None
    if not had_timezone:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed, had_timezone


def _redact_contact(value: str) -> str:
    text = value.strip()
    lowered = text.lower()
    if lowered.startswith("mailto:"):
        address = text[7:].split("?", 1)[0].strip()
    elif "@" in text and "://" not in text:
        address = text
    else:
        address = ""
    if address and _EMAIL.match(address):
        local, _, domain = address.partition("@")
        if len(local) <= 1:
            local_part = "*"
        else:
            local_part = local[0] + "***"
        return f"mailto:{local_part}@{domain}"
    if lowered.startswith("tel:"):
        digits = re.sub(r"[^\d+]", "", text[4:])
        return f"tel:***{digits[-4:]}" if len(digits) > 4 else "tel:***"
    if lowered.startswith(("http://", "https://")):
        return redact_url(text)
    return "<redacted-contact>"


def _normalize_contact(value: str) -> dict[str, Any]:
    text = value.strip()
    lowered = text.lower()
    if lowered.startswith("mailto:"):
        address = text[7:].split("?", 1)[0].strip()
        return {
            "scheme": "mailto",
            "valid": bool(_EMAIL.match(address)),
            "value": _redact_contact(text),
        }
    if lowered.startswith(("http://", "https://")):
        normalized = normalize_url(text)
        return {
            "scheme": normalized.split(":", 1)[0] if normalized else "http",
            "valid": normalized is not None,
            "value": redact_url(normalized or text),
        }
    if lowered.startswith("tel:"):
        return {"scheme": "tel", "valid": True,
                "value": _redact_contact(text)}
    return {"scheme": "unknown", "valid": False,
            "value": "<redacted-contact>"}


def parse_security_txt(
    text: str,
    source_url: str = "security.txt",
    *,
    now: Optional[datetime] = None,
    timestamp: Optional[str] = None,
) -> dict[str, Any]:
    """Parse and validate a security.txt document."""
    now = now or datetime.now(timezone.utc)
    fields: dict[str, Any] = {}
    raw_values: dict[str, list[str]] = {}
    issues: list[dict[str, str]] = []
    malformed_lines: list[int] = []

    for number, raw_line in enumerate((text or "").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        if ":" not in line:
            malformed_lines.append(number)
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if not key or not value:
            malformed_lines.append(number)
            continue
        raw_values.setdefault(key, []).append(value)

    if malformed_lines:
        issues.append({
            "code": "MALFORMED_LINE",
            "severity": "warning",
            "detail": f"{len(malformed_lines)} line(s) could not be parsed",
        })

    # -- contacts ------------------------------------------------------
    contacts: list[dict[str, Any]] = []
    for raw in raw_values.get("contact", []):
        contact = _normalize_contact(raw)
        if not contact["valid"]:
            issues.append({
                "code": "MALFORMED_CONTACT",
                "severity": "warning",
                "detail": "contact value is not a mailto:, http(s): or tel: URI",
            })
        contacts.append(contact)
    if contacts:
        fields["contact"] = contacts
    else:
        issues.append({
            "code": "MISSING_CONTACT",
            "severity": "error",
            "detail": "Contact is required by RFC 9116",
        })

    # -- expires -------------------------------------------------------
    expires_raw = (raw_values.get("expires") or [None])[-1]
    expires = None
    expired = None
    if expires_raw is None:
        issues.append({
            "code": "MISSING_EXPIRES",
            "severity": "error",
            "detail": "Expires is required by RFC 9116",
        })
    else:
        expires, had_timezone = parse_iso_datetime(expires_raw)
        if expires is None:
            issues.append({
                "code": "MALFORMED_EXPIRES",
                "severity": "error",
                "detail": "Expires is not a valid ISO 8601 timestamp",
            })
        else:
            if not had_timezone:
                issues.append({
                    "code": "EXPIRES_NO_TIMEZONE",
                    "severity": "warning",
                    "detail": "Expires must be UTC (trailing Z or offset)",
                })
            expired = expires < now
            if expired:
                issues.append({
                    "code": "EXPIRED",
                    "severity": "warning",
                    "detail": f"security.txt expired at {expires.isoformat()}",
                })
    fields["expires"] = {
        "raw": expires_raw,
        "parsed": expires.isoformat() if expires else None,
        "expired": expired,
    }

    # -- URL fields ----------------------------------------------------
    for key in ("canonical", "policy", "hiring"):
        values = raw_values.get(key) or []
        if not values:
            continue
        normalized = normalize_url(values[-1])
        if normalized is None:
            issues.append({
                "code": "MALFORMED_URL",
                "severity": "warning",
                "detail": f"{key} is not a valid http(s) URL",
            })
            fields[key] = {"raw": values[-1], "url": None}
            continue
        if key == "canonical" and not normalized.startswith("https://"):
            issues.append({
                "code": "CANONICAL_NOT_HTTPS",
                "severity": "warning",
                "detail": "Canonical must use HTTPS per RFC 9116",
            })
        if key in ("policy", "hiring") and normalized.startswith("http://"):
            issues.append({
                "code": "INSECURE_URL",
                "severity": "info",
                "detail": f"{key} uses plain HTTP",
            })
        fields[key] = {"raw": values[-1], "url": normalized}

    # -- other standard fields ----------------------------------------
    if raw_values.get("encryption"):
        fields["encryption"] = [
            normalize_url(value) or value
            for value in raw_values["encryption"]
        ]
    if raw_values.get("acknowledgments"):
        fields["acknowledgments"] = [
            normalize_url(value) or value
            for value in raw_values["acknowledgments"]
        ]
    if raw_values.get("preferred-languages"):
        languages = [
            part.strip()
            for value in raw_values["preferred-languages"]
            for part in value.split(",")
            if part.strip()
        ]
        fields["preferred-languages"] = languages
    if raw_values.get("csaf"):
        fields["csaf"] = normalize_url(raw_values["csaf"][-1]) or \
            raw_values["csaf"][-1]
    if raw_values.get("permissions"):
        fields["permissions"] = raw_values["permissions"][-1]

    known = {
        "contact", "expires", "canonical", "policy", "hiring", "encryption",
        "acknowledgments", "preferred-languages", "csaf", "permissions",
    }
    unknown = sorted(key for key in raw_values if key not in known)
    if unknown:
        fields["other_fields"] = unknown

    error_count = sum(1 for issue in issues if issue["severity"] == "error")
    if error_count:
        status = "INVALID"
    elif expired:
        status = "EXPIRED"
    else:
        status = "VALID"

    # -- findings ------------------------------------------------------
    findings: list[dict[str, Any]] = []
    for contact in contacts:
        findings.append(make_finding(
            "security_txt.contact",
            contact["value"],
            discovery_method="security_txt",
            source_url=source_url,
            confidence="high",
            context={"scheme": contact["scheme"], "redacted": True},
            tags=["security_txt", "contact", "redacted"],
            timestamp=timestamp,
        ))
    if expires_raw is not None:
        findings.append(make_finding(
            "security_txt.expires",
            expires_raw,
            discovery_method="security_txt",
            source_url=source_url,
            confidence="high",
            context={
                "parsed": fields["expires"]["parsed"],
                "expired": expired,
            },
            tags=["security_txt", "expires"],
            timestamp=timestamp,
        ))
    for key in ("canonical", "policy", "hiring"):
        entry = fields.get(key) or {}
        if entry.get("url"):
            findings.append(make_finding(
                f"security_txt.{key}",
                entry["url"],
                discovery_method="security_txt",
                source_url=source_url,
                confidence="high",
                context={"raw": entry.get("raw")},
                tags=["security_txt", key],
                timestamp=timestamp,
            ))
    for key in ("encryption", "acknowledgments"):
        for value in fields.get(key) or []:
            findings.append(make_finding(
                f"security_txt.{key}",
                value,
                discovery_method="security_txt",
                source_url=source_url,
                confidence="medium",
                tags=["security_txt", key],
                timestamp=timestamp,
            ))
    if fields.get("preferred-languages"):
        findings.append(make_finding(
            "security_txt.preferred_languages",
            ", ".join(fields["preferred-languages"]),
            discovery_method="security_txt",
            source_url=source_url,
            confidence="high",
            tags=["security_txt"],
            timestamp=timestamp,
        ))
    for issue in issues:
        findings.append(make_finding(
            f"security_txt.{issue['code'].lower()}",
            issue["detail"],
            discovery_method="security_txt",
            source_url=source_url,
            confidence="high",
            context={"severity": issue["severity"]},
            tags=["security_txt", "validation", issue["severity"]],
            timestamp=timestamp,
        ))

    return {
        "source_url": source_url,
        "status": status,
        "fields": fields,
        "issues": issues,
        "findings": findings,
        "malformed_lines": malformed_lines,
        "unknown_fields": unknown,
        "expired": expired,
    }


def discover_security_txt(
    client: Any,
    origins: list[str],
    *,
    max_origins: int = 10,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Fetch security.txt for each origin, well-known path first."""
    files: list[dict[str, Any]] = []
    attempts: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    for origin in origins[:max_origins]:
        for url in security_txt_urls(origin):
            if not client.scope.validate_url(url):
                attempts.append({"url": url, "result": "OUT_OF_SCOPE"})
                continue
            if client.budget_exhausted:
                attempts.append({"url": url, "result": "SKIPPED_BUDGET"})
                return {
                    "files": files,
                    "attempts": attempts,
                    "failures": failures,
                    "stop_reason": "MAX_REQUESTS_EXCEEDED",
                }
            result = client.get(url)
            if result.error:
                failures.append({
                    "url": url, "error": result.error,
                    "detail": result.error_detail,
                })
                attempts.append({"url": url, "result": result.error})
                continue
            if result.status != 200:
                attempts.append({
                    "url": url, "result": f"HTTP_{result.status}",
                })
                continue
            body = result.text
            if result.content_type in ("text/html", "application/xhtml+xml") \
                    or body.lstrip().lower().startswith(("<!doctype html",
                                                         "<html")):
                attempts.append({"url": url, "result": "NOT_SECURITY_TXT"})
                continue
            try:
                parsed = parse_security_txt(body, url, now=now)
            except Exception as exc:  # malformed input never aborts a scan
                failures.append({
                    "url": url, "error": "PARSE_ERROR",
                    "detail": str(exc)[:200],
                })
                attempts.append({"url": url, "result": "PARSE_ERROR"})
                continue
            parsed["status_code"] = result.status
            files.append(parsed)
            attempts.append({
                "url": url, "result": "FOUND",
                "status": parsed["status"],
            })
            break
        else:
            attempts.append({
                "url": origin + SECURITY_TXT_PATHS[0],
                "result": "NOT_FOUND",
            })

    return {
        "files": files,
        "attempts": attempts,
        "failures": failures,
        "stop_reason": None,
    }


def summarize_security_txt(result: dict[str, Any]) -> dict[str, Any]:
    files = result.get("files") or []
    statuses = [file.get("status") for file in files]
    return {
        "files": len(files),
        "valid": statuses.count("VALID"),
        "expired": statuses.count("EXPIRED"),
        "invalid": statuses.count("INVALID"),
        "failed": len(result.get("failures") or []),
        "contacts": sum(
            len((file.get("fields") or {}).get("contact") or [])
            for file in files
        ),
    }
