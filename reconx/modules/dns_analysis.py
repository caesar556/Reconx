
import json
import logging
import secrets
import shutil
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from reconx.config import DNS_DEFAULT_LIFETIME, DNS_DEFAULT_TIMEOUT, DNS_DEFAULT_WORKERS
from reconx.modules.takeover_verification import (
    skip_verification,
    verify_candidates,
)
from reconx.utils.output_manager import (
    DNS_ARTIFACTS,
    LEGACY_DNS_ARTIFACTS,
    target_section_dir,
)

if TYPE_CHECKING:
    from reconx.utils.execution_status import ModuleExecutionTracker

logger = logging.getLogger(__name__)

try:
    import dns.resolver
    import dns.exception

    DNS_AVAILABLE = True
except ImportError:
    # dnspython missing: fail the DNS phase gracefully (see _require_dns)
    # instead of crashing the whole tool at import time.
    DNS_AVAILABLE = False


def _require_dns():
    if not DNS_AVAILABLE:
        raise ImportError(
            "dnspython is required for DNS analysis. "
            "Install it with: pip install dnspython "
            "(or run with .venv/bin/python)"
        )


# One Resolver per worker thread: constructing a resolver (and reading
# /etc/resolv.conf) for every hostname is the hot path in a large scan.
_RESOLVER_STATE = threading.local()


def _get_resolver(timeout: float = DNS_DEFAULT_TIMEOUT):
    """Return this thread's resolver, rebuilding only if config changed.

    The Resolver *class* is part of the cache key so test doubles (or a
    future resolver implementation) are never served a stale instance.
    """
    resolver_class = dns.resolver.Resolver
    cached = getattr(_RESOLVER_STATE, "resolver", None)
    if (
        cached is not None
        and cached[0] is resolver_class
        and cached[1] == timeout
    ):
        return cached[2]

    resolver = resolver_class()
    resolver.timeout = timeout
    # Preserve the historical default lifetime (5s for the default 3s
    # timeout) and never make the lifetime shorter than one attempt.
    resolver.lifetime = max(DNS_DEFAULT_LIFETIME, timeout)
    _RESOLVER_STATE.resolver = (resolver_class, timeout, resolver)
    return resolver


# Supported final failure categories for an unresolved hostname.
FAILURE_REASONS = ("NXDOMAIN", "TIMEOUT", "SERVFAIL", "NO_ANSWER", "REFUSED", "OTHER")

# Precedence applies ONLY to the final classification of a host that
# stayed unresolved after every record type (and, inside dnspython,
# every configured nameserver) was tried.  A failure for one type or
# resolver never classifies the host when another attempt succeeds.
FAILURE_PRECEDENCE = ("NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT", "NO_ANSWER", "OTHER")


def _label_from_text(text: Any) -> Optional[str]:
    """Map free text / an rcode value to a failure category, if any."""
    if text is None:
        return None
    if isinstance(text, int):
        try:
            import dns.rcode

            text = dns.rcode.to_text(text)
        except Exception:
            return "OTHER"
    upper = str(text).strip().upper()
    if upper == "NOERROR":
        return None
    for label in ("NXDOMAIN", "SERVFAIL", "REFUSED"):
        if label in upper:
            return label
    if "TIMEOUT" in upper or "TIMED OUT" in upper or "LIFETIME" in upper:
        return "TIMEOUT"
    return None


def _label_from_answer(answers: Any) -> Optional[str]:
    """Rcode label from a (possibly mocked) Answer, or None if NOERROR."""
    response = getattr(answers, "response", None)
    rcode = getattr(response, "rcode", None)
    if not callable(rcode):
        return None
    try:
        return _label_from_text(rcode())
    except Exception:
        return None


def _safe_text(value: Any) -> str:
    try:
        return str(value)
    except Exception:
        return type(value).__name__


def _resolver_error_details(error: BaseException, record_type: str) -> list[dict[str, Any]]:
    """Serialize per-nameserver errors embedded in a dnspython exception.

    dnspython records ``(server, tcp, port, error, response)`` tuples
    in ``NoNameservers``/``LifetimeTimeout`` kwargs; SERVFAIL and
    REFUSED arrive here as rcode text, never as raised exceptions.
    """
    details: list[dict[str, Any]] = []
    kwargs = getattr(error, "kwargs", None)
    embedded = kwargs.get("errors") if isinstance(kwargs, dict) else None
    if isinstance(embedded, (list, tuple)):
        for item in embedded:
            if not isinstance(item, (list, tuple)) or len(item) < 4:
                continue
            server, _tcp, _port, item_error = item[0], item[1], item[2], item[3]
            detail: dict[str, Any] = {
                "record_type": record_type,
                "nameserver": _safe_text(server) if server is not None else None,
                "error": item_error if isinstance(item_error, str) else _safe_text(item_error),
            }
            label = _label_from_text(item_error)
            if label is not None:
                detail["category"] = label
            details.append(detail)
    kwargs_text = _safe_text(error) if not details else None
    if kwargs_text:
        details.append(
            {"record_type": record_type, "nameserver": None, "error": kwargs_text}
        )
    return details


def _labels_from_exception(error: BaseException) -> list[str]:
    """Failure labels for a raised dnspython exception, in order seen."""
    labels: list[str] = []

    def add(label: Optional[str]) -> None:
        if label is not None and label not in labels:
            labels.append(label)

    if isinstance(error, dns.resolver.NXDOMAIN):
        add("NXDOMAIN")
    elif isinstance(error, dns.resolver.NoAnswer):
        add("NO_ANSWER")
    elif isinstance(error, dns.exception.Timeout):
        # LifetimeTimeout subclasses Timeout; dnspython only raises it
        # after every configured nameserver was tried.
        add("TIMEOUT")
    elif isinstance(error, dns.resolver.NoNameservers):
        kwargs = getattr(error, "kwargs", None)
        embedded = kwargs.get("errors") if isinstance(kwargs, dict) else None
        if isinstance(embedded, (list, tuple)):
            for item in embedded:
                if isinstance(item, (list, tuple)) and len(item) >= 4:
                    add(_label_from_text(item[3]) or "OTHER")
        if not labels:
            add(_label_from_text(_safe_text(error)))
    elif isinstance(error, dns.exception.DNSException):
        add(_label_from_text(_safe_text(error)))
    if not labels:
        labels.append("OTHER")
    return labels


def classify_failure(errors: Any) -> str:
    """One final category for an unresolved host (see precedence note)."""
    seen = {str(item).upper() for item in (errors or [])}
    for label in FAILURE_PRECEDENCE:
        if label in seen:
            return label
    return "OTHER"


def _failure_reason_for_record(record: dict[str, Any]) -> Optional[str]:
    if record.get("status") in ("DNS_RESOLVED", "CNAME_FOUND"):
        return None
    reason = record.get("failure_reason")
    if isinstance(reason, str) and reason.upper() in FAILURE_REASONS:
        return reason.upper()
    return classify_failure(record.get("errors") or [])


def empty_failure_reasons() -> dict[str, int]:
    return {label: 0 for label in FAILURE_REASONS}


def dns_failure_statistics(
    dns_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Resolved/unresolved totals, rate, and single-counted reasons.

    Hosts are deduplicated by normalized subdomain, so resolved +
    unresolved always equals the (deduplicated) total and the
    failure categories sum to the unresolved count.
    """
    unique: dict[str, dict[str, Any]] = {}
    for record in dns_records or []:
        host = str(record.get("subdomain") or "").strip().lower().rstrip(".")
        if host and host not in unique:
            unique[host] = record

    resolved = 0
    reasons = empty_failure_reasons()
    for record in unique.values():
        status = record.get("status")
        is_resolved = status in ("DNS_RESOLVED", "CNAME_FOUND") or (
            status is None
            and bool(record.get("A") or record.get("AAAA") or record.get("CNAME"))
        )
        if is_resolved:
            resolved += 1
        else:
            reasons[_failure_reason_for_record(record) or "OTHER"] += 1

    total = len(unique)
    return {
        "total_subdomains": total,
        "dns_resolved": resolved,
        "dns_unresolved": total - resolved,
        "resolution_rate": round(resolved * 100.0 / total, 2) if total else 0.0,
        "failure_reasons": reasons,
    }


def _resolve_types_detailed(
    subdomain, record_types, timeout=DNS_DEFAULT_TIMEOUT
):
    """
    Query the given record types for a subdomain.

    Returns (records, errors, resolver_errors).  ``errors`` holds
    deduplicated failure labels per type; ``resolver_errors`` keeps
    the per-nameserver detail for debugging.  Neither classifies the
    host by itself: dnspython already tries every configured
    nameserver per query, and remaining types are still attempted
    after a failure, so a success anywhere means the host resolved.
    Stops early only on NXDOMAIN, since the name does not exist.
    """

    _require_dns()

    resolver = _get_resolver(timeout)

    records = {record_type: [] for record_type in record_types}
    errors: list[str] = []
    resolver_errors: list[dict[str, Any]] = []

    def add_label(label: Optional[str]) -> None:
        if label is not None and label not in errors:
            errors.append(label)

    for record_type in record_types:
        try:
            answers = resolver.resolve(
                subdomain,
                record_type,
                raise_on_no_answer=False
            )

            rcode_label = _label_from_answer(answers)
            if rcode_label is not None:
                add_label(rcode_label)
                nameserver = getattr(answers, "nameserver", None)
                resolver_errors.append(
                    {
                        "record_type": record_type,
                        "nameserver": str(nameserver) if nameserver else None,
                        "error": rcode_label,
                        "category": rcode_label,
                    }
                )
                if rcode_label == "NXDOMAIN":
                    break
                continue

            if answers.rrset is None:
                add_label("NO_ANSWER")
                continue

            for answer in answers:
                records[record_type].append(str(answer).rstrip("."))

        except dns.resolver.NXDOMAIN as error:
            add_label("NXDOMAIN")
            resolver_errors.extend(_resolver_error_details(error, record_type))
            break

        except dns.resolver.NoAnswer as error:
            add_label("NO_ANSWER")
            resolver_errors.extend(_resolver_error_details(error, record_type))

        except dns.resolver.NoNameservers as error:
            for label in _labels_from_exception(error):
                add_label(label)
            resolver_errors.extend(_resolver_error_details(error, record_type))

        except dns.exception.Timeout as error:
            add_label("TIMEOUT")
            resolver_errors.extend(_resolver_error_details(error, record_type))

        except dns.exception.DNSException as error:
            for label in _labels_from_exception(error):
                add_label(label)
            resolver_errors.extend(_resolver_error_details(error, record_type))

    return records, errors, resolver_errors


def _resolve_types(subdomain, record_types, timeout=DNS_DEFAULT_TIMEOUT):
    """Backward-compatible wrapper returning (records, errors)."""
    records, errors, _resolver_errors = _resolve_types_detailed(
        subdomain, record_types, timeout=timeout
    )
    return records, errors


def _resolve_parallel(
    names, workers=DNS_DEFAULT_WORKERS, timeout=DNS_DEFAULT_TIMEOUT
):
    """Resolve distinct names with a bounded worker pool."""
    names = list(names)
    if not names:
        return []
    workers = max(1, int(workers))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        return list(
            executor.map(partial(resolve_dns, timeout=timeout), names)
        )


def resolve_dns(subdomain, timeout=DNS_DEFAULT_TIMEOUT):
    """
    Resolve A, AAAA and CNAME records for a subdomain.
    Returns normalized DNS information, including the final
    ``failure_reason`` (None when resolved) and per-resolver errors.
    """

    records, errors, resolver_errors = _resolve_types_detailed(
        subdomain, ["A", "AAAA", "CNAME"], timeout=timeout
    )

    result = {
        "subdomain": subdomain,
        "A": records["A"],
        "AAAA": records["AAAA"],
        "CNAME": records["CNAME"],
        "status": "DNS_RESOLVED",
        "errors": errors,
        "failure_reason": None,
        "resolver_errors": resolver_errors,
    }

    if "NXDOMAIN" in result["errors"]:
        result["status"] = "DNS_UNRESOLVED"

    elif result["CNAME"]:
        result["status"] = "CNAME_FOUND"

    elif result["A"] or result["AAAA"]:
        result["status"] = "DNS_RESOLVED"

    else:
        result["status"] = "DNS_UNRESOLVED"

    if result["status"] == "DNS_UNRESOLVED":
        result["failure_reason"] = classify_failure(errors)

    return result


def apex_collection_status(apex_records):
    """COMPLETED/PARTIAL/FAILED for apex collection.

    NO_ANSWER alone is a successful empty response (e.g. a domain
    with no CAA record), not a failure.
    """
    errors = {
        str(error).upper() for error in (apex_records.get("errors") or [])
    }
    has_records = any(
        apex_records.get(record_type)
        for record_type in ("NS", "MX", "TXT", "SOA", "CAA")
    )
    if not errors or errors == {"NO_ANSWER"}:
        return "COMPLETED"
    return "PARTIAL" if has_records else "FAILED"


def resolve_apex_records(domain, timeout=DNS_DEFAULT_TIMEOUT):
    """
    Resolve infrastructure records for the apex domain (once, not
    per-host): NS, MX, TXT, SOA and CAA reveal mail/third-party
    services relevant to the attack surface.
    """

    record_types = ["NS", "MX", "TXT", "SOA", "CAA"]
    records, errors = _resolve_types(domain, record_types, timeout=timeout)

    return {"domain": domain, **records, "errors": errors}


def detect_wildcard(
    domain, timeout=DNS_DEFAULT_TIMEOUT, probes=2
):
    """
    Detect wildcard DNS under domain by probing random labels.

    True when a random label resolves, meaning arbitrary subdomains
    exist and resolved-host counts may be inflated.

    Probes are issued one at a time and stop at the first resolved
    label: a concurrent pair would send a second query even when the
    first already proved the wildcard, increasing target traffic.  The
    probe count and early exit are therefore unchanged from the
    previous behavior, while each probe still uses the shared bounded
    resolver path.
    """

    for _ in range(max(1, probes)):
        label = f"reconx{secrets.token_hex(5)}.{domain}"
        result = resolve_dns(label, timeout=timeout)
        if result["status"] in ("DNS_RESOLVED", "CNAME_FOUND"):
            return True

    return False


def inspect_cname(
    dns_records, cache=None, workers=DNS_DEFAULT_WORKERS,
    timeout=DNS_DEFAULT_TIMEOUT,
):
    """
    Inspect CNAME records and identify potential dangling targets.

    Targets already present in cache (previous resolutions) are reused;
    each remaining unique target is resolved only once, in parallel.
    """

    if cache is None:
        cache = {}

    missing_targets = sorted({
        target
        for record in dns_records
        for target in record["CNAME"]
        if target not in cache
    })

    if missing_targets:
        for target, target_result in zip(
            missing_targets,
            _resolve_parallel(missing_targets, workers, timeout),
        ):
            cache[target] = target_result

    # Retry unresolved targets once: a query that timed out transiently
    # under parallel load must not masquerade as a dangling CNAME.
    unresolved_targets = sorted({
        target
        for record in dns_records
        for target in record["CNAME"]
        if cache.get(target, {}).get("status") == "DNS_UNRESOLVED"
    })

    if unresolved_targets:
        for target, target_result in zip(
            unresolved_targets,
            _resolve_parallel(unresolved_targets, workers, timeout),
        ):
            if target_result["status"] != "DNS_UNRESOLVED" or (
                _failure_reason_for_record(target_result) == "NXDOMAIN"
            ):
                cache[target] = target_result

    cname_results = []

    for record in dns_records:

        for target in record["CNAME"]:

            target_result = cache[target]

            target_failure = _failure_reason_for_record(target_result)

            cname_results.append({
                "subdomain": record["subdomain"],
                "cname_target": target,
                "target_status": target_result["status"],
                "target_failure_reason": target_failure,
                "target_A": target_result["A"],
                "target_AAAA": target_result["AAAA"],
                "target_CNAME": target_result["CNAME"],
                # NXDOMAIN-only: a timeout/SERVFAIL target is a
                # resolver problem, not evidence of a dangling CNAME.
                "potential_dangling": target_failure == "NXDOMAIN"
            })

    return cname_results


def run_subzy(subdomains, output_dir):
    """
    Run Subzy against discovered subdomains.
    Preserve raw output for manual validation.
    """

    output_file = output_dir / DNS_ARTIFACTS["subzy_raw"]

    if not shutil.which("subzy"):
        logger.warning("Subzy is not installed.")
        return {
            "status": "FAILED",
            "results": [],
            "error": "SUBZY_NOT_FOUND"
        }

    if not subdomains:
        return {
            "status": "SKIPPED",
            "results": [],
            "error": "NO_TARGETS"
        }

    # Subzy needs a targets file on disk; it is plumbing, not output,
    # so it lives in a temp file and is deleted when the run ends.
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", suffix=".txt",
        prefix="reconx-subzy-", delete=False,
    ) as targets_handle:
        targets_handle.write("\n".join(sorted(set(subdomains))) + "\n")
        targets_file = Path(targets_handle.name)

    try:
        process = subprocess.run(
            [
                "subzy",
                "run",
                "--targets",
                str(targets_file),
                "--hide_fails",
                "--concurrency", "50",
                "--timeout", "5"
            ],
            capture_output=True,
            text=True,
            timeout=300,
            check=False
        )

        raw_output = process.stdout

        findings = normalize_subzy(raw_output)

        # Record only potential/vulnerable findings, not full output.
        output_file.write_text(
            "\n".join(finding["evidence"] for finding in findings)
            + ("\n" if findings else "")
        )

        if process.returncode != 0:
            return {
                "status": "FAILED",
                "results": [],
                "error": f"SUBZY_EXIT_{process.returncode}"
            }

        return {
            "status": "COMPLETED",
            "results": findings,
            "error": None
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "FAILED",
            "results": [],
            "error": "SUBZY_TIMEOUT"
        }

    except OSError as error:
        return {
            "status": "FAILED",
            "results": [],
            "error": str(error)
        }
    finally:
        targets_file.unlink(missing_ok=True)


def normalize_subzy(raw_output):
    """
    Parse Subzy output conservatively.

    A fingerprint match is only a potential finding,
    never automatic confirmation.
    """

    findings = []
    seen = set()

    for line in raw_output.splitlines():

        line = line.strip()

        if not line:
            continue

        lowered = line.lower()

        if any(
            phrase in lowered
            for phrase in [
                "not vulnerable",
                "no vulnerabilities",
                "no takeover",
                "not a takeover",
            ]
        ):
            continue

        if not any(
            keyword in lowered
            for keyword in ["vulnerable", "potential", "takeover"]
        ):
            continue

        parts = line.split()

        hostname = next(
            (
                part.rstrip(":/")
                for part in parts
                if "." in part and "/" not in part
            ),
            None
        )

        if not hostname:
            continue

        if hostname in seen:
            continue

        seen.add(hostname)

        findings.append({
            "subdomain": hostname,
            "source": "subzy",
            "status": "NEEDS_MANUAL_VALIDATION",
            "evidence": line
        })

    return findings


def merge_findings(cname_results, subzy_results):
    """
    Merge CNAME and Subzy findings without duplicates.
    """

    findings = {}

    for item in cname_results:

        hostname = item["subdomain"]

        findings[hostname] = {
            "subdomain": hostname,
            "cname_target": item["cname_target"],
            "sources": ["cname_analysis"],
            "status": (
                "POTENTIAL_TAKEOVER"
                if item["potential_dangling"]
                else "CNAME_FOUND"
            ),
            "evidence": [item]
        }

    for item in subzy_results:

        hostname = item["subdomain"]

        if hostname not in findings:

            findings[hostname] = {
                "subdomain": hostname,
                "cname_target": None,
                "sources": ["subzy"],
                "status": "NEEDS_MANUAL_VALIDATION",
                "evidence": []
            }

        else:

            findings[hostname]["sources"].append("subzy")

            findings[hostname]["status"] = (
                "NEEDS_MANUAL_VALIDATION"
            )

        findings[hostname]["evidence"].append(item)

    return list(findings.values())


def _write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8"
    )


def _clear_previous_dns_artifacts(output_dir) -> None:
    """Remove the previous run's DNS reports before regenerating them.

    Covers the current dns.json/dns.md/subzy_raw.txt and the legacy
    per-topic filenames, so no stale file can pass as current output.
    """
    output_dir = Path(output_dir)
    for name in (
        *DNS_ARTIFACTS.values(),
        *LEGACY_DNS_ARTIFACTS,
    ):
        (output_dir / name).unlink(missing_ok=True)


# Display order for unresolved-host groups in dns.md: the common
# reasons first, anything unexpected under OTHER.
_FAILURE_GROUP_ORDER = (
    "NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT", "NO_ANSWER", "OTHER",
)


def _is_unresolved(record) -> bool:
    if record.get("status") == "DNS_UNRESOLVED":
        return True
    return (
        record.get("status") is None
        and record.get("failure_reason") is not None
    )


def build_dns_report(
    domain,
    dns_records,
    apex_records,
    cname_results,
    dangling_results,
    takeover_candidates,
    summary,
    subzy_data,
):
    """Assemble the single grouped DNS report (dns.json / dns.md).

    Every field written by the former per-topic files is preserved;
    records are split into resolved/unresolved and sorted by host so
    both views are scannable without filtering by hand.
    """
    by_host = lambda record: str(record.get("subdomain") or "")
    resolved = sorted(
        (r for r in dns_records if not _is_unresolved(r)), key=by_host
    )
    unresolved = sorted(
        (r for r in dns_records if _is_unresolved(r)), key=by_host
    )
    return {
        "domain": domain,
        "summary": summary,
        "apex_records": apex_records,
        "resolved": resolved,
        "unresolved": unresolved,
        "cname": sorted(
            cname_results,
            key=lambda r: (
                str(r.get("subdomain") or ""),
                str(r.get("cname_target") or ""),
            ),
        ),
        "dangling": sorted(dangling_results, key=by_host),
        "takeover_candidates": sorted(
            takeover_candidates,
            key=lambda r: str(r.get("subdomain") or ""),
        ),
        "subzy": {
            "status": (subzy_data or {}).get("status"),
            "error": (subzy_data or {}).get("error"),
            "findings": (subzy_data or {}).get("results") or [],
        },
    }


def _md_cell(value) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text.replace("|", "\\|").replace("`", "'")


def _md_values(values) -> str:
    if values is None:
        return "—"
    if isinstance(values, (list, tuple)):
        return ", ".join(_md_cell(v) for v in values) or "—"
    return _md_cell(values) or "—"


def _md_table(headers, rows) -> list:
    if not rows:
        return ["_None._", ""]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append(
            "| " + " | ".join(_md_cell(c) for c in row) + " |"
        )
    lines.append("")
    return lines


def _md_section(lines, title) -> None:
    lines.append(f"## {title}")
    lines.append("")


def render_dns_markdown(report) -> str:
    """Render the grouped DNS report as a readable Markdown document."""
    summary = report.get("summary") or {}
    lines = [f"# DNS Report — {_md_cell(report.get('domain'))}", ""]
    lines.append("- **Total subdomains:** "
                 f"{summary.get('total_subdomains', 0)}")
    lines.append("- **Resolved:** "
                 f"{summary.get('dns_resolved', 0)} "
                 f"(rate {summary.get('resolution_rate', 0)}%)")
    lines.append("- **Unresolved:** "
                 f"{summary.get('dns_unresolved', 0)}")
    lines.append("- **CNAME records:** "
                 f"{summary.get('cname_records', 0)}")
    lines.append("- **Dangling candidates:** "
                 f"{summary.get('dangling_candidates', 0)}")
    lines.append("- **Takeover candidates:** "
                 f"{summary.get('takeover_candidates', 0)} "
                 f"(confirmed: {summary.get('confirmed_takeovers', 0)})")
    reasons = {
        reason: count
        for reason, count in (
            summary.get("failure_reasons") or {}
        ).items() if count
    }
    if reasons:
        lines.append(
            "- **Failure reasons:** " + ", ".join(
                f"{reason} ×{reasons[reason]}" for reason in sorted(reasons)
            )
        )
    if summary.get("wildcard_dns"):
        lines.append("- **Wildcard DNS detected** — arbitrary subdomains "
                     "resolve, so resolved counts may be inflated.")
    lines.append("")

    _md_section(lines, "Apex records")
    apex = report.get("apex_records") or {}
    apex_rows = [
        (record_type, _md_values(apex.get(record_type)))
        for record_type in ("NS", "MX", "TXT", "SOA", "CAA")
    ]
    lines.extend(_md_table(["Record type", "Values"], apex_rows))
    apex_errors = [
        error for error in (apex.get("errors") or [])
        if str(error).upper() != "NO_ANSWER"
    ]
    if apex_errors:
        lines.append(
            "Apex lookup errors: " + ", ".join(map(_md_cell, apex_errors))
        )
        lines.append("")

    _md_section(lines, f"Resolved hosts ({len(report.get('resolved') or [])})")
    lines.extend(_md_table(
        ["Host", "A", "AAAA", "CNAME"],
        [
            (
                record.get("subdomain"),
                _md_values(record.get("A")),
                _md_values(record.get("AAAA")),
                _md_values(record.get("CNAME")),
            )
            for record in report.get("resolved") or []
        ],
    ))

    unresolved = report.get("unresolved") or []
    _md_section(lines, f"Unresolved hosts ({len(unresolved)})")
    if not unresolved:
        lines.append("_None._")
        lines.append("")
    groups: dict[str, list] = {}
    for record in unresolved:
        reason = str(record.get("failure_reason") or "OTHER").upper()
        if reason not in _FAILURE_GROUP_ORDER:
            reason = "OTHER"
        groups.setdefault(reason, []).append(record)
    for reason in _FAILURE_GROUP_ORDER:
        members = groups.get(reason)
        if not members:
            continue
        lines.append(f"### {reason} ({len(members)})")
        lines.append("")
        for record in members:
            lines.append(f"- `{_md_cell(record.get('subdomain'))}`")
        lines.append("")

    _md_section(lines, f"CNAME records ({len(report.get('cname') or [])})")
    lines.extend(_md_table(
        ["Host", "CNAME target", "Target status", "Target A / AAAA",
         "Dangling?"],
        [
            (
                record.get("subdomain"),
                record.get("cname_target"),
                record.get("target_status"),
                _md_values([
                    *(record.get("target_A") or []),
                    *(record.get("target_AAAA") or []),
                ]),
                "**yes — NXDOMAIN target**"
                if record.get("potential_dangling") else "no",
            )
            for record in report.get("cname") or []
        ],
    ))

    _md_section(
        lines,
        f"Dangling candidates ({len(report.get('dangling') or [])})",
    )
    lines.extend(_md_table(
        ["Host", "CNAME target", "Target failure"],
        [
            (
                record.get("subdomain"),
                record.get("cname_target"),
                record.get("target_failure_reason"),
            )
            for record in report.get("dangling") or []
        ],
    ))

    candidates = report.get("takeover_candidates") or []
    _md_section(lines, f"Takeover candidates ({len(candidates)})")
    lines.extend(_md_table(
        ["Host", "Status", "CNAME target", "Sources", "Active takeover",
         "Verification"],
        [
            (
                candidate.get("subdomain"),
                candidate.get("status"),
                candidate.get("cname_target") or "—",
                ", ".join(candidate.get("sources") or []),
                "yes" if candidate.get("active_takeover")
                else "no" if candidate.get("active_takeover") is False
                else "—",
                (
                    (candidate.get("active_takeover_check") or {})
                    .get("result") or "—"
                ),
            )
            for candidate in candidates
        ],
    ))

    subzy = report.get("subzy") or {}
    _md_section(lines, "Subzy")
    lines.append(f"- **Status:** {_md_cell(subzy.get('status'))}")
    if subzy.get("error"):
        lines.append(f"- **Error:** `{_md_cell(subzy.get('error'))}`")
    findings = subzy.get("findings") or []
    lines.append(f"- **Findings:** {len(findings)}")
    for finding in findings:
        lines.append(f"- {_md_cell(finding.get('evidence'))}")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "_Dangling means the CNAME target returns NXDOMAIN only; a "
        "timeout/SERVFAIL target is a resolver problem, not evidence. "
        "Full per-host fields (errors, resolver errors) are in "
        "`dns.json`._"
    )
    lines.append("")
    return "\n".join(lines)


def run_dns_analysis(
    domain,
    subdomains,
    output_dir=None,
    status_callback=None,
    skip_subzy=False,
    skip_active_takeover=False,
    dns_workers=DNS_DEFAULT_WORKERS,
    dns_timeout=DNS_DEFAULT_TIMEOUT,
    execution_tracker: Optional["ModuleExecutionTracker"] = None
):
    """
    Complete DNS analysis, Subzy integration and active takeover
    verification.
    """

    if execution_tracker is not None:
        execution_tracker.start("dns_analysis")
    try:
        _require_dns()
    except Exception as error:
        if execution_tracker is not None:
            execution_tracker.fail("dns_analysis", error)
        raise

    if output_dir is None:
        output_dir = target_section_dir("dns", domain)
    else:
        output_dir = Path(output_dir)

    output_dir.mkdir(parents=True, exist_ok=True)
    _clear_previous_dns_artifacts(output_dir)

    def update_status(tool, state):
        if status_callback:
            status_callback(tool, state)
        else:
            logger.info("%s: %s", tool, state)

    targets = sorted({
        target.strip().lower().rstrip(".")
        for target in subdomains
        if target.strip()
    })

    logger.info("DNS analysis started: %d targets", len(targets))

    # DNS Resolution (bounded workers, one resolver per worker thread)
    update_status("dns", "running")

    dns_records = _resolve_parallel(targets, dns_workers, dns_timeout)

    apex_records = resolve_apex_records(domain, timeout=dns_timeout)

    wildcard_dns = detect_wildcard(domain, timeout=dns_timeout)

    if wildcard_dns:
        logger.warning(
            "Wildcard DNS detected: random subdomains resolve, "
            "host counts may be inflated."
        )

    update_status("dns", "completed")

    # CNAME Inspection (reuse resolved records instead of re-resolving)
    cache = {record["subdomain"]: record for record in dns_records}
    cname_results = inspect_cname(
        dns_records, cache=cache, workers=dns_workers, timeout=dns_timeout
    )

    dangling_results = [
        item for item in cname_results
        if item["potential_dangling"]
    ]

    # Subzy
    if skip_subzy:
        subzy_data = {
            "status": "SKIPPED",
            "results": [],
            "error": None
        }
        if execution_tracker is not None:
            execution_tracker.skip("subzy")
        update_status("subzy", "skipped")
    else:
        if execution_tracker is not None:
            execution_tracker.start("subzy")
        update_status("subzy", "running")

        # Subzy detects takeovers via CNAME fingerprints, so only
        # CNAME-bearing hosts can produce findings. Skipping the rest
        # saves most of the runtime on large subdomain lists.
        cname_targets = [
            record["subdomain"]
            for record in dns_records
            if record["CNAME"]
        ]

        subzy_data = run_subzy(cname_targets, output_dir)

        if execution_tracker is not None:
            if subzy_data["status"] == "COMPLETED":
                execution_tracker.complete("subzy")
            elif subzy_data["status"] == "SKIPPED":
                execution_tracker.skip(
                    "subzy", error=subzy_data.get("error")
                )
            else:
                execution_tracker.fail(
                    "subzy",
                    error=subzy_data.get("error") or "subzy failed",
                )

        update_status(
            "subzy",
            "completed" if subzy_data["status"] in ["COMPLETED", "SKIPPED"]
            else "failed"
        )

    # Merge
    takeover_candidates = merge_findings(
        cname_results,
        subzy_data["results"]
    )

    # Active verification: a live provider fingerprint upgrades a
    # candidate; DNS-only dangling stays potential.
    if skip_active_takeover:
        takeover_candidates = skip_verification(takeover_candidates)
        active_takeover_status = "SKIPPED"
    else:
        try:
            takeover_candidates = verify_candidates(takeover_candidates)
            active_takeover_status = "COMPLETED"
        except Exception:
            logger.exception("Active takeover verification failed")
            takeover_candidates = skip_verification(
                takeover_candidates,
                reason="VERIFICATION_FAILED",
            )
            active_takeover_status = "FAILED"

    confirmed_takeovers = sum(
        1
        for candidate in takeover_candidates
        if candidate.get("active_takeover")
    )

    dns_stats = dns_failure_statistics(dns_records)

    apex_records_status = apex_collection_status(apex_records)

    summary = {
        "domain": domain,
        "total_subdomains": len(targets),
        "dns_resolved": dns_stats["dns_resolved"],
        "dns_unresolved": dns_stats["dns_unresolved"],
        "resolution_rate": dns_stats["resolution_rate"],
        "failure_reasons": dns_stats["failure_reasons"],
        "cname_records": len(cname_results),
        "dangling_candidates": len(dangling_results),
        "subzy_status": subzy_data["status"],
        "subzy_findings": len(subzy_data["results"]),
        "takeover_candidates": len(takeover_candidates),
        "confirmed_takeovers": confirmed_takeovers,
        "active_takeover_status": active_takeover_status,
        "wildcard_dns": wildcard_dns,
        "apex_records_status": apex_records_status
    }

    # One grouped report replaces the former per-topic JSON files;
    # dns.json carries every field, dns.md is the readable view.
    dns_report = build_dns_report(
        domain,
        dns_records,
        apex_records,
        cname_results,
        dangling_results,
        takeover_candidates,
        summary,
        subzy_data,
    )
    _write_json(output_dir / DNS_ARTIFACTS["report_json"], dns_report)
    (output_dir / DNS_ARTIFACTS["report_markdown"]).write_text(
        render_dns_markdown(dns_report), encoding="utf-8"
    )

    logger.info(
        "DNS analysis completed. resolved=%d cname=%d dangling=%d "
        "subzy_findings=%d confirmed_takeovers=%d",
        summary["dns_resolved"],
        summary["cname_records"],
        summary["dangling_candidates"],
        summary["subzy_findings"],
        summary["confirmed_takeovers"],
    )

    if execution_tracker is not None:
        execution_tracker.complete("dns_analysis")

    return {
        "dns_records": dns_records,
        "cname_results": cname_results,
        "dangling_results": dangling_results,
        "subzy": subzy_data,
        "takeover_candidates": takeover_candidates,
        "apex_records": apex_records,
        "wildcard_dns": wildcard_dns,
        "summary": summary
    }
