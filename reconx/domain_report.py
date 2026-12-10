"""Domain-mode run summary: load artifacts, merge intelligence, report.

Kept out of ``__main__`` so the entry point stays orchestration-only.
Every number here comes from a file or return value produced by this
run; stale failed-phase artifacts are never presented as current.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from rich.console import Console

from reconx.modules.dns_analysis import apex_collection_status
from reconx.utils.intelligence import (
    build_host_intelligence,
    build_interesting_hosts,
    format_interesting_line,
    normalize_hostname,
    normalize_technologies,
    validate_cert_san_records,
)
from reconx.utils.output_manager import OutputManager

logger = logging.getLogger(__name__)


def read_subdomain_sources(output: OutputManager) -> dict[str, list[str]]:
    """Map normalized hostname -> discovery sources from tool files."""
    source_files = (
        ("subfinder", output.subfinder_output),
        ("assetfinder", output.assetfinder_output),
        ("crtsh", output.crtsh_output),
    )
    sources_by_host: dict[str, list[str]] = {}
    for source, path in source_files:
        if not path.exists():
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as error:
            logger.warning("Could not read %s: %s", path, error)
            continue
        for line in lines:
            host = normalize_hostname(line)
            if host is None:
                continue
            bucket = sources_by_host.setdefault(host, [])
            if source not in bucket:
                bucket.append(source)
    return sources_by_host


def read_cert_san_records(
    output: OutputManager, domain: str, http_status: str | None
) -> list[dict[str, Any]]:
    """Load SAN provenance records; never reuse stale data after failure."""
    if http_status == "FAILED":
        return []

    if output.cert_sans_json_output.exists():
        try:
            data = json.loads(
                output.cert_sans_json_output.read_text(encoding="utf-8")
            )
        except (json.JSONDecodeError, OSError) as error:
            logger.warning("Malformed cert_sans.json: %s", error)
        else:
            if isinstance(data, list):
                return validate_cert_san_records(data, domain)
            logger.warning("cert_sans.json is not a list; ignoring it.")

    if output.cert_sans_output.exists():
        try:
            lines = output.cert_sans_output.read_text(
                encoding="utf-8"
            ).splitlines()
        except OSError as error:
            logger.warning("Could not read cert_sans.txt: %s", error)
            return []
        return validate_cert_san_records(
            (
                {
                    "hostname": line,
                    "source": "cert_san",
                    "discovered_from": None,
                    "certificate": {},
                }
                for line in lines
            ),
            domain,
        )
    return []


def load_httpx_records(
    output: OutputManager, http_status: str | None
) -> list[dict[str, Any]]:
    """Read httpx.json only when its phase did not fail."""
    if http_status == "FAILED" or not output.httpx_json_output.exists():
        return []
    try:
        loaded = json.loads(
            output.httpx_json_output.read_text(encoding="utf-8")
        )
    except (json.JSONDecodeError, OSError) as error:
        logger.warning("Malformed httpx.json: %s", error)
        return []
    if isinstance(loaded, list):
        return [record for record in loaded if isinstance(record, dict)]
    if isinstance(loaded, dict):
        return [loaded]
    return []


def http_histograms(
    httpx_records: list[dict[str, Any]],
) -> tuple[dict[str, int], dict[str, int]]:
    status_histogram: dict[str, int] = {}
    tech_histogram: dict[str, int] = {}
    for record in httpx_records:
        status = record.get("status_code")
        if status is not None:
            key = str(status)
            status_histogram[key] = status_histogram.get(key, 0) + 1
        for tech in record.get("tech") or []:
            tech_histogram[tech] = tech_histogram.get(tech, 0) + 1
    return status_histogram, tech_histogram


def _web_summary(
    web_report: dict[str, Any] | None, output: OutputManager
) -> dict[str, Any] | None:
    if web_report is None:
        return None
    stats = web_report.get("summary") or {}
    return {
        "status": web_report.get("overall_status"),
        "pages": stats.get("pages", 0),
        "javascript_resources": stats.get("javascript_resources", 0),
        "endpoints": stats.get("endpoints", 0),
        "endpoints_high_confidence": stats.get(
            "endpoints_high_confidence", 0
        ),
        "endpoints_dynamic": stats.get("endpoints_dynamic", 0),
        "routes": stats.get("routes", 0),
        "secrets": stats.get("secrets", 0),
        "public_identifiers": stats.get("public_identifiers", 0),
        "sitemap_urls": stats.get("sitemap_urls", 0),
        "security_txt_valid": stats.get("security_txt_valid", 0),
        "shared_endpoints": stats.get("shared_endpoints", 0),
        "requests_used": web_report.get("requests_used", 0),
        "output_dir": str(output.web_dir),
    }


def finalize_domain_run(
    *,
    domain: str,
    output: OutputManager,
    execution_tracker: Any,
    subdomains: set[str],
    live_hosts: list[str],
    dns_data: dict[str, Any] | None,
    web_report: dict[str, Any] | None,
    started_at: datetime,
    skip_dns: bool,
    web_enabled: bool,
    console: Console | None = None,
) -> dict[str, Any]:
    """Write intelligence/artifacts, build run_summary.json and print it."""
    console = console or Console()
    dns_summary = dns_data["summary"] if dns_data else {}
    module_statuses = execution_tracker.to_dict()
    http_status = execution_tracker.status_of("http_probe")
    cert_status = execution_tracker.status_of("cert_sans")

    httpx_records = load_httpx_records(output, http_status)
    status_histogram, tech_histogram = http_histograms(httpx_records)
    technologies_normalized = normalize_technologies(httpx_records)

    subdomain_sources = read_subdomain_sources(output)
    subdomain_source_counts = {
        source: sum(
            1 for sources in subdomain_sources.values() if source in sources
        )
        for source in ("subfinder", "assetfinder", "crtsh")
    }

    cert_san_records = read_cert_san_records(output, domain, http_status)
    dns_records_for_intelligence = (
        dns_data.get("dns_records") or [] if dns_data else []
    )
    host_intelligence = build_host_intelligence(
        subdomain_sources,
        dns_records_for_intelligence,
        httpx_records,
        cert_san_records,
        domain=domain,
    )
    output.write_json(output.host_intelligence_output, host_intelligence)

    interesting_entries = build_interesting_hosts(host_intelligence)
    interesting_count = len(interesting_entries)
    interesting_lines = [
        format_interesting_line(entry) for entry in interesting_entries
    ]
    output.write_text(
        output.interesting_hosts_output,
        "\n".join(interesting_lines)
        + ("\n" if interesting_lines else ""),
    )
    output.write_json(
        output.interesting_hosts_json_output, interesting_entries
    )

    if http_status in ("COMPLETED", "PARTIAL") and cert_status not in (
        "SKIPPED", "FAILED"
    ):
        unique_sans = sorted(
            {record["hostname"] for record in cert_san_records}
        )
        cert_details = (
            (module_statuses.get("cert_sans") or {}).get("details") or {}
        )
        ssl_summary = {
            "cert_sans_count": len(unique_sans),
            "cert_san_records": len(cert_san_records),
            "cert_sans": unique_sans,
            # Certificate-count coverage kept separate from SAN
            # yield: processed/skipped/failed certificates and the
            # harvested SAN-entry count are reported independently.
            "cert_san_coverage": {
                "hosts": cert_details.get("hosts"),
                "processed": cert_details.get("processed"),
                "skipped": cert_details.get("skipped"),
                "failed": cert_details.get("failed"),
                "san_names": cert_details.get("san_names"),
                "ports": cert_details.get("ports"),
                "status": cert_status,
            },
        }
    else:
        ssl_summary = None

    if dns_summary:
        apex_records_status = dns_summary.get("apex_records_status")
        if apex_records_status is None and dns_data:
            apex_records_status = apex_collection_status(
                dns_data.get("apex_records") or {}
            )
    elif skip_dns:
        apex_records_status = "SKIPPED"
    else:
        apex_records_status = "FAILED"

    finished_at = datetime.now(timezone.utc)  # noqa: UP017
    run_summary = {
        "domain": domain,
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_seconds": round(
            (finished_at - started_at).total_seconds(), 4
        ),
        "output_dir": str(output.base_dir),
        "subdomains": len(subdomains),
        "subdomain_sources": subdomain_source_counts,
        "live_hosts": len(live_hosts),
        "dns": dns_summary or None,
        "wildcard_dns": (
            dns_summary.get("wildcard_dns") if dns_summary else None
        ),
        "apex_records_status": apex_records_status,
        "modules": module_statuses,
        "host_intelligence_count": len(host_intelligence),
        "http": (
            {
                "status_histogram": status_histogram,
                "tech_histogram": tech_histogram,
                "technologies": technologies_normalized,
                "interesting_hosts": interesting_count,
            }
            if httpx_records
            else None
        ),
        "ssl": ssl_summary,
        "web": _web_summary(web_report, output),
        "artifacts": output.build_artifact_manifest(module_statuses),
    }
    output.write_json(output.run_summary, run_summary)

    _print_summary(
        console,
        output=output,
        subdomains=subdomains,
        live_hosts=live_hosts,
        dns_summary=dns_summary,
        skip_dns=skip_dns,
        web_enabled=web_enabled,
        web_report=web_report,
        interesting_count=interesting_count,
        module_statuses=module_statuses,
    )
    return run_summary


def _print_summary(
    console: Console,
    *,
    output: OutputManager,
    subdomains: set[str],
    live_hosts: list[str],
    dns_summary: dict[str, Any],
    skip_dns: bool,
    web_enabled: bool,
    web_report: dict[str, Any] | None,
    interesting_count: int,
    module_statuses: dict[str, dict[str, Any]],
) -> None:
    console.print("\n[bold green]Recon Summary[/bold green]")
    console.print("=" * 50)
    console.print(f"[+] Subdomains: {len(subdomains)}")
    if dns_summary:
        console.print(f"[+] DNS resolved: {dns_summary['dns_resolved']}")
        console.print(
            f"[+] DNS resolution rate: {dns_summary.get('resolution_rate', 0)}%"
        )
        console.print(
            f"[+] Dangling candidates: {dns_summary['dangling_candidates']}"
        )
        console.print(
            f"[+] Confirmed takeovers: "
            f"{dns_summary.get('confirmed_takeovers', 0)}"
        )
        console.print(
            f"[+] DNS report: {output.dns_dir / 'dns.md'}"
        )
    elif skip_dns:
        console.print("[+] DNS: skipped")
    console.print(f"[+] Live hosts: {len(live_hosts)}")
    if web_enabled:
        if web_report is None:
            console.print("[+] Web discovery: failed")
        else:
            stats = web_report.get("summary") or {}
            console.print(
                f"[+] Web discovery: "
                f"{web_report.get('overall_status', 'UNKNOWN')} | "
                f"pages {stats.get('pages', 0)} | "
                f"endpoints {stats.get('endpoints', 0)} | "
                f"routes {stats.get('routes', 0)}"
            )
            console.print(
                f"[+] Web secrets (redacted): {stats.get('secrets', 0)} | "
                f"JS resources: {stats.get('javascript_resources', 0)}"
            )
            console.print(f"[+] Web report: {output.web_dir / 'web_report.md'}")
    if interesting_count:
        console.print(f"[+] Interesting hosts: {interesting_count}")
    if dns_summary.get("wildcard_dns"):
        console.print(
            "[bold yellow][!] Wildcard DNS detected — "
            "host counts may be inflated[/bold yellow]"
        )
    for module_name, module_entry in module_statuses.items():
        if module_entry["status"] in ("FAILED", "PARTIAL", "DEGRADED"):
            console.print(
                f"[bold yellow][!] Module {module_name}: "
                f"{module_entry['status']}"
                + (
                    f" ({module_entry['error']})"
                    if module_entry.get("error")
                    else ""
                )
                + "[/bold yellow]"
            )
    console.print(f"[+] Output: {output.base_dir}")
