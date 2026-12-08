
import argparse
import json
import logging
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.logging import RichHandler
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from reconx.utils.validator import validate_target
from reconx.config import (
    WEB_DEFAULT_DEPTH,
    WEB_DEFAULT_MAX_JS_FILES,
    WEB_DEFAULT_MAX_PAGES,
    WEB_DEFAULT_MAX_REQUESTS,
)
from reconx.utils.output_manager import OutputManager
from reconx.utils.execution_status import ModuleExecutionTracker
from reconx.utils.intelligence import (
    build_host_intelligence,
    build_interesting_hosts,
    format_interesting_line,
    normalize_hostname,
    normalize_technologies,
    validate_cert_san_records,
)
from reconx.modules.subdomains import run_subdomain_enum
from reconx.modules.dns_analysis import apex_collection_status, run_dns_analysis
from reconx.modules.http_probe import run_httpx


console = Console()
logger = logging.getLogger(__name__)


def _read_subdomain_sources(output) -> dict[str, list[str]]:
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


def _read_cert_san_records(output, domain, http_status) -> list[dict[str, Any]]:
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


_WEB_STAGE_LABELS = {
    "robots": "robots.txt",
    "sitemaps": "Sitemaps",
    "security_txt": "security.txt",
    "crawl": "Crawl",
    "js_collection": "JS collection",
    "js_analysis": "JS analysis",
    "correlation": "Correlation",
    "reporting": "Reports",
}


def _web_seed_urls(live_hosts: list[str]) -> list[str]:
    """Strip httpx's `` [status]`` suffix so seeds are real URLs."""
    seeds: list[str] = []
    for entry in live_hosts:
        url = str(entry).rsplit(" [", 1)[0].strip()
        if url and url not in seeds:
            seeds.append(url)
    return seeds


def main():
    # API Mode is a separate subcommand: `reconx api <base-url>`.
    # Dispatch before the domain parser so the existing
    # `reconx -d <domain>` flow is completely unchanged.
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "api":
        from reconx.modules.api.cli import run_api_cli

        raise SystemExit(run_api_cli(sys.argv[2:]))

    # Web Asset Discovery is also a separate subcommand:
    # `reconx web <domain|url>`.
    if len(sys.argv) > 1 and sys.argv[1] == "web":
        from reconx.modules.web.cli import run_web_cli

        raise SystemExit(run_web_cli(sys.argv[2:]))

    parser = argparse.ArgumentParser(
        prog="reconx",
        description="Bug Bounty Recon Automation Tool"
    )

    parser.add_argument(
        "-d",
        "--domain",
        required=True,
        help="Target domain to scan"
    )

    parser.add_argument(
        "-o",
        "--output-dir",
        default=None,
        help="Output root directory (default: output/)"
    )

    parser.add_argument(
        "--skip-dns",
        action="store_true",
        help="Skip DNS analysis phase"
    )

    parser.add_argument(
        "--skip-subzy",
        action="store_true",
        help="Skip Subzy takeover check (DNS analysis still runs)"
    )

    parser.add_argument(
        "--skip-active-takeover",
        action="store_true",
        help="Skip active takeover verification (DNS analysis still runs)"
    )

    parser.add_argument(
        "--web",
        action="store_true",
        help="Run Web Asset Discovery (robots, sitemaps, security.txt, "
             "crawl, JavaScript mining) after HTTP probing"
    )

    parser.add_argument(
        "--web-max-requests", type=int, default=WEB_DEFAULT_MAX_REQUESTS,
        help="Web phase request budget "
             f"(default: {WEB_DEFAULT_MAX_REQUESTS})"
    )

    parser.add_argument(
        "--web-depth", type=int, default=WEB_DEFAULT_DEPTH,
        help=f"Web crawl depth (default: {WEB_DEFAULT_DEPTH})"
    )

    parser.add_argument(
        "--web-max-pages", type=int, default=WEB_DEFAULT_MAX_PAGES,
        help="Maximum pages in the web phase "
             f"(default: {WEB_DEFAULT_MAX_PAGES})"
    )

    parser.add_argument(
        "--web-max-js-files", type=int, default=WEB_DEFAULT_MAX_JS_FILES,
        help="Maximum JavaScript files in the web phase "
             f"(default: {WEB_DEFAULT_MAX_JS_FILES})"
    )

    parser.add_argument(
        "--web-no-katana", action="store_true",
        help="Disable Katana enrichment in the web phase"
    )

    parser.add_argument(
        "--web-no-jsluice", action="store_true",
        help="Disable jsluice enrichment in the web phase"
    )

    args = parser.parse_args()
    domain = args.domain.strip().lower()

    if not validate_target(domain):
        parser.error("Invalid target domain")

    output = OutputManager(domain, root=args.output_dir)
    execution_tracker = ModuleExecutionTracker()
    started_at = datetime.now(timezone.utc)

    console.print("\n[bold cyan]ReconX - Bug Bounty Recon Automation[/bold cyan]")
    console.print("=" * 50)
    console.print(f"[bold]Target:[/bold] {domain}")
    console.print(f"[bold]Output:[/bold] {output.base_dir}\n")

    web_report = None

    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        # Route module logging through Rich's console so log lines
        # print cleanly above the live progress display instead of
        # corrupting its redraw (which duplicated banner snapshots
        # in the terminal scrollback).
        logging.basicConfig(
            level=logging.INFO,
            format="%(message)s",
            datefmt="[%X]",
            handlers=[
                RichHandler(
                    console=progress.console,
                    rich_tracebacks=True,
                    show_path=False,
                )
            ],
            force=True,
        )

        subfinder_task = progress.add_task(
            "[yellow]Subfinder: Waiting",
            total=None
        )

        assetfinder_task = progress.add_task(
            "[yellow]Assetfinder: Waiting",
            total=None
        )

        crtsh_task = progress.add_task(
            "[yellow]Crtsh: Waiting",
            total=None
        )

        dns_task = progress.add_task(
            "[yellow]DNS: Waiting",
            total=None
        )

        subzy_task = progress.add_task(
            "[yellow]Subzy: Waiting",
            total=None
        )

        httpx_task = progress.add_task(
            "[yellow]HTTPx: Waiting",
            total=None
        )

        web_task = None
        if args.web:
            web_task = progress.add_task(
                "[yellow]Web: Waiting",
                total=None
            )

        def update_status(tool, state):
            task_map = {
                "subfinder": subfinder_task,
                "assetfinder": assetfinder_task,
                "crtsh": crtsh_task,
                "dns": dns_task,
                "subzy": subzy_task,
            }

            task = task_map[tool]

            if state == "running":
                progress.update(
                    task,
                    description=f"[yellow]{tool.title()}: Running"
                )

            elif state == "completed":
                progress.update(
                    task,
                    description=f"[green]✓ {tool.title()}: Completed"
                )

            elif state == "failed":
                progress.update(
                    task,
                    description=f"[red]✗ {tool.title()}: Failed"
                )

            elif state == "skipped":
                progress.update(
                    task,
                    description=f"[dim]- {tool.title()}: Skipped"
                )

        # Phase 1: Subdomain Enumeration
        try:
            subdomains = run_subdomain_enum(
                domain,
                status_callback=update_status,
                output_dir=output.subdomains_dir,
                execution_tracker=execution_tracker
            )
        except Exception as e:
            if not execution_tracker.has_final_status("subdomain_enum"):
                execution_tracker.fail("subdomain_enum", e)
            for tool in ("subfinder", "assetfinder", "crtsh"):
                try:
                    update_status(tool, "failed")
                except Exception:
                    pass
            console.print(
                f"\n[bold red][!] Subdomain enumeration failed: {e}[/bold red]"
            )
            logger.exception("Subdomain enumeration failed")
            subdomains = set()

        # Phase 2: DNS Analysis
        dns_data = None
        if args.skip_dns:
            execution_tracker.skip("dns_analysis")
            execution_tracker.skip("subzy")
            progress.update(
                dns_task,
                description="[dim]- DNS: Skipped"
            )
            progress.update(
                subzy_task,
                description="[dim]- Subzy: Skipped"
            )
        else:
            try:
                dns_data = run_dns_analysis(
                    domain,
                    subdomains,
                    output_dir=output.dns_dir,
                    status_callback=update_status,
                    skip_subzy=args.skip_subzy,
                    skip_active_takeover=args.skip_active_takeover,
                    execution_tracker=execution_tracker
                )
            except Exception as e:
                if not execution_tracker.has_final_status("dns_analysis"):
                    execution_tracker.fail("dns_analysis", e)
                if not execution_tracker.has_final_status("subzy"):
                    if args.skip_subzy:
                        execution_tracker.skip("subzy")
                    else:
                        execution_tracker.fail("subzy", e)
                logger.exception("DNS analysis failed")
                progress.update(
                    dns_task,
                    description="[red]✗ DNS: Failed"
                )
                progress.update(
                    subzy_task,
                    description="[red]✗ Subzy: Failed"
                )
                console.print(
                    f"\n[bold red][!] DNS analysis failed: {e}[/bold red]"
                )

        # Phase 3: HTTP Probing
        def httpx_progress(completed, total, live_count):
            progress.update(
                httpx_task,
                description=(
                    f"[yellow]HTTPx: Running "
                    f"{completed}/{total} ({live_count} live)"
                ),
            )

        progress.update(
            httpx_task,
            description=(
                f"[yellow]HTTPx: Running 0/{len(subdomains)} (0 live)"
            )
        )

        try:
            live_hosts = run_httpx(
                subdomains,
                progress_callback=httpx_progress,
                output_dir=output.http_dir,
                domain=domain,
                execution_tracker=execution_tracker
            )
        except Exception as e:
            if not execution_tracker.has_final_status("http_probe"):
                execution_tracker.fail("http_probe", e)
            logger.exception("HTTP probing failed")
            console.print(
                f"\n[bold red][!] HTTP probing failed: {e}[/bold red]"
            )
            live_hosts = []

        http_status = execution_tracker.status_of("http_probe")
        if http_status == "FAILED":
            progress.update(
                httpx_task,
                description="[red]✗ HTTPx: Failed"
            )
        elif http_status == "PARTIAL":
            progress.update(
                httpx_task,
                description="[yellow]! HTTPx: Partial"
            )
        elif http_status == "SKIPPED":
            progress.update(
                httpx_task,
                description="[dim]- HTTPx: Skipped"
            )
        else:
            progress.update(
                httpx_task,
                description="[green]✓ HTTPx: Completed"
            )

        # Phase 4 (optional): Web Asset Discovery
        if args.web:
            from reconx.modules.web.orchestrator import run_web_discovery

            def web_progress(event):
                stage = str(event.get("stage") or "")
                label = _WEB_STAGE_LABELS.get(
                    stage, stage.replace("_", " ").title() or "Web"
                )
                kind = event.get("event")
                if kind == "stage_start":
                    progress.update(
                        web_task,
                        description=f"[cyan]Web: {label}"
                    )
                elif kind == "progress":
                    total = event.get("total") or 0
                    completed = event.get("completed") or 0
                    description = f"[cyan]Web: {label}"
                    if total:
                        description += f" {completed}/{total}"
                    progress.update(web_task, description=description)
                elif kind == "stage_end":
                    status = str(event.get("status") or "")
                    if status in ("FAILED", "PARTIAL"):
                        progress.update(
                            web_task,
                            description=f"[yellow]Web: {label} {status}"
                        )

            progress.update(
                web_task,
                description="[cyan]Web: Starting"
            )
            try:
                web_report = run_web_discovery(
                    domain,
                    seeds=_web_seed_urls(live_hosts),
                    max_requests=args.web_max_requests,
                    depth=args.web_depth,
                    max_pages=args.web_max_pages,
                    max_js_files=args.web_max_js_files,
                    use_katana=not args.web_no_katana,
                    use_jsluice=not args.web_no_jsluice,
                    output_dir=output.web_dir,
                    execution_tracker=execution_tracker,
                    progress_callback=web_progress,
                )
            except Exception as e:
                if not execution_tracker.has_final_status("web_discovery"):
                    execution_tracker.fail("web_discovery", e)
                logger.exception("Web asset discovery failed")
                console.print(
                    f"\n[bold red][!] Web discovery failed: {e}[/bold red]"
                )
                progress.update(
                    web_task,
                    description="[red]✗ Web: Failed"
                )
            else:
                web_status = str(
                    web_report.get("overall_status") or "COMPLETED"
                )
                marker, style = {
                    "COMPLETED": ("✓", "green"),
                    "PARTIAL": ("!", "yellow"),
                    "FAILED": ("✗", "red"),
                }.get(web_status, ("-", "white"))
                progress.update(
                    web_task,
                    description=f"[{style}]{marker} Web: {web_status}"
                )

    dns_summary = dns_data["summary"] if dns_data else {}

    # A FAILED http probe must not resurrect stale httpx.json from a
    # previous run as if it were fresh successful output.
    http_status = execution_tracker.status_of("http_probe")
    httpx_records = []
    if http_status != "FAILED" and output.httpx_json_output.exists():
        try:
            loaded = json.loads(
                output.httpx_json_output.read_text(encoding="utf-8")
            )
        except (json.JSONDecodeError, OSError) as error:
            logger.warning("Malformed httpx.json: %s", error)
            loaded = []
        if isinstance(loaded, list):
            httpx_records = [
                record for record in loaded if isinstance(record, dict)
            ]
        elif isinstance(loaded, dict):
            httpx_records = [loaded]

    status_histogram = {}
    tech_histogram = {}

    for record in httpx_records:

        status = record.get("status_code")

        if status is not None:
            key = str(status)
            status_histogram[key] = status_histogram.get(key, 0) + 1

        for tech in record.get("tech") or []:
            tech_histogram[tech] = tech_histogram.get(tech, 0) + 1

    technologies_normalized = normalize_technologies(httpx_records)
    subdomain_sources = _read_subdomain_sources(output)
    subdomain_source_counts = {
        source: sum(
            1 for sources in subdomain_sources.values() if source in sources
        )
        for source in ("subfinder", "assetfinder", "crtsh")
    }
    cert_san_records = _read_cert_san_records(
        output, domain, http_status
    )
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

    if http_status in ("COMPLETED", "PARTIAL"):
        unique_sans = sorted(
            {record["hostname"] for record in cert_san_records}
        )
        ssl_summary = {
            "cert_sans_count": len(unique_sans),
            "cert_san_records": len(cert_san_records),
            "cert_sans": unique_sans,
        }
    else:
        ssl_summary = None

    if dns_summary:
        apex_records_status = dns_summary.get("apex_records_status")
        if apex_records_status is None and dns_data:
            apex_records_status = apex_collection_status(
                dns_data.get("apex_records") or {}
            )
    elif args.skip_dns:
        apex_records_status = "SKIPPED"
    else:
        apex_records_status = "FAILED"

    finished_at = datetime.now(timezone.utc)
    module_statuses = execution_tracker.to_dict()

    web_summary = None
    if web_report is not None:
        web_stats = web_report.get("summary") or {}
        web_summary = {
            "status": web_report.get("overall_status"),
            "pages": web_stats.get("pages", 0),
            "javascript_resources": web_stats.get(
                "javascript_resources", 0
            ),
            "endpoints": web_stats.get("endpoints", 0),
            "endpoints_high_confidence": web_stats.get(
                "endpoints_high_confidence", 0
            ),
            "endpoints_dynamic": web_stats.get("endpoints_dynamic", 0),
            "routes": web_stats.get("routes", 0),
            "secrets": web_stats.get("secrets", 0),
            "public_identifiers": web_stats.get("public_identifiers", 0),
            "sitemap_urls": web_stats.get("sitemap_urls", 0),
            "security_txt_valid": web_stats.get("security_txt_valid", 0),
            "shared_endpoints": web_stats.get("shared_endpoints", 0),
            "requests_used": web_report.get("requests_used", 0),
            "output_dir": str(output.web_dir),
        }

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
        "web": web_summary,
    }
    output.write_json(output.run_summary, run_summary)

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
    elif args.skip_dns:
        console.print("[+] DNS: skipped")
    console.print(f"[+] Live hosts: {len(live_hosts)}")
    if args.web:
        if web_report is None:
            console.print("[+] Web discovery: failed")
        else:
            web_stats = web_report.get("summary") or {}
            console.print(
                f"[+] Web discovery: "
                f"{web_report.get('overall_status', 'UNKNOWN')} | "
                f"pages {web_stats.get('pages', 0)} | "
                f"endpoints {web_stats.get('endpoints', 0)} | "
                f"routes {web_stats.get('routes', 0)}"
            )
            console.print(
                f"[+] Web secrets (redacted): "
                f"{web_stats.get('secrets', 0)} | "
                f"JS resources: {web_stats.get('javascript_resources', 0)}"
            )
            console.print(f"[+] Web report: {output.web_dir}")
    if interesting_count:
        console.print(f"[+] Interesting hosts: {interesting_count}")
    if dns_summary.get("wildcard_dns"):
        console.print(
            "[bold yellow][!] Wildcard DNS detected — "
            "host counts may be inflated[/bold yellow]"
        )
    for module_name, module_entry in module_statuses.items():
        if module_entry["status"] in ("FAILED", "PARTIAL"):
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


if __name__ == "__main__":
    try:
        main()

    except KeyboardInterrupt:
        console.print("\n\n[bold yellow][!] ReconX interrupted by user.[/bold yellow]")
        console.print("[dim]Exiting safely...[/dim]")
        raise SystemExit(130)
