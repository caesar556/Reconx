
import argparse
import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.markup import escape as markup_escape
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from reconx import __version__
from reconx.config import (
    CERT_SAN_DEFAULT_LIMIT,
    CERT_SAN_DEFAULT_WORKERS,
    DNS_DEFAULT_TIMEOUT,
    DNS_DEFAULT_WORKERS,
    DOMAIN_LIST_DEFAULT_JOBS,
    DOMAIN_SCAN_MAX_JOBS,
    HTTPX_DEFAULT_BATCH_SIZE,
    HTTPX_DEFAULT_TIMEOUT,
    WEB_DEFAULT_CONCURRENCY,
    WEB_DEFAULT_DELAY,
    WEB_DEFAULT_DEPTH,
    WEB_DEFAULT_MAX_JS_FILES,
    WEB_DEFAULT_MAX_PAGES,
    WEB_DEFAULT_MAX_REQUESTS,
    WEB_DEFAULT_MAX_SITEMAPS,
    WEB_DEFAULT_TIMEOUT,
)
from reconx.domain_report import finalize_domain_run
from reconx.modules.dns_analysis import run_dns_analysis
from reconx.modules.http_probe import run_httpx
from reconx.modules.subdomains import SOURCE_NAMES, run_subdomain_enum
from reconx.utils.argparse_types import bounded_float, bounded_int, port_list
from reconx.utils.execution_status import ModuleExecutionTracker
from reconx.utils.output_manager import OutputManager, clean_target_output
from reconx.utils.progress_ui import configure_rich_logging
from reconx.utils.validator import load_domain_list, validate_target

console = Console()
logger = logging.getLogger(__name__)

# Serializes multi-line terminal blocks (banner, run summary) when
# several domain pipelines run concurrently in one invocation.
_OUTPUT_LOCK = threading.Lock()


class _PlainProgress:
    """Line-oriented stand-in for ``rich.progress.Progress``.

    Used when whole domains scan concurrently: several live Rich
    progress displays would fight over the same terminal, so each
    domain instead prints one domain-prefixed line per status change
    (e.g. ``example.com DNS: Running``). Implements only the
    ``add_task`` / ``update`` surface the domain pipeline uses.
    """

    def __init__(self, domain, target_console=None):
        self.console = target_console or console
        self.domain = domain
        self._tasks: dict[int, str] = {}
        self._next_id = 0
        self._lock = threading.Lock()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def add_task(self, description, total=None, **kwargs):
        with self._lock:
            self._next_id += 1
            self._tasks[self._next_id] = description
            return self._next_id

    def update(self, task_id, description=None, **kwargs):
        if description is None:
            return
        with self._lock:
            if self._tasks.get(task_id) == description:
                return
            self._tasks[task_id] = description
            label = markup_escape(str(self.domain))
            self.console.print(f"[bold]{label}[/bold] {description}")


def _effective_jobs(args, domains) -> int:
    """Concurrent whole-domain pipelines for this invocation.

    A single domain always runs once. For a list, ``--jobs`` wins;
    without it the scan defaults to ``DOMAIN_LIST_DEFAULT_JOBS``
    concurrent domains. ``--jobs 1`` is the old sequential behavior.
    """
    if len(domains) <= 1:
        return 1
    requested = getattr(args, "jobs", None)
    if requested is None:
        requested = DOMAIN_LIST_DEFAULT_JOBS
    return max(1, min(int(requested), len(domains)))


def _parse_sources(value):
    names = [part.strip().lower() for part in value.split(",") if part.strip()]
    if not names:
        raise argparse.ArgumentTypeError("at least one source is required")
    unknown = sorted(set(names) - set(SOURCE_NAMES))
    if unknown:
        raise argparse.ArgumentTypeError(
            "unknown source(s): " + ", ".join(unknown)
            + "; choose from " + ", ".join(SOURCE_NAMES)
        )
    return list(dict.fromkeys(names))


def _looks_like_domain_file(value: str) -> bool:
    """True when a ``-d`` value names an existing file or a ``.txt`` path."""
    candidate = str(value or "").strip()
    if not candidate:
        return False
    return Path(candidate).expanduser().is_file() or candidate.lower().endswith(".txt")


def _load_domain_file(parser, path: str) -> list[str]:
    try:
        domains, invalid = load_domain_list(path)
    except (FileNotFoundError, ValueError) as error:
        parser.error(str(error))
    for entry in invalid:
        console.print(
            f"[yellow][!] Skipping invalid entry in {path}: {entry!r}[/yellow]"
        )
    return domains


def _resolve_domains(parser, args) -> list[str]:
    """Resolve ``-d`` / ``--domain-list`` into an ordered domain list."""
    if getattr(args, "domain_file", None) and args.domain:
        parser.error(
            "Use either -d/--domain or --domain-list/-dl, not both"
        )
    if getattr(args, "domain_file", None):
        return _load_domain_file(parser, args.domain_file)
    if not args.domain:
        parser.error(
            "one of -d/--domain or --domain-list/-dl is required"
        )
    if _looks_like_domain_file(args.domain):
        return _load_domain_file(parser, args.domain)
    domain = args.domain.strip().lower()
    if not validate_target(domain):
        parser.error("Invalid target domain")
    return [domain]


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


def _run_domain_scan(domain, args, *, quiet=False):
    """Run the full domain pipeline for one target and return its summary.

    ``quiet`` is used when several domains scan concurrently in one
    invocation: live Rich progress bars are replaced with prefixed
    status lines (see ``_PlainProgress``) and multi-line output blocks
    are serialized so concurrent summaries do not interleave.
    """
    if args.clean:
        removed = clean_target_output(domain, args.output_dir)
        if removed:
            console.print(
                f"[dim]Cleaned previous output for {domain}[/dim]"
            )

    output = OutputManager(domain, root=args.output_dir)
    execution_tracker = ModuleExecutionTracker()
    started_at = datetime.now(timezone.utc)

    with _OUTPUT_LOCK if quiet else nullcontext():
        console.print("\n[bold cyan]ReconX - Bug Bounty Recon Automation[/bold cyan]")
        console.print("=" * 50)
        console.print(f"[bold]Target:[/bold] {domain}")
        console.print(f"[bold]Output:[/bold] {output.base_dir}\n")

    web_report = None

    progress_display = (
        _PlainProgress(domain)
        if quiet
        else Progress(
            SpinnerColumn(),
            TextColumn("{task.description}"),
            TimeElapsedColumn(),
            console=console,
        )
    )
    with progress_display as progress:
        # Route module logging through Rich's console so log lines
        # print cleanly above the live progress display instead of
        # corrupting its redraw (which duplicated banner snapshots
        # in the terminal scrollback). In concurrent mode logging is
        # configured once by main() before the worker pool starts;
        # reconfiguring it per thread (force=True) would race.
        if not quiet:
            configure_rich_logging(progress.console)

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
            enum_kwargs = {}
            if args.sources is not None:
                enum_kwargs["sources"] = args.sources
            subdomains = run_subdomain_enum(
                domain,
                status_callback=update_status,
                output_dir=output.subdomains_dir,
                execution_tracker=execution_tracker,
                **enum_kwargs,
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
                dns_kwargs = {}
                if args.dns_workers is not None:
                    dns_kwargs["dns_workers"] = args.dns_workers
                if args.dns_timeout is not None:
                    dns_kwargs["dns_timeout"] = args.dns_timeout
                dns_data = run_dns_analysis(
                    domain,
                    subdomains,
                    output_dir=output.dns_dir,
                    status_callback=update_status,
                    skip_subzy=args.skip_subzy,
                    skip_active_takeover=args.skip_active_takeover,
                    takeover_providers_file=args.takeover_providers_file,
                    execution_tracker=execution_tracker,
                    **dns_kwargs,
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
            httpx_kwargs = {}
            if args.skip_cert_sans:
                httpx_kwargs["skip_cert_sans"] = True
            if args.cert_san_workers is not None:
                httpx_kwargs["cert_san_workers"] = args.cert_san_workers
            if args.cert_san_limit is not None:
                httpx_kwargs["cert_san_limit"] = args.cert_san_limit
            if args.cert_san_ports is not None:
                httpx_kwargs["cert_san_ports"] = args.cert_san_ports
            if args.httpx_batch_size is not None:
                httpx_kwargs["batch_size"] = args.httpx_batch_size
            if args.httpx_timeout is not None:
                httpx_kwargs["timeout"] = args.httpx_timeout
            live_hosts = run_httpx(
                subdomains,
                progress_callback=httpx_progress,
                output_dir=output.http_dir,
                domain=domain,
                execution_tracker=execution_tracker,
                **httpx_kwargs,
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
            output.ensure_web_dir()
            output.clear_web_artifacts()
            try:
                web_report = run_web_discovery(
                    domain,
                    seeds=_web_seed_urls(live_hosts),
                    max_requests=args.web_max_requests,
                    timeout=args.web_timeout,
                    delay=args.web_delay,
                    depth=args.web_depth,
                    max_pages=args.web_max_pages,
                    concurrency=args.web_concurrency,
                    max_js_files=args.web_max_js_files,
                    max_sitemaps=args.web_max_sitemaps,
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

    with _OUTPUT_LOCK if quiet else nullcontext():
        return finalize_domain_run(
            domain=domain,
            output=output,
            execution_tracker=execution_tracker,
            subdomains=subdomains,
            live_hosts=live_hosts,
            dns_data=dns_data,
            web_report=web_report,
            started_at=started_at,
            skip_dns=args.skip_dns,
            web_enabled=args.web,
            console=console,
        )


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
        required=False,
        default=None,
        metavar="DOMAIN_OR_FILE",
        help="Target domain to scan, or a .txt file with one domain per "
             "line (all domains in the file scan in one run; see --jobs)"
    )

    parser.add_argument(
        "-dl",
        "--domain-list",
        dest="domain_file",
        required=False,
        default=None,
        metavar="FILE",
        help="Text file with one in-scope domain per line; mutually "
             "exclusive with -d/--domain"
    )

    parser.add_argument(
        "-j",
        "--jobs",
        type=bounded_int(1, DOMAIN_SCAN_MAX_JOBS, "jobs"),
        default=None,
        metavar="N",
        help="Concurrent domain scans when a domain list has multiple "
             f"domains (default: {DOMAIN_LIST_DEFAULT_JOBS} for a list; "
             "1 = sequential, one domain after another). Each concurrent "
             "domain runs the full pipeline, so total tool/DNS/HTTP load "
             "scales with N -- lower --dns-workers/--cert-san-workers "
             "if you raise it"
    )

    parser.add_argument(
        "-o",
        "--output-dir",
        default=None,
        help="Output root directory (default: output/)"
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the ReconX version and exit"
    )

    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove this target's existing output under the output root "
             "before scanning (other targets are preserved)"
    )

    parser.add_argument(
        "--sources",
        type=_parse_sources,
        default=None,
        metavar="LIST",
        help="Comma-separated passive sources to run: "
             f"{', '.join(SOURCE_NAMES)} (default: all)"
    )

    parser.add_argument(
        "--dns-workers",
        type=bounded_int(1, 200, "dns-workers"),
        default=None,
        help="Concurrent DNS workers "
             f"(default: {DNS_DEFAULT_WORKERS})"
    )

    parser.add_argument(
        "--dns-timeout",
        type=bounded_float(0.1, 60.0, "dns-timeout"),
        default=None,
        help="Per-query DNS timeout in seconds "
             f"(default: {DNS_DEFAULT_TIMEOUT:g})"
    )

    parser.add_argument(
        "--skip-cert-sans",
        action="store_true",
        help="Skip TLS certificate SAN harvesting during HTTP probing"
    )

    parser.add_argument(
        "--cert-san-workers",
        type=bounded_int(1, 100, "cert-san-workers"),
        default=None,
        help="Concurrent certificate workers "
             f"(default: {CERT_SAN_DEFAULT_WORKERS})"
    )

    parser.add_argument(
        "--cert-san-limit",
        type=bounded_int(0, 100000, "cert-san-limit"),
        default=None,
        help="Maximum certificates (hosts) processed; 0 means unlimited "
             f"(default: {CERT_SAN_DEFAULT_LIMIT})"
    )

    parser.add_argument(
        "--cert-san-ports",
        type=port_list,
        default=None,
        help="Comma-separated TLS ports for certificate SAN harvesting "
             "(default: 443). Additional ports are harvested only "
             "when explicitly listed here."
    )

    parser.add_argument(
        "--httpx-batch-size",
        type=bounded_int(1, 10000, "httpx-batch-size"),
        default=None,
        help="Hosts per httpx subprocess "
             f"(default: {HTTPX_DEFAULT_BATCH_SIZE})"
    )

    parser.add_argument(
        "--httpx-timeout",
        type=bounded_float(1.0, 86400.0, "httpx-timeout"),
        default=None,
        help="Per-httpx-batch timeout in seconds "
             f"(default: {HTTPX_DEFAULT_TIMEOUT:g})"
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
        "--takeover-providers-file",
        default=None,
        help="External takeover provider-signature JSON file; entries "
             "replace bundled providers by name (env var "
             "RECONX_TAKEOVER_PROVIDERS_FILE works too). A malformed "
             "file falls back to the bundled database."
    )

    parser.add_argument(
        "--web",
        action="store_true",
        help="Run Web Asset Discovery (robots, sitemaps, security.txt, "
             "crawl, JavaScript mining) after HTTP probing"
    )

    parser.add_argument(
        "--web-max-requests",
        type=bounded_int(1, 1_000_000, "web-max-requests"),
        default=WEB_DEFAULT_MAX_REQUESTS,
        help="Web phase request budget "
             f"(default: {WEB_DEFAULT_MAX_REQUESTS})"
    )

    parser.add_argument(
        "--web-depth",
        type=bounded_int(0, 100, "web-depth"),
        default=WEB_DEFAULT_DEPTH,
        help=f"Web crawl depth (default: {WEB_DEFAULT_DEPTH})"
    )

    parser.add_argument(
        "--web-max-pages",
        type=bounded_int(1, 1_000_000, "web-max-pages"),
        default=WEB_DEFAULT_MAX_PAGES,
        help="Maximum pages in the web phase "
             f"(default: {WEB_DEFAULT_MAX_PAGES})"
    )

    parser.add_argument(
        "--web-max-js-files",
        type=bounded_int(0, 1_000_000, "web-max-js-files"),
        default=WEB_DEFAULT_MAX_JS_FILES,
        help="Maximum JavaScript files in the web phase "
             f"(default: {WEB_DEFAULT_MAX_JS_FILES})"
    )

    parser.add_argument(
        "--web-timeout",
        type=bounded_float(0.1, 600.0, "web-timeout"),
        default=WEB_DEFAULT_TIMEOUT,
        help="Web per-request timeout in seconds "
             f"(default: {WEB_DEFAULT_TIMEOUT:g})"
    )

    parser.add_argument(
        "--web-delay",
        type=bounded_float(0.0, 3600.0, "web-delay"),
        default=WEB_DEFAULT_DELAY,
        help="Global delay between web requests in seconds "
             f"(default: {WEB_DEFAULT_DELAY:g})"
    )

    parser.add_argument(
        "--web-concurrency",
        type=bounded_int(1, 100, "web-concurrency"),
        default=WEB_DEFAULT_CONCURRENCY,
        help="Concurrent web fetchers "
             f"(default: {WEB_DEFAULT_CONCURRENCY})"
    )

    parser.add_argument(
        "--web-max-sitemaps",
        type=bounded_int(0, 1_000_000, "web-max-sitemaps"),
        default=WEB_DEFAULT_MAX_SITEMAPS,
        help="Maximum sitemap files in the web phase "
             f"(default: {WEB_DEFAULT_MAX_SITEMAPS})"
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

    domains = _resolve_domains(parser, args)

    if len(domains) > 1:
        console.print(
            f"[bold]Targets ({len(domains)}):[/bold] {', '.join(domains)}\n"
        )

    failures: list[str] = []
    jobs = _effective_jobs(args, domains)
    if jobs > 1:
        # One invocation, all listed domains: whole per-domain
        # pipelines (enumeration -> DNS -> takeover -> HTTP probing
        # -> reports, each into output/<domain>/) run concurrently
        # instead of waiting for each domain to finish before the
        # next starts. Output layout is unchanged.
        console.print(
            f"[bold]Scanning {len(domains)} domains with {jobs} "
            "concurrent workers (--jobs 1 for sequential)[/bold]\n"
        )
        configure_rich_logging(console)
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = {
                pool.submit(_run_domain_scan, domain, args, quiet=True): domain
                for domain in domains
            }
            for future in as_completed(futures):
                domain = futures[future]
                try:
                    future.result()
                except Exception as error:  # one bad target must not abort the rest
                    failures.append(domain)
                    logger.exception("Scan failed for %s", domain)
                    console.print(
                        f"\n[bold red][!] Scan failed for {domain}: {error}[/bold red]"
                    )
        failed = set(failures)
        failures = [domain for domain in domains if domain in failed]
    else:
        for domain in domains:
            try:
                _run_domain_scan(domain, args)
            except Exception as error:  # one bad target must not abort the rest
                failures.append(domain)
                logger.exception("Scan failed for %s", domain)
                console.print(
                    f"\n[bold red][!] Scan failed for {domain}: {error}[/bold red]"
                )

    if failures:
        console.print(
            "[bold red][!] Failed targets: " + ", ".join(failures)
            + "[/bold red]"
        )
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()

    except KeyboardInterrupt:
        console.print("\n\n[bold yellow][!] ReconX interrupted by user.[/bold yellow]")
        console.print("[dim]Exiting safely...[/dim]")
        raise SystemExit(130)
