"""``reconx web <domain|url>`` command (dispatched from __main__).

Presentation lives here: the orchestrator emits plain progress events
and this module renders a Rich banner, bars/spinners and summary.
Core discovery never imports Rich.
"""

from __future__ import annotations

import argparse
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from rich.console import Console
from rich.logging import RichHandler
from rich.markup import escape
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from reconx.config import (
    WEB_DEFAULT_CONCURRENCY,
    WEB_DEFAULT_DELAY,
    WEB_DEFAULT_DEPTH,
    WEB_DEFAULT_MAX_JS_FILES,
    WEB_DEFAULT_MAX_PAGES,
    WEB_DEFAULT_MAX_REQUESTS,
    WEB_DEFAULT_MAX_SITEMAPS,
    WEB_DEFAULT_TIMEOUT,
)
from reconx.modules.web.crawl import katana_available
from reconx.modules.web.js.jsluice import jsluice_available
from reconx.modules.web.orchestrator import run_web_discovery
from reconx.modules.web.scope import ScopeError, WebScope

logger = logging.getLogger(__name__)

console = Console()
error_console = Console(stderr=True)

_STAGE_LABELS = {
    "robots": "robots.txt",
    "sitemaps": "Sitemaps",
    "security_txt": "security.txt",
    "crawl": "Crawl",
    "js_collection": "JavaScript collection",
    "js_analysis": "JavaScript analysis",
    "correlation": "Correlation",
    "reporting": "Reports",
}

_STATUS_STYLES = {
    "COMPLETED": "bold green",
    "PARTIAL": "bold yellow",
    "FAILED": "bold red",
    "SKIPPED": "dim",
}

_STATUS_MARKERS = {
    "COMPLETED": ("✓", "green"),
    "PARTIAL": ("!", "yellow"),
    "FAILED": ("✗", "red"),
    "SKIPPED": ("-", "dim"),
}


def build_web_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconx web",
        description="Web asset discovery: robots.txt, sitemaps, "
                    "security.txt, crawling and static JavaScript mining. "
                    "No exploitation and no JavaScript execution.")
    parser.add_argument("target", help="Bare domain or http(s) URL")
    parser.add_argument("--seed", action="append", default=[],
                        metavar="URL", help="Extra in-scope seed URL "
                        "(repeatable)")
    parser.add_argument("--max-requests", type=int,
                        default=WEB_DEFAULT_MAX_REQUESTS,
                        help="Maximum HTTP requests "
                             f"(default: {WEB_DEFAULT_MAX_REQUESTS})")
    parser.add_argument("--timeout", type=float, default=WEB_DEFAULT_TIMEOUT,
                        help="Per-request timeout seconds "
                             f"(default: {WEB_DEFAULT_TIMEOUT:g})")
    parser.add_argument("--delay", type=float, default=WEB_DEFAULT_DELAY,
                        help="Delay between requests seconds "
                             f"(default: {WEB_DEFAULT_DELAY:g})")
    parser.add_argument("--depth", type=int, default=WEB_DEFAULT_DEPTH,
                        help=f"Crawl depth (default: {WEB_DEFAULT_DEPTH})")
    parser.add_argument("--max-pages", type=int,
                        default=WEB_DEFAULT_MAX_PAGES,
                        help="Maximum pages to crawl "
                             f"(default: {WEB_DEFAULT_MAX_PAGES})")
    parser.add_argument("--max-js-files", type=int,
                        default=WEB_DEFAULT_MAX_JS_FILES,
                        help="Maximum JavaScript files to fetch "
                             f"(default: {WEB_DEFAULT_MAX_JS_FILES})")
    parser.add_argument("--max-sitemaps", type=int,
                        default=WEB_DEFAULT_MAX_SITEMAPS,
                        help="Maximum sitemap files to fetch "
                             f"(default: {WEB_DEFAULT_MAX_SITEMAPS})")
    parser.add_argument("--concurrency", type=int,
                        default=WEB_DEFAULT_CONCURRENCY,
                        help="Concurrent fetchers "
                             f"(default: {WEB_DEFAULT_CONCURRENCY})")
    parser.add_argument("--no-subdomains", action="store_true",
                        help="Restrict scope to the exact target host")
    parser.add_argument("--no-katana", action="store_true",
                        help="Use only the native crawler")
    parser.add_argument("--no-jsluice", action="store_true",
                        help="Use only the native JavaScript analyzers")
    parser.add_argument("--output", default=None,
                        help="Output directory or report file path "
                             "(default: output/<host>/web/)")
    parser.add_argument("--format", choices=("json", "markdown", "both"),
                        default="both", help="Report format (default: both)")
    parser.add_argument("--insecure", action="store_true",
                        help="Disable TLS verification (not recommended)")
    return parser


def _default_output(target: str) -> Path:
    parsed = urlparse(target if "://" in target else f"//{target}")
    host = parsed.hostname or "target"
    host = re.sub(r"[^A-Za-z0-9._-]", "_", host).strip(".") or "target"
    return Path("output") / host / "web"


class _WebProgressUI:
    """Render orchestrator progress events with Rich."""

    def __init__(self, target_console: Console) -> None:
        self.progress = Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("{task.description}"),
            BarColumn(bar_width=22, complete_style="cyan",
                      finished_style="green", pulse_style="cyan"),
            MofNCompleteColumn(),
            TextColumn("{task.fields[detail]}", style="dim", markup=True),
            TimeElapsedColumn(),
            console=target_console,
        )
        self._tasks: dict[str, Any] = {}
        self._totals: dict[str, int] = {}
        self._completed: dict[str, int] = {}

    def __enter__(self) -> "_WebProgressUI":
        self.progress.__enter__()
        return self

    def __exit__(self, *exc_info: Any) -> Any:
        return self.progress.__exit__(*exc_info)

    def handle(self, event: dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        stage = str(event.get("stage") or "")
        kind = event.get("event")
        if kind == "stage_start":
            self._start(stage, event.get("total"))
        elif kind == "progress":
            self._advance(stage, event)
        elif kind == "stage_end":
            self._finish(stage, event)

    def _start(self, stage: str, total: Any) -> None:
        label = _STAGE_LABELS.get(stage, stage or "Stage")
        try:
            value = int(total or 0)
        except (TypeError, ValueError):
            value = 0
        self._tasks[stage] = self.progress.add_task(
            f"[bold cyan]{label}[/]", total=value, detail="")
        self._totals[stage] = value
        self._completed[stage] = 0

    def _advance(self, stage: str, event: dict[str, Any]) -> None:
        task_id = self._tasks.get(stage)
        if task_id is None:
            self._start(stage, event.get("total"))
            task_id = self._tasks[stage]
        try:
            total = int(event.get("total") or self._totals.get(stage) or 0)
            completed = int(event.get("completed") or 0)
        except (TypeError, ValueError):
            return
        self._totals[stage] = total
        self._completed[stage] = completed
        detail = escape(_truncate(str(event.get("detail") or ""), 52))
        result = event.get("result")
        if result and result not in ("CRAWLING", "OK"):
            detail = f"{detail} [dim]{escape(str(result))}[/]"
        self.progress.update(task_id, total=total, completed=completed,
                             detail=detail)

    def _finish(self, stage: str, event: dict[str, Any]) -> None:
        task_id = self._tasks.pop(stage, None)
        if task_id is not None:
            self.progress.update(task_id, visible=False)
        status = str(event.get("status") or "COMPLETED")
        label = _STAGE_LABELS.get(stage, stage or "Stage")
        marker, style = _STATUS_MARKERS.get(status, ("-", "white"))
        completed = self._completed.get(stage, 0)
        planned = self._totals.get(stage) or 0
        count = f"{completed}/{planned}" if planned else str(completed)
        line = (f"[{style}]{marker}[/] [bold]{label}[/] "
                f"[{_STATUS_STYLES.get(status, 'white')}]{status}[/] "
                f"[dim]({count})[/]")
        detail = str(event.get("detail") or "")
        if detail:
            line += f" [dim]- {escape(_truncate(detail, 72))}[/]"
        self.progress.console.print(line, soft_wrap=True)


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _print_banner(scope: WebScope, output: Path, args: Any) -> None:
    console.print()
    console.print("[bold cyan]ReconX - Web Asset Discovery[/bold cyan]")
    console.print("[cyan]" + "=" * 52 + "[/cyan]")
    console.print(f"[bold]Target:[/bold] {escape(scope.input)}")
    console.print(f"[bold]Scope:[/bold] {escape(scope.base_domain)}"
                  + (" + subdomains" if scope.allow_subdomains else ""))
    console.print(f"[bold]Output:[/bold] {escape(str(output))}")
    console.print(
        f"[bold]Budget:[/bold] {args.max_requests} requests | "
        f"depth {args.depth} | pages {args.max_pages} | "
        f"JS {args.max_js_files}")
    console.print(
        f"[bold]Engines:[/bold] native crawl"
        + (" + katana" if katana_available() and not args.no_katana
           else " (katana unavailable/disabled)")
        + (" | jsluice" if jsluice_available() and not args.no_jsluice
           else " | jsluice unavailable/disabled"))
    console.print()


def _print_summary(report: dict[str, Any]) -> None:
    summary = report.get("summary") or {}
    status = str(report.get("overall_status") or "UNKNOWN")
    console.print(
        f"[bold]Web discovery:[/] "
        f"[{_STATUS_STYLES.get(status, 'white')}]{status}[/]")
    console.print(
        f"[bold]Crawl:[/] {summary.get('pages', 0)} pages "
        f"({summary.get('pages_failed', 0)} failures)")
    console.print(
        f"[bold]JavaScript:[/] {summary.get('javascript_resources', 0)} "
        f"resources ({summary.get('javascript_analyzed', 0)} analyzed)")
    console.print(
        f"[bold]Endpoints:[/] {summary.get('endpoints', 0)} "
        f"([green]{summary.get('endpoints_high_confidence', 0)} high[/], "
        f"[yellow]{summary.get('endpoints_dynamic', 0)} dynamic[/])")
    console.print(f"[bold]Routes:[/] {summary.get('routes', 0)}")
    console.print(
        f"[bold]Secrets:[/] {summary.get('secrets', 0)} redacted, "
        f"{summary.get('public_identifiers', 0)} public identifiers, "
        f"{summary.get('indicators', 0)} indicators")
    console.print(
        f"[bold]Sitemaps:[/] {summary.get('sitemap_urls', 0)} URLs | "
        f"[bold]security.txt:[/] {summary.get('security_txt_valid', 0)} valid, "
        f"{summary.get('security_txt_expired', 0)} expired")
    console.print(
        f"[bold]Shared endpoints:[/] {summary.get('shared_endpoints', 0)} | "
        f"[bold]Requests:[/] {report.get('requests_used', 0)}")
    for written in report.get("written_files") or []:
        console.print(f"[bold]Report:[/] {escape(str(written))}")
    errors = report.get("errors") or []
    if errors:
        console.print(f"[bold yellow][!] {len(errors)} limitation(s) "
                      "recorded in the report[/bold yellow]")


def run_web_cli(argv: list[str] | None = None) -> int:
    parser = build_web_parser()
    args = parser.parse_args(argv)
    try:
        scope = WebScope(
            args.target, allow_subdomains=not args.no_subdomains
        )
    except ScopeError as error:
        parser.error(str(error))
        return 2  # unreachable; parser.error exits

    output = Path(args.output) if args.output else _default_output(scope.input)
    _print_banner(scope, output, args)
    ui = _WebProgressUI(console)

    try:
        with ui:
            logging.basicConfig(
                level=logging.INFO,
                format="%(message)s",
                datefmt="[%X]",
                handlers=[
                    RichHandler(console=ui.progress.console,
                                rich_tracebacks=True, show_path=False),
                ],
                force=True,
            )
            report = run_web_discovery(
                scope.input,
                seeds=args.seed,
                max_requests=args.max_requests,
                timeout=args.timeout,
                delay=args.delay,
                depth=args.depth,
                max_pages=args.max_pages,
                max_js_files=args.max_js_files,
                max_sitemaps=args.max_sitemaps,
                concurrency=args.concurrency,
                allow_subdomains=not args.no_subdomains,
                use_katana=not args.no_katana,
                use_jsluice=not args.no_jsluice,
                output_dir=output,
                report_format=args.format,
                verify_tls=not args.insecure,
                progress_callback=ui.handle,
            )
    except ScopeError as error:
        parser.error(str(error))
        return 2
    except (ValueError, OSError) as error:
        error_console.print(f"[bold red][!][/] Web discovery failed: "
                            f"{escape(str(error))}")
        return 1

    _print_summary(report)
    return 1 if report.get("overall_status") == "FAILED" else 0


if __name__ == "__main__":
    raise SystemExit(run_web_cli())
