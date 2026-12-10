"""``reconx api <base-url>`` command (dispatched from __main__).

Presentation lives here: the orchestrator emits plain progress events
and this module turns them into a Rich banner, live bars/spinners and a
colored summary. Core discovery never imports Rich.
"""

from __future__ import annotations

import argparse
import logging
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from rich.console import Console
from rich.markup import escape

from reconx import __version__
from reconx.config import (
    API_DEFAULT_DELAY,
    API_DEFAULT_MAX_REQUESTS,
    API_DEFAULT_MAX_RESPONSE_BYTES,
    API_DEFAULT_TIMEOUT,
)
from reconx.modules.api.orchestrator import run_api_discovery
from reconx.modules.api.scope import ApiScope, ScopeError
from reconx.utils.argparse_types import bounded_float, bounded_int
from reconx.utils.execution_status import ModuleExecutionTracker
from reconx.utils.output_manager import target_section_dir
from reconx.utils.progress_ui import (
    STATUS_STYLES,
    StageProgressUI,
    configure_rich_logging,
)

logger = logging.getLogger(__name__)

console = Console()
error_console = Console(stderr=True)

_STAGE_LABELS = {
    "documentation": "Documentation probes",
    "documented": "Documented endpoints",
    "harvest": "Link harvest",
    "black_box": "Black-box paths",
    "reporting": "Reports",
}

_STATUS_STYLES = STATUS_STYLES

_RESULT_STYLES = {
    "OK": "green",
    "FOUND": "green",
    "AUTH_REQUIRED": "yellow",
    "FORBIDDEN": "yellow",
    "EMPTY_SPEC": "yellow",
    "DOCUMENTED_BUT_404": "yellow",
    "RATE_LIMITED": "magenta",
    "NOT_FOUND": "dim",
    "NOT_A_SPEC": "dim",
    "NO_FINDING": "dim",
    "WILDCARD_MATCH": "dim",
    "SKIPPED_BUDGET": "dim",
    "TEMPLATED_PATH": "dim",
}
_ERROR_RESULTS = frozenset({
    "TIMEOUT", "TLS_ERROR", "CONNECTION_ERROR", "BLOCKED_REDIRECT",
    "MAX_REQUESTS_EXCEEDED", "NO_RESPONSE", "FAILED",
})


def _result_style(result: str) -> str:
    if result in _RESULT_STYLES:
        return _RESULT_STYLES[result]
    return "red" if result in _ERROR_RESULTS else "white"


def _status_style(status: Any) -> str:
    return _STATUS_STYLES.get(str(status or ""), "white")


def build_api_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconx api",
        description="Hybrid API discovery (documentation + black-box + "
                    "response intelligence). Safe methods only; this is "
                    "not a vulnerability scanner.")
    parser.add_argument("base_url", help="Explicit API base URL, "
                        "e.g. https://api.example.com")
    parser.add_argument("--spec", dest="spec", default=None,
                        help="Local OpenAPI/Swagger JSON or YAML file")
    parser.add_argument("--postman", dest="postman", default=None,
                        help="Local Postman Collection v2.x JSON file")
    parser.add_argument("--max-requests", type=bounded_int(
                            1, 1_000_000, "max-requests"),
                        default=API_DEFAULT_MAX_REQUESTS,
                        help="Maximum HTTP requests "
                             f"(default: {API_DEFAULT_MAX_REQUESTS})")
    parser.add_argument("--timeout", type=bounded_float(
                            0.1, 600.0, "timeout"),
                        default=API_DEFAULT_TIMEOUT,
                        help="Per-request timeout seconds "
                             f"(default: {API_DEFAULT_TIMEOUT:g})")
    parser.add_argument("--delay", type=bounded_float(
                            0.0, 3600.0, "delay"),
                        default=API_DEFAULT_DELAY,
                        help="Delay between requests seconds "
                             f"(default: {API_DEFAULT_DELAY:g})")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the ReconX version and exit",
    )
    parser.add_argument("-o", "--output", default=None,
                        help="Output directory or report file path "
                             "(default: output/<host>/api/)")
    parser.add_argument("--format", choices=("json", "markdown", "both"),
                        default="both", help="Report format (default: both)")
    parser.add_argument("--token-env", default=None,
                        help="Environment variable holding an authorized "
                             "Bearer token (never printed)")
    parser.add_argument("--insecure", action="store_true",
                        help="Disable TLS verification (not recommended)")
    parser.add_argument("--paths-file", dest="paths_file", default=None,
                        help="Text file with one extra API resource path "
                             "per line (e.g. admin/users); unioned with "
                             "the built-in dictionary, still bounded by "
                             "--max-requests")
    parser.add_argument("--no-builtin-paths", action="store_true",
                        help="Skip the built-in common-path dictionary "
                             "(only --paths-file resources are probed)")
    parser.add_argument("--harvest-links", action="store_true",
                        help="Opt-in: also fetch the base page, "
                             "robots.txt/sitemaps and linked JavaScript "
                             "to harvest candidate routes (consumes the "
                             "same request budget)")
    return parser


def _default_output(base_url: str) -> Path:
    host = urlparse(base_url).hostname or "target"
    # Hostnames are normally safe, but a malformed target must never
    # turn the default output path into a traversal ("." or "..").
    host = re.sub(r"[^A-Za-z0-9._-]", "_", host).strip(".") or "target"
    return target_section_dir("api", host)


class _ApiProgressUI(StageProgressUI):
    """API rendering: stage labels plus styled per-request results."""

    def __init__(self, target_console: Console) -> None:
        super().__init__(
            target_console,
            stage_labels=_STAGE_LABELS,
            bar_width=24,
            detail_limit=48,
            track_results=True,
        )

    def render_result(self, result: str, detail: str) -> str:
        tag = f"[{_result_style(result)}]{escape(result)}[/]"
        return f"{detail} {tag}" if detail else tag


def _print_banner(target: ApiScope, output: Path, args: Any) -> None:
    console.print()
    console.print("[bold cyan]ReconX - API Mode[/bold cyan]")
    console.print("[cyan]" + "=" * 50 + "[/cyan]")
    console.print(f"[bold]Target:[/bold] {escape(target.base_url)}")
    console.print(f"[bold]Output:[/bold] {escape(str(output))}")
    console.print(
        f"[bold]Budget:[/bold] {args.max_requests} requests | "
        f"delay {args.delay:g}s | timeout {args.timeout:g}s")
    if args.token_env:
        state = "set" if os.environ.get(args.token_env) else "not set"
        console.print(
            f"[bold]Token env:[/bold] {escape(args.token_env)} "
            f"([cyan]{state}[/]; value never printed)")
    console.print()


def _print_summary(report: dict[str, Any]) -> None:
    summary = report.get("summary") or {}
    status = str(report.get("overall_status") or "UNKNOWN")
    console.print(f"[bold]API discovery:[/] [{_status_style(status)}]{status}[/]")
    console.print(
        f"[bold]Endpoints:[/] {summary.get('endpoints_total', 0)} "
        f"([green]{summary.get('endpoints_confirmed', 0)} confirmed[/], "
        f"[yellow]{summary.get('endpoints_potential', 0)} potential[/])")
    console.print(f"[bold]Requests:[/] {report.get('requests_used', 0)}")
    console.print(
        f"[bold]Documentation:[/] "
        f"[green]{summary.get('documentation_sources_found', 0)} found[/], "
        f"[dim]{summary.get('sources_zero_results', 0)} absent[/], "
        f"[yellow]{summary.get('sources_unavailable', 0)} unavailable[/]")
    for written in report.get("written_files") or []:
        console.print(f"[bold]Report:[/] {escape(str(written))}")


def run_api_cli(argv: list[str] | None = None) -> int:
    parser = build_api_parser()
    args = parser.parse_args(argv)

    try:
        scope = ApiScope(args.base_url)
    except ScopeError as error:
        parser.error(str(error))
        return 2  # unreachable; parser.error exits

    output = Path(args.output) if args.output else _default_output(scope.base_url)
    tracker = ModuleExecutionTracker()
    _print_banner(scope, output, args)
    ui = _ApiProgressUI(console)

    try:
        with ui:
            configure_rich_logging(ui.progress.console)
            report = run_api_discovery(
                scope.base_url, spec_path=args.spec, postman_path=args.postman,
                max_requests=args.max_requests, timeout=args.timeout,
                delay=args.delay, output_dir=output, report_format=args.format,
                token_env=args.token_env, verify_tls=not args.insecure,
                max_response_bytes=API_DEFAULT_MAX_RESPONSE_BYTES,
                common_paths_path=args.paths_file,
                use_builtin_paths=not args.no_builtin_paths,
                harvest_links=args.harvest_links,
                execution_tracker=tracker, progress_callback=ui.handle)
    except ScopeError as error:
        parser.error(str(error))
        return 2
    except (ValueError, OSError) as error:
        error_console.print(f"[bold red][!][/] API discovery failed: "
                            f"{escape(str(error))}")
        return 1

    _print_summary(report)
    return 1 if report.get("overall_status") == "FAILED" else 0


if __name__ == "__main__":
    raise SystemExit(run_api_cli())
