"""``reconx api <base-url>`` command (dispatched from __main__).

Presentation lives here: the orchestrator emits plain progress events
and this module turns them into a Rich banner, live bars/spinners and a
colored summary. Core discovery never imports Rich.
"""

from __future__ import annotations

import argparse
import collections
import logging
import os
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
    API_DEFAULT_DELAY,
    API_DEFAULT_MAX_REQUESTS,
    API_DEFAULT_MAX_RESPONSE_BYTES,
    API_DEFAULT_TIMEOUT,
)
from reconx.modules.api.orchestrator import run_api_discovery
from reconx.modules.api.scope import ApiScope, ScopeError
from reconx.utils.execution_status import ModuleExecutionTracker

logger = logging.getLogger(__name__)

console = Console()
error_console = Console(stderr=True)

_STAGE_LABELS = {
    "documentation": "Documentation probes",
    "documented": "Documented endpoints",
    "black_box": "Black-box paths",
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


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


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
    parser.add_argument("--max-requests", type=int,
                        default=API_DEFAULT_MAX_REQUESTS,
                        help="Maximum HTTP requests "
                             f"(default: {API_DEFAULT_MAX_REQUESTS})")
    parser.add_argument("--timeout", type=float, default=API_DEFAULT_TIMEOUT,
                        help="Per-request timeout seconds "
                             f"(default: {API_DEFAULT_TIMEOUT:g})")
    parser.add_argument("--delay", type=float, default=API_DEFAULT_DELAY,
                        help="Delay between requests seconds "
                             f"(default: {API_DEFAULT_DELAY:g})")
    parser.add_argument("--output", default=None,
                        help="Output directory or report file path "
                             "(default: output/<host>/api/)")
    parser.add_argument("--format", choices=("json", "markdown", "both"),
                        default="both", help="Report format (default: both)")
    parser.add_argument("--token-env", default=None,
                        help="Environment variable holding an authorized "
                             "Bearer token (never printed)")
    parser.add_argument("--insecure", action="store_true",
                        help="Disable TLS verification (not recommended)")
    return parser


def _default_output(base_url: str) -> Path:
    host = urlparse(base_url).hostname or "target"
    # Hostnames are normally safe, but a malformed target must never
    # turn the default output path into a traversal ("." or "..").
    host = re.sub(r"[^A-Za-z0-9._-]", "_", host).strip(".") or "target"
    return Path("output") / host / "api"


class _ApiProgressUI:
    """Render orchestrator progress events with Rich.

    Events are plain dicts (``stage_start`` / ``progress`` /
    ``stage_end``); every visual decision stays in this class so the
    discovery pipeline remains UI-agnostic and unit-testable.
    """

    def __init__(self, target_console: Console) -> None:
        self.progress = Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("{task.description}"),
            BarColumn(bar_width=24, complete_style="cyan",
                      finished_style="green", pulse_style="cyan"),
            MofNCompleteColumn(),
            TextColumn("{task.fields[detail]}", style="dim", markup=True),
            TimeElapsedColumn(),
            console=target_console,
        )
        self._tasks: dict[str, Any] = {}
        self._totals: dict[str, int] = {}
        self._completed: dict[str, int] = {}
        self.results: collections.Counter[str] = collections.Counter()

    def __enter__(self) -> "_ApiProgressUI":
        self.progress.__enter__()
        return self

    def __exit__(self, *exc_info: Any) -> Any:
        return self.progress.__exit__(*exc_info)

    def handle(self, event: dict[str, Any]) -> None:
        """Progress callback fed to ``run_api_discovery``."""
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
            total_value = int(total or 0)
        except (TypeError, ValueError):
            total_value = 0
        self._tasks[stage] = self.progress.add_task(
            f"[bold cyan]{label}[/]", total=total_value, detail="")
        self._totals[stage] = total_value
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
        detail = escape(_truncate(str(event.get("detail") or ""), 48))
        result = event.get("result")
        if result:
            result_text = str(result)
            self.results[result_text] += 1
            tag = f"[{_result_style(result_text)}]{escape(result_text)}[/]"
            detail = f"{detail} {tag}" if detail else tag
        self.progress.update(task_id, total=total, completed=completed,
                             detail=detail)

    def _finish(self, stage: str, event: dict[str, Any]) -> None:
        # Replace the live row with a permanent, truthful outcome line:
        # a stage stopped by the budget or a rate limit must not end on
        # a visually "full" bar.
        task_id = self._tasks.pop(stage, None)
        if task_id is not None:
            self.progress.update(task_id, visible=False)
        status = str(event.get("status") or "COMPLETED")
        label = _STAGE_LABELS.get(stage, stage or "Stage")
        marker, marker_style = _STATUS_MARKERS.get(status, ("-", "white"))
        completed = self._completed.get(stage, 0)
        planned = self._totals.get(stage) or 0
        count = f"{completed}/{planned}" if planned else str(completed)
        line = (f"[{marker_style}]{marker}[/] [bold]{label}[/] "
                f"[{_status_style(status)}]{status}[/] [dim]({count})[/]")
        detail = str(event.get("detail") or "")
        if detail:
            line += f" [dim]- {escape(_truncate(detail, 72))}[/]"
        self.progress.console.print(line, soft_wrap=True)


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
            # Route logs through Rich's live console so lines appear
            # above the progress display instead of corrupting it.
            logging.basicConfig(
                level=logging.INFO,
                format="%(message)s",
                datefmt="[%X]",
                handlers=[
                    RichHandler(console=ui.progress.console,
                                rich_tracebacks=True,
                                show_path=False),
                ],
                force=True,
            )
            report = run_api_discovery(
                scope.base_url, spec_path=args.spec, postman_path=args.postman,
                max_requests=args.max_requests, timeout=args.timeout,
                delay=args.delay, output_dir=output, report_format=args.format,
                token_env=args.token_env, verify_tls=not args.insecure,
                max_response_bytes=API_DEFAULT_MAX_RESPONSE_BYTES,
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
