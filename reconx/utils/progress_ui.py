"""Shared Rich progress rendering for ReconX stage-based pipelines.

API, web and domain modes all consume plain ``stage_start`` /
``progress`` / ``stage_end`` event dicts.  Keeping the visual policy
here means the pipelines stay UI-agnostic and the three commands render
status consistently.
"""

from __future__ import annotations

import collections
import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from typing import Self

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

STATUS_STYLES = {
    "COMPLETED": "bold green",
    "PARTIAL": "bold yellow",
    "FAILED": "bold red",
    "SKIPPED": "dim",
    "DEGRADED": "bold yellow",
}

STATUS_MARKERS = {
    "COMPLETED": ("✓", "green"),
    "PARTIAL": ("!", "yellow"),
    "FAILED": ("✗", "red"),
    "SKIPPED": ("-", "dim"),
    "DEGRADED": ("!", "yellow"),
}


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def configure_rich_logging(target_console: Console) -> None:
    """Route module logs above the live progress display."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[
            RichHandler(
                console=target_console,
                rich_tracebacks=True,
                show_path=False,
            )
        ],
        force=True,
    )


class StageProgressUI:
    """Render stage events with Rich.

    Subclasses customize labels and how a per-item result is rendered;
    event handling, counters and the permanent end-of-stage line are
    shared.
    """

    def __init__(
        self,
        target_console: Console,
        *,
        stage_labels: dict[str, str],
        bar_width: int = 24,
        detail_limit: int = 48,
        track_results: bool = False,
        status_styles: dict[str, str] | None = None,
        status_markers: dict[str, tuple[str, str]] | None = None,
    ) -> None:
        self.progress = Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("{task.description}"),
            BarColumn(
                bar_width=bar_width,
                complete_style="cyan",
                finished_style="green",
                pulse_style="cyan",
            ),
            MofNCompleteColumn(),
            TextColumn("{task.fields[detail]}", style="dim", markup=True),
            TimeElapsedColumn(),
            console=target_console,
        )
        self.stage_labels = stage_labels
        self.detail_limit = detail_limit
        self.track_results = track_results
        self.status_styles = status_styles or STATUS_STYLES
        self.status_markers = status_markers or STATUS_MARKERS
        self.results: collections.Counter[str] = collections.Counter()
        self._tasks: dict[str, Any] = {}
        self._totals: dict[str, int] = {}
        self._completed: dict[str, int] = {}

    def __enter__(self) -> Self:
        self.progress.__enter__()
        return self

    def __exit__(self, *exc_info: object) -> object:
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
        label = self.stage_labels.get(stage, stage or "Stage")
        try:
            value = int(total or 0)
        except (TypeError, ValueError):
            value = 0
        self._tasks[stage] = self.progress.add_task(
            f"[bold cyan]{label}[/]", total=value, detail=""
        )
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
        detail = escape(
            truncate(str(event.get("detail") or ""), self.detail_limit)
        )
        result = event.get("result")
        if result:
            result_text = str(result)
            if self.track_results:
                self.results[result_text] += 1
            detail = self.render_result(result_text, detail)
        self.progress.update(
            task_id, total=total, completed=completed, detail=detail
        )

    def render_result(self, result: str, detail: str) -> str:
        """Hook: decorate one item result.  Default is no decoration."""
        return detail

    def _finish(self, stage: str, event: dict[str, Any]) -> None:
        task_id = self._tasks.pop(stage, None)
        if task_id is not None:
            self.progress.update(task_id, visible=False)
        status = str(event.get("status") or "COMPLETED")
        label = self.stage_labels.get(stage, stage or "Stage")
        marker, marker_style = self.status_markers.get(
            status, ("-", "white")
        )
        completed = self._completed.get(stage, 0)
        planned = self._totals.get(stage) or 0
        count = f"{completed}/{planned}" if planned else str(completed)
        line = (
            f"[{marker_style}]{marker}[/] [bold]{label}[/] "
            f"[{self.status_styles.get(status, 'white')}]{status}[/] "
            f"[dim]({count})[/]"
        )
        detail = str(event.get("detail") or "")
        if detail:
            line += f" [dim]- {escape(truncate(detail, 72))}[/]"
        self.progress.console.print(line, soft_wrap=True)
