"""Subdomain enumeration from independent passive sources.

Subfinder, Assetfinder and crt.sh are independent third-party services,
so they run concurrently under a small, explicit worker bound.  Each
source writes its own artifact and a failing source never discards the
results of the others.  Merging happens in Python (set union), not in an
external ``sort`` process.
"""

from __future__ import annotations

import json
import logging
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import TYPE_CHECKING

from reconx.config import (
    CRTSH_ATTEMPTS,
    CRTSH_DEFAULT_TIMEOUT,
    CRTSH_MAX_BYTES,
    CRTSH_RETRY_DELAY,
    SUBDOMAIN_DEFAULT_TIMEOUT,
)
from reconx.utils.intelligence import normalize_hostname
from reconx.utils.output_manager import (
    SUBDOMAIN_ARTIFACTS,
    target_section_dir,
)

if TYPE_CHECKING:
    from reconx.utils.execution_status import ModuleExecutionTracker

logger = logging.getLogger(__name__)

SOURCE_NAMES = ("subfinder", "assetfinder", "crtsh")
MAX_SOURCE_WORKERS = len(SOURCE_NAMES)


class CrtshError(RuntimeError):
    """Classified crt.sh failure with a stable code.

    ``transient`` marks failures worth retrying (rate limits, server
    errors, timeouts); permanent failures are raised immediately.
    """

    def __init__(self, code, detail=None, *, transient=False):
        message = str(code)
        if detail:
            message = f"{message}: {detail}"
        super().__init__(message)
        self.code = str(code)
        self.detail = detail
        self.transient = bool(transient)


def _parse_crtsh_entries(entries, target):
    """Extract in-scope hostnames from crt.sh JSON entries.

    Certificate fields are attacker-controlled text and may be ``null``
    (crt.sh emits ``"common_name": null``), non-strings, or contain
    several newline-separated names; every value is coerced before use.
    """
    names = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for field in ("common_name", "name_value"):
            raw = entry.get(field)
            if raw is None:
                continue
            for name in str(raw).splitlines():
                name = name.strip().lower().rstrip(".")
                if name.startswith("*."):
                    name = name[2:]
                if not name or " " in name or "*" in name:
                    continue
                if "." not in name:
                    continue
                if name == target or name.endswith("." + target):
                    names.add(name)
    return names


def _fetch_crtsh_once(target, timeout, max_bytes):
    query = urllib.parse.quote(target, safe=".")
    url = f"https://crt.sh/?q=%25.{query}&output=json"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "reconx", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
    except urllib.error.HTTPError as error:
        transient = error.code in (408, 429, 500, 502, 503, 504)
        raise CrtshError(
            f"CRTSH_HTTP_{error.code}",
            error.reason,
            transient=transient,
        ) from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", None) or error
        raise CrtshError(
            "CRTSH_TIMEOUT" if "timed out" in str(reason).lower()
            else "CRTSH_CONNECTION_ERROR",
            str(reason)[:200],
            transient=True,
        ) from error

    if len(raw) > max_bytes:
        raise CrtshError(
            "CRTSH_RESPONSE_TOO_LARGE",
            f"response exceeded {max_bytes} bytes",
        )
    text = raw.decode("utf-8", errors="ignore")
    try:
        entries = json.loads(text)
    except json.JSONDecodeError as error:
        raise CrtshError(
            "CRTSH_BAD_JSON",
            f"invalid JSON response ({error.msg} at line {error.lineno})",
            transient=True,
        ) from error
    if not isinstance(entries, list):
        raise CrtshError(
            "CRTSH_BAD_PAYLOAD",
            f"expected a JSON list, got {type(entries).__name__}",
        )
    return entries


def fetch_crtsh_subdomains(
    target,
    timeout=CRTSH_DEFAULT_TIMEOUT,
    *,
    attempts=CRTSH_ATTEMPTS,
    retry_delay=CRTSH_RETRY_DELAY,
    max_bytes=CRTSH_MAX_BYTES,
    sleep=time.sleep,
):
    """
    Collect subdomains from crt.sh Certificate Transparency logs.

    Returns a set of hostnames under target. Transient failures (rate
    limits, 5xx, timeouts, malformed bodies) are retried with
    exponential backoff; the last failure is raised as ``CrtshError``
    so the caller can mark the source as failed without losing the
    other sources.
    """
    target = str(target or "").strip().lower().rstrip(".")
    if not target:
        raise CrtshError("CRTSH_INVALID_TARGET", "empty target")
    attempts = max(1, int(attempts))
    last_error = None
    for attempt in range(1, attempts + 1):
        try:
            entries = _fetch_crtsh_once(target, timeout, max_bytes)
        except CrtshError as error:
            last_error = error
            if not error.transient or attempt >= attempts:
                raise
            delay = max(0.0, float(retry_delay)) * (2 ** (attempt - 1))
            logger.warning(
                "crt.sh attempt %d/%d failed (%s); retrying in %.1fs",
                attempt, attempts, error, delay,
            )
            if delay:
                sleep(delay)
            continue
        return _parse_crtsh_entries(entries, target)
    raise last_error  # pragma: no cover - loop always returns or raises


def _normalize_source_lines(text: str) -> set[str]:
    names: set[str] = set()
    for line in (text or "").splitlines():
        host = normalize_hostname(line)
        if host:
            names.add(host)
    return names


def _run_external(command, timeout):
    """Run one recon binary with a hard timeout.

    ``subprocess.run`` kills and reaps the child on timeout, so no
    process is left orphaned.  Callers remove the source artifact.
    """
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
        timeout=timeout,
    )


def run_subdomain_enum(
    target,
    status_callback=None,
    output_dir=None,
    execution_tracker: ModuleExecutionTracker | None = None,
    sources: Iterable[str] | None = None,
    max_workers: int | None = None,
):
    """Run the selected passive sources concurrently and merge results.

    ``sources`` preserves source-selection behavior: ``None`` means all
    sources.  Total external request volume is unchanged by parallelism
    because every source still runs exactly once.
    """

    if output_dir is None:
        output_dir = target_section_dir("subdomains", target)
    else:
        output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    source_files = {
        "subfinder": output_dir / SUBDOMAIN_ARTIFACTS["subfinder"],
        "assetfinder": output_dir / SUBDOMAIN_ARTIFACTS["assetfinder"],
        "crtsh": output_dir / SUBDOMAIN_ARTIFACTS["crtsh"],
    }
    merged_file = output_dir / SUBDOMAIN_ARTIFACTS["merged"]

    if sources is None:
        selected = list(SOURCE_NAMES)
    else:
        requested = list(dict.fromkeys(str(item).lower() for item in sources))
        unknown = sorted(set(requested) - set(SOURCE_NAMES))
        if unknown:
            raise ValueError(
                "Unknown subdomain source(s): " + ", ".join(unknown)
            )
        selected = [name for name in SOURCE_NAMES if name in requested]
    unselected = [name for name in SOURCE_NAMES if name not in selected]

    # A file from a previous run must never be attributed to this one:
    # every source artifact starts absent and is written on success.
    for path in source_files.values():
        path.unlink(missing_ok=True)
    merged_file.unlink(missing_ok=True)

    status_lock = threading.Lock()

    def update_status(tool, state):
        with status_lock:
            if status_callback:
                status_callback(tool, state)
            else:
                logger.info("%s: %s", tool, state)

    def tracker_start(name):
        if execution_tracker is not None:
            execution_tracker.start(name)

    def tracker_finish(name, status, error=None):
        if execution_tracker is None:
            return
        if status == "COMPLETED":
            execution_tracker.complete(name, error=error)
        elif status == "FAILED":
            execution_tracker.fail(name, error)
        elif status == "PARTIAL":
            execution_tracker.partial(name, error=error)
        elif status == "SKIPPED":
            execution_tracker.skip(name, error=error)

    tracker_start("subdomain_enum")
    for name in unselected:
        tracker_finish(name, "SKIPPED", "SOURCE_NOT_SELECTED")
        update_status(name, "skipped")

    def collect(name: str) -> tuple[str, set[str], BaseException | None]:
        tracker_start(name)
        update_status(name, "running")
        path = source_files[name]
        names: set[str] = set()
        error: BaseException | None = None
        try:
            if name == "subfinder":
                result = _run_external(
                    ["subfinder", "-d", target, "-silent"],
                    SUBDOMAIN_DEFAULT_TIMEOUT,
                )
                path.write_text(result.stdout, encoding="utf-8")
                names = _normalize_source_lines(result.stdout)
            elif name == "assetfinder":
                result = _run_external(
                    ["assetfinder", "--subs-only", target],
                    SUBDOMAIN_DEFAULT_TIMEOUT,
                )
                path.write_text(result.stdout, encoding="utf-8")
                names = _normalize_source_lines(result.stdout)
            else:
                names = {
                    host
                    for host in (
                        normalize_hostname(item)
                        for item in fetch_crtsh_subdomains(target)
                    )
                    if host
                }
                path.write_text(
                    "\n".join(sorted(names)) + ("\n" if names else ""),
                    encoding="utf-8",
                )
        except (
            CrtshError,
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
            FileNotFoundError,
            urllib.error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            OSError,
        ) as exc:
            error = exc
        except Exception as exc:  # isolate unexpected source failures
            error = exc
            logger.exception("Unexpected %s failure", name)

        if error is not None:
            path.unlink(missing_ok=True)
            tracker_finish(name, "FAILED", error)
            update_status(name, "failed")
            logger.warning("%s error: %s", name.title(), error)
        else:
            tracker_finish(name, "COMPLETED")
            update_status(name, "completed")
        return name, names, error

    failed_sources: list[str] = []
    names_by_source: dict[str, set[str]] = {}
    workers = max_workers or min(len(selected) or 1, MAX_SOURCE_WORKERS)
    workers = max(1, min(int(workers), MAX_SOURCE_WORKERS))

    if selected:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(collect, name): name for name in selected
            }
            for future in as_completed(futures):
                name, names, error = future.result()
                names_by_source[name] = names
                if error is not None:
                    failed_sources.append(name)

    successful_sources = [
        name for name in selected if name not in failed_sources
    ]
    merged: set[str] = set()
    for names in names_by_source.values():
        merged.update(names)
    merged = {host for host in merged if host}

    if not successful_sources:
        logger.error("All selected subdomain sources failed.")
        tracker_finish("subdomain_enum", "FAILED", "ALL_SOURCES_FAILED")
        merged_file.write_text("", encoding="utf-8")
        return set()

    try:
        merged_file.write_text(
            "\n".join(sorted(merged)) + ("\n" if merged else ""),
            encoding="utf-8",
        )
    except OSError as error:
        logger.warning("Could not write merged subdomain file: %s", error)
        tracker_finish("subdomain_enum", "FAILED", error)
        return set()

    if failed_sources:
        tracker_finish(
            "subdomain_enum",
            "PARTIAL",
            "PARTIAL_SOURCES: " + ",".join(sorted(failed_sources)),
        )
    else:
        tracker_finish("subdomain_enum", "COMPLETED")

    logger.info("Total unique subdomains: %d", len(merged))
    return merged
