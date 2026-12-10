"""Optional jsluice integration (subprocess, no shell).

jsluice adds usage-aware URL extraction (fetch/XHR/jQuery/location
assignments) and a second opinion on secrets.  It is enrichment, not a
dependency: when the binary is missing the caller falls back to the
native analyzers, and a failed/timeout run never aborts a scan.

Only local, already-downloaded JavaScript is analysed.  jsluice is not
pointed at remote URLs, so it cannot trigger a request outside the
scope-checked HTTP client.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterable, Optional

from reconx.modules.web.js.extract import merge_endpoint_observations
from reconx.modules.web.js.secrets import (
    make_tool_finding,
    redact_secret,
    redact_text,
)
from reconx.modules.web.urls import normalize_url, resolve_reference

logger = logging.getLogger(__name__)

MAX_TOOL_BYTES = 2_000_000
# URL and secret extraction are independent reads over the same staged
# files, so they run concurrently under a fixed two-worker bound.
OPERATION_WORKERS = 2


def jsluice_available(binary: str = "jsluice") -> bool:
    return shutil.which(binary) is not None


def _resource_base(resource: dict[str, Any]) -> Optional[str]:
    url = resource.get("url")
    if isinstance(url, str) and url:
        return url
    pages = resource.get("source_pages") or []
    return pages[0] if pages else None


def _record_source(record: dict[str, Any]) -> Optional[str]:
    source = record.get("source")
    if isinstance(source, str) and source.strip():
        return " ".join(source.split())[:500]
    return None


def _flatten_values(value: Any) -> list[str]:
    values: list[str] = []
    if isinstance(value, str):
        if value.strip():
            values.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            values.extend(_flatten_values(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            values.extend(_flatten_values(item))
    return values


def _safe_context(record: dict[str, Any], raw_values: Iterable[str],
                  kind: str) -> str:
    context = record.get("context")
    if isinstance(context, dict):
        text = json.dumps(context, default=str, ensure_ascii=False)
    elif isinstance(context, str):
        text = context
    else:
        text = ""
    for raw in raw_values:
        if raw:
            text = text.replace(raw, redact_secret(raw, kind))
    source = _record_source(record)
    if source:
        text = f"{text} | {source}" if text else source
    return redact_text(" ".join(text.split()))[:240]


def _classify_url_record(record: dict[str, Any]) -> str:
    record_type = str(record.get("type") or "").lower()
    if "websocket" in record_type or "eventsource" in record_type:
        return "websocket"
    if "graphql" in str(record.get("url") or "").lower():
        return "graphql"
    if (record.get("method")
            or any(token in record_type for token in
                   ("fetch", "xhr", "xmlhttprequest", "ajax", "axios"))):
        return "rest"
    return "path"


def parse_url_records(
    stdout: str,
    resource_map: dict[str, dict[str, Any]],
    *,
    scope: Any = None,
) -> dict[str, Any]:
    """Parse ``jsluice urls`` JSONL into normalized observations."""
    observations: list[dict[str, Any]] = []
    malformed = 0
    out_of_scope = 0
    total = 0

    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(record, dict):
            malformed += 1
            continue
        raw_url = record.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            malformed += 1
            continue
        total += 1
        resource = resource_map.get(str(record.get("filename") or "")) or {}
        base = _resource_base(resource)
        reference = raw_url.strip()
        lowered = reference.lower()

        if lowered.startswith(("http://", "https://", "ws://", "wss://")):
            normalized = normalize_url(reference)
            if normalized is None:
                malformed += 1
                continue
            if scope is not None and not scope.validate_url(normalized):
                out_of_scope += 1
                continue
            value = normalized
        elif reference.startswith("//"):
            normalized = normalize_url("https:" + reference)
            if normalized is None:
                malformed += 1
                continue
            if scope is not None and not scope.validate_url(normalized):
                out_of_scope += 1
                continue
            value = normalized
        elif reference.startswith(("/", "./", "../")):
            if reference.startswith("."):
                resolved = resolve_reference(base, reference) if base else None
                if resolved is None:
                    malformed += 1
                    continue
                value = resolved
            else:
                value = reference
        else:
            # Bare path fragments/package names are not endpoints.
            continue

        dynamic = "EXPR" in reference or "{{" in reference
        parameters = [
            str(item)
            for item in (record.get("queryParams") or [])
            + (record.get("bodyParams") or [])
            if item
        ]
        base_kind = _classify_url_record(record)
        observations.append({
            "value": value,
            "base_kind": base_kind,
            "method": (
                str(record.get("method")).upper()
                if record.get("method") else None
            ),
            "confidence": "high" if (
                record.get("method")
                or operation_is_strong(record.get("type"))
            ) else "medium",
            "evidence": (
                "jsluice_strong" if (
                    record.get("method")
                    or operation_is_strong(record.get("type"))
                ) else "jsluice_weak"
            ),
            "context": _record_source(record) or (
                f"jsluice type={record.get('type') or 'unknown'}"
            ),
            "dynamic": dynamic,
            "parameters": parameters,
            "source_file": resource.get("key"),
            "source_url": resource.get("url") or base,
        })

    return {
        "observations": observations,
        "stats": {
            "records": total,
            "malformed": malformed,
            "out_of_scope": out_of_scope,
        },
    }


def operation_is_strong(record_type: Any) -> bool:
    text = str(record_type or "").lower()
    return any(token in text for token in
               ("fetch", "xhr", "xmlhttprequest", "ajax", "axios",
                "websocket", "eventsource"))


def parse_secret_records(
    stdout: str,
    resource_map: dict[str, dict[str, Any]],
    *,
    timestamp: Optional[str] = None,
) -> dict[str, Any]:
    """Parse ``jsluice secrets`` JSONL into redacted findings."""
    findings: list[dict[str, Any]] = []
    malformed = 0
    records = 0

    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(record, dict):
            malformed += 1
            continue
        kind = str(record.get("kind") or "jsluice_finding")
        raw_values = _flatten_values(record.get("data"))
        if not raw_values:
            raw_values = _flatten_values(record.get("context"))
        if not raw_values:
            continue
        records += 1
        resource = resource_map.get(str(record.get("filename") or "")) or {}
        severity = str(record.get("severity") or "medium").lower()
        context = _safe_context(record, raw_values, kind)
        for raw in dict.fromkeys(raw_values):
            findings.append(make_tool_finding(
                kind,
                raw,
                severity=severity,
                context=context,
                source_file=resource.get("key"),
                source_url=resource.get("url") or _resource_base(resource),
                timestamp=timestamp,
                tags=["jsluice"],
            ))

    return {
        "findings": findings,
        "stats": {"records": records, "malformed": malformed},
    }


def run_jsluice(
    resources: Iterable[dict[str, Any]],
    *,
    binary: str = "jsluice",
    scope: Any = None,
    timeout: float = 60.0,
    max_files: int = 80,
    timestamp: Optional[str] = None,
) -> dict[str, Any]:
    """Write JavaScript to a temp dir and run jsluice on it."""
    base_result: dict[str, Any] = {
        "available": False,
        "endpoints": [],
        "secret_findings": [],
        "partial": False,
        "error": None,
        "detail": None,
        "stats": {
            "files": 0,
            "url_records": 0,
            "endpoints": 0,
            "secrets": 0,
            "malformed": 0,
            "out_of_scope": 0,
        },
    }

    if shutil.which(binary) is None:
        base_result["error"] = "JSLUICE_NOT_FOUND"
        return base_result

    selected: list[dict[str, Any]] = []
    for resource in resources or []:
        content = resource.get("content")
        if not isinstance(content, str) or not content.strip():
            continue
        if len(content) > MAX_TOOL_BYTES:
            content = content[:MAX_TOOL_BYTES]
        selected.append({**resource, "content": content})
        if len(selected) >= max_files:
            break

    base_result["available"] = True
    if not selected:
        base_result["error"] = "NO_JAVASCRIPT"
        return base_result

    filename_map: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="reconx-jsluice-") as directory:
        root = Path(directory)
        names: list[str] = []
        for index, resource in enumerate(selected):
            name = f"resource_{index:04d}.js"
            try:
                (root / name).write_text(
                    resource.get("content") or "",
                    encoding="utf-8",
                    errors="ignore",
                )
            except OSError as error:
                logger.warning("Could not stage JavaScript for jsluice: %s",
                               error)
                continue
            names.append(name)
            filename_map[name] = resource

        if not names:
            base_result["error"] = "STAGING_FAILED"
            return base_result
        base_result["stats"]["files"] = len(names)

        urls_stdout, urls_error, secrets_stdout, secrets_error = (
            _run_operations(binary, names, root, timeout)
        )

    partial = False
    errors: list[str] = []
    for error in (urls_error, secrets_error):
        if error:
            partial = True
            errors.append(error["error"])

    parsed_urls = parse_url_records(
        urls_stdout, filename_map, scope=scope
    )
    endpoints = merge_endpoint_observations(
        parsed_urls["observations"], scope=scope
    )
    parsed_secrets = parse_secret_records(
        secrets_stdout, filename_map, timestamp=timestamp
    )

    base_result.update({
        "endpoints": endpoints,
        "secret_findings": parsed_secrets["findings"],
        "partial": partial,
        "error": errors[0] if errors else None,
        "detail": (
            "; ".join(
                str(error.get("detail") or error.get("error"))
                for error in (urls_error, secrets_error) if error
            )[:300] or None
        ),
        "stats": {
            "files": len(filename_map),
            "url_records": parsed_urls["stats"]["records"],
            "endpoints": len(endpoints),
            "secrets": len(parsed_secrets["findings"]),
            "malformed": parsed_urls["stats"]["malformed"]
            + parsed_secrets["stats"]["malformed"],
            "out_of_scope": parsed_urls["stats"]["out_of_scope"],
        },
    })
    return base_result


def _run_operations(
    binary: str, names: list[str], cwd: Path, timeout: float
) -> tuple[
    str, dict[str, str] | None, str, dict[str, str] | None
]:
    """Run URL and secret extraction concurrently over the same files.

    Each operation keeps its own output and error: one failing does not
    discard the other's findings.
    """
    with ThreadPoolExecutor(max_workers=OPERATION_WORKERS) as executor:
        urls_future = executor.submit(
            _invoke, [binary, "urls", "-S", *names], cwd, timeout
        )
        secrets_future = executor.submit(
            _invoke, [binary, "secrets", *names], cwd, timeout
        )
        urls_stdout, urls_error = urls_future.result()
        secrets_stdout, secrets_error = secrets_future.result()
    return urls_stdout, urls_error, secrets_stdout, secrets_error


def _invoke(command: list[str], cwd: Path,
            timeout: float) -> tuple[str, Optional[dict[str, str]]]:
    try:
        completed = subprocess.run(
            command,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as timeout_error:
        # Salvage partial stdout (Katana/httpx parity): a timeout
        # rarely loses everything the tool already extracted.
        salvaged = getattr(timeout_error, "stdout", None) or ""
        if isinstance(salvaged, bytes):
            salvaged = salvaged.decode("utf-8", errors="replace")
        return str(salvaged), {
            "error": "JSLUICE_TIMEOUT",
            "detail": f"jsluice exceeded {timeout:g}s",
        }
    except FileNotFoundError:
        return "", {"error": "JSLUICE_NOT_FOUND",
                    "detail": "binary disappeared during execution"}
    except OSError as error:
        return "", {"error": "JSLUICE_FAILED",
                    "detail": str(error)[:200]}

    stdout = completed.stdout or ""
    if completed.returncode not in (0, None):
        return stdout, {
            "error": "JSLUICE_EXIT_NONZERO",
            "detail": " ".join((completed.stderr or "").split())[:240],
        }
    return stdout, None


def summarize_jsluice(result: dict[str, Any]) -> dict[str, Any]:
    stats = result.get("stats") or {}
    return {
        "available": bool(result.get("available")),
        "files": stats.get("files", 0),
        "endpoints": stats.get("endpoints", 0),
        "secrets": stats.get("secrets", 0),
        "out_of_scope": stats.get("out_of_scope", 0),
        "malformed": stats.get("malformed", 0),
        "partial": bool(result.get("partial")),
        "error": result.get("error"),
    }
