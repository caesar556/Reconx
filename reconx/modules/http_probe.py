
import json
import logging
import os
import re
import shutil
import signal
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional
from urllib.parse import urlparse

from reconx.config import (
    CERT_SAN_DEFAULT_LIMIT,
    CERT_SAN_DEFAULT_WORKERS,
    HTTPX_DEFAULT_BATCH_SIZE,
    HTTPX_DEFAULT_TIMEOUT,
)
from reconx.utils.intelligence import (
    build_host_intelligence,
    build_interesting_hosts,
    format_interesting_line,
    validate_cert_san_records,
)
from reconx.utils.output_manager import HTTP_ARTIFACTS
from reconx.utils.tool_probe import probe_tool_version, stderr_tail, tool_details

if TYPE_CHECKING:
    from reconx.utils.execution_status import ModuleExecutionTracker

logger = logging.getLogger(__name__)


def _cert_details_for_host(host, port=443):
    """Return (SAN names, certificate metadata, ok) for one endpoint.

    ``ok`` is False when no certificate could be harvested (openssl
    failure, timeout, or no certificate presented) so callers can
    count failures instead of reading them as empty results.
    Metadata (subject/issuer/notBefore/notAfter) is included only
    when openssl reports it; missing values stay absent.
    """

    try:
        process = subprocess.run(
            [
                "openssl", "s_client",
                "-connect", f"{host}:{int(port)}",
                "-servername", host,
                "-showcerts",
            ],
            input="",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
        )

        pem_match = re.search(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            process.stdout or "",
            re.DOTALL,
        )

        if not pem_match:
            return set(), {}, False

        cert_process = subprocess.run(
            [
                "openssl", "x509", "-noout",
                "-subject", "-issuer", "-dates",
                "-ext", "subjectAltName",
            ],
            input=pem_match.group(0),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if cert_process.returncode != 0:
            return set(), {}, False
    except (OSError, subprocess.TimeoutExpired):
        return set(), {}, False

    output = cert_process.stdout or ""
    names = {
        name.lower().rstrip(".")
        for name in re.findall(r"DNS:([^\s,]+)", output)
    }

    metadata: dict[str, str] = {}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        key = key.strip().lower()
        if sep and key in ("subject", "issuer", "notbefore", "notafter"):
            metadata[key] = value.strip()
    return names, metadata, True


def _cert_targets(records, ports):
    """Unique (host, port) TLS endpoints among HTTPS records.

    Ports are explicit operator configuration: by default only 443
    endpoints are harvested (the historical behavior); additional
    ports are included only when configured via ``--cert-san-ports``.
    """
    allowed = {int(port) for port in ports}
    targets = set()
    for record in records:
        if record.get("scheme") != "https":
            continue
        parsed = urlparse(record.get("url", ""))
        host = parsed.hostname
        if not host:
            continue
        port = record.get("port") or parsed.port or 443
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if port in allowed:
            targets.add((host, port))
    return sorted(targets)


def _fetch_cert_details(target):
    """_cert_details_for_host normalized to (names, metadata, ok).

    Test doubles and older callers may return a 2-tuple; those count
    as successful fetches (the historical contract).
    """
    host, port = target
    result = _cert_details_for_host(host, port)
    if isinstance(result, tuple) and len(result) == 3:
        names, certificate, ok = result
        return names or set(), certificate or {}, bool(ok)
    names, certificate = result
    return names or set(), certificate or {}, True


def _harvest_cert_sans_detailed(
    records,
    domain,
    workers=CERT_SAN_DEFAULT_WORKERS,
    limit=CERT_SAN_DEFAULT_LIMIT,
    stats=None,
    ports=(443,),
):
    """
    Harvest certificate SANs with provenance from unique HTTPS hosts.

    Returns (unique_hostname_list, provenance_records).  Each record
    keeps hostname, source, discovered_from (the host serving the
    certificate) and certificate metadata, after scope validation
    and (hostname, discovered_from) deduplication.  The plain list
    preserves the cert_sans.txt backward-compatible output.

    ``limit`` caps the number of certificates (host:port endpoints)
    processed, not the number of SAN entries; 0 means no limit.
    ``ports`` is the explicit TLS port allowlist (default ``(443,)``).
    ``stats`` is filled for the caller's execution-status reporting:
    hosts (discovered endpoints), processed, skipped (limit),
    failed (openssl produced no certificate) and san_names are kept
    separate so truncated/failed harvesting is visible as PARTIAL.
    """

    if stats is None:
        stats = {}
    ports = tuple(int(port) for port in (ports or (443,)))
    stats.update({
        "hosts": 0, "processed": 0, "skipped": 0, "failed": 0,
        "san_names": 0, "provenance": 0, "unavailable": None,
        "ports": list(ports),
    })

    if not shutil.which("openssl"):
        logger.warning("openssl not found, skipping cert SAN harvest.")
        stats["unavailable"] = "OPENSSL_NOT_FOUND"
        return [], []

    targets = _cert_targets(records, ports)
    stats["hosts"] = len(targets)

    if not targets:
        return [], []

    if limit and limit > 0:
        selected = targets[:limit]
        stats["skipped"] = len(targets) - len(selected)
    else:
        selected = targets
    stats["processed"] = len(selected)

    candidates: list[dict[str, Any]] = []

    with ThreadPoolExecutor(
        max_workers=max(1, min(int(workers), len(selected)))
    ) as executor:
        fetched = list(executor.map(_fetch_cert_details, selected))

    for (discovered_from, _port), (names, certificate, ok) in zip(
        selected, fetched
    ):
        if not ok:
            stats["failed"] += 1
            continue
        for name in sorted(names):
            candidates.append(
                {
                    "hostname": name,
                    "source": "cert_san",
                    "discovered_from": discovered_from,
                    "certificate": certificate,
                }
            )

    provenance = validate_cert_san_records(candidates, domain)
    provenance.sort(
        key=lambda r: (r["hostname"], r["discovered_from"] or "")
    )
    unique_names = sorted({record["hostname"] for record in provenance})
    stats["san_names"] = len(unique_names)
    stats["provenance"] = len(provenance)
    return unique_names, provenance


def _clear_http_artifacts(output_dir) -> None:
    """Remove the previous run's HTTP artifacts before probing.

    A failed phase must never leave an old ``httpx.json``,
    ``live_hosts.txt`` or certificate file looking like current output.
    Successful unrelated phases are untouched.
    """
    if output_dir is None:
        return
    base = Path(output_dir)
    for name in HTTP_ARTIFACTS.values():
        (base / name).unlink(missing_ok=True)


def _salvage_timeout_stdout(timeout_error) -> str:
    """Best-effort stdout from a timed-out httpx batch (str or bytes)."""
    salvaged = getattr(timeout_error, "stdout", None) or ""
    if isinstance(salvaged, bytes):
        return salvaged.decode("utf-8", errors="replace")
    return str(salvaged)


def run_httpx(
    subdomains,
    progress_callback=None,
    batch_size=HTTPX_DEFAULT_BATCH_SIZE,
    timeout=HTTPX_DEFAULT_TIMEOUT,
    output_dir=None,
    domain=None,
    skip_cert_sans=False,
    cert_san_workers=CERT_SAN_DEFAULT_WORKERS,
    cert_san_limit=CERT_SAN_DEFAULT_LIMIT,
    cert_san_ports=(443,),
    execution_tracker: Optional["ModuleExecutionTracker"] = None
):
    """
    Probe subdomains using httpx in batches.

    Progress is based on completed input hosts,
    not only discovered live hosts.

    Returns a list of live HTTP services.
    """

    _clear_http_artifacts(output_dir)

    if not subdomains:
        logger.warning("No subdomains to probe.")
        if execution_tracker is not None:
            execution_tracker.skip("http_probe", error="NO_TARGETS")
        return []

    if execution_tracker is not None:
        execution_tracker.start("http_probe")

    targets = sorted(subdomains)
    total = len(targets)
    live_hosts = []
    records = []
    completed = 0
    batch_failed = False
    batch_error: Optional[str] = None
    malformed_lines = 0
    # Non-fatal diagnostic: distinguishes a missing/unsupported httpx
    # from "no live hosts" when the batch output cannot be parsed.
    httpx_probe = probe_tool_version("httpx")

    logger.info("Running httpx on %d subdomains...", total)

    try:
        # Process targets in batches
        for start in range(0, total, batch_size):

            batch = targets[start:start + batch_size]

            process = subprocess.Popen(
                [
                    "httpx",
                    "-silent",
                    "-status-code",
                    "-title",
                    "-tech-detect",
                    "-json",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                start_new_session=True
            )

            try:
                stdout, stderr = process.communicate(
                    input="\n".join(batch),
                    timeout=timeout
                )

            except KeyboardInterrupt:
                # Kill httpx and its child processes
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=3)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

                    process.wait()

                if execution_tracker is not None:
                    execution_tracker.fail(
                        "http_probe", error="interrupted by user"
                    )
                raise

            except subprocess.TimeoutExpired as timeout_error:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

                process.wait()
                # Salvage whatever the timed-out batch already emitted
                # (same preservation Katana gets) instead of discarding
                # it: partial stdout is parsed below, then the batch
                # failure is recorded.
                stdout = _salvage_timeout_stdout(timeout_error)
                stderr = ""

                batch_failed = True
                batch_error = "HTTPx batch timed out"
                logger.warning("HTTPx batch timed out.")

            if process.returncode != 0:
                batch_failed = True
                if not batch_error:
                    batch_error = (
                        f"HTTPx exited with code {process.returncode}"
                    )
                tail = stderr_tail(stderr)
                if tail and tail not in (batch_error or ""):
                    batch_error = f"{batch_error}: {tail}"
                logger.warning(
                    "HTTPx exited with code %s (%s)",
                    process.returncode, batch_error,
                )
                if not stdout:
                    break

            # Collect live hosts: JSON records when -json is honored,
            # plain lines as fallback for older httpx versions/stubs.
            # Anything else is counted as malformed and skipped --
            # never invented into a fake host, never allowed to crash
            # the parser (e.g. a JSON string/number line).
            for line in (stdout or "").splitlines():

                line = line.strip()

                if not line:
                    continue

                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    record = None

                if record is None:
                    candidate = line.split()[0]
                    hostname = (
                        urlparse(candidate).hostname
                        if "://" in candidate or "/" in candidate
                        else candidate
                    )
                    if not hostname or "." not in hostname \
                            or hostname.startswith("."):
                        malformed_lines += 1
                        continue
                    record = {"url": line}
                elif not isinstance(record, dict):
                    malformed_lines += 1
                    continue

                records.append(record)

                url = record.get("url") or line
                status = record.get("status_code")
                display = f"{url} [{status}]" if status else url

                live_hosts.append(display)

            # Update actual completed input count
            completed = min(start + len(batch), total)

            if progress_callback:
                progress_callback(
                    completed,
                    total,
                    len(live_hosts)
                )

            if batch_failed:
                break

        # A phase that failed before producing any record leaves its
        # artifacts absent (they were cleared above): writing empty files
        # would make a failed run look like a successful empty scan.
        parse_details = {
            "tool": tool_details(httpx_probe),
            "malformed_lines": malformed_lines,
        }
        if batch_failed and not records:
            if execution_tracker is not None:
                execution_tracker.fail(
                    "http_probe", error=batch_error, details=parse_details
                )
            logger.warning(
                "HTTP probing produced no results: %s", batch_error
            )
            return []

        # Save results
        output_file = (
            Path(output_dir) / HTTP_ARTIFACTS["live_hosts"]
            if output_dir is not None
            else Path(HTTP_ARTIFACTS["live_hosts"])
        )
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w") as file:
            file.write("\n".join(live_hosts))

        if output_dir is not None:
            output_path = Path(output_dir)

            (output_path / HTTP_ARTIFACTS["httpx"]).write_text(
                json.dumps(records, indent=2),
                encoding="utf-8"
            )

            cert_sans, cert_san_records = [], []
            if execution_tracker is not None:
                execution_tracker.start("cert_sans")
            if skip_cert_sans:
                if execution_tracker is not None:
                    execution_tracker.skip("cert_sans", error="DISABLED")
                logger.info("Certificate SAN harvesting disabled.")
            else:
                san_stats: dict[str, Any] = {}
                cert_sans, cert_san_records = _harvest_cert_sans_detailed(
                    records,
                    domain,
                    workers=cert_san_workers,
                    limit=cert_san_limit,
                    stats=san_stats,
                    ports=cert_san_ports,
                )
                if execution_tracker is not None:
                    # Coverage is reported separately from SAN yield:
                    # processed/skipped/failed certificates are
                    # distinct from discovered SAN entries.
                    san_details = {
                        key: san_stats.get(key)
                        for key in (
                            "hosts", "processed", "skipped", "failed",
                            "san_names", "provenance", "ports",
                        )
                    }
                    failed_count = int(san_stats.get("failed") or 0)
                    processed_count = int(
                        san_stats.get("processed") or 0)
                    if san_stats.get("unavailable"):
                        execution_tracker.skip(
                            "cert_sans", error=san_stats["unavailable"],
                            details=san_details,
                        )
                    elif not processed_count:
                        execution_tracker.skip(
                            "cert_sans", error="NO_HTTPS_HOSTS",
                            details=san_details,
                        )
                    elif failed_count and failed_count >= processed_count:
                        execution_tracker.fail(
                            "cert_sans",
                            error=(
                                "CERT_SAN_ALL_FAILED: "
                                f"{failed_count} certificate(s) "
                                "could not be harvested"
                            ),
                            details=san_details,
                        )
                    elif san_stats.get("skipped") or failed_count:
                        problems = []
                        if san_stats.get("skipped"):
                            problems.append(
                                "CERT_SAN_LIMIT_REACHED: "
                                f"{san_stats['skipped']} certificate(s) "
                                "not processed"
                            )
                        if failed_count:
                            problems.append(
                                "CERT_SAN_FAILURES: "
                                f"{failed_count} certificate(s) "
                                "could not be harvested"
                            )
                        execution_tracker.partial(
                            "cert_sans",
                            error="; ".join(problems),
                            details=san_details,
                        )
                    else:
                        execution_tracker.complete(
                            "cert_sans", details=san_details)

                (output_path / HTTP_ARTIFACTS["cert_sans"]).write_text(
                    "\n".join(cert_sans) + ("\n" if cert_sans else ""),
                    encoding="utf-8"
                )

                (output_path / HTTP_ARTIFACTS["cert_sans_json"]).write_text(
                    json.dumps(cert_san_records, indent=2),
                    encoding="utf-8"
                )

            # Signal-based interesting hosts (REVIEW never means
            # vulnerable).  __main__ rebuilds this from the merged
            # per-host intelligence; writing it here keeps the
            # module's own outputs complete when used standalone.
            passive_sources = {
                target: ["httpx_input"] for target in targets
            }
            host_intelligence = build_host_intelligence(
                passive_sources,
                [],
                records,
                cert_san_records,
                domain=domain,
            )
            interesting_entries = build_interesting_hosts(host_intelligence)
            interesting_lines = [
                format_interesting_line(entry)
                for entry in interesting_entries
            ]

            (output_path / HTTP_ARTIFACTS["interesting_hosts"]).write_text(
                "\n".join(interesting_lines)
                + ("\n" if interesting_lines else ""),
                encoding="utf-8"
            )

            (
                output_path / HTTP_ARTIFACTS["interesting_hosts_json"]
            ).write_text(
                json.dumps(interesting_entries, indent=2),
                encoding="utf-8"
            )

            logger.info("Interesting hosts: %d", len(interesting_lines))
            logger.info("Cert SAN hostnames: %d", len(cert_sans))

        if execution_tracker is not None:
            if batch_failed and records:
                execution_tracker.partial(
                    "http_probe", error=batch_error, details=parse_details
                )
            elif batch_failed:
                execution_tracker.fail(
                    "http_probe", error=batch_error, details=parse_details
                )
            elif malformed_lines:
                execution_tracker.partial(
                    "http_probe",
                    error=(
                        f"MALFORMED_OUTPUT: {malformed_lines} line(s) "
                        "could not be parsed"
                    ),
                    details=parse_details,
                )
            else:
                execution_tracker.complete(
                    "http_probe", details=parse_details
                )

        logger.info("HTTP probing completed.")
        logger.info("Processed: %d/%d", completed, total)
        logger.info("Live hosts: %d", len(live_hosts))

        return live_hosts

    except FileNotFoundError as error:
        logger.warning("httpx is not installed or not in PATH.")
        if execution_tracker is not None:
            execution_tracker.fail(
                "http_probe", error,
                details={"tool": tool_details(httpx_probe)},
            )
        return []

    except KeyboardInterrupt:
        raise
