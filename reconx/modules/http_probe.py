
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

if TYPE_CHECKING:
    from reconx.utils.execution_status import ModuleExecutionTracker

logger = logging.getLogger(__name__)


def _cert_details_for_host(host):
    """Return (SAN names, certificate metadata) for the cert host serves.

    Metadata (subject/issuer/notBefore/notAfter) is included only
    when openssl reports it; missing values stay absent.
    """

    try:
        process = subprocess.run(
            [
                "openssl", "s_client",
                "-connect", f"{host}:443",
                "-servername", host,
                "-showcerts",
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=8,
        )

        pem_match = re.search(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            process.stdout,
            re.DOTALL,
        )

        if not pem_match:
            return set(), {}

        cert_process = subprocess.run(
            [
                "openssl", "x509", "-noout",
                "-subject", "-issuer", "-dates",
                "-ext", "subjectAltName",
            ],
            input=pem_match.group(0),
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return set(), {}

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
    return names, metadata


def _harvest_cert_sans_detailed(
    records,
    domain,
    workers=CERT_SAN_DEFAULT_WORKERS,
    limit=CERT_SAN_DEFAULT_LIMIT,
    stats=None,
):
    """
    Harvest certificate SANs with provenance from unique HTTPS hosts.

    Returns (unique_hostname_list, provenance_records).  Each record
    keeps hostname, source, discovered_from (the host serving the
    certificate) and certificate metadata, after scope validation
    and (hostname, discovered_from) deduplication.  The plain list
    preserves the cert_sans.txt backward-compatible output.

    ``limit`` caps the number of certificates (hosts) processed, not
    the number of SAN entries; 0 means no limit.  ``stats`` is filled
    for the caller's execution-status reporting.
    """

    if stats is None:
        stats = {}
    stats.update({
        "hosts": 0, "processed": 0, "skipped": 0,
        "san_names": 0, "provenance": 0, "unavailable": None,
    })

    if not shutil.which("openssl"):
        logger.warning("openssl not found, skipping cert SAN harvest.")
        stats["unavailable"] = "OPENSSL_NOT_FOUND"
        return [], []

    hosts = sorted({
        urlparse(record.get("url", "")).hostname
        for record in records
        if record.get("scheme") == "https"
        and urlparse(record.get("url", "")).hostname
    })
    stats["hosts"] = len(hosts)

    if not hosts:
        return [], []

    if limit and limit > 0:
        selected_hosts = hosts[:limit]
        stats["skipped"] = len(hosts) - len(selected_hosts)
    else:
        selected_hosts = hosts
    stats["processed"] = len(selected_hosts)

    candidates: list[dict[str, Any]] = []

    with ThreadPoolExecutor(
        max_workers=max(1, min(int(workers), len(selected_hosts)))
    ) as executor:
        details_by_host = dict(
            zip(
                selected_hosts,
                executor.map(_cert_details_for_host, selected_hosts),
            )
        )

    for discovered_from in selected_hosts:
        names, certificate = details_by_host.get(
            discovered_from, (set(), {})
        )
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
                stderr=subprocess.DEVNULL,
                text=True,
                start_new_session=True
            )

            try:
                stdout, _ = process.communicate(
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

            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

                process.wait()

                batch_failed = True
                batch_error = "HTTPx batch timed out"
                logger.warning("HTTPx batch timed out.")
                break

            if process.returncode != 0:
                batch_failed = True
                batch_error = f"HTTPx exited with code {process.returncode}"
                logger.warning(
                    "HTTPx exited with code %s", process.returncode
                )
                break

            # Collect live hosts: JSON records when -json is honored,
            # plain lines as fallback for older httpx versions/stubs
            for line in stdout.splitlines():

                line = line.strip()

                if not line:
                    continue

                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    record = {"url": line}

                records.append(record)

                url = record.get("url", line)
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

        # A phase that failed before producing any record leaves its
        # artifacts absent (they were cleared above): writing empty files
        # would make a failed run look like a successful empty scan.
        if batch_failed and not records:
            if execution_tracker is not None:
                execution_tracker.fail("http_probe", error=batch_error)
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
                )
                if execution_tracker is not None:
                    if san_stats.get("unavailable"):
                        execution_tracker.skip(
                            "cert_sans", error=san_stats["unavailable"]
                        )
                    elif not san_stats.get("processed"):
                        execution_tracker.skip(
                            "cert_sans", error="NO_HTTPS_HOSTS"
                        )
                    elif san_stats.get("skipped"):
                        execution_tracker.partial(
                            "cert_sans",
                            error=(
                                "CERT_SAN_LIMIT_REACHED: "
                                f"{san_stats['skipped']} certificate(s) "
                                "not processed"
                            ),
                        )
                    else:
                        execution_tracker.complete("cert_sans")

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
                    "http_probe", error=batch_error
                )
            elif batch_failed:
                execution_tracker.fail("http_probe", error=batch_error)
            else:
                execution_tracker.complete("http_probe")

        logger.info("HTTP probing completed.")
        logger.info("Processed: %d/%d", completed, total)
        logger.info("Live hosts: %d", len(live_hosts))

        return live_hosts

    except FileNotFoundError as error:
        logger.warning("httpx is not installed or not in PATH.")
        if execution_tracker is not None:
            execution_tracker.fail("http_probe", error)
        return []

    except KeyboardInterrupt:
        raise
