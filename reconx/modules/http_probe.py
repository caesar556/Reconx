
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

from reconx.utils.intelligence import (
    build_host_intelligence,
    build_interesting_hosts,
    format_interesting_line,
    validate_cert_san_records,
)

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


def _cert_sans_for_host(host):
    """Return DNS SAN names from the TLS certificate served by host."""
    names, _metadata = _cert_details_for_host(host)
    return names


def _harvest_cert_sans_detailed(records, domain):
    """
    Harvest certificate SANs with provenance from unique HTTPS hosts.

    Returns (unique_hostname_list, provenance_records).  Each record
    keeps hostname, source, discovered_from (the host serving the
    certificate) and certificate metadata, after scope validation
    and (hostname, discovered_from) deduplication.  The plain list
    preserves the cert_sans.txt backward-compatible output.
    """

    if not shutil.which("openssl"):
        logger.warning("openssl not found, skipping cert SAN harvest.")
        return [], []

    hosts = sorted({
        urlparse(record.get("url", "")).hostname
        for record in records
        if record.get("scheme") == "https"
        and urlparse(record.get("url", "")).hostname
    })

    if not hosts:
        return [], []

    candidates: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=20) as executor:
        details_by_host = dict(
            zip(hosts, executor.map(_cert_details_for_host, hosts))
        )

    for discovered_from in hosts:
        names, certificate = details_by_host.get(discovered_from, (set(), {}))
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
    return unique_names, provenance


def _harvest_cert_sans(records, domain):
    """Backward-compatible wrapper: unique SAN hostnames only."""
    unique_names, _provenance = _harvest_cert_sans_detailed(records, domain)
    return unique_names


def run_httpx(
    subdomains,
    progress_callback=None,
    batch_size=100,
    output_dir=None,
    domain=None,
    execution_tracker: Optional["ModuleExecutionTracker"] = None
):
    """
    Probe subdomains using httpx in batches.

    Progress is based on completed input hosts,
    not only discovered live hosts.

    Returns a list of live HTTP services.
    """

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
                    timeout=600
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

        # Save results
        output_file = (
            Path(output_dir) / "live_hosts.txt"
            if output_dir is not None
            else Path("live_hosts.txt")
        )
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w") as file:
            file.write("\n".join(live_hosts))

        if output_dir is not None:
            output_path = Path(output_dir)

            (output_path / "httpx.json").write_text(
                json.dumps(records, indent=2),
                encoding="utf-8"
            )

            cert_sans, cert_san_records = _harvest_cert_sans_detailed(
                records, domain
            )

            (output_path / "cert_sans.txt").write_text(
                "\n".join(cert_sans) + ("\n" if cert_sans else ""),
                encoding="utf-8"
            )

            (output_path / "cert_sans.json").write_text(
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

            (output_path / "interesting_hosts.txt").write_text(
                "\n".join(interesting_lines)
                + ("\n" if interesting_lines else ""),
                encoding="utf-8"
            )

            (output_path / "interesting_hosts.json").write_text(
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
