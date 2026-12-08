"""Central on-disk layout for a target scan.

Every artifact name used by the domain pipeline is defined here once.
Modules may run standalone with an explicit ``output_dir``, but they take
their filenames from these tables instead of hard-coding paths.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

try:
    from reconx.config import OUTPUT_ROOT
except ImportError:  # pragma: no cover - direct module use
    OUTPUT_ROOT = Path("output")


# --- Artifact names (single source of truth) --------------------------
SUBDOMAIN_ARTIFACTS = {
    "subfinder": "subfinder.txt",
    "assetfinder": "assetfinder.txt",
    "crtsh": "crtsh.txt",
    "merged": "all_subdomains.txt",
}

DNS_ARTIFACTS = {
    "records": "dns_records.json",
    "apex_records": "apex_records.json",
    "cname_records": "cname_records.json",
    "dangling": "dangling_dns.json",
    "takeover_candidates": "takeover_candidates.json",
    "summary": "dns_summary.json",
    "subzy_targets": "subzy_targets.txt",
    "subzy_raw": "subzy_raw.txt",
}

HTTP_ARTIFACTS = {
    "live_hosts": "live_hosts.txt",
    "httpx": "httpx.json",
    "cert_sans": "cert_sans.txt",
    "cert_sans_json": "cert_sans.json",
    "interesting_hosts": "interesting_hosts.txt",
    "interesting_hosts_json": "interesting_hosts.json",
}

WEB_ARTIFACTS = {
    "report_json": "web_report.json",
    "report_markdown": "web_report.md",
    "katana_report": "katana_report.md",
    "jsluice_report": "jsluice_report.md",
}

ROOT_ARTIFACTS = {
    "host_intelligence": "host_intelligence.json",
    "run_summary": "run_summary.json",
}


def target_section_dir(section: str, host: str, root=None) -> Path:
    """Default directory for one pipeline section of a target.

    Centralizes ``<root>/<host>/<section>`` so modules and subcommands do
    not each rebuild the layout by hand.
    """
    root_path = Path(root) if root is not None else Path(OUTPUT_ROOT)
    return root_path / host / section

# (relative path, owning module or None) for every artifact reported in
# run_summary.json's "artifacts" manifest.
ARTIFACT_MANIFEST_LAYOUT: tuple[tuple[str, str | None], ...] = (
    (f"subdomains/{SUBDOMAIN_ARTIFACTS['subfinder']}", "subfinder"),
    (f"subdomains/{SUBDOMAIN_ARTIFACTS['assetfinder']}", "assetfinder"),
    (f"subdomains/{SUBDOMAIN_ARTIFACTS['crtsh']}", "crtsh"),
    (f"subdomains/{SUBDOMAIN_ARTIFACTS['merged']}", "subdomain_enum"),
    (f"dns/{DNS_ARTIFACTS['records']}", "dns_analysis"),
    (f"dns/{DNS_ARTIFACTS['apex_records']}", "dns_analysis"),
    (f"dns/{DNS_ARTIFACTS['cname_records']}", "dns_analysis"),
    (f"dns/{DNS_ARTIFACTS['dangling']}", "dns_analysis"),
    (f"dns/{DNS_ARTIFACTS['takeover_candidates']}", "dns_analysis"),
    (f"dns/{DNS_ARTIFACTS['summary']}", "dns_analysis"),
    (f"dns/{DNS_ARTIFACTS['subzy_targets']}", "subzy"),
    (f"dns/{DNS_ARTIFACTS['subzy_raw']}", "subzy"),
    (f"http/{HTTP_ARTIFACTS['live_hosts']}", "http_probe"),
    (f"http/{HTTP_ARTIFACTS['httpx']}", "http_probe"),
    (f"http/{HTTP_ARTIFACTS['cert_sans']}", "cert_sans"),
    (f"http/{HTTP_ARTIFACTS['cert_sans_json']}", "cert_sans"),
    (f"http/{HTTP_ARTIFACTS['interesting_hosts']}", "http_probe"),
    (f"http/{HTTP_ARTIFACTS['interesting_hosts_json']}", "http_probe"),
    (f"web/{WEB_ARTIFACTS['report_json']}", "web_discovery"),
    (f"web/{WEB_ARTIFACTS['report_markdown']}", "web_discovery"),
    (f"web/{WEB_ARTIFACTS['katana_report']}", "web_discovery"),
    (f"web/{WEB_ARTIFACTS['jsluice_report']}", "web_discovery"),
    (ROOT_ARTIFACTS["host_intelligence"], None),
)


class OutputManager:
    """Owns the on-disk layout for a single target.

    Layout (flat, per domain):

        <root>/<domain>/
            subdomains/   subfinder.txt, assetfinder.txt, crtsh.txt, all_subdomains.txt
            dns/          dns_records.json, apex_records.json, ... (dns_analysis)
            http/         live_hosts.txt, httpx.json, interesting_hosts.txt,
                          interesting_hosts.json, cert_sans.txt, cert_sans.json
            web/          web_report.json, web_report.md (created only when
                          web mode is enabled)
            host_intelligence.json, run_summary.json
    """

    def __init__(self, domain, root=None):
        self.domain = domain
        self.root = Path(root) if root is not None else Path(OUTPUT_ROOT)
        self.base_dir = self.root / domain

        self.subdomains_dir = self.base_dir / "subdomains"
        self.dns_dir = self.base_dir / "dns"
        self.http_dir = self.base_dir / "http"
        self.web_dir = self.base_dir / "web"

        self.subfinder_output = (
            self.subdomains_dir / SUBDOMAIN_ARTIFACTS["subfinder"]
        )
        self.assetfinder_output = (
            self.subdomains_dir / SUBDOMAIN_ARTIFACTS["assetfinder"]
        )
        self.crtsh_output = self.subdomains_dir / SUBDOMAIN_ARTIFACTS["crtsh"]
        self.httpx_json_output = self.http_dir / HTTP_ARTIFACTS["httpx"]
        self.interesting_hosts_output = (
            self.http_dir / HTTP_ARTIFACTS["interesting_hosts"]
        )
        self.interesting_hosts_json_output = (
            self.http_dir / HTTP_ARTIFACTS["interesting_hosts_json"]
        )
        self.cert_sans_output = self.http_dir / HTTP_ARTIFACTS["cert_sans"]
        self.cert_sans_json_output = (
            self.http_dir / HTTP_ARTIFACTS["cert_sans_json"]
        )
        self.host_intelligence_output = (
            self.base_dir / ROOT_ARTIFACTS["host_intelligence"]
        )
        self.run_summary = self.base_dir / ROOT_ARTIFACTS["run_summary"]

        self.ensure_structure()

    def ensure_structure(self):
        """Create the directories used by a domain scan.

        ``web/`` is intentionally not created here: it only exists when
        web mode is enabled (see :meth:`ensure_web_dir`).
        """
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.subdomains_dir.mkdir(parents=True, exist_ok=True)
        self.dns_dir.mkdir(parents=True, exist_ok=True)
        self.http_dir.mkdir(parents=True, exist_ok=True)

    def ensure_web_dir(self) -> Path:
        self.web_dir.mkdir(parents=True, exist_ok=True)
        return self.web_dir

    def clear_web_artifacts(self) -> None:
        """Remove a previous web run's reports before regenerating them."""
        for name in WEB_ARTIFACTS.values():
            (self.web_dir / name).unlink(missing_ok=True)

    def relative_path(self, path) -> str:
        """Artifact path relative to the scan output root, POSIX style."""
        resolved = Path(path).resolve()
        try:
            return resolved.relative_to(self.base_dir.resolve()).as_posix()
        except ValueError:
            return Path(path).as_posix()

    def build_artifact_manifest(
        self, module_statuses: dict[str, dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Describe every known artifact and whether this run produced it.

        Status semantics (also documented in the README):

        ``generated``    the file exists and belongs to this run;
        ``failed``       the owning module failed, so any file is not
                         current output (HTTPX artifacts are removed);
        ``skipped``      the owning module did not run in this scan;
        ``unavailable``  the module ran but the optional artifact was not
                         produced (missing external tool, no input, ...).
        """
        entries: list[dict[str, Any]] = []
        for relative, module in ARTIFACT_MANIFEST_LAYOUT:
            path = self.base_dir / relative
            module_status = None
            if module is not None:
                module_status = (
                    (module_statuses.get(module) or {}).get("status")
                )
            if module_status == "FAILED":
                status = "failed"
            elif module_status == "SKIPPED":
                status = "skipped"
            elif module_status is None and module is not None:
                # A module that never ran cannot make an old file current.
                status = "skipped"
            elif path.exists():
                status = "generated"
            else:
                status = "unavailable"
            entry: dict[str, Any] = {
                "path": self.relative_path(path), "status": status
            }
            if module is not None:
                entry["module"] = module
            if module_status is not None:
                entry["module_status"] = module_status
            entries.append(entry)
        entries.sort(key=lambda item: item["path"])
        return entries

    def write_text(self, path, content):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, path, data):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(data, indent=2) + "\n", encoding="utf-8"
        )
        return path


def clean_target_output(domain, root=None) -> bool:
    """Remove only ``<root>/<domain>`` after validating the path.

    Returns True when a directory was removed.  Refuses targets that
    escape the output root, that are the root itself, or that are
    symlinks (never following a link outside the configured root).
    """
    name = str(domain or "").strip()
    if (
        not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or Path(name).is_absolute()
    ):
        raise ValueError(f"Refusing to clean unsafe target name: {domain!r}")

    root_path = Path(root) if root is not None else Path(OUTPUT_ROOT)
    root_resolved = root_path.expanduser().resolve()
    base = root_path.expanduser() / name
    base_resolved = base.resolve()

    if root_resolved == Path(root_resolved.anchor):
        raise ValueError("Refusing to clean a filesystem root")
    if base_resolved == root_resolved:
        raise ValueError("Refusing to clean the output root itself")
    try:
        base_resolved.relative_to(root_resolved)
    except ValueError as error:
        raise ValueError(
            f"Refusing to clean {base_resolved}: outside {root_resolved}"
        ) from error
    if base.is_symlink() or base_resolved.is_symlink():
        raise ValueError(f"Refusing to clean symlinked path: {base}")
    if base.exists() and not base.is_dir():
        raise ValueError(f"Refusing to clean non-directory path: {base}")

    if base.exists():
        shutil.rmtree(base)
        return True
    return False
