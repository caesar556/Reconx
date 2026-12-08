import json
from pathlib import Path

try:
    from reconx.config import OUTPUT_ROOT
except ImportError:
    OUTPUT_ROOT = Path("output")


class OutputManager:
    """
    Owns the on-disk layout for a single target.

    Layout (flat, per domain):

        <root>/<domain>/
            subdomains/   subfinder.txt, assetfinder.txt, crtsh.txt, all_subdomains.txt
            dns/          dns_records.json, apex_records.json, ... (dns_analysis)
            http/         live_hosts.txt, httpx.json, interesting_hosts.txt,
                          interesting_hosts.json, cert_sans.txt, cert_sans.json
            web/          web_report.json, web_report.md (optional --web phase)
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

        self.subfinder_output = self.subdomains_dir / "subfinder.txt"
        self.assetfinder_output = self.subdomains_dir / "assetfinder.txt"
        self.crtsh_output = self.subdomains_dir / "crtsh.txt"
        self.all_subdomains = self.subdomains_dir / "all_subdomains.txt"
        self.apex_records_output = self.dns_dir / "apex_records.json"
        self.live_hosts_output = self.http_dir / "live_hosts.txt"
        self.httpx_json_output = self.http_dir / "httpx.json"
        self.interesting_hosts_output = self.http_dir / "interesting_hosts.txt"
        self.interesting_hosts_json_output = (
            self.http_dir / "interesting_hosts.json"
        )
        self.cert_sans_output = self.http_dir / "cert_sans.txt"
        self.cert_sans_json_output = self.http_dir / "cert_sans.json"
        self.host_intelligence_output = self.base_dir / "host_intelligence.json"
        self.run_summary = self.base_dir / "run_summary.json"

        self.ensure_structure()

    def ensure_structure(self):
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.subdomains_dir.mkdir(parents=True, exist_ok=True)
        self.dns_dir.mkdir(parents=True, exist_ok=True)
        self.http_dir.mkdir(parents=True, exist_ok=True)
        self.web_dir.mkdir(parents=True, exist_ok=True)

    def write_text(self, path, content):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, path, data):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=4), encoding="utf-8")
        return path
