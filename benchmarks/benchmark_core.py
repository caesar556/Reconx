#!/usr/bin/env python3
"""Controlled before/after benchmark for the ReconX core pipeline.

Runs entirely offline: subprocess, DNS and HTTP boundaries are faked,
and no target or third-party service is contacted.  Point it at two
checkouts (or a git worktree of the previous revision) to compare:

    python benchmarks/benchmark_core.py <package-root> --mode all

The DNS fake constructor sleeps for the locally measured cost of a real
dnspython Resolver construction, so the measurement reflects the actual
per-hostname overhead on this machine.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

SOURCE_SLEEP = 0.25
DNS_HOSTS = 300
DNS_WORKERS = 20


def bench_subdomains() -> dict:
    from reconx.modules import subdomains as sub_mod

    def fake_run(command, **kwargs):
        if command[0] == "sort":
            names: set[str] = set()
            for path in command[1:]:
                if not path.startswith("-"):
                    names.update(
                        Path(path).read_text(encoding="utf-8").splitlines()
                    )
            kwargs["stdout"].write("\n".join(sorted(names)))
            return subprocess.CompletedProcess(command, 0)
        time.sleep(SOURCE_SLEEP)
        return subprocess.CompletedProcess(
            command, 0, stdout=f"{command[0]}.example.com\n"
        )

    def fake_crtsh(_target):
        time.sleep(SOURCE_SLEEP)
        return {"crt.example.com"}

    timings = []
    result: set[str] = set()
    for _ in range(3):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(
                    sub_mod.subprocess, "run", side_effect=fake_run
                ), \
                patch.object(
                    sub_mod,
                    "fetch_crtsh_subdomains",
                    side_effect=fake_crtsh,
                ):
            started = time.perf_counter()
            result = sub_mod.run_subdomain_enum(
                "example.com", output_dir=Path(tmp)
            )
            timings.append(time.perf_counter() - started)
    return {
        "mode": "subdomains",
        "sources": 3,
        "result_count": len(result),
        "runs": len(timings),
        "mean_seconds": round(sum(timings) / len(timings), 4),
        "timings": [round(value, 4) for value in timings],
    }


def bench_dns() -> dict:
    import dns.resolver

    from reconx.modules import dns_analysis as dns_mod

    samples = []
    for _ in range(50):
        started = time.perf_counter()
        dns.resolver.Resolver()
        samples.append(time.perf_counter() - started)
    construction_cost = sum(samples) / len(samples)

    created = {"count": 0}

    class FakeResolver:
        def __init__(self):
            created["count"] += 1
            time.sleep(construction_cost)

        def resolve(self, qname, rdtype, raise_on_no_answer=False):
            class Answers:
                rrset = object()
                response = None
                nameserver = None

                def __iter__(self):
                    return iter(["192.0.2.10"])

            return Answers()

    hosts = [f"h{index}.example.com" for index in range(DNS_HOSTS)]
    with patch.object(dns.resolver, "Resolver", FakeResolver):
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=DNS_WORKERS) as executor:
            list(executor.map(dns_mod.resolve_dns, hosts))
        elapsed = time.perf_counter() - started
    return {
        "mode": "dns",
        "hosts": len(hosts),
        "workers": DNS_WORKERS,
        "resolver_constructions": created["count"],
        "resolver_construction_ms": round(construction_cost * 1000, 4),
        "elapsed_seconds": round(elapsed, 4),
    }


def bench_wildcard() -> dict:
    from reconx.modules import dns_analysis as dns_mod

    def fake_resolve(name, timeout=None):
        time.sleep(0.2)
        return {
            "subdomain": name,
            "A": ["192.0.2.1"],
            "AAAA": [],
            "CNAME": [],
            "status": "DNS_RESOLVED",
            "errors": [],
            "failure_reason": None,
        }

    with patch.object(dns_mod, "resolve_dns", side_effect=fake_resolve):
        started = time.perf_counter()
        detected = dns_mod.detect_wildcard("example.com")
        elapsed = time.perf_counter() - started
    return {
        "mode": "wildcard",
        "probes_max": 2,
        "detected": detected,
        "elapsed_seconds": round(elapsed, 4),
    }


def bench_san() -> dict:
    from reconx.utils import intelligence as intel

    hosts = 500
    san_records = [
        {
            "hostname": f"san{index % 200}.example.com",
            "source": "cert_san",
            "discovered_from": f"serving{index % 50}.example.com",
            "certificate": {},
        }
        for index in range(1000)
    ]
    sources = {
        f"host{index}.example.com": ["subfinder"] for index in range(hosts)
    }
    with patch.object(
        intel, "validate_cert_san_records", return_value=san_records
    ):
        timings = []
        for _ in range(5):
            started = time.perf_counter()
            result = intel.build_host_intelligence(
                sources, [], [], san_records, domain="example.com"
            )
            timings.append(time.perf_counter() - started)
    return {
        "mode": "san",
        "hosts": hosts,
        "san_records": len(san_records),
        "host_intelligence": len(result),
        "runs": len(timings),
        "elapsed_seconds": round(sum(timings) / len(timings), 4),
    }


def bench_crawl() -> dict:
    from types import SimpleNamespace

    from reconx.modules.web import crawl as crawl_mod

    def fake_native(*args, **kwargs):
        time.sleep(0.25)
        return {
            "engine": "native", "pages": [{"url": "https://example.com/"}],
            "failures": [], "skipped": [], "requests": 1,
            "budget_exhausted": False,
        }

    def fake_katana(*args, **kwargs):
        time.sleep(0.25)
        return {
            "available": True,
            "urls": [{"url": "https://example.com/a"}],
            "partial": False, "error": None,
        }

    client = SimpleNamespace(timeout=5.0, budget_exhausted=False)
    timings = []
    with patch.object(
        crawl_mod, "katana_available", return_value=True
    ), patch.object(
        crawl_mod, "native_crawl", side_effect=fake_native
    ), patch.object(
        crawl_mod, "run_katana", side_effect=fake_katana
    ):
        for _ in range(3):
            started = time.perf_counter()
            crawl_mod.crawl_site(
                client, object(), ["https://example.com/"], max_pages=10
            )
            timings.append(time.perf_counter() - started)
    return {
        "mode": "crawl",
        "engines": 2,
        "runs": len(timings),
        "mean_seconds": round(sum(timings) / len(timings), 4),
    }


def bench_jsluice() -> dict:
    from reconx.modules.web.js import jsluice as jsluice_mod

    resource = {
        "key": "https://example.com/app.js",
        "url": "https://example.com/app.js",
        "content": 'fetch("/api/v1/items")',
    }

    def fake_invoke(command, cwd, timeout):
        time.sleep(0.2)
        return "", None

    with patch.object(
        jsluice_mod.shutil, "which", return_value="/usr/bin/jsluice"
    ), patch.object(jsluice_mod, "_invoke", side_effect=fake_invoke):
        timings = []
        for _ in range(5):
            started = time.perf_counter()
            jsluice_mod.run_jsluice([resource])
            timings.append(time.perf_counter() - started)
    return {
        "mode": "jsluice",
        "operations": 2,
        "runs": len(timings),
        "elapsed_seconds": round(sum(timings) / len(timings), 4),
    }


def bench_tls() -> dict:
    import ssl

    from reconx.modules.api import http_client

    real_creator = ssl.create_default_context

    class FakeResponse:
        status = 200

        def __init__(self):
            self.headers = {}

        def read(self, size=-1):
            return b""

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return False

    class FakeOpener:
        def open(self, request, timeout=None):
            return FakeResponse()

    def slow_context():
        time.sleep(0.001)
        return real_creator()

    def slow_opener(*args, **kwargs):
        time.sleep(0.001)
        return FakeOpener()

    requests = 100
    with patch.object(
        http_client.ssl, "create_default_context", side_effect=slow_context
    ), patch.object(
        http_client.urllib.request, "build_opener", side_effect=slow_opener
    ):
        timings = []
        for _ in range(5):
            started = time.perf_counter()
            for _ in range(requests):
                http_client._urllib_transport(
                    "GET", "https://example.com/", {}, 1.0, True, 1000
                )
            timings.append(time.perf_counter() - started)
    return {
        "mode": "tls",
        "requests": requests,
        "runs": len(timings),
        "elapsed_seconds": round(sum(timings) / len(timings), 4),
    }


MODES = {
    "subdomains": bench_subdomains,
    "dns": bench_dns,
    "wildcard": bench_wildcard,
    "san": bench_san,
    "crawl": bench_crawl,
    "jsluice": bench_jsluice,
    "tls": bench_tls,
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package_root", help="Checkout containing the reconx package")
    parser.add_argument(
        "--mode", choices=("all", *MODES), default="all",
    )
    args = parser.parse_args(argv)

    sys.path.insert(0, str(Path(args.package_root).resolve()))
    selected = MODES if args.mode == "all" else {args.mode: MODES[args.mode]}
    for name, function in selected.items():
        print(json.dumps({"benchmark": name, **function()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
