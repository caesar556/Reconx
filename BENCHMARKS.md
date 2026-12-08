# Benchmarks

Measured on the same machine, Python 3.14.4 (`.venv`), with the same
input and configuration for the before and after runs.  Everything runs
offline: subprocess, DNS and HTTP boundaries are faked, so no target or
third-party service receives traffic.  Timings with several runs are
averaged.

Reproduce (the baseline is a `git worktree` of the previous revision):

```bash
git worktree add /tmp/reconx-baseline HEAD
python benchmarks/benchmark_core.py /tmp/reconx-baseline --mode all
python benchmarks/benchmark_core.py . --mode all
```

## Results

| Benchmark | Before | After | Change |
| --- | --- | --- | --- |
| Subdomain enumeration (3 sources, 250 ms each) | 0.7538 s | 0.2539 s | **2.97x faster** |
| DNS resolver constructions (300 hosts, 20 workers) | 300 | 20 | **-93%** |
| DNS resolution elapsed (300 hosts, 20 workers) | 0.0346 s | 0.0338 s | ~2% faster |
| Wildcard probe (2 probes max, early exit) | 0.2002 s | 0.2002 s | unchanged |
| Host intelligence, SAN indexing (500 hosts, 1000 SANs) | 0.0637 s | 0.0039 s | **16.3x faster** |
| Crawl, native + Katana overlap (250 ms each) | 0.5007 s | 0.2521 s | **1.99x faster** |
| jsluice URL + secret operations (200 ms each) | 0.4021 s | 0.2026 s | **1.98x faster** |
| HTTP transport setup (100 requests, 1 ms synthetic cost each) | 1.1372 s | 0.0051 s | **~223x faster** |

Raw output for the multi-run benchmarks:

```json
{"benchmark": "subdomains", "sources": 3, "result_count": 3, "runs": 3, "mean_seconds": 0.7538, "timings": [0.7531, 0.7555, 0.7528]}
{"benchmark": "dns", "hosts": 300, "workers": 20, "resolver_constructions": 300, "resolver_construction_ms": 0.0959, "elapsed_seconds": 0.0346}
{"benchmark": "wildcard", "probes_max": 2, "detected": true, "elapsed_seconds": 0.2002}
{"benchmark": "san", "hosts": 500, "san_records": 1000, "host_intelligence": 700, "runs": 5, "elapsed_seconds": 0.0637}
{"benchmark": "crawl", "engines": 2, "runs": 3, "mean_seconds": 0.5007}
{"benchmark": "jsluice", "operations": 2, "runs": 5, "elapsed_seconds": 0.4021}
{"benchmark": "tls", "requests": 100, "runs": 5, "elapsed_seconds": 1.1372}
{"benchmark": "subdomains", "sources": 3, "result_count": 3, "runs": 3, "mean_seconds": 0.2539, "timings": [0.253, 0.2549, 0.2537]}
{"benchmark": "dns", "hosts": 300, "workers": 20, "resolver_constructions": 20, "resolver_construction_ms": 0.0677, "elapsed_seconds": 0.0338}
{"benchmark": "wildcard", "probes_max": 2, "detected": true, "elapsed_seconds": 0.2002}
{"benchmark": "san", "hosts": 500, "san_records": 1000, "host_intelligence": 700, "runs": 5, "elapsed_seconds": 0.0039}
{"benchmark": "crawl", "engines": 2, "runs": 3, "mean_seconds": 0.2521}
{"benchmark": "jsluice", "operations": 2, "runs": 5, "elapsed_seconds": 0.2026}
{"benchmark": "tls", "requests": 100, "runs": 5, "elapsed_seconds": 0.0051}
```

DNS and TLS figures are the averages of their runs; the exact values
fluctuate by a few percent.

## Interpretation and limits

- **Subdomain enumeration**: the three independent sources overlap
  instead of running back to back.  The number of source invocations is
  unchanged (three), so external request volume is unchanged.
- **DNS**: one resolver per worker thread instead of one per hostname.
  The measured local construction cost is small, so the elapsed-time
  gain at 300 hosts is modest, but it grows linearly with host count.
  Record types, retries and queries per host are unchanged.
- **Wildcard detection** deliberately stays sequential with early exit:
  running both probes concurrently would send a second DNS query even
  when the first already proved the wildcard.  Target safety wins over
  a sub-second latency gain.
- **SAN indexing**: certificate provenance and served-SAN lookups are
  built once instead of rescanning every SAN record for every host.
  Relationships and attribution are unchanged (covered by tests).
- **Crawling**: native and Katana overlap, but the page budget is split
  between them and Katana's own rate limit is halved while they run
  together, so the combined crawl is bounded.  Katana is a separate
  process and cannot share the Python client's token bucket.
- **jsluice**: URL and secret extraction read the same staged files in
  two bounded processes instead of sequentially; outputs stay separate.
- **TLS/HTTP transport**: contexts are shared and openers are reused per
  thread.  Transport construction is simulated at 1 ms each in this
  benchmark, so the ratio demonstrates the eliminated per-request work,
  not real-world request latency.

No public target was scanned for these measurements.
