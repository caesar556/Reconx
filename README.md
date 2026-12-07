# ReconX

Automated reconnaissance for bug bounty and authorized security testing: subdomain enumeration, DNS intelligence, subdomain takeover verification, HTTP probing, certificate SAN harvesting, and safe API discovery.

<p align="center">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white">
  <img alt="Platform: Linux / macOS" src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey">
</p>

> [!WARNING]
> **Authorized use only.** ReconX actively resolves DNS, sends HTTP requests, and probes APIs. Use it only against domains and services you own or have explicit written permission to test. You are responsible for complying with applicable law and program rules.

---

## Why ReconX

Most recon wrappers stop at "here is a list of subdomains." ReconX carries the data through a full pipeline and reports what it actually observed:

- **Truthful status reporting** — a failed phase is recorded as `FAILED`/`PARTIAL` with its error; it never looks like a successful empty result.
- **No stale-data resurrection** — output from a previous run is not reused after the corresponding phase fails.
- **Conservative takeover logic** — a dangling CNAME requires `NXDOMAIN`, and a confirmed takeover requires both a provider CNAME suffix **and** the provider's unclaimed-resource page marker.
- **No false "vulnerable" labels** — flagged hosts are classified `REVIEW`, with the reasons attached. A review signal is never a vulnerability claim.
- **Scope-safe API discovery** — safe methods only, strict scope validation on every redirect, and a hard request budget.

## Features

### Domain reconnaissance

- **Three-source subdomain enumeration** — Subfinder, Assetfinder, and crt.sh Certificate Transparency logs are merged and deduplicated. One failing source produces a `PARTIAL` result instead of aborting the run.
- **DNS analysis** — A/AAAA/CNAME resolution with failure classification (`NXDOMAIN`, `SERVFAIL`, `REFUSED`, `TIMEOUT`, `NO_ANSWER`, `OTHER`), apex `NS`/`MX`/`TXT`/`SOA`/`CAA` records, and wildcard DNS detection.
- **Dangling CNAME detection** — every distinct CNAME target is resolved once, retried after transient failures, and only an `NXDOMAIN` target is treated as potentially dangling.
- **Subdomain takeover checks** — Subzy fingerprint matching followed by independent, read-only HTTP(S) verification against 20 curated provider fingerprints.
- **HTTP probing** — `httpx` in batches, collecting URL, status code, page title, and detected technologies.
- **TLS certificate SAN harvesting** — SAN names are pulled from certificates served by live HTTPS hosts, with provenance and scope validation.
- **Host intelligence** — one merged record per hostname combining discovery sources, DNS records, HTTP responses, technologies, and certificate data.
- **Interesting-host shortlist** — hosts with concrete review signals (auth walls, admin titles, redirects, legacy versions, certificate-only discoveries).
- **Structured output** — raw tool output plus JSON artifacts and a run summary with per-module status and timing.

### API discovery mode

- **Hybrid discovery** — local OpenAPI/Swagger and Postman files, public documentation locations, safe documented `GET` probes, and a conservative black-box path set.
- **Response intelligence** — endpoint inventory, parameters, schemas, authentication schemes, and evidence provenance.
- **Safety controls** — `GET`/`HEAD` only, strict scope and redirect validation, request budget, per-request delay, consecutive-`429` stop, TLS verification on by default.
- **Token handling** — Bearer tokens are read from an environment variable and are never printed, logged, or written to reports.
- **Reports** — JSON and Markdown.

## Pipeline

```mermaid
flowchart TD
    A["1. Subdomain enumeration<br/>subfinder · assetfinder · crt.sh"] --> B["2. DNS analysis<br/>A/AAAA/CNAME · apex records · wildcard check"]
    B --> C["3. Takeover checks<br/>Subzy fingerprints → active verification"]
    C --> D["4. HTTP probing<br/>httpx · TLS certificate SANs"]
    D --> E["5. Host intelligence<br/>per-host merge · REVIEW signals"]
    E --> F["6. Reports<br/>run_summary.json + raw artifacts"]
```

API mode runs a separate, scope-restricted pipeline:

```
local spec / Postman ─┐
public documentation ─┼─▶ endpoint inventory ─▶ safe documented GETs ─▶ black-box paths ─▶ response intelligence ─▶ JSON + Markdown
```

## Requirements

ReconX is a Python CLI that orchestrates external reconnaissance tools.

| Dependency | Type | Purpose | Notes |
| --- | --- | --- | --- |
| Python 3.9+ | Runtime | — | Required |
| `dnspython` | Python package | DNS resolution | Required for DNS analysis |
| `rich` | Python package | Terminal UI and progress | Required |
| `PyYAML` | Python package | YAML OpenAPI/Swagger specs | Used by API mode |
| `subfinder` | External binary | Passive subdomain enumeration | Recommended |
| `assetfinder` | External binary | Passive subdomain enumeration | Recommended |
| `httpx` (ProjectDiscovery) | External binary | HTTP probing | Recommended |
| `subzy` | External binary | Subdomain takeover fingerprints | Optional |
| `openssl` | System binary | Certificate SAN harvesting | Recommended |
| `sort` | System utility | Merging/deduplicating results | Required on Unix-like systems |

A missing binary is handled gracefully: the affected capability is skipped or reported as failed, and the remaining phases continue. Install the tools for complete results.

> [!NOTE]
> ReconX is developed and tested on Linux. It relies on process-group handling and Unix utilities, so Windows is not supported.

## Installation

```bash
git clone <repository-url>
cd reconx

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

ReconX currently runs from source; there is no packaged console script. Run it from the repository root so the `reconx` package is importable:

```bash
python -m reconx --help
python -m reconx api --help
```

If you want a shorter command, add an alias:

```bash
alias reconx='python -m reconx'
```

### Installing the external tools

These are Go binaries. Install Go first, or download prebuilt releases from each upstream project, then make sure `$(go env GOPATH)/bin` is on your `PATH`:

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/PentestPad/subzy@latest
```

Upstream projects:

- Subfinder — <https://github.com/projectdiscovery/subfinder>
- Assetfinder — <https://github.com/tomnomnom/assetfinder>
- httpx — <https://github.com/projectdiscovery/httpx>
- Subzy — <https://github.com/PentestPad/subzy>

crt.sh is queried directly over HTTPS; no external binary is needed.

## Quick start

```bash
# Full reconnaissance pipeline
python -m reconx -d example.com
```

An abridged run ends with a summary like this:

```text
Recon Summary
==================================================
[+] Subdomains: 128
[+] DNS resolved: 97
[+] DNS resolution rate: 75.78%
[+] Dangling candidates: 2
[+] Confirmed takeovers: 0
[+] Live hosts: 64
[+] Interesting hosts: 7
[+] Output: output/example.com
```

## Usage

### Domain mode

```bash
python -m reconx -d <domain> [options]
```

The target must be a bare domain name (no scheme, port, or path), for example `example.com`.

| Flag | Description |
| --- | --- |
| `-d, --domain` | Target domain to scan (**required**) |
| `-o, --output-dir` | Output root directory; the target domain is appended as a subdirectory (default: `output/`) |
| `--skip-dns` | Skip DNS analysis and Subzy. HTTP probing still runs on the enumerated subdomains. |
| `--skip-subzy` | Run DNS analysis but skip the Subzy fingerprint check. |
| `--skip-active-takeover` | Run DNS analysis and Subzy but skip active takeover verification. Candidates are recorded as skipped. |

Examples:

```bash
# Standard run
python -m reconx -d example.com

# Write results under a custom root
python -m reconx -d example.com -o /tmp/recon

# HTTP probing only (subdomain enumeration + httpx)
python -m reconx -d example.com --skip-dns

# Faster takeover triage without active HTTP verification
python -m reconx -d example.com --skip-active-takeover
```

### API mode

```bash
python -m reconx api <base-url> [options]
```

API mode is a separate subcommand. It performs discovery only: safe methods, no payloads, no credential guessing, no exploitation.

| Flag | Description |
| --- | --- |
| `base_url` | Explicit API base URL, e.g. `https://api.example.com` (**required**) |
| `--spec` | Local OpenAPI/Swagger JSON or YAML file |
| `--postman` | Local Postman Collection v2.x JSON file |
| `--max-requests` | Maximum HTTP requests, including redirects (default: `100`) |
| `--timeout` | Per-request timeout in seconds (default: `10`) |
| `--delay` | Delay between requests in seconds (default: `0.5`) |
| `--output` | Output directory or report file path (default: `output/<host>/api/`) |
| `--format` | `json`, `markdown`, or `both` (default: `both`) |
| `--token-env` | Environment variable holding an authorized Bearer token (never printed) |
| `--insecure` | Disable TLS verification (not recommended) |

Examples:

```bash
# Discover an API using public documentation and black-box paths
python -m reconx api https://api.example.com

# Combine a local spec and a Postman collection, with a larger budget
python -m reconx api https://api.example.com \
  --spec ./openapi.yaml \
  --postman ./collection.json \
  --max-requests 200 \
  --delay 0.3

# Authenticated discovery using a token from the environment
export API_TOKEN="..."
python -m reconx api https://api.example.com --token-env API_TOKEN

# Write a specific report file
python -m reconx api https://api.example.com --output reports/api-example.json --format json
```

#### API mode safety model

- **Scope** is derived from the explicit base URL. Every subsequent request must match the same host, scheme, port, and base path.
- **Redirects are validated per hop.** Cross-host redirects and redirects outside the base path are blocked.
- **Ambiguous paths are rejected.** Encoded separators (`%2e`, `%2f`, `%5c`) and backslashes never enter scope.
- **Private targets are only reachable when explicitly provided** as the initial base URL (useful for local development APIs).
- **Only `GET` and `HEAD` are allowed.** Unsafe methods are refused by the HTTP client.
- **Requests are budgeted and paced.** `--max-requests` is a hard cap; three consecutive `429` responses stop the current probing stage.
- **Tokens stay out of output.** Authorization headers are stripped from results, and the token value is never printed.
- **No body dumps.** Reports contain endpoint metadata, schemas, and response classifications, not raw response bodies.

## Output

Default layout for a domain scan (`-o` changes the root, not the structure):

```text
output/
└── example.com/
    ├── subdomains/
    │   ├── subfinder.txt
    │   ├── assetfinder.txt
    │   ├── crtsh.txt
    │   └── all_subdomains.txt        # merged, deduplicated list
    ├── dns/
    │   ├── dns_records.json          # per-host A/AAAA/CNAME + failure reasons
    │   ├── apex_records.json         # NS, MX, TXT, SOA, CAA
    │   ├── cname_records.json        # CNAME chain inspection
    │   ├── dangling_dns.json         # NXDOMAIN-backed candidates
    │   ├── takeover_candidates.json  # merged findings + active verification
    │   ├── dns_summary.json          # resolution/rate/failure statistics
    │   ├── subzy_targets.txt
    │   └── subzy_raw.txt
    ├── http/
    │   ├── live_hosts.txt
    │   ├── httpx.json
    │   ├── cert_sans.txt
    │   ├── cert_sans.json            # SANs with provenance
    │   ├── interesting_hosts.txt
    │   └── interesting_hosts.json    # REVIEW hosts with reasons
    ├── host_intelligence.json        # one merged record per hostname
    └── run_summary.json              # totals, timings, per-module status
```

API mode writes to `output/<host>/api/` by default:

```text
output/
└── api.example.com/
    └── api/
        ├── api_report.json
        └── api_report.md
```

Passing a file path to `--output` writes that exact report file; passing a directory writes the report files inside it.

### Host classification

`host_intelligence.json` merges everything known about a hostname. Hosts with at least one signal are classified `REVIEW`; everything else is `INFO`.

| Signal | Meaning |
| --- | --- |
| `HTTP_401` / `HTTP_403` / `HTTP_5xx` | Authentication wall, forbidden resource, or server error observed (e.g. `HTTP_503`) |
| `INTERESTING_REDIRECT` | A redirect was observed, or the final URL differs from the requested URL |
| `AUTH_ADMIN_TITLE` | Page title contains `login`, `admin`, `dashboard`, or `sign in` |
| `LEGACY_TECHNOLOGY` | An explicitly detected version is below a conservative threshold: IIS < 10, ASP.NET < 3, PHP < 7.4, Apache < 2.4 |
| `SSL_SAN_DISCOVERY` | The hostname was discovered only through a certificate SAN |

`REVIEW` means "worth a human look," not "vulnerable." `interesting_hosts.json` includes the exact signals for every entry.

### Module status

Every module reports one of four statuses in `run_summary.json`:

| Status | Meaning |
| --- | --- |
| `COMPLETED` | Finished successfully |
| `PARTIAL` | Finished, but one or more sub-sources failed or the work was cut short |
| `FAILED` | Did not complete; the error is preserved |
| `SKIPPED` | Intentionally not run, or no actionable targets |

A module that started but never finished is reported as `PARTIAL`, never as success.

## Design principles

- **Evidence over assumptions.** Versions are never inferred; a technology without a detected version is not flagged as legacy.
- **Partial failure is explicit.** `run_summary.json` keeps per-module errors so a degraded run is distinguishable from a clean one.
- **Failures do not reuse old artifacts.** Stale `httpx.json`, `cert_sans.json`, or subdomain source files are ignored or removed when their phase fails.
- **Subzy findings are leads.** A Subzy match is recorded as `NEEDS_MANUAL_VALIDATION`; confirmation comes only from the active provider check.
- **Wildcard DNS is surfaced.** When random subdomains resolve, the summary warns that host counts may be inflated.
- **API inventory is reconciled with reality.** A documented endpoint that returns `404` is recorded as `DOCUMENTED_BUT_404` and is not presented as confirmed.
- **Soft-404s do not inflate the API inventory.** Black-box probing establishes a baseline from a random nonexistent path, and candidates indistinguishable from that baseline are discarded.

## Testing

The test suite uses only the Python standard library (`unittest`):

```bash
python -m unittest discover -s tests -v
```

All 120 tests pass. No third-party network traffic is generated; integration tests use a real HTTP socket bound to `127.0.0.1`.

## Project structure

```text
.
├── reconx/
│   ├── __main__.py              # CLI entry point and domain pipeline orchestration
│   ├── config.py                # output root and API-mode defaults
│   ├── modules/
│   │   ├── subdomains.py        # subfinder, assetfinder, crt.sh
│   │   ├── dns_analysis.py      # resolution, apex records, wildcard, CNAME inspection
│   │   ├── takeover_verification.py
│   │   ├── http_probe.py        # httpx + TLS certificate SAN harvesting
│   │   └── api/                 # API discovery mode (scope, client, discovery, reporting)
│   └── utils/
│       ├── execution_status.py  # per-module status tracking
│       ├── intelligence.py      # host merge, technologies, signals
│       ├── output_manager.py    # on-disk layout
│       └── validator.py         # target validation
├── tests/
├── requirements.txt
└── README.md
```

## Limitations

- External tools and their output formats are upstream dependencies; flag or format changes may require parser updates.
- Active takeover verification covers 20 curated providers. New or regional providers may not be recognized.
- Subzy output parsing is intentionally conservative and may miss nonstandard findings.
- API black-box discovery uses a small fixed path/resource set, not a wordlist; it is not a directory brute-forcer.
- Certificate SAN harvesting connects to port `443` with `openssl s_client`; hosts serving certificates on other ports are not covered.
- ReconX does not exploit findings. It is a reconnaissance and discovery tool, not a vulnerability scanner.

## Disclaimer

ReconX is intended for legitimate security testing, bug bounty programs, and educational use. Only scan systems you own or have explicit permission to assess. The maintainers are not responsible for misuse or for any damage caused by this tool. Always follow the scope and rules of the program you are participating in.
