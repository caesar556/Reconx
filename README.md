# ReconX

Automated reconnaissance for bug bounty and authorized security testing: subdomain enumeration, DNS intelligence, subdomain takeover verification, HTTP probing, certificate SAN harvesting, safe API discovery, and static web/JavaScript asset discovery.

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
- **Static JavaScript mining, never execution** — endpoints, routes and secret indicators are extracted from source text; no browser, no JavaScript runtime, no exploitation.

## Features

### Domain reconnaissance

- **Three-source subdomain enumeration** — Subfinder, Assetfinder, and crt.sh Certificate Transparency logs run concurrently under a bounded worker pool and are merged/deduplicated in Python. One failing source produces a `PARTIAL` result instead of aborting the run.
- **Concurrent multi-domain scans** — a scope file (`-d file.txt` / `--domain-list`) scans all listed domains in one invocation with whole per-domain pipelines running concurrently (`--jobs`, default 4; `--jobs 1` = sequential), each into its own `output/<domain>/` with identical artifacts.
- **DNS analysis** — A/AAAA/CNAME resolution with failure classification (`NXDOMAIN`, `SERVFAIL`, `REFUSED`, `TIMEOUT`, `NO_ANSWER`, `OTHER`), apex `NS`/`MX`/`TXT`/`SOA`/`CAA` records, and wildcard DNS detection.
- **Dangling CNAME detection** — every distinct CNAME target is resolved once, retried after transient failures, and only an `NXDOMAIN` target is treated as potentially dangling.
- **Subdomain takeover checks** — Subzy fingerprint matching followed by independent, read-only HTTP(S) verification against 27 curated provider fingerprints from a data-driven database (`takeover_providers.json`, replaceable per-provider via `--takeover-providers-file` or `RECONX_TAKEOVER_PROVIDERS_FILE`).
- **HTTP probing** — `httpx` in configurable batches, collecting URL, status code, page title, and detected technologies.
- **TLS certificate SAN harvesting** — SAN names are pulled from certificates served by live HTTPS hosts, with provenance and scope validation. Worker count and the number of certificates processed are bounded and configurable, harvesting can be disabled, and results from one failed certificate never discard the others.
- **Host intelligence** — one merged record per hostname combining discovery sources, DNS records, HTTP responses, technologies, and certificate data. Certificate provenance is indexed once instead of rescanning every SAN per host.
- **Interesting-host shortlist** — hosts with concrete review signals (auth walls, admin titles, redirects, legacy versions, certificate-only discoveries).
- **Structured output** — raw tool output plus JSON artifacts and a run summary with per-module status and timing.

### API discovery mode

- **Hybrid discovery** — local OpenAPI/Swagger and Postman files, public documentation locations, safe documented `GET` probes, and a conservative black-box path set.
- **Response intelligence** — endpoint inventory, parameters, schemas, authentication schemes, and evidence provenance.
- **Safety controls** — `GET`/`HEAD` only, strict scope and redirect validation, request budget, per-request delay, consecutive-`429` stop, TLS verification on by default.
- **Token handling** — Bearer tokens are read from an environment variable and are never printed, logged, or written to reports.
- **Reports** — JSON and Markdown.

### Web asset discovery and JavaScript mining

- **robots.txt intelligence** — Allow/Disallow/Sitemap/Crawl-delay parsing with per-user-agent groups, path normalization and deduplication (`admin`, `//admin`, `/%61dmin` collapse to one entry; wildcards/`$` anchors preserved), duplicate and conflict diagnostics, and interesting-path tags. Rules are marked `evidence_only`/`verified: false` — intelligence about intent, never authorization and never proof a path exists. Only the explicit target scope authorizes requests.
- **Sitemap discovery** — conventional locations, `robots.txt` declarations, `urlset` and `sitemapindex` documents, nested indexes, gzip files, `lastmod`/`changefreq`/`priority`, deduplication and path clustering. DTDs and external entities are rejected.
- **security.txt validation** — checks `/.well-known/security.txt` before `/security.txt`, validates required fields and expiration, and redacts contact values.
- **Crawling** — a native, scope-checked breadth-first crawler plus optional [Katana](https://github.com/projectdiscovery/katana) enrichment. When both run, they overlap under a split page budget, and Katana is routed through a local **rate-limiting egress proxy** (loopback-only) so both engines draw from one shared hard request budget (`max_requests`) enforced by a single coordinator — see "Request budgets" under Limitations for the exact model, including the HTTPS-tunnel caveat. Neither engine can double the crawl. Neither engine executes JavaScript or submits forms.
- **JavaScript collection** — external script tags, inline code, `modulepreload`, Katana/sitemap seeds, and static `import`/`require`/worker references, with page provenance and hashed/versioned filename detection. jsluice URL and secret extraction run concurrently over the same downloaded files.
- **Endpoint and route extraction** — `fetch`, `axios` (including `axios.create` instance bases and object forms), XHR, jQuery (`$.get`/`$.ajax` included), `sendBeacon`, WebSocket/Socket.IO, configuration objects and route declarations (React/Vue/Angular shapes, `<Link>`, array navigation); REST/GraphQL/WebSocket classification; variable/concat/env-based URLs are resolved from same-file constants or marked unresolved with their variable names.
- **Secret indicators** — provider patterns (AWS, GitHub/GitLab, Slack incl. webhooks, Stripe incl. webhook secrets, SendGrid, Twilio, PyPI, Google OAuth, JWT, PEM keys, Azure, npm) plus context-aware heuristics with confidence scores, line numbers and redacted context snippets. Values are redacted everywhere; public identifiers are labelled separately and credentials are never validated or used.
- **Correlation** — page → script → endpoint/route/indicator relationships, including endpoints shared by multiple bundles.
- **Reports** — JSON, Markdown and a concise terminal summary.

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

Passing `--web` to a domain scan inserts an optional phase after HTTP probing. Host intelligence and `run_summary.json` still run afterwards.

Web discovery also works as a standalone command:

```
target ─▶ robots.txt ─▶ sitemaps ─▶ security.txt ─▶ crawl ─▶ JavaScript collection ─▶ static analysis ─▶ correlation ─▶ JSON + Markdown
```

Katana and jsluice are optional enrichment layers: the native crawler and analyzers remain the canonical path, and unsupported tools are skipped gracefully.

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
| `katana` | External binary | Additional URL discovery for web mode | Optional |
| `jsluice` | External binary | Additional JavaScript URL/secret extraction | Optional |
| `openssl` | System binary | Certificate SAN harvesting | Recommended |

A missing binary is handled gracefully: the affected capability is skipped or reported as failed, and the remaining phases continue. Install the tools for complete results.

Web mode uses only the Python standard library for parsing and analysis; Katana and jsluice add coverage but are not required. jsluice is invoked as a subprocess and its output is parsed as JSONL; the native analyzers always run.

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
python -m reconx web --help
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
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/BishopFox/jsluice/cmd/jsluice@latest
```

Upstream projects:

- Subfinder — <https://github.com/projectdiscovery/subfinder>
- Assetfinder — <https://github.com/tomnomnom/assetfinder>
- httpx — <https://github.com/projectdiscovery/httpx>
- Subzy — <https://github.com/PentestPad/subzy>
- Katana — <https://github.com/projectdiscovery/katana>
- jsluice — <https://github.com/BishopFox/jsluice>

crt.sh is queried directly over HTTPS; no external binary is needed.

## Quick start

```bash
# Full reconnaissance pipeline
python -m reconx -d example.com

# Scan every domain in a scope file (one domain per line)
python -m reconx -d scope.txt

# Standalone web asset and JavaScript discovery
python -m reconx web https://example.com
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

The target must be a bare domain name (no scheme, port, or path), for example `example.com`. Alternatively, `-d` accepts a `.txt` file (or use `--domain-list`/`-dl`): one domain per line, and every domain is scanned in the same run into `output/<domain>/` — whole per-domain pipelines run concurrently (bounded by `--jobs`, default 4 for a list) instead of one domain after another. `--jobs 1` restores sequential one-after-another scanning. Blank lines and `#` comments are ignored, duplicates are dropped, and `https://host/`, `*.host`, and `host:port` entries are normalized to the bare domain; invalid entries are reported and skipped. A missing or empty file is an error.

| Flag | Description |
| --- | --- |
| `-d, --domain` | Target domain to scan, or a `.txt` scope file (one domain per line); all listed domains scan in one run (see `--jobs`). Required unless `--domain-list` is given |
| `-dl, --domain-list` | Text file with one in-scope domain per line (same format as `-d file.txt`). Mutually exclusive with `-d` |
| `-j, --jobs` | Concurrent whole-domain scans for a multi-domain list (default: `4` for a list; `1` = sequential). Each worker runs the full pipeline, so external-tool/DNS/HTTP load scales with N — lower `--dns-workers`/`--cert-san-workers` if you raise it |
| `-o, --output-dir` | Output root directory; the target domain is appended as a subdirectory (default: `output/`) |
| `--clean` | Remove this target's existing output under the output root before scanning. Paths are validated; other targets are preserved. Off by default. |
| `--sources` | Comma-separated passive sources: `subfinder`, `assetfinder`, `crtsh` (default: all). Sources run concurrently. |
| `--dns-workers` | Concurrent DNS workers (default: `50`) |
| `--dns-timeout` | Per-query DNS timeout in seconds (default: `3`) |
| `--httpx-batch-size` | Hosts per httpx subprocess (default: `100`) |
| `--httpx-timeout` | Per-batch httpx timeout in seconds (default: `600`) |
| `--skip-cert-sans` | Skip TLS certificate SAN harvesting |
| `--cert-san-workers` | Concurrent certificate workers (default: `20`) |
| `--cert-san-limit` | Maximum certificates (hosts) processed; `0` means unlimited (default: `0`) |
| `--cert-san-ports` | Comma-separated TLS ports for certificate SAN harvesting (default: `443`). Additional ports are contacted only when explicitly listed. Coverage (processed/skipped/failed certificates) is reported separately from SAN yield in `run_summary.json`. |
| `--version` | Print the version and exit |
| `--skip-dns` | Skip DNS analysis and Subzy. HTTP probing still runs on the enumerated subdomains. |
| `--skip-subzy` | Run DNS analysis but skip the Subzy fingerprint check. |
| `--skip-active-takeover` | Run DNS analysis and Subzy but skip active takeover verification. Candidates are recorded as skipped. |
| `--takeover-providers-file` | External takeover provider-signature JSON; entries replace bundled providers by name (env var `RECONX_TAKEOVER_PROVIDERS_FILE` also works). Malformed files fall back to the bundled database and are recorded in the DNS summary. |
| `--web` | After HTTP probing, run web asset and JavaScript discovery on the live hosts. Off by default. |
| `--web-max-requests` | Request budget for the web phase (default: `300`). |
| `--web-depth` | Crawl depth for the web phase (default: `2`). |
| `--web-max-pages` | Maximum pages crawled in the web phase (default: `100`). |
| `--web-max-js-files` | Maximum JavaScript files fetched in the web phase (default: `80`). |
| `--web-timeout` | Per-request timeout for the web phase (default: `10`). |
| `--web-delay` | Global delay between web requests (default: `0.5`). |
| `--web-concurrency` | Concurrent web fetchers (default: `5`). |
| `--web-max-sitemaps` | Maximum sitemap files in the web phase (default: `30`). |
| `--web-no-katana` | Disable Katana enrichment in the web phase. |
| `--web-no-jsluice` | Disable jsluice enrichment in the web phase. |

Examples:

```bash
# Standard run
python -m reconx -d example.com

# Scope file: scan every domain listed in scope.txt (concurrently, --jobs 4 by default)
python -m reconx -d scope.txt

# Same, with 8 domains in flight at once (heavier load), or --jobs 1 for sequential
python -m reconx -d scope.txt --jobs 8

# Same, with the explicit flag
python -m reconx --domain-list scope.txt

# Write results under a custom root
python -m reconx -d example.com -o /tmp/recon

# HTTP probing only (subdomain enumeration + httpx)
python -m reconx -d example.com --skip-dns

# Faster takeover triage without active HTTP verification
python -m reconx -d example.com --skip-active-takeover

# Add web asset and JavaScript discovery to the domain pipeline
python -m reconx -d example.com --web --web-depth 2 --web-max-pages 100

# Use only the native web engine (no Katana, no jsluice)
python -m reconx -d example.com --web --web-no-katana --web-no-jsluice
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
| `--output` | Output directory or report file path (default: `output/<host>/api/`); `-o` is an alias |
| `--format` | `json`, `markdown`, or `both` (default: `both`) |
| `--token-env` | Environment variable holding an authorized Bearer token (never printed) |
| `--paths-file` | Text file with one extra API resource path per line (e.g. `admin/users`); unioned with the built-in categorized dictionary and still bounded by `--max-requests`. File-sourced finds are labelled `paths_file` in the report. |
| `--no-builtin-paths` | Skip the built-in common-path dictionary; only `--paths-file` resources are probed in black-box mode. |
| `--harvest-links` | Opt-in: also fetch the base page, `robots.txt`/sitemaps and up to 10 linked JavaScript files to harvest candidate routes (same request budget/scope; labelled `harvest`). Off by default. |
| `--insecure` | Disable TLS verification (not recommended) |
| `--version` | Print the version and exit |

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

### Web asset discovery mode

```bash
python -m reconx web <domain|url> [options]
```

Web mode is a standalone, scope-restricted pipeline: robots.txt, sitemaps, security.txt, crawling, static JavaScript collection/analysis, correlation and reports. It can also be enabled inside a domain scan with `--web`.

A bare domain expands to the apex plus subdomains over `http` and `https`, on any port. An explicit URL is scoped to that exact host unless subdomain expansion is explicitly allowed. The initial private/loopback target is allowed only when it is the URL you provided.

| Flag | Description |
| --- | --- |
| `target` | Bare domain or explicit `http(s)` URL (**required**) |
| `--seed` | Extra in-scope seed URL; repeatable |
| `--max-requests` | Hard HTTP request budget (default: `300`) |
| `--timeout` | Per-request timeout in seconds (default: `10`) |
| `--delay` | Global delay between requests in seconds (default: `0.5`) |
| `--depth` | Crawl depth (default: `2`) |
| `--max-pages` | Maximum pages crawled (default: `100`) |
| `--max-js-files` | Maximum external JavaScript files fetched (default: `80`) |
| `--max-sitemaps` | Maximum sitemap files fetched (default: `30`) |
| `--concurrency` | Concurrent fetchers (default: `5`) |
| `--no-subdomains` | Restrict scope to the exact target host |
| `--no-katana` | Use only the native crawler |
| `--no-jsluice` | Use only the native JavaScript analyzers |
| `--output` | Output directory or report file path (default: `output/<host>/web/`); `-o` is an alias |
| `--format` | `json`, `markdown`, or `both` (default: `both`) |
| `--insecure` | Disable TLS verification (not recommended) |
| `--version` | Print the version and exit |

Examples:

```bash
# Standard web discovery on a domain (apex + subdomains)
python -m reconx web example.com

# Deeper crawl with a larger budget
python -m reconx web https://app.example.com \
  --depth 3 --max-pages 200 --max-requests 500

# Add an in-scope seed and use only the native engines
python -m reconx web example.com \
  --seed https://api.example.com \
  --no-katana --no-jsluice --format json

# Local development target (explicit private target is allowed)
python -m reconx web http://127.0.0.1:8080 --no-subdomains --delay 0
```

The command exits `0` when the scan completes, `1` when the overall status is `FAILED` or the run cannot write reports, and `2` for an invalid target.

#### Web mode safety model

- **Scope is explicit.** A bare domain covers the apex and its subdomains over `http`/`https` on any port. An explicit URL covers that exact host unless subdomains are enabled. Embedded credentials and ambiguous/encoded path separators are rejected.
- **Private destinations are blocked.** Subdomains that resolve to loopback, link-local, or private addresses are refused, so a name cannot be used as an SSRF pivot. Only an explicitly provided private target is reachable.
- **Every redirect hop is validated.** A redirect that leaves scope is blocked and recorded, never followed.
- **Safe methods only.** The shared client refuses anything except `GET`/`HEAD`. Forms are not submitted, credentials are not guessed, and JavaScript is never executed.
- **Requests are bounded and paced.** The budget is a hard cap. Response size, timeout, delay, concurrency and page/JS/sitemap limits are all enforced; URLs are deduplicated before fetching. Web fetchers share one reservation-based global pacer, so `--delay` is a target-level rate limit rather than a per-thread one.
- **External tools are untrusted.** Katana output is re-validated against scope and out-of-scope URLs are dropped. jsluice runs under a timeout with its URL and secret operations bounded to two concurrent processes, and its JSONL is parsed defensively. Missing binaries are reported as unavailable, not installed automatically.
- **Secrets are evidence only.** Values and security.txt contacts are redacted before they reach findings, logs or reports. No credential is authenticated, validated against a provider, or used to access anything.
- **No exploitation.** Findings are evidence collected from public resources. No vulnerability is claimed and no intrusive action is attempted.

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
    │   ├── dns.md                    # readable DNS report: summary, apex,
    │   │                             #   resolved hosts, unresolved hosts
    │   │                             #   grouped by failure reason, CNAME/
    │   │                             #   dangling, takeover candidates, Subzy
    │   ├── dns.json                  # same data, sectioned + sorted
    │   │                             #   (summary, apex_records, resolved,
    │   │                             #   unresolved, cname, dangling,
    │   │                             #   takeover_candidates, subzy)
    │   └── subzy_raw.txt             # Subzy full raw stdout (+ stderr tail)
    ├── http/
    │   ├── live_hosts.txt
    │   ├── httpx.json
    │   ├── cert_sans.txt
    │   ├── cert_sans.json            # SANs with provenance
    │   ├── interesting_hosts.txt
    │   └── interesting_hosts.json    # REVIEW hosts with reasons
    ├── web/                          # present when --web is used
    │   ├── web_report.json           # full web/JS report (every record)
    │   └── web_report.md             # complete readable report; Katana and
    │                                 #   jsluice are sections of it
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

All JSON artifacts are written with 2-space indentation, including `run_summary.json`.

Start with `dns/dns.md` for DNS (unresolved hosts are grouped by failure reason) and `web/web_report.md` for web discovery — both render **every** record; nothing is truncated to a sample. `dns.json` and `web_report.json` carry the same complete data for tooling. On rerun, the superseded per-topic DNS JSON files and standalone Katana/jsluice Markdown files are removed so they can never be mistaken for current output.

### Artifact manifest

`run_summary.json` contains an `artifacts` list. Each entry has a path relative to the scan output root and a status:

| Status | Meaning |
| --- | --- |
| `generated` | The file exists and belongs to this run |
| `failed` | The owning module failed; any file is not current output |
| `skipped` | The owning module did not run in this scan |
| `unavailable` | The module ran but the optional artifact was not produced (missing tool, no input, ...) |

HTTP artifacts from a failed HTTPX phase are deleted rather than left behind, so a previous scan's `httpx.json`, `live_hosts.txt` or certificate files can never appear as current results. The `web/` directory is only created when web mode is enabled.

Standalone `python -m reconx web` writes the same reports, by default under `output/<host>/web/`. Katana and jsluice results are full sections of `web_report.md` (and `tools.katana`/`tools.jsluice` in the JSON), including an explicit "not used" status when a tool was disabled or is not installed — there are no separate tool report files. A single-file `--output path/report.md` writes just that file (plus its JSON sibling when `--format both`).

The web report contains:

- target, scope, budget, timestamps, request count and per-stage statuses;
- robots.txt groups, allow/disallow rules, sitemap declarations, duplicates and conflicts;
- sitemap files, entries, deduplicated URLs, path clusters and interesting URLs;
- security.txt validation results with redacted contacts;
- crawl pages with status, depth, source page, title, links and framework hints;
- JavaScript resource metadata and discovery provenance (never raw file content);
- endpoints with methods, tags, confidence, dynamic/unresolved markers and occurrences;
- routes, framework evidence, referenced domains and source maps;
- redacted secret indicators, public identifiers and other indicators;
- page → script → endpoint/route/indicator correlation;
- complete Katana and jsluice sections with the tool's own URLs, endpoints, secret indicators, scope-filtering statistics and errors;
- errors and limitations, plus the exact files written.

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

Every module reports one of five statuses in `run_summary.json`:

| Status | Meaning |
| --- | --- |
| `COMPLETED` | Finished successfully |
| `PARTIAL` | Finished, but one or more sub-sources failed, parsing was partial, or the work was cut short |
| `FAILED` | Did not complete; the error is preserved |
| `SKIPPED` | Intentionally not run, or no actionable targets |
| `DEGRADED` | Finished via fallback engines, but an optional tool was unavailable (e.g. `katana`/`jsluice` entries in web mode) |

A module that started but never finished is reported as `PARTIAL`, never as success. Entries may also carry a `details` object (for example the detected external-tool version and malformed-line counts), and the process exit code is unchanged: it remains `0` unless the scan itself raises, even when a module is `FAILED`/`PARTIAL` — check `run_summary.json` for the truthful per-module outcome.

## Design principles

- **Evidence over assumptions.** Versions are never inferred; a technology without a detected version is not flagged as legacy.
- **Partial failure is explicit.** `run_summary.json` keeps per-module errors so a degraded run is distinguishable from a clean one.
- **Failures do not reuse old artifacts.** Stale `httpx.json`, `cert_sans.json`, or subdomain source files are ignored or removed when their phase fails.
- **Subzy findings are leads.** A Subzy match is recorded as `NEEDS_MANUAL_VALIDATION`; confirmation comes only from the active provider check.
- **Wildcard DNS is surfaced.** When random subdomains resolve, the summary warns that host counts may be inflated.
- **API inventory is reconciled with reality.** A documented endpoint that returns `404` is recorded as `DOCUMENTED_BUT_404` and is not presented as confirmed.
- **Soft-404s do not inflate the API inventory.** Black-box probing establishes a baseline from a random nonexistent path, and candidates indistinguishable from that baseline are discarded.
- **Concurrency is always bounded.** Source enumeration, DNS workers, certificate workers, crawlers, web fetchers and jsluice operations each have an explicit cap; local CPU work is parallelized without consuming target request capacity.

## Testing

The test suite uses only the Python standard library (`unittest`):

```bash
python -m unittest discover -s tests -v
```

All 435 tests pass. No third-party network traffic is generated; integration tests use a real HTTP socket bound to `127.0.0.1`.

Offline before/after measurements for the concurrency work can be reproduced with the harness in [`benchmarks/benchmark_core.py`](benchmarks/benchmark_core.py) (point it at two checkouts to compare).

The web test suites cover:

- asset parsing: robots.txt groups/diagnostics, sitemap `urlset`/index/gzip/unsafe XML, security.txt validation/redaction, HTML asset extraction;
- JavaScript mining: endpoint/route patterns, dynamic values, secret detection/redaction, jsluice parsing, collection deduplication, correlation;
- safety: scope, private-address/SSRF refusal, redirect blocking, safe methods, budget/response caps, pacing, out-of-scope discovery, Katana/jsluice failure modes;
- parser reliability: external-tool version probing, Subzy/httpx/subdomain-source fixtures (malformed, partial, nonzero-exit and timeout-salvage cases), `DEGRADED` optional-tool status;
- reporting: JSON/Markdown assembly, query/context sanitization, Katana/jsluice report generation, report file handling;
- integration: local robots/sitemaps/security.txt/pages/JS fixture, CLI options, domain-mode `--web` wiring.

## Project structure

```text
.
├── reconx/
│   ├── __main__.py              # CLI entry point and domain pipeline orchestration
│   ├── config.py                # output root and pipeline defaults
│   ├── domain_report.py         # domain run summary assembly and terminal report
│   ├── modules/
│   │   ├── subdomains.py        # subfinder, assetfinder, crt.sh
│   │   ├── dns_analysis.py      # resolution, apex records, wildcard, CNAME inspection
│   │   ├── takeover_verification.py
│   │   ├── takeover_providers.json # data-driven provider signatures (27)
│   │   ├── http_probe.py        # httpx + TLS certificate SAN harvesting
│   │   ├── api/                 # API discovery mode (scope, client, discovery, reporting)
│   │   └── web/                 # web asset discovery and JavaScript mining
│   │       ├── cli.py           # `reconx web` parser, progress UI and summary
│   │       ├── orchestrator.py  # pipeline coordinator and report assembly
│   │       ├── scope.py         # scope + SSRF enforcement
│   │       ├── urls.py          # URL normalization, classification, redaction
│   │       ├── http.py          # browser-like scoped HTTP client
│   │       ├── budget.py        # shared budget coordinator + rate-limiting proxy
│   │       ├── findings.py      # shared finding model
│   │       ├── robots.py        # robots.txt parser
│   │       ├── sitemaps.py      # sitemap discovery + secure XML parsing
│   │       ├── security_txt.py  # RFC 9116 discovery and validation
│   │       ├── assets.py        # HTML asset/framework extraction
│   │       ├── crawl.py         # native crawler + Katana integration
│   │       ├── reporting.py     # JSON assembly + sanitization
│   │       ├── markdown_report.py
│   │       ├── discovery/       # stage wrappers and report payload builders
│   │       └── js/              # JS collection, endpoints, routes, secrets, jsluice, correlation
│   └── utils/
│       ├── argparse_types.py    # shared numeric CLI validators
│       ├── execution_status.py  # per-module status tracking
│       ├── intelligence.py      # host merge, technologies, signals
│       ├── output_manager.py    # on-disk layout and safe target cleaning
│       ├── progress_ui.py       # shared Rich stage progress and logging
│       ├── tool_probe.py        # non-fatal external-tool version probes
│       └── validator.py         # target validation
├── benchmarks/
│   └── benchmark_core.py        # offline before/after harness
├── tests/
│   └── ...                      # unittest suites for domain, API and web pipelines
├── requirements.txt
└── README.md
```

### Web discovery files

Created for web asset discovery and JavaScript mining:

| Path | Responsibility |
| --- | --- |
| `reconx/modules/web/cli.py` | `reconx web` argument parser, banner and summary (progress rendering via `utils/progress_ui.py`) |
| `reconx/modules/web/orchestrator.py` | Pipeline coordination, stage statuses, overall status and report build |
| `reconx/modules/web/scope.py` | Scope expansion, private-address/SSRF refusal, redirect validation |
| `reconx/modules/web/urls.py` | URL normalization, path/tag classification, query/secret redaction |
| `reconx/modules/web/http.py` | `WebHttpClient`, built on the shared API transport with global pacing |
| `reconx/modules/web/findings.py` | Common finding schema, confidence handling and deduplication |
| `reconx/modules/web/robots.py` | robots.txt groups, directives, conflicts and interesting paths |
| `reconx/modules/web/sitemaps.py` | Sitemap URL/sitemapindex/gzip discovery and safe XML parsing |
| `reconx/modules/web/security_txt.py` | RFC 9116 discovery, field validation, expiration and contact redaction |
| `reconx/modules/web/assets.py` | Script/link/form extraction, framework hints, Next.js data |
| `reconx/modules/web/crawl.py` | Native breadth-first crawler and optional Katana subprocess |
| `reconx/modules/web/reporting.py` | Report assembly, endpoint/finding sanitization and file writing |
| `reconx/modules/web/markdown_report.py` | Markdown renderers for the main report and the Katana/jsluice reports |
| `reconx/modules/web/discovery/` | `common.py`, `asset_files.py`, `crawl_stage.py`, `js_stage.py`, `correlation_stage.py`, `report_payloads.py` |
| `reconx/modules/web/js/` | `collect.py`, `endpoints.py`, `routes.py`, `signals.py`, `text.py`, `extract.py`, `secrets.py`, `jsluice.py`, `correlation.py` |
| `tests/test_web_assets.py` | 16 robots/sitemap/security.txt/HTML tests |
| `tests/test_js_mining.py` | 14 endpoint/route/secret/jsluice/correlation tests |
| `tests/test_web_safety.py` | 17 scope/SSRF/redirect/budget/tool tests |
| `tests/test_web_reporting.py` | 12 report assembly/sanitization/tool-report/serialization tests |
| `tests/test_web_integration.py` | 8 local-HTTP, CLI and domain-mode wiring tests |

Existing files modified:

| Path | Change |
| --- | --- |
| `reconx/__main__.py` | `web` subcommand dispatch; `--web*` flags; web phase wiring; seed cleanup; `run_summary["web"]` |
| `reconx/config.py` | `WEB_DEFAULT_*` constants |
| `reconx/utils/output_manager.py` | `web_dir` creation and documentation |
| `reconx/modules/api/http_client.py` | Thread-safe request-slot reservation so web fetchers share global pacing |

## Limitations

- External tools and their output formats are upstream dependencies; flag or format changes may require parser updates.
- Active takeover verification covers 27 curated providers from the bundled `takeover_providers.json` database (signatures verified against the upstream can-i-take-over-xyz dataset; Vercel/Webflow are `medium`-confidence edge cases). Providers whose upstream model is NXDOMAIN-only (e.g. Azure Blob/Elastic Beanstalk) or whose fingerprint is too generic are intentionally excluded — a provider match alone never confirms a takeover. New or regional providers may not be recognized; operators can merge their own signatures via `--takeover-providers-file`.
- Subzy output parsing is intentionally conservative and may miss nonstandard findings. It validates parsed hostnames against the requested target set, preserves the tool's full stdout in `subzy_raw.txt`, and reports `PARTIAL` (with findings kept) when the process exits nonzero, times out, or emits an unrecognized format. Subzy's `--output` JSON mode wrote `null` in v1.2.0 despite findings, so text parsing remains the integration path.
- External-tool versions are probed non-fatally before use (recorded under each module's `details.tool` in `run_summary.json`); assetfinder and jsluice expose no version output, so they are recorded as available with an unknown version. Parser failures surface the tool's stderr tail and malformed-line counts instead of silently discarding output.
- API black-box discovery uses a categorized built-in dictionary (ops/identity/admin/data/query resources, probed resource-major across version prefixes so small budgets reach high-signal paths), not a wordlist; it is not a directory brute-forcer. `--paths-file` extends the dictionary under the same request budget, and `--harvest-links` (off by default) additionally harvests HTML/sitemap/JavaScript routes. Swagger-UI pages' embedded spec URLs are followed through the same scoped client.
- Web discovery is static: it cannot execute JavaScript, so runtime-generated URLs and client-side-only routes may be missed or marked `dynamic`/`unresolved`. Variable/concat/env-based URL construction is resolved only for same-file `const` bases (cross-file propagation and nested/multiline template literals are not handled); unknown bases stay symbolic (`${BASE}/users`) instead of being invented.
- Secret detection is heuristic. Values are redacted before reporting and are never validated against a provider, so both false positives and false negatives are possible.
- jsluice and Katana are optional. Their coverage differs from the native engines, and a missing binary degrades gracefully instead of being installed automatically.
- **Request budgets (web mode).** The `max_requests` budget is one shared hard cap: the native client reserves from a single coordinator, and Katana — a separate process — is routed through a loopback rate-limiting egress proxy (`-proxy`) that reserves from the same coordinator and scope-validates every destination host. Allocations are deterministic: earlier stages draw first on the native side; the crawl page budget is split between engines; Katana's allocated rate is `concurrency` requests/second, enforced by both the proxy token bucket and Katana's own `-rl` (set to the same value); native pacing remains the client delay slots; per-host concurrency is `--web-concurrency`. Consumption per engine is reported in `web_report.json` under `budget.shared_budget`. Caveat, stated plainly: HTTPS traffic reaches the proxy as `CONNECT` tunnels, so the proxy counts/rate-limits *connections*, not the requests inside them — inner-request volume on tunnels is bounded by Katana's `-rl`/`-mdp` and the page split, not by the proxy. Plain-HTTP traffic is counted per request by both engines. The proxy is a budget/scope choke point, not a MITM: it never decrypts traffic, binds loopback only, and lives for one crawl.
- Certificate SAN harvesting processes certificates (host:port endpoints), not SAN entries. `--cert-san-limit 0` keeps the previous unlimited behavior; a positive limit marks the certificate phase `PARTIAL` when it truncates work, and per-certificate openssl failures are counted separately (`failed`) and also degrade the phase to `PARTIAL`/`FAILED`. Ports beyond 443 are harvested only when listed in `--cert-san-ports`.
- robots.txt is parsed as intelligence and is not treated as an authorization boundary. Only explicit target scope, the request budget and the crawl limits constrain requests.
- Certificate SAN harvesting connects with `openssl s_client` to port `443` by default; other ports are covered only when explicitly listed via `--cert-san-ports` (no port scanning is performed).
- ReconX does not exploit findings. It is a reconnaissance and discovery tool, not a vulnerability scanner.

## Disclaimer

ReconX is intended for legitimate security testing, bug bounty programs, and educational use. Only scan systems you own or have explicit permission to assess. The maintainers are not responsible for misuse or for any damage caused by this tool. Always follow the scope and rules of the program you are participating in.
