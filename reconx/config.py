from pathlib import Path

# Root folder for all scan output.
# Per-target layout: OUTPUT_ROOT/<domain>/{subdomains,dns,http}/
# Override at runtime with: reconx -d <domain> --output-dir <path>
OUTPUT_ROOT = Path("output")

# Domain reconnaissance defaults. CLI flags override these.
SUBDOMAIN_DEFAULT_TIMEOUT = 300.0
CRTSH_DEFAULT_TIMEOUT = 120.0
CRTSH_MAX_BYTES = 16_000_000
CRTSH_ATTEMPTS = 3
CRTSH_RETRY_DELAY = 2.0
DNS_DEFAULT_WORKERS = 50
DNS_DEFAULT_TIMEOUT = 3.0
DNS_DEFAULT_LIFETIME = 5.0
HTTPX_DEFAULT_BATCH_SIZE = 100
HTTPX_DEFAULT_TIMEOUT = 600.0
CERT_SAN_DEFAULT_WORKERS = 20
CERT_SAN_DEFAULT_LIMIT = 0  # 0 = no limit (existing behavior)
# Multi-domain scans (domain list resolving to >1 domain): whole-domain
# pipelines run concurrently in one invocation instead of one domain
# after another. Applies only to lists; a single domain always runs
# once. --jobs 1 restores the sequential behavior.
DOMAIN_LIST_DEFAULT_JOBS = 4
DOMAIN_SCAN_MAX_JOBS = 20

# API Mode defaults (reconx api). CLI flags override these.
API_DEFAULT_MAX_REQUESTS = 100
API_DEFAULT_TIMEOUT = 10.0
API_DEFAULT_DELAY = 0.5
API_DEFAULT_MAX_RESPONSE_BYTES = 1_000_000

# Web Asset Discovery defaults (reconx web). CLI flags override these.
WEB_DEFAULT_MAX_REQUESTS = 300
WEB_DEFAULT_TIMEOUT = 10.0
WEB_DEFAULT_DELAY = 0.5
WEB_DEFAULT_DEPTH = 2
WEB_DEFAULT_MAX_PAGES = 100
WEB_DEFAULT_MAX_JS_FILES = 80
WEB_DEFAULT_MAX_SITEMAPS = 30
WEB_DEFAULT_CONCURRENCY = 5
