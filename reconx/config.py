from pathlib import Path

# Root folder for all scan output.
# Per-target layout: OUTPUT_ROOT/<domain>/{subdomains,dns,http}/
# Override at runtime with: reconx -d <domain> --output-dir <path>
OUTPUT_ROOT = Path("output")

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
