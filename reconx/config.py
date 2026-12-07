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
