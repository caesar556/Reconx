import re
from pathlib import Path


def validate_target(target: str) -> bool:
    """
    Validate a domain name.
    Returns True if valid, otherwise False.
    """

    if not target:
        return False

    target = target.strip().lower()

    if len(target) > 253:
        return False

    if target.startswith("http://") or target.startswith("https://"):
        return False

    if "/" in target or ":" in target:
        return False

    pattern = r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"

    return bool(re.match(pattern, target))


def normalize_domain_entry(entry: str) -> str:
    """Normalize one scope-file entry to a bare domain (best effort).

    Scope files in the wild mix bare domains with URLs, ports, wildcard
    prefixes and trailing dots (``*.example.com``, ``https://example.com/``,
    ``example.com:8443``). Returns the normalized candidate; callers must
    still run it through :func:`validate_target`.
    """
    value = entry.strip().lower()
    # Drop a trailing inline comment and surrounding quotes.
    value = value.split("#", 1)[0].strip().strip("\"'")
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.removeprefix("*.")
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in value:  # drop any userinfo in a pasted URL
        value = value.rsplit("@", 1)[1]
    value = value.split(":", 1)[0]  # drop port
    return value.rstrip(".")


def parse_domain_list(text: str) -> tuple[list[str], list[str]]:
    """Parse scope-file text into ``(valid_domains, invalid_entries)``.

    One domain per line; blank lines and ``#`` comments are ignored,
    duplicates are dropped keeping first-seen order, and URLs/wildcard
    entries are normalized via :func:`normalize_domain_entry`.
    """
    domains: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        candidate = normalize_domain_entry(line)
        if candidate and candidate not in seen and validate_target(candidate):
            seen.add(candidate)
            domains.append(candidate)
        elif candidate not in seen:
            invalid.append(line)
    return domains, invalid


def load_domain_list(path) -> tuple[list[str], list[str]]:
    """Load and parse a domain-list file.

    Raises:
        FileNotFoundError: the path does not exist or is not a file.
        ValueError: the file is unreadable or contains no valid domains.
    """
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise FileNotFoundError(f"Domain list file not found: {path}")
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as error:
        raise ValueError(f"Could not read domain list file {path}: {error}") from error
    domains, invalid = parse_domain_list(text)
    if not domains:
        raise ValueError(f"No valid domains found in domain list file: {path}")
    return domains, invalid
