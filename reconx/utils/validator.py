import re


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
