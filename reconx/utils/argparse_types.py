"""Reusable argparse validators shared by every ReconX command.

Numeric options are rejected at parse time instead of reaching a module
with a nonsensical value (negative workers, zero timeout, ...).
"""

from __future__ import annotations

import argparse


def bounded_int(minimum, maximum, label):
    def parse(value):
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError(
                f"{label} must be an integer"
            ) from None
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(
                f"{label} must be between {minimum} and {maximum}"
            )
        return number

    return parse


def port_list(value):
    """Parse ``443,8443`` into a deduplicated tuple of valid ports."""
    ports = []
    for part in str(value).split(","):
        part = part.strip()
        if not part:
            continue
        try:
            number = int(part)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError(
                "cert-san-ports must be comma-separated integers"
            ) from None
        if not 1 <= number <= 65535:
            raise argparse.ArgumentTypeError(
                "cert-san-ports values must be between 1 and 65535")
        if number not in ports:
            ports.append(number)
    if not ports:
        raise argparse.ArgumentTypeError(
            "cert-san-ports must name at least one port")
    return tuple(ports)


def bounded_float(minimum, maximum, label):
    def parse(value):
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError(
                f"{label} must be a number"
            ) from None
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(
                f"{label} must be between {minimum:g} and {maximum:g}"
            )
        return number

    return parse
