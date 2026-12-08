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
