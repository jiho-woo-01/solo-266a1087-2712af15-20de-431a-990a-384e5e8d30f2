"""Shared input validation / normalization for the proxy API."""

from __future__ import annotations

import ipaddress
import re

# Lenient DNS name: labels of letters/digits/underscore/hyphen, dots between.
# A trailing dot is accepted and stripped.  Max wire length 253.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.?$"
)


def normalize_domain(name: str) -> str:
    if name is None:
        raise ValueError("domain is required")
    value = str(name).strip()
    if not value:
        raise ValueError("domain must not be empty")
    if not _DOMAIN_RE.match(value):
        raise ValueError(f"invalid domain name: {name!r}")
    return value.strip(".").lower()


def validate_ip(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc
    return value


def validate_ip_list(values: list[str]) -> list[str]:
    if not values:
        raise ValueError("at least one A record address is required")
    return [validate_ip(v) for v in values]
