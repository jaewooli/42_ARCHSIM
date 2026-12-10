"""Shared security, protocol, OS, and anti-leak guardrails across archsim."""

from __future__ import annotations

import re

THREAT_LEAK_MARKERS: tuple[str, ...] = (
    "_comp",
    "ins_",
    "-hijacked-",
    "threat_ext_",
    "malicious",
    "attacker",
)

ANON_FORBIDDEN_PATH_TOKENS: tuple[str, ...] = (
    "orders",
    "profile",
    "checkout",
    "admin",
    "login",
    "account",
    "settings",
    "password",
    "token",
)

WIN_ONLY_MARKERS: tuple[str, ...] = (
    ".exe",
    "c:\\",
    "powershell",
    "pwsh",
    "cmd.exe",
)

UNIX_ONLY_MARKERS: tuple[str, ...] = (
    "/etc/",
    "/bin/",
    "/usr/",
    "/opt/",
    "/tmp/",
    "/home/",
    "/users/",
    "/applications/",
    "zsh ",
    "bash ",
)

RFC1035_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def has_leak_marker(value: str) -> bool:
    """Return True if value contains internal threat naming markers."""
    low = value.lower()
    return any(marker in low for marker in THREAT_LEAK_MARKERS)


def is_valid_rfc1035_domain(qname: str) -> bool:
    """Validate a DNS FQDN (supporting DSL placeholders) against RFC 1035 label and length limits."""
    expanded = (
        qname.replace("{domain}", "example.com")
        .replace("{service}", "api")
        .replace("{user}", "user")
        .strip(".")
        .lower()
    )
    if not expanded or len(expanded) > 253 or "." not in expanded:
        return False
    return all(RFC1035_LABEL_RE.fullmatch(lbl) for lbl in expanded.split("."))
