"""Validation of individual indicator values.

Regular expressions only *find candidates*; these functions decide whether a
candidate is really an indicator. Each validator returns either a normalised
``Indicator`` or raises ``InvalidIndicator`` with a human-readable reason that
is shown to the analyst.
"""

from __future__ import annotations

import ipaddress
import re

from cybersentinel.ioc.models import Indicator, IndicatorType, IPScope


class InvalidIndicator(ValueError):
    """The candidate is not a valid indicator of the expected type."""


HASH_LENGTHS: dict[int, IndicatorType] = {
    32: IndicatorType.MD5,
    40: IndicatorType.SHA1,
    64: IndicatorType.SHA256,
}

_HEX = re.compile(r"^[0-9a-f]+$")
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")

# Filename extensions that regularly appear in command lines and messages
# ("powershell.exe", "out.dmp"). Text like "payload.exe" is far more likely a
# file than a domain, so free-text candidates ending in these are rejected.
# Some (zip, mov, sh, py, ps) ARE real TLDs; a value in a structured "domain"
# field is therefore still accepted (see ``validate_domain(strict=False)``).
# Country-code TLDs that are also extensions (.pl, .md, .cs) are deliberately
# NOT listed: rejecting every Polish domain would be a worse error.
FILE_EXTENSION_TLDS = frozenset(
    {
        "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse",
        "hta", "lnk", "msi", "jar", "py", "sh", "php", "asp", "aspx", "jsp", "txt",
        "log", "csv", "json", "xml", "yml", "yaml", "ini", "cfg", "conf", "dat",
        "tmp", "bak", "dmp", "evtx", "etl", "pdf", "doc", "docx", "docm", "xls",
        "xlsx", "xlsm", "ppt", "pptx", "rtf", "zip", "rar", "gz", "tar", "iso",
        "img", "vhd", "png", "jpg", "jpeg", "gif", "bmp", "mov", "mp4", "mp3",
        "wav", "html", "htm", "db", "sqlite",
        # Raw dumps/payloads, e.g. "comsvcs.dll, MiniDump <pid> C:\Temp\l.bin".
        # Found by the evaluation: "l.bin" was extracted as a domain.
        "bin", "raw",
    }
)  # fmt: skip

# Suffixes reserved for private networks: never resolvable on the internet,
# so not useful as threat-intelligence indicators (the host field already
# captures internal machines for correlation).
INTERNAL_TLDS = frozenset({"local", "lan", "internal", "localdomain", "home", "corp"})

_IP_SCOPE_CHECKS: tuple[tuple[str, IPScope], ...] = (
    ("is_loopback", IPScope.LOOPBACK),
    ("is_link_local", IPScope.LINK_LOCAL),
    ("is_multicast", IPScope.MULTICAST),
)
_DOCUMENTATION_NETS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


def ip_scope(address: ipaddress.IPv4Address) -> IPScope:
    for attribute, scope in _IP_SCOPE_CHECKS:
        if getattr(address, attribute):
            return scope
    if any(address in net for net in _DOCUMENTATION_NETS):
        return IPScope.DOCUMENTATION
    # Check "reserved" before "private": Python's is_private means "not
    # globally reachable", which also covers the reserved 240.0.0.0/4 block.
    if address.is_reserved:
        return IPScope.RESERVED
    if address.is_global:
        return IPScope.GLOBAL
    if address.is_private:
        return IPScope.PRIVATE
    return IPScope.RESERVED


def validate_ipv4(candidate: str) -> Indicator:
    """Validate with the standard library, which also rejects leading zeros
    (``010.1.1.1`` is ambiguous: decimal 10 or octal 8?)."""
    try:
        address = ipaddress.IPv4Address(candidate.strip())
    except ValueError as exc:
        raise InvalidIndicator("not a valid IPv4 address") from exc
    if address.is_unspecified:
        raise InvalidIndicator("0.0.0.0 is a placeholder, not an indicator")
    return Indicator(type=IndicatorType.IPV4, value=str(address), ip_scope=ip_scope(address))


def validate_domain(candidate: str, *, strict: bool = True) -> Indicator:
    """Validate a hostname against DNS label rules.

    Args:
        strict: reject names whose last label looks like a file extension.
            Used for free text; structured ``domain`` fields pass ``False``.
    """
    name = candidate.strip().lower().rstrip(".")
    if not name or len(name) > 253:
        raise InvalidIndicator("domain length must be 1-253 characters")
    labels = name.split(".")
    if len(labels) < 2:
        raise InvalidIndicator("domain must have at least two labels")
    if not all(_LABEL.match(label) for label in labels):
        raise InvalidIndicator("domain label has invalid characters or length")
    tld = labels[-1]
    # Extension check first: for "a.ps1" it is the more useful explanation.
    if strict and tld in FILE_EXTENSION_TLDS:
        raise InvalidIndicator(f"'.{tld}' looks like a file extension, not a domain")
    if not _TLD.match(tld):
        raise InvalidIndicator("top-level label must be alphabetic (or punycode)")
    if tld in INTERNAL_TLDS:
        raise InvalidIndicator(f"'.{tld}' is an internal-only suffix, not a public domain")
    return Indicator(type=IndicatorType.DOMAIN, value=name)


def validate_hash(candidate: str) -> Indicator:
    """Identify MD5/SHA-1/SHA-256 by length after checking it is pure hex.

    Length is the only signal available, so a 32-hex-character value is
    reported as MD5 even though other 128-bit identifiers (e.g. GUIDs written
    without dashes) look identical.
    """
    value = candidate.strip().lower()
    if not _HEX.match(value):
        raise InvalidIndicator("hash must contain only hexadecimal characters")
    if len(value) not in HASH_LENGTHS:
        raise InvalidIndicator("hash length must be 32 (MD5), 40 (SHA-1) or 64 (SHA-256)")
    if len(set(value)) == 1:
        raise InvalidIndicator("hash is a placeholder (single repeated character)")
    return Indicator(type=HASH_LENGTHS[len(value)], value=value)
