"""Canonical Workspace Target Whitelist policy validation & normalization.

Pure policy unit with no database, FastAPI, HTTP, or discovery-daemon imports.
Used to validate, normalize, classify, and diff IPv4/IPv6 addresses and CIDRs
for ``Workspace.target_whitelist``.

Threat model & design distinction vs ``app.core.url_policy``:
- ``url_policy`` defends against outbound HTTP SSRF and therefore blocks all
  RFC1918/private/CGNAT/ULA ranges.
- A workspace *network discovery* whitelist intentionally authorizes internal
  enterprise VLANs/subnets (RFC1918, CGNAT, IPv6 ULA) as well as explicitly
  scoped public IPv4/IPv6 ranges, while strictly blocking host-local/special
  infrastructure targets (loopback, unspecified, link-local / Cloud IMDS,
  multicast, broadcast, IPv4-mapped IPv6, NAT64, benchmarking), hostnames/URLs,
  non-canonical host bits, and overly broad prefix spans (< /16 IPv4, < /48 IPv6).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import ipaddress
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

MAX_WHITELIST_ENTRIES: int = 64
IPV4_MIN_PREFIX_LEN: int = 16
IPV6_MIN_PREFIX_LEN: int = 48
MAX_ENTRY_CHARS: int = 128

# Explicit tokens that must always be rejected before ipaddress parsing
_DISALLOWED_CHAR_PATTERN = re.compile(r"[\s,;*|?\\#\[\]<>\"'`@]")


class WhitelistErrorCode(str, Enum):
    """Stable machine-readable error codes for whitelist validation failures."""

    INVALID_WHITELIST_TARGET = "INVALID_WHITELIST_TARGET"
    NETWORK_TARGET_TOO_BROAD = "NETWORK_TARGET_TOO_BROAD"
    RESERVED_NETWORK_DENIED = "RESERVED_NETWORK_DENIED"
    WHITELIST_LIMIT_EXCEEDED = "WHITELIST_LIMIT_EXCEEDED"


class TargetClassification(str, Enum):
    """Explicit classification for accepted authorized network ranges."""

    RFC1918_PRIVATE = "rfc1918_private"
    CGNAT = "cgnat"
    IPV6_ULA = "ipv6_ula"
    DOCUMENTATION = "documentation"
    PUBLIC = "public"


@dataclass(frozen=True)
class ReservedRangePolicy:
    """Policy entry describing a prohibited special-purpose IPv4/IPv6 range."""

    network: IPNetwork
    reason: str
    category: str


# Prohibited special-purpose ranges (always denied for network discovery)
PROHIBITED_RESERVED_RANGES: Tuple[ReservedRangePolicy, ...] = (
    ReservedRangePolicy(
        network=ipaddress.ip_network("0.0.0.0/8"),
        category="unspecified",
        reason="Unspecified 'this host/network' range (0.0.0.0/8) cannot be scanned",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("127.0.0.0/8"),
        category="loopback",
        reason="IPv4 loopback range (127.0.0.0/8) is prohibited to protect host-local services",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("169.254.0.0/16"),
        category="link_local_imds",
        reason="IPv4 link-local and Cloud IMDS range (169.254.0.0/16) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("192.0.0.0/24"),
        category="ietf_protocol_assignments",
        reason="IETF special protocol assignments (192.0.0.0/24) are prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("192.88.99.0/24"),
        category="deprecated_6to4_relay",
        reason="Deprecated 6to4 relay anycast range (192.88.99.0/24) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("198.18.0.0/15"),
        category="benchmarking",
        reason="RFC 2544 network benchmarking range (198.18.0.0/15) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("224.0.0.0/4"),
        category="multicast",
        reason="IPv4 multicast range (224.0.0.0/4) cannot be targeted",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("255.255.255.255/32"),
        category="limited_broadcast",
        reason="IPv4 limited broadcast address (255.255.255.255) cannot be targeted",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("240.0.0.0/4"),
        category="reserved_future",
        reason="IPv4 reserved/future-use space (240.0.0.0/4) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("::/128"),
        category="unspecified",
        reason="IPv6 unspecified address (::/128) cannot be scanned",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("::1/128"),
        category="loopback",
        reason="IPv6 loopback address (::1/128) is prohibited to protect host-local services",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("::ffff:0:0/96"),
        category="ipv4_mapped_ipv6",
        reason="IPv4-mapped IPv6 addresses (::ffff:0:0/96) are prohibited; supply canonical IPv4",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("::/96"),
        category="ipv4_compatible_deprecated",
        reason="Deprecated IPv4-compatible IPv6 range (::/96) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("64:ff9b::/96"),
        category="nat64",
        reason="NAT64 translation range (64:ff9b::/96) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("64:ff9b:1::/48"),
        category="nat64_local",
        reason="Local-use NAT64 range (64:ff9b:1::/48) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("100::/64"),
        category="discard_only",
        reason="RFC 6666 discard-only prefix (100::/64) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("fe80::/10"),
        category="link_local",
        reason="IPv6 link-local range (fe80::/10) is prohibited",
    ),
    ReservedRangePolicy(
        network=ipaddress.ip_network("ff00::/8"),
        category="multicast",
        reason="IPv6 multicast range (ff00::/8) cannot be targeted",
    ),
)

# Documentation ranges (RFC 5737 / RFC 3849): rejected in production mode by default;
# permitted ONLY when caller explicitly passes allow_documentation_ranges=True.
DOCUMENTATION_RANGES: Tuple[IPNetwork, ...] = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

RFC1918_PRIVATE_RANGES: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

CGNAT_RANGE: ipaddress.IPv4Network = ipaddress.ip_network("100.64.0.0/10")
IPV6_ULA_RANGE: ipaddress.IPv6Network = ipaddress.ip_network("fc00::/7")


@dataclass(frozen=True)
class WhitelistValidationIssue:
    """Structured diagnostic for a rejected whitelist item or collection rule."""

    code: WhitelistErrorCode
    message: str
    raw_value: str = ""
    index: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.message,
            "raw_value": self.raw_value,
            "index": self.index,
        }


class WhitelistValidationError(ValueError):
    """Fail-closed validation error carrying stable codes and per-entry issues."""

    def __init__(
        self,
        code: WhitelistErrorCode,
        message: str,
        issues: Sequence[WhitelistValidationIssue] = (),
    ) -> None:
        self.code = code
        self.message = message
        self.issues: Tuple[WhitelistValidationIssue, ...] = tuple(issues) or (
            WhitelistValidationIssue(code=code, message=message),
        )
        super().__init__(f"{code.value}: {message}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.message,
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass(frozen=True)
class NormalizedWhitelistEntry:
    """Canonical validated IPv4/IPv6 target entry with policy classification."""

    cidr: str
    network: IPNetwork
    ip_version: int
    prefixlen: int
    classification: TargetClassification
    num_addresses: int


@dataclass(frozen=True)
class WhitelistValidationResult:
    """Validated, deduplicated, deterministically sorted whitelist collection."""

    entries: Tuple[str, ...]
    details: Tuple[NormalizedWhitelistEntry, ...]

    def as_list(self) -> List[str]:
        return list(self.entries)


@dataclass(frozen=True)
class WhitelistDiff:
    """Deterministic set difference between two workspace whitelist states."""

    added: Tuple[str, ...]
    removed: Tuple[str, ...]
    unchanged: Tuple[str, ...]


def _safe_repr_for_error(raw: Any) -> str:
    if isinstance(raw, str):
        compact = " ".join(raw.split())
        return compact[:80]
    return f"<{type(raw).__name__}>"


def _classify_allowed_network(
    net: IPNetwork,
    *,
    allow_documentation_ranges: bool,
) -> TargetClassification:
    """Classify a validated, non-reserved network into an explicit policy category."""
    for doc_net in DOCUMENTATION_RANGES:
        if net.version == doc_net.version and net.overlaps(doc_net):
            if not allow_documentation_ranges:
                raise WhitelistValidationError(
                    WhitelistErrorCode.RESERVED_NETWORK_DENIED,
                    f"Documentation/example network '{net}' ({doc_net}) is not permitted in production whitelist policy",
                )
            if not net.subnet_of(doc_net):
                raise WhitelistValidationError(
                    WhitelistErrorCode.RESERVED_NETWORK_DENIED,
                    f"Network '{net}' straddles documentation block {doc_net} and external space",
                )
            return TargetClassification.DOCUMENTATION

    if isinstance(net, ipaddress.IPv4Network):
        for priv in RFC1918_PRIVATE_RANGES:
            if net.subnet_of(priv):
                return TargetClassification.RFC1918_PRIVATE
        if net.subnet_of(CGNAT_RANGE):
            return TargetClassification.CGNAT
        return TargetClassification.PUBLIC

    if net.subnet_of(IPV6_ULA_RANGE):
        return TargetClassification.IPV6_ULA
    return TargetClassification.PUBLIC


def _parse_strict_ip_or_network(
    raw_entry: Any,
    *,
    index: Optional[int] = None,
) -> IPNetwork:
    """Strictly parse a single string into an IPv4/IPv6 network without silent coercion."""
    if not isinstance(raw_entry, str):
        raise WhitelistValidationError(
            WhitelistErrorCode.INVALID_WHITELIST_TARGET,
            f"Whitelist entries must be strings, got {type(raw_entry).__name__}",
            issues=[
                WhitelistValidationIssue(
                    code=WhitelistErrorCode.INVALID_WHITELIST_TARGET,
                    message=f"Expected string target entry, got {type(raw_entry).__name__}",
                    raw_value=_safe_repr_for_error(raw_entry),
                    index=index,
                )
            ],
        )

    trimmed = raw_entry.strip()
    if not trimmed:
        raise WhitelistValidationError(
            WhitelistErrorCode.INVALID_WHITELIST_TARGET,
            "Whitelist target entry cannot be empty or whitespace-only",
            issues=[
                WhitelistValidationIssue(
                    code=WhitelistErrorCode.INVALID_WHITELIST_TARGET,
                    message="Empty or whitespace-only target entry",
                    raw_value="",
                    index=index,
                )
            ],
        )

    if len(trimmed) > MAX_ENTRY_CHARS:
        raise WhitelistValidationError(
            WhitelistErrorCode.INVALID_WHITELIST_TARGET,
            f"Whitelist target entry exceeds {MAX_ENTRY_CHARS} characters",
            issues=[
                WhitelistValidationIssue(
                    code=WhitelistErrorCode.INVALID_WHITELIST_TARGET,
                    message=f"Entry exceeds maximum length ({MAX_ENTRY_CHARS} chars)",
                    raw_value=_safe_repr_for_error(trimmed),
                    index=index,
                )
            ],
        )

    # Reject URL schemes, paths, ports-with-scheme, wildcards, commas, whitespace, IPv6 zones
    if (
        "://" in trimmed
        or "%" in trimmed
        or _DISALLOWED_CHAR_PATTERN.search(trimmed) is not None
        or trimmed.count("/") > 1
    ):
        raise WhitelistValidationError(
            WhitelistErrorCode.INVALID_WHITELIST_TARGET,
            f"Target '{_safe_repr_for_error(trimmed)}' contains unsupported syntax (URLs, wildcards, ports, commas, spaces, or zone IDs are not allowed)",
            issues=[
                WhitelistValidationIssue(
                    code=WhitelistErrorCode.INVALID_WHITELIST_TARGET,
                    message="Unsupported characters, URL, wildcard, port, comma, whitespace, or zone identifier",
                    raw_value=_safe_repr_for_error(trimmed),
                    index=index,
                )
            ],
        )

    if "/" in trimmed:
        try:
            return ipaddress.ip_network(trimmed, strict=True)
        except ValueError as exc:
            msg = str(exc)
            if "has host bits set" in msg:
                detail = (
                    f"CIDR '{trimmed}' has host bits set; supply canonical network address or /32 (/128) host CIDR"
                )
            else:
                detail = f"Invalid IPv4/IPv6 CIDR target '{_safe_repr_for_error(trimmed)}'"
            raise WhitelistValidationError(
                WhitelistErrorCode.INVALID_WHITELIST_TARGET,
                detail,
                issues=[
                    WhitelistValidationIssue(
                        code=WhitelistErrorCode.INVALID_WHITELIST_TARGET,
                        message=detail,
                        raw_value=_safe_repr_for_error(trimmed),
                        index=index,
                    )
                ],
            ) from exc

    # Bare literal: reject URL/host:port (e.g., 10.0.0.1:80 or [2001:db8::1]:443) and DNS names
    try:
        addr = ipaddress.ip_address(trimmed)
    except ValueError as exc:
        detail = (
            f"Invalid target '{_safe_repr_for_error(trimmed)}'; only IPv4/IPv6 literals or canonical CIDRs are permitted (hostnames and ports are rejected)"
        )
        raise WhitelistValidationError(
            WhitelistErrorCode.INVALID_WHITELIST_TARGET,
            detail,
            issues=[
                WhitelistValidationIssue(
                    code=WhitelistErrorCode.INVALID_WHITELIST_TARGET,
                    message=detail,
                    raw_value=_safe_repr_for_error(trimmed),
                    index=index,
                )
            ],
        ) from exc

    return ipaddress.ip_network(f"{addr.compressed}/{addr.max_prefixlen}", strict=True)


def validate_whitelist_entry(
    raw_entry: Any,
    *,
    allow_documentation_ranges: bool = False,
    index: Optional[int] = None,
) -> NormalizedWhitelistEntry:
    """Validate and canonicalize a single workspace whitelist entry fail-closed."""
    net = _parse_strict_ip_or_network(raw_entry, index=index)
    raw_str = _safe_repr_for_error(raw_entry)

    # 1. Default route catch-all prefixes are always too broad
    if net.prefixlen == 0:
        msg = f"Authorized network '{net}' exceeds maximum allowed subnet span (default route /0 is prohibited)"
        raise WhitelistValidationError(
            WhitelistErrorCode.NETWORK_TARGET_TOO_BROAD,
            msg,
            issues=[
                WhitelistValidationIssue(
                    code=WhitelistErrorCode.NETWORK_TARGET_TOO_BROAD,
                    message=msg,
                    raw_value=raw_str,
                    index=index,
                )
            ],
        )

    # 2. Explicit match inside a prohibited reserved range (e.g., 127.0.0.0/8, 169.254.0.0/16, fe80::/10)
    for rule in PROHIBITED_RESERVED_RANGES:
        if net.version == rule.network.version and net.subnet_of(rule.network):
            raise WhitelistValidationError(
                WhitelistErrorCode.RESERVED_NETWORK_DENIED,
                rule.reason,
                issues=[
                    WhitelistValidationIssue(
                        code=WhitelistErrorCode.RESERVED_NETWORK_DENIED,
                        message=rule.reason,
                        raw_value=raw_str,
                        index=index,
                    )
                ],
            )

    # 3. Prefix breadth enforcement (IPv4 >= /16, IPv6 >= /48)
    min_prefix = IPV4_MIN_PREFIX_LEN if net.version == 4 else IPV6_MIN_PREFIX_LEN
    if net.prefixlen < min_prefix:
        msg = (
            f"Authorized network '{net}' exceeds maximum allowed subnet span "
            f"(IPv{net.version} minimum prefix length is /{min_prefix})"
        )
        raise WhitelistValidationError(
            WhitelistErrorCode.NETWORK_TARGET_TOO_BROAD,
            msg,
            issues=[
                WhitelistValidationIssue(
                    code=WhitelistErrorCode.NETWORK_TARGET_TOO_BROAD,
                    message=msg,
                    raw_value=raw_str,
                    index=index,
                )
            ],
        )

    # 4. Catch any allowed-prefix network that overlaps a narrower reserved block (e.g. 192.0.0.0/16)
    for rule in PROHIBITED_RESERVED_RANGES:
        if net.version == rule.network.version and net.overlaps(rule.network):
            msg = f"Network '{net}' overlaps prohibited reserved range {rule.network} ({rule.category})"
            raise WhitelistValidationError(
                WhitelistErrorCode.RESERVED_NETWORK_DENIED,
                msg,
                issues=[
                    WhitelistValidationIssue(
                        code=WhitelistErrorCode.RESERVED_NETWORK_DENIED,
                        message=msg,
                        raw_value=raw_str,
                        index=index,
                    )
                ],
            )

    try:
        classification = _classify_allowed_network(
            net,
            allow_documentation_ranges=allow_documentation_ranges,
        )
    except WhitelistValidationError as exc:
        raise WhitelistValidationError(
            exc.code,
            exc.message,
            issues=[
                WhitelistValidationIssue(
                    code=exc.code,
                    message=exc.message,
                    raw_value=raw_str,
                    index=index,
                )
            ],
        ) from exc

    return NormalizedWhitelistEntry(
        cidr=str(net),
        network=net,
        ip_version=net.version,
        prefixlen=net.prefixlen,
        classification=classification,
        num_addresses=int(net.num_addresses),
    )


def validate_whitelist_entries(
    entries: Any,
    *,
    max_entries: int = MAX_WHITELIST_ENTRIES,
    allow_documentation_ranges: bool = False,
) -> WhitelistValidationResult:
    """Validate, normalize, deduplicate, and sort an entire target_whitelist collection.

    Rejects the whole list whenever any item fails validation (no partial acceptance
    and no silent skipping). Preserves distinct overlapping networks (e.g., both
    ``10.10.0.0/24`` and ``10.10.0.10/32``) while collapsing exact normalized duplicates.
    """
    if not isinstance(entries, (list, tuple)):
        raise WhitelistValidationError(
            WhitelistErrorCode.INVALID_WHITELIST_TARGET,
            f"Whitelist must be a list of IPv4/IPv6 strings, got {type(entries).__name__}",
        )

    if len(entries) > max_entries:
        raise WhitelistValidationError(
            WhitelistErrorCode.WHITELIST_LIMIT_EXCEEDED,
            f"Whitelist entry count ({len(entries)}) exceeds maximum allowed limit of {max_entries}",
        )

    if not entries:
        return WhitelistValidationResult(entries=(), details=())

    by_cidr: Dict[str, NormalizedWhitelistEntry] = {}
    issues: List[WhitelistValidationIssue] = []

    for idx, raw in enumerate(entries):
        try:
            normalized = validate_whitelist_entry(
                raw,
                allow_documentation_ranges=allow_documentation_ranges,
                index=idx,
            )
            by_cidr.setdefault(normalized.cidr, normalized)
        except WhitelistValidationError as exc:
            issues.extend(exc.issues)

    if issues:
        first = issues[0]
        summary_msg = (
            first.message
            if len(issues) == 1
            else f"{first.message} (+{len(issues) - 1} more validation issue(s))"
        )
        raise WhitelistValidationError(first.code, summary_msg, issues=issues)

    sorted_details = tuple(
        sorted(
            by_cidr.values(),
            key=lambda item: (
                item.ip_version,
                int(item.network.network_address),
                item.prefixlen,
            ),
        )
    )
    return WhitelistValidationResult(
        entries=tuple(item.cidr for item in sorted_details),
        details=sorted_details,
    )


def _canonicalize_legacy_previous_entries(entries: Sequence[Any]) -> List[str]:
    """Normalize valid previous entries while preserving legacy invalid tokens for audit diffs."""
    if not isinstance(entries, (list, tuple)):
        return []
    seen: Dict[str, None] = {}
    for raw in entries:
        if not isinstance(raw, str):
            key = _safe_repr_for_error(raw)
            seen.setdefault(key, None)
            continue
        trimmed = raw.strip()
        if not trimmed:
            seen.setdefault("", None)
            continue
        try:
            normalized = validate_whitelist_entry(trimmed, allow_documentation_ranges=True)
            seen.setdefault(normalized.cidr, None)
        except WhitelistValidationError:
            seen.setdefault(trimmed, None)
    return sorted(seen.keys())


def diff_whitelist_entries(
    previous_entries: Sequence[Any],
    next_entries: Any,
    *,
    max_entries: int = MAX_WHITELIST_ENTRIES,
    allow_documentation_ranges: bool = False,
    strict_previous: bool = False,
) -> WhitelistDiff:
    """Compute deterministic added, removed, and unchanged entries between whitelist states.

    ``next_entries`` is always validated strictly under active policy.
    By default (``strict_previous=False``), ``previous_entries`` tolerates legacy
    unvalidated tokens so Workspace Leads can cleanly replace invalid historical rows
    while preserving an accurate audit diff.
    """
    next_result = validate_whitelist_entries(
        next_entries,
        max_entries=max_entries,
        allow_documentation_ranges=allow_documentation_ranges,
    )

    if strict_previous:
        prev_list = validate_whitelist_entries(
            previous_entries,
            max_entries=max_entries,
            allow_documentation_ranges=allow_documentation_ranges,
        ).as_list()
    else:
        prev_list = _canonicalize_legacy_previous_entries(previous_entries)

    prev_set = set(prev_list)
    next_set = set(next_result.entries)

    added = tuple(entry for entry in next_result.entries if entry not in prev_set)
    unchanged = tuple(entry for entry in next_result.entries if entry in prev_set)
    removed = tuple(sorted(entry for entry in prev_set if entry not in next_set))

    return WhitelistDiff(added=added, removed=removed, unchanged=unchanged)
