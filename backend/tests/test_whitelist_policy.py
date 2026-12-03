"""Unit tests for backend/app/core/whitelist_policy.py (Phase 2.4.6 Batch 7A-1).

Pure policy tests only: no database, HTTP server, or network calls.
"""

import pytest

from app.core.whitelist_policy import (
    IPV4_MIN_PREFIX_LEN,
    IPV6_MIN_PREFIX_LEN,
    MAX_WHITELIST_ENTRIES,
    TargetClassification,
    WhitelistErrorCode,
    WhitelistValidationError,
    diff_whitelist_entries,
    validate_whitelist_entries,
    validate_whitelist_entry,
)


def test_1_valid_ipv4_and_ipv6_literals_normalize_to_host_cidrs():
    v4 = validate_whitelist_entry("10.10.1.5")
    assert v4.cidr == "10.10.1.5/32"
    assert v4.ip_version == 4
    assert v4.prefixlen == 32
    assert v4.num_addresses == 1
    assert v4.classification == TargetClassification.RFC1918_PRIVATE

    v6 = validate_whitelist_entry("2001:db8::1", allow_documentation_ranges=True)
    assert v6.cidr == "2001:db8::1/128"
    assert v6.ip_version == 6
    assert v6.prefixlen == 128
    assert v6.classification == TargetClassification.DOCUMENTATION

    v6_prod = validate_whitelist_entry("2606:4700:4700:0000::1111")
    assert v6_prod.cidr == "2606:4700:4700::1111/128"
    assert v6_prod.classification == TargetClassification.PUBLIC


def test_2_valid_canonical_cidrs():
    res = validate_whitelist_entries(
        [
            "10.10.0.0/24",
            "172.16.4.0/22",
            "192.168.50.0/24",
            "fd12:3456:789a::/48",
            "2606:4700::/48",
        ]
    )
    assert res.as_list() == [
        "10.10.0.0/24",
        "172.16.4.0/22",
        "192.168.50.0/24",
        "2606:4700::/48",
        "fd12:3456:789a::/48",
    ]


def test_3_host_bits_strictly_rejected():
    for bad in ("10.10.0.5/24", "192.168.1.1/24", "fd12:3456:789a::1/48"):
        with pytest.raises(WhitelistValidationError) as exc_info:
            validate_whitelist_entry(bad)
        assert exc_info.value.code == WhitelistErrorCode.INVALID_WHITELIST_TARGET
        assert "host bits" in exc_info.value.message.lower()


def test_4_prefix_breadth_limits_enforced():
    # Exact boundary widths allowed
    assert validate_whitelist_entry("10.10.0.0/16").prefixlen == IPV4_MIN_PREFIX_LEN
    assert validate_whitelist_entry("fd00:1234:5678::/48").prefixlen == IPV6_MIN_PREFIX_LEN

    # Broader prefixes rejected
    for too_broad in (
        "0.0.0.0/0",
        "::/0",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/15",
        "100.64.0.0/10",
        "fc00::/7",
        "2606:4700::/32",
        "2001:db8::/32",
    ):
        with pytest.raises(WhitelistValidationError) as exc_info:
            validate_whitelist_entry(too_broad, allow_documentation_ranges=True)
        assert exc_info.value.code == WhitelistErrorCode.NETWORK_TARGET_TOO_BROAD


@pytest.mark.parametrize(
    "bad_input",
    [
        "example.com",
        "scan.internal.corp",
        "localhost",
        "http://10.10.0.1",
        "https://10.10.0.0/24",
        "10.10.0.1:8080",
        "[2606:4700::1]:443",
        "10.10.0.1/api",
        "10.10.0.*",
        "10.10.0.1,10.10.0.2",
        "10.10.0.1 10.10.0.2",
        "",
        "   \t\n  ",
        "999.999.999.999",
        "10.10.0.0/33",
        "2606:4700::/129",
        "10.10.0.1/24/32",
        "010.010.000.001",
    ],
)
def test_5_hostnames_urls_ports_paths_wildcards_and_malformed_rejected(bad_input):
    with pytest.raises(WhitelistValidationError) as exc_info:
        validate_whitelist_entry(bad_input)
    assert exc_info.value.code == WhitelistErrorCode.INVALID_WHITELIST_TARGET


@pytest.mark.parametrize(
    "reserved_input",
    [
        "0.0.0.0",
        "0.0.0.0/8",
        "::",
        "::/128",
        "127.0.0.1",
        "127.0.0.0/8",
        "127.0.0.0/24",
        "::1",
        "::1/128",
        "169.254.169.254",
        "169.254.0.0/16",
        "fe80::1",
        "fe80::/48",
        "fe80::/64",
        "224.0.0.1",
        "224.0.0.0/24",
        "ff02::1",
        "ff00::/48",
        "255.255.255.255",
        "255.255.255.255/32",
        "240.0.0.0/24",
        "198.18.0.0/16",
        "192.0.0.0/24",
        "192.0.0.0/16",  # overlaps 192.0.0.0/24 IETF protocol assignments
        "64:ff9b::10.0.0.1",
    ],
)
def test_6_reserved_loopback_unspecified_imds_multicast_broadcast_rejected(reserved_input):
    with pytest.raises(WhitelistValidationError) as exc_info:
        validate_whitelist_entry(reserved_input)
    assert exc_info.value.code == WhitelistErrorCode.RESERVED_NETWORK_DENIED


def test_7_ipv4_mapped_ipv6_and_zone_identifiers_rejected():
    for mapped in ("::ffff:10.10.0.1", "::ffff:192.0.2.1/128", "::ffff:0:0/96"):
        with pytest.raises(WhitelistValidationError) as exc_info:
            validate_whitelist_entry(mapped)
        assert exc_info.value.code == WhitelistErrorCode.RESERVED_NETWORK_DENIED

    for zoned in ("fe80::1%eth0", "fd00::1%eth0", "2606:4700::1%wlan0", "fe80::%eth0/64"):
        with pytest.raises(WhitelistValidationError) as exc_info:
            validate_whitelist_entry(zoned)
        assert exc_info.value.code == WhitelistErrorCode.INVALID_WHITELIST_TARGET


def test_8_rfc1918_cgnat_and_ipv6_ula_explicit_policy():
    assert validate_whitelist_entry("10.20.30.0/24").classification == TargetClassification.RFC1918_PRIVATE
    assert validate_whitelist_entry("172.16.0.0/16").classification == TargetClassification.RFC1918_PRIVATE
    assert validate_whitelist_entry("192.168.100.0/24").classification == TargetClassification.RFC1918_PRIVATE

    assert validate_whitelist_entry("100.64.0.0/16").classification == TargetClassification.CGNAT
    assert validate_whitelist_entry("100.100.10.5").classification == TargetClassification.CGNAT

    assert validate_whitelist_entry("fd00:abcd:1234::/48").classification == TargetClassification.IPV6_ULA
    assert validate_whitelist_entry("fc00:1111:2222::1").classification == TargetClassification.IPV6_ULA


def test_9_documentation_ranges_rejected_in_production_and_explicitly_labeled_when_opted_in():
    for doc_cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8:abcd::/48"):
        # Default production policy rejects documentation blocks
        with pytest.raises(WhitelistValidationError) as exc_info:
            validate_whitelist_entry(doc_cidr)
        assert exc_info.value.code == WhitelistErrorCode.RESERVED_NETWORK_DENIED

        # Explicit opt-in labels them DOCUMENTATION (never PUBLIC)
        allowed = validate_whitelist_entry(doc_cidr, allow_documentation_ranges=True)
        assert allowed.classification == TargetClassification.DOCUMENTATION

    # Supernet straddling doc block + external public IPs must NEVER slip through even with opt-in
    with pytest.raises(WhitelistValidationError) as straddle_exc:
        validate_whitelist_entry("192.0.2.0/23", allow_documentation_ranges=True)
    assert straddle_exc.value.code == WhitelistErrorCode.RESERVED_NETWORK_DENIED


def test_10_public_network_policy():
    pub4 = validate_whitelist_entry("93.184.216.34")
    assert pub4.cidr == "93.184.216.34/32"
    assert pub4.classification == TargetClassification.PUBLIC

    pub4_net = validate_whitelist_entry("93.184.0.0/16")
    assert pub4_net.classification == TargetClassification.PUBLIC

    pub6 = validate_whitelist_entry("2606:4700:4700::/48")
    assert pub6.classification == TargetClassification.PUBLIC


def test_11_empty_whitelist_is_valid_explicit_locked_state():
    res = validate_whitelist_entries([])
    assert res.entries == ()
    assert res.details == ()
    assert res.as_list() == []


@pytest.mark.parametrize(
    "bad_collection",
    [
        None,
        "10.10.0.1",
        {"entries": ["10.10.0.1"]},
        123,
        [None],
        [123],
        [True],
        [{"cidr": "10.10.0.0/24"}],
        ["10.10.0.1", None],
    ],
)
def test_12_non_string_and_null_entries_rejected(bad_collection):
    with pytest.raises(WhitelistValidationError) as exc_info:
        validate_whitelist_entries(bad_collection)
    assert exc_info.value.code == WhitelistErrorCode.INVALID_WHITELIST_TARGET


def test_13_maximum_entry_count_enforced():
    at_limit = [f"10.10.{i}.0/24" for i in range(MAX_WHITELIST_ENTRIES)]
    res = validate_whitelist_entries(at_limit)
    assert len(res.entries) == MAX_WHITELIST_ENTRIES

    over_limit = at_limit + ["10.10.250.0/24"]
    with pytest.raises(WhitelistValidationError) as exc_info:
        validate_whitelist_entries(over_limit)
    assert exc_info.value.code == WhitelistErrorCode.WHITELIST_LIMIT_EXCEEDED


def test_14_exact_duplicate_normalization():
    res = validate_whitelist_entries(
        [
            "10.10.0.5",
            "10.10.0.5/32",
            "  10.10.0.5/32 ",
            "2606:4700:0000:0000:0000:0000:0000:1111",
            "2606:4700::1111/128",
        ]
    )
    assert res.as_list() == ["10.10.0.5/32", "2606:4700::1111/128"]


def test_15_deterministic_sorting_ip_version_then_address_then_prefix():
    inputs = [
        "fd00:2::/48",
        "192.168.10.0/24",
        "10.10.0.0/24",
        "10.10.0.0/16",
        "2606:4700::1",
        "10.10.0.5",
    ]
    a = validate_whitelist_entries(inputs)
    b = validate_whitelist_entries(list(reversed(inputs)))
    expected = [
        "10.10.0.0/16",
        "10.10.0.0/24",
        "10.10.0.5/32",
        "192.168.10.0/24",
        "2606:4700::1/128",
        "fd00:2::/48",
    ]
    assert a.as_list() == expected
    assert b.as_list() == expected


def test_16_overlapping_networks_preserved_not_collapsed():
    res = validate_whitelist_entries(["10.10.0.0/16", "10.10.1.0/24", "10.10.1.5"])
    assert res.as_list() == ["10.10.0.0/16", "10.10.1.0/24", "10.10.1.5/32"]


def test_17_added_removed_diff_and_legacy_replacement_correctness():
    diff = diff_whitelist_entries(
        ["10.10.0.5", "192.168.1.0/24"],
        ["10.10.0.5/32", "10.20.0.0/24"],
    )
    assert diff.unchanged == ("10.10.0.5/32",)
    assert diff.added == ("10.20.0.0/24",)
    assert diff.removed == ("192.168.1.0/24",)

    # Legacy DB list containing unvalidated invalid strings can still be cleanly replaced
    legacy_diff = diff_whitelist_entries(
        ["legacy-unscoped.local", "10.10.0.1"],
        ["10.10.0.1/32", "172.16.10.0/24"],
    )
    assert legacy_diff.unchanged == ("10.10.0.1/32",)
    assert legacy_diff.added == ("172.16.10.0/24",)
    assert legacy_diff.removed == ("legacy-unscoped.local",)

    # Strict previous validation rejects invalid legacy items when requested
    with pytest.raises(WhitelistValidationError):
        diff_whitelist_entries(
            ["legacy-unscoped.local"],
            ["10.10.0.1/32"],
            strict_previous=True,
        )


def test_18_single_invalid_entry_rejects_entire_list_with_issues():
    with pytest.raises(WhitelistValidationError) as exc_info:
        validate_whitelist_entries(["10.10.0.0/24", "invalid.example.com", "127.0.0.1"])
    err = exc_info.value
    assert len(err.issues) == 2
    assert err.issues[0].index == 1
    assert err.issues[0].code == WhitelistErrorCode.INVALID_WHITELIST_TARGET
    assert err.issues[1].index == 2
    assert err.issues[1].code == WhitelistErrorCode.RESERVED_NETWORK_DENIED
    payload = err.to_dict()
    assert payload["code"] == WhitelistErrorCode.INVALID_WHITELIST_TARGET.value
    assert len(payload["issues"]) == 2
