"""Integration tests for Cisco IOS-XR remediation."""

import pytest

from hier_config import HConfig
from hier_config.models import Platform


def test_multiple_groups_remediation() -> None:
    """Test remediation between configs with multiple group blocks."""
    core_block = (
        "hostname router1",
        "group core",
        " interface 'Bundle-Ether.*'",
        "  mtu 9188",
        " !",
        "end-group",
    )
    edge_block = (
        "group edge",
        " interface 'Bundle-Ether.*'",
        "  mtu 9092",
        " !",
        "end-group",
    )
    running = HConfig.from_lines(Platform.CISCO_XR, (*core_block, *edge_block))
    generated = HConfig.from_lines(Platform.CISCO_XR, core_block)
    assert running.remediation(generated).to_lines(sectional_exiting=True) == (
        "no group edge",
    )


def test_duplicate_child_route_policy() -> None:
    policy_a = (
        "route-policy SET_COMMUNITY_AND_PERMIT",
        "  if destination in (192.0.2.0/24, 198.51.100.0/24) then",
        "    set community (65001:100) additive",
        "    pass",
        "  else",
        "    drop",
        "  endif",
        "end-policy",
        "",
    )
    policy_b = (
        "route-policy SET_LOCAL_PREF_AND_PASS",
        "  if destination in (203.0.113.0/24) then",
        "    set local-preference 200",
        "    pass",
        "  else",
        "    drop",
        "  endif",
        "end-policy",
    )
    running = HConfig.from_lines(Platform.CISCO_XR, (*policy_a, *policy_b))
    generated = HConfig.from_lines(Platform.CISCO_XR, policy_a)
    assert running.remediation(generated).to_lines(sectional_exiting=True) == (
        "no route-policy SET_LOCAL_PREF_AND_PASS",
    )


def test_nested_if_endif_route_policy() -> None:
    """Nested if/endif blocks in route-policy don't raise DuplicateChildError."""
    head = (
        "route-policy EXAMPLE-POLICY",
        "  if (community matches-any COMM-SET-A) then",
        "    if (community matches-any COMM-SET-B) then",
        "      done",
        "    endif",
    )
    tail = ("    drop", "  endif", "  pass", "end-policy")
    running = HConfig.from_lines(
        Platform.CISCO_XR,
        (
            *head,
            "    if (community matches-any COMM-SET-C) then",
            "      done",
            "    endif",
            *tail,
        ),
    )
    generated = HConfig.from_lines(
        Platform.CISCO_XR,
        (
            *head,
            "    if (community matches-any COMM-SET-D) then",
            "      set local-preference 200",
            "    endif",
            *tail,
        ),
    )
    assert running.remediation(generated).to_lines(sectional_exiting=True) == (
        "route-policy EXAMPLE-POLICY",
        "  if (community matches-any COMM-SET-A) then",
        "    if (community matches-any COMM-SET-B) then",
        "      done",
        "      exit",
        "    endif",
        "    if (community matches-any COMM-SET-D) then",
        "      set local-preference 200",
        "      exit",
        "    endif",
        "    drop",
        "    exit",
        "  endif",
        "  pass",
        "end-policy",
    )


def test_flow_exporter_template_indent_adjust() -> None:
    """'template timeout' inside flow exporter-map doesn't corrupt indentation."""
    exporter = (
        "flow exporter-map EXPORTER1",
        " version v9",
        "  template timeout 60",
        " !",
        " transport udp 9999",
        "!",
        "route-policy POLICY1",
        "  if (destination in PREFIX-SET1) then",
        "    drop",
        "  endif",
    )
    running = HConfig.from_lines(
        Platform.CISCO_XR,
        (
            *exporter,
            "  if (destination in PREFIX-SET2) then",
            "    done",
            "  endif",
            "  drop",
            "end-policy",
        ),
    )
    generated = HConfig.from_lines(
        Platform.CISCO_XR,
        (
            *exporter,
            "  if (destination in PREFIX-SET3) then",
            "    pass",
            "  endif",
            "  drop",
            "end-policy",
        ),
    )
    assert running.remediation(generated).to_lines(sectional_exiting=True) == (
        "route-policy POLICY1",
        "  if (destination in PREFIX-SET1) then",
        "    drop",
        "    exit",
        "  endif",
        "  if (destination in PREFIX-SET3) then",
        "    pass",
        "    exit",
        "  endif",
        "  drop",
        "end-policy",
    )


def test_flow_exporter_template_data_options_timeout_indent_adjust() -> None:
    """'template data/options timeout' leaf forms inside flow exporter-map (#205)."""
    shared = (
        "flow exporter-map EXPORTER1",
        " version v9",
        "  options interface-table timeout 300",
        "  options sampler-table timeout 300",
        "  template data timeout 15",
        "  template options timeout 15",
        " !",
        " transport udp 9999",
        "!",
        "interface Loopback0",
        " ipv4 address 10.0.0.1 255.255.255.255",
        "!",
        "router bgp 65000",
    )
    running = HConfig.from_lines(
        Platform.CISCO_XR, (*shared, " neighbor 10.0.0.2", "  remote-as 65001")
    )
    assert running.get_child(equals="interface Loopback0") is not None
    assert running.get_child(equals="router bgp 65000") is not None
    exporter = running.get_child(equals="flow exporter-map EXPORTER1")
    assert exporter is not None
    version = exporter.get_child(equals="version v9")
    assert version is not None
    assert version.get_child(equals="template data timeout 15") is not None
    assert version.get_child(equals="template options timeout 15") is not None

    generated = HConfig.from_lines(
        Platform.CISCO_XR, (*shared, " neighbor 10.0.0.3", "  remote-as 65001")
    )
    assert running.remediation(generated).to_lines(sectional_exiting=True) == (
        "router bgp 65000",
        "  no neighbor 10.0.0.2",
        "  neighbor 10.0.0.3",
        "    remote-as 65001",
        "    exit",
        "  root",
    )


def test_template_block_indent_adjust() -> None:
    """Template blocks still parse correctly with the indent_adjust rule."""
    access = (
        "template ACCESS-PORT",
        " description Access Port - Standard Config",
        " load-interval 30",
        " ipv4 mtu 1500",
        " mtu 1518",
        " dampening",
        " carrier-delay up 5000 down 0",
        " spanning-tree portfast",
        "!",
        "template UPLINK-PORT",
        " description Uplink - Core Facing",
        " load-interval 30",
    )
    tail = (
        " dampening",
        " carrier-delay up 5000 down 0",
        " lldp",
        "  transmit",
        "  receive",
        " !",
        "!",
    )
    running = HConfig.from_lines(
        Platform.CISCO_XR, (*access, " mtu 9000", " ipv4 mtu 8972", *tail)
    )
    generated = HConfig.from_lines(
        Platform.CISCO_XR, (*access, " mtu 9216", " ipv4 mtu 9000", *tail)
    )
    assert running.remediation(generated).to_lines(sectional_exiting=True) == (
        "no template UPLINK-PORT",
        "template UPLINK-PORT",
        "  description Uplink - Core Facing",
        "  load-interval 30",
        "  mtu 9216",
        "  ipv4 mtu 9000",
        "  dampening",
        "  carrier-delay up 5000 down 0",
        "  lldp",
        "    transmit",
        "    receive",
        "    exit",
        "end-template",
    )


@pytest.mark.parametrize(
    ("running_lines", "generated_lines", "expected"),
    (
        (
            (
                "ipv4 access-list TEST_ACL",
                " 10 permit tcp any any eq 443",
                " 20 permit tcp any any eq 80",
                " 30 deny ipv4 any any",
            ),
            (
                "ipv4 access-list TEST_ACL",
                " 10 permit tcp any any eq 443",
                " 20 permit tcp any any eq 22",
                " 30 deny ipv4 any any",
            ),
            ("ipv4 access-list TEST_ACL", "  20 permit tcp any any eq 22"),
        ),
        (
            (
                "ipv6 access-list TEST_IPV6_ACL",
                " 10 permit tcp any any eq 443",
                " 20 deny ipv6 any any",
            ),
            (
                "ipv6 access-list TEST_IPV6_ACL",
                " 10 permit tcp any any eq 22",
                " 20 deny ipv6 any any",
            ),
            ("ipv6 access-list TEST_IPV6_ACL", "  10 permit tcp any any eq 22"),
        ),
        (
            (
                "ipv4 access-list TEST_ACL",
                " 10 permit tcp any any eq 443",
                " 30 deny ipv4 any any",
            ),
            (
                "ipv4 access-list TEST_ACL",
                " 10 permit tcp any any eq 443",
                " 20 permit tcp any any eq 22",
                " 30 deny ipv4 any any",
            ),
            ("ipv4 access-list TEST_ACL", "  20 permit tcp any any eq 22"),
        ),
    ),
)
def test_acl_sequence_number_remediation(
    running_lines: tuple[str, ...],
    generated_lines: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    """Test IPv4/IPv6 ACL sequence number idempotency and insertion."""
    running = HConfig.from_lines(Platform.CISCO_XR, running_lines)
    generated = HConfig.from_lines(Platform.CISCO_XR, generated_lines)
    assert running.remediation(generated).to_lines() == expected


_TELEMETRY_BASE = (
    "telemetry model-driven\n"
    " destination-group DEST-GROUP-1\n"
    "  address-family ipv4 10.0.0.1 port 57000\n"
    "   encoding self-describing-gpb\n   protocol tcp\n"
    " destination-group DEST-GROUP-2\n"
    "  address-family ipv4 10.0.0.2 port 57000\n"
    "   encoding self-describing-gpb\n   protocol tcp\n"
)


@pytest.mark.parametrize(
    ("running_text", "intended_text"),
    (
        (
            (
                "telemetry model-driven\n"
                " destination-group DEST-GROUP-1\n"
                "  address-family ipv4 10.0.0.1 port 57000\n"
                "   encoding self-describing-gpb\n   protocol tcp\n  !\n !\n"
                " destination-group DEST-GROUP-2\n"
                "  address-family ipv4 10.0.0.2 port 57000\n"
                "   encoding self-describing-gpb\n   protocol tcp\n  !\n !\n"
            ),
            _TELEMETRY_BASE,
        ),
        (
            _TELEMETRY_BASE,
            _TELEMETRY_BASE.replace(
                "telemetry model-driven\n",
                "telemetry model-driven\n ! This is a test comment\n"
                " ! This is a second test comment\n",
            ),
        ),
        (
            "router isis backbone\n ! original comment\n net 49.0001.1921.2022.0222.00\n",
            (
                "router isis backbone\n ! completely different comment\n"
                " net 49.0001.1921.2022.0222.00\n"
            ),
        ),
    ),
)
def test_bang_separators_and_comments_produce_no_remediation(
    running_text: str, intended_text: str
) -> None:
    """Bang separators and differing ! comment text produce no remediation."""
    running = HConfig.from_text(Platform.CISCO_XR, running_text)
    intended = HConfig.from_text(Platform.CISCO_XR, intended_text)
    assert running.remediation(intended).to_lines() == ()
