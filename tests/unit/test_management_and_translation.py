"""Unit tests for Ring 1b/Ring 2 management posture and cross-vendor translation."""

from __future__ import annotations

import pytest

from hier_config import HConfig, Platform
from hier_config.experimental import Network, NeutralConfig


def test_neutral_translate_to_and_hygiene_management_questions() -> None:
    """Exercise NeutralConfig.translate_to and Network.hygiene management queries."""
    ios_text = (
        "hostname edge-1\n"
        "ip domain-name corp.example\n"
        "vrf definition MGMT\n"
        " description OOB\n"
        "interface Loopback0\n"
        " ip address 10.255.0.1 255.255.255.255\n"
        "interface GigabitEthernet0/1\n"
        " ip address 192.0.2.1 255.255.255.252\n"
        " no shutdown\n"
        "ntp server vrf MGMT 192.0.2.10 prefer\n"
        "ip ssh version 2\n"
        "netconf-yang\n"
        "logging host vrf MGMT 192.0.2.514\n"
        "snmp-server view ISO_VIEW iso included\n"
        "snmp-server group NOC_V3 v3 priv read ISO_VIEW\n"
        "sdm prefer routing\n"
    )
    hcfg = HConfig.from_text(Platform.CISCO_IOS, ios_text)
    neutral = NeutralConfig.from_hconfig(hcfg)

    with pytest.raises(ValueError, match="manual-review"):
        neutral.translate_to(Platform.ARISTA_EOS)

    result = neutral.translate_to(
        Platform.ARISTA_EOS,
        interface_map={"GigabitEthernet0/1": "Ethernet1"},
        audit=True,
    )
    assert isinstance(result["rendered_text"], str)
    assert "Ethernet1" in result["rendered_text"]
    assert result["manual_reviews"]

    net = Network.from_configs({"edge-1": ios_text})
    posture = net.hygiene.management_posture(nodes=["edge-1"])
    assert len(posture) >= 3
    telemetry = net.hygiene.telemetry_and_flow(nodes=["edge-1"])
    assert len(telemetry) >= 1
    exts = net.hygiene.vendor_extensions(nodes=["edge-1"])
    assert len(exts) >= 1
