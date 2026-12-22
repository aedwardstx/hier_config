"""Tests for hier_config/formats.py — JSON/XML ingestion and rendering (#232)."""

import json
import xml.etree.ElementTree as ET  # ruff:ignore[suspicious-xml-etree-import]

import pytest

from hier_config import HConfig, Platform, WorkflowRemediation
from hier_config.exceptions import DuplicateChildError, InvalidConfigError
from hier_config.formats import hconfig_to_gnmi_json, hconfig_to_netconf_xml

OPENCONFIG_STYLE = {
    "system": {
        "config": {
            "hostname": "router1",
            "login-banner": "unauthorized access is prohibited",
        },
        "ntp": {"enabled": True, "port": 123},
    },
    "interfaces": {
        "interface": [
            {"name": "eth0", "config": {"description": "uplink", "mtu": 9000}},
            {"name": "eth1", "config": {"description": "downlink", "mtu": 1500}},
        ],
    },
    "dns-servers": ["192.0.2.1", "192.0.2.2"],
}

XML_TEXT = (
    '<config><system foo="bar"><hostname>router1</hostname><location/></system>'
    "<interfaces>"
    "<interface><name>eth0</name><mtu>9000</mtu></interface>"
    "<interface><name>eth1</name><mtu>1500</mtu></interface>"
    "</interfaces></config>"
)

NC_OPERATION = "{urn:ietf:params:xml:ns:netconf:base:1.0}operation"
NETCONF_RUNNING_XML = (
    "<config><system><hostname>old</hostname><location>hq</location></system>"
    "<interfaces>"
    "<interface><name>eth0</name><mtu>9000</mtu></interface>"
    "<interface><name>eth1</name><mtu>1500</mtu></interface>"
    "</interfaces></config>"
)
NETCONF_GENERATED_XML = (
    "<config><system><hostname>new</hostname><location>hq</location></system>"
    "<interfaces><interface><name>eth0</name><mtu>9000</mtu></interface></interfaces>"
    "</config>"
)

GNMI_RUNNING = {
    "system": {"config": {"hostname": "old", "location": "hq"}},
    "interfaces": {
        "interface": [
            {"name": "eth0", "config": {"mtu": 9000}},
            {"name": "eth1", "config": {"mtu": 1500}},
        ],
    },
}
GNMI_GENERATED = {
    "system": {"config": {"hostname": "new", "location": "hq"}},
    "interfaces": {"interface": [{"name": "eth0", "config": {"mtu": 9000}}]},
}


def test_json_tree_and_round_trips() -> None:
    config = HConfig.from_json(Platform.GENERIC, OPENCONFIG_STYLE)
    system = config.get_child(equals="system")
    assert system is not None
    system_cfg = system.get_child(equals="config")
    assert system_cfg is not None
    assert system_cfg.get_child(equals='hostname "router1"') is not None
    ntp = system.get_child(equals="ntp")
    assert ntp is not None
    assert ntp.get_child(equals="enabled true") is not None
    assert ntp.get_child(equals="port 123") is not None
    interfaces = config.get_child(equals="interfaces")
    assert interfaces is not None
    eth0 = interfaces.get_child(equals='interface "eth0"')
    assert eth0 is not None
    assert eth0.get_child(equals='name "eth0"') is not None
    assert config.get_child(equals='dns-servers "192.0.2.1"') is not None
    assert config.get_child(equals='dns-servers "192.0.2.2"') is not None

    assert (
        HConfig.from_json(Platform.GENERIC, json.dumps(OPENCONFIG_STYLE)).get_child(
            equals="system"
        )
        is not None
    )
    assert json.loads(config.to_json()) == OPENCONFIG_STYLE
    assert HConfig.from_json(Platform.GENERIC, config.to_json()) == config

    custom = HConfig.from_json(
        Platform.GENERIC, {"vlans": [{"vid": 100}]}, list_keys=("vid",)
    )
    assert custom.get_child(equals="vlans 100") is not None

    empty_obj: dict[str, object] = {"system": {}, "count": 1, "missing": None}
    assert (
        json.loads(HConfig.from_json(Platform.GENERIC, empty_obj).to_json())
        == empty_obj
    )


@pytest.mark.parametrize(
    ("payload", "exc", "match"),
    (
        ("{not json", InvalidConfigError, "not valid JSON"),
        ("[1, 2, 3]", InvalidConfigError, "must be an object"),
        ({"bad key": 1}, InvalidConfigError, "Unsupported JSON key"),
        ({"vlans": [{"vid": 100}]}, InvalidConfigError, "identify"),
        ({"dns": ["192.0.2.1", "192.0.2.1"]}, DuplicateChildError, ""),
        ({"interface": [{"name": "e0"}, {"name": "e0"}]}, DuplicateChildError, ""),
    ),
)
def test_from_json_errors(
    payload: str | dict[str, object], exc: type[Exception], match: str
) -> None:
    with pytest.raises(exc, match=match):
        HConfig.from_json(Platform.GENERIC, payload)


def test_json_diff_and_future() -> None:
    running = HConfig.from_json(
        Platform.GENERIC, {"system": {"hostname": "old", "domain": "example.com"}}
    )
    generated = HConfig.from_json(
        Platform.GENERIC, {"system": {"hostname": "new", "domain": "example.com"}}
    )
    system = running.remediation(generated).get_child(equals="system")
    assert system is not None
    assert system.get_child(equals='no hostname "old"') is not None
    assert system.get_child(equals='hostname "new"') is not None

    r2 = HConfig.from_json(Platform.GENERIC, {"system": {"hostname": "old"}})
    g2 = HConfig.from_json(Platform.GENERIC, {"system": {"hostname": "new"}})
    assert json.loads(r2.future(r2.remediation(g2)).to_json()) == {
        "system": {"hostname": "new"}
    }


def test_xml_tree_round_trip_and_mixed_content() -> None:
    config = HConfig.from_xml(Platform.GENERIC, XML_TEXT)
    root = config.get_child(equals="config")
    assert root is not None
    system = root.get_child(equals="system")
    assert system is not None
    assert system.get_child(equals='@foo "bar"') is not None
    assert system.get_child(equals='hostname "router1"') is not None
    assert system.get_child(equals="location") is not None
    interfaces = root.get_child(equals="interfaces")
    assert interfaces is not None
    eth0 = interfaces.get_child(equals='interface "eth0"')
    assert eth0 is not None
    assert eth0.get_child(equals='mtu "9000"') is not None
    assert HConfig.from_xml(Platform.GENERIC, config.to_xml()) == config

    mixed = HConfig.from_xml(Platform.GENERIC, "<c><a>text<b>inner</b></a></c>")
    outer = mixed.get_child(equals="c")
    assert outer is not None
    el_a = outer.get_child(equals="a")
    assert el_a is not None
    assert el_a.get_child(equals='#text "text"') is not None
    assert el_a.get_child(equals='b "inner"') is not None
    assert HConfig.from_xml(Platform.GENERIC, mixed.to_xml()) == mixed


@pytest.mark.parametrize(
    ("raw", "match"),
    (
        ("<config><unclosed></config>", "not valid XML"),
        ("<c><item><x>1</x></item><item><x>2</x></item></c>", "identify"),
    ),
)
def test_from_xml_errors(raw: str, match: str) -> None:
    with pytest.raises(InvalidConfigError, match=match):
        HConfig.from_xml(Platform.GENERIC, raw)


def test_xml_and_detection_errors() -> None:
    with pytest.raises(InvalidConfigError, match="single root"):
        HConfig.from_json(Platform.GENERIC, {"a": {"x": 1}, "b": {"y": 2}}).to_xml()
    with pytest.raises(InvalidConfigError, match="from_json"):
        HConfig.from_text(Platform.GENERIC, '{"a": 1}')
    with pytest.raises(InvalidConfigError, match="from_xml"):
        HConfig.from_text(Platform.GENERIC, "<config/>")


def test_netconf_remediation_and_edge_cases() -> None:
    running = HConfig.from_xml(Platform.GENERIC, NETCONF_RUNNING_XML)
    generated = HConfig.from_xml(Platform.GENERIC, NETCONF_GENERATED_XML)
    remediation = running.remediation(generated)
    assert [line.strip() for line in remediation.to_lines() if "interface" in line] == [
        "interfaces",
        'no interface "eth1"',
    ]

    payload = WorkflowRemediation(running, generated).remediation_netconf_xml()
    assert 'xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0"' in payload
    root = ET.fromstring(payload)  # ruff:ignore[suspicious-xml-element-tree-usage]
    assert root.tag == "config"
    system = root.find("system")
    assert system is not None
    hostnames = system.findall("hostname")
    assert len([e for e in hostnames if e.get(NC_OPERATION) == "delete"]) == 1
    assert next(e for e in hostnames if e.get(NC_OPERATION) is None).text == "new"

    interfaces = root.find("interfaces")
    assert interfaces is not None
    removed = interfaces.find("interface")
    assert removed is not None
    assert removed.get(NC_OPERATION) == "delete"
    name = removed.find("name")
    assert name is not None
    assert name.text == "eth1"
    assert removed.find("mtu") is None


def test_netconf_addition_leaf_delete_and_attribute_errors() -> None:
    """Verify NETCONF additions, standalone leaf deletes, and attribute error guards."""
    # Pure addition
    added_root = ET.fromstring(  # ruff:ignore[suspicious-xml-element-tree-usage]
        WorkflowRemediation(
            HConfig.from_xml(Platform.GENERIC, "<config><system/></config>"),
            HConfig.from_xml(
                Platform.GENERIC,
                "<config><system/><ntp><enabled>true</enabled></ntp></config>",
            ),
        ).remediation_netconf_xml()
    )
    ntp = added_root.find("ntp")
    assert ntp is not None
    assert ntp.get(NC_OPERATION) is None
    enabled = ntp.find("enabled")
    assert enabled is not None
    assert enabled.text == "true"

    # Standalone leaf delete without running context
    leaf_del = ET.fromstring(  # ruff:ignore[suspicious-xml-element-tree-usage]
        hconfig_to_netconf_xml(
            HConfig.from_xml(
                Platform.GENERIC,
                "<config><system><hostname>old</hostname></system></config>",
            ).remediation(
                HConfig.from_xml(Platform.GENERIC, "<config><system/></config>")
            )
        )
    )
    sys_el = leaf_del.find("system")
    assert sys_el is not None
    hn = sys_el.find("hostname")
    assert hn is not None
    assert (hn.get(NC_OPERATION), hn.text) == ("delete", "old")

    # Attribute negation raises for both NETCONF and gNMI
    attr_r = HConfig.from_xml(Platform.GENERIC, '<config><system foo="bar"/></config>')
    attr_g = HConfig.from_xml(Platform.GENERIC, "<config><system/></config>")
    with pytest.raises(InvalidConfigError, match="Attribute"):
        WorkflowRemediation(attr_r, attr_g).remediation_netconf_xml()
    with pytest.raises(InvalidConfigError, match="Attribute"):
        hconfig_to_gnmi_json(attr_r.remediation(attr_g), running=attr_r)


@pytest.mark.parametrize(
    ("running_data", "generated_data", "expected"),
    (
        (
            GNMI_RUNNING,
            GNMI_GENERATED,
            {
                "update": {"system": {"config": {"hostname": "new"}}},
                "delete": ["system/config/hostname", "interfaces/interface[name=eth1]"],
            },
        ),
        (
            {"system": {"hostname": "old"}},
            {"system": {}},
            {"update": {}, "delete": ["system/hostname"]},
        ),
        (
            {
                "interfaces": {
                    "interface": [
                        {
                            "name": "eth0",
                            "config": {"mtu": 9000, "description": "uplink"},
                        }
                    ]
                }
            },
            {
                "interfaces": {
                    "interface": [{"name": "eth0", "config": {"description": "uplink"}}]
                }
            },
            {"update": {}, "delete": ["interfaces/interface[name=eth0]/config/mtu"]},
        ),
        (
            {"system": {}},
            {"system": {}, "ntp": {"enabled": True, "port": 123}},
            {"update": {"ntp": {"enabled": True, "port": 123}}, "delete": []},
        ),
        (GNMI_RUNNING, GNMI_RUNNING, {"update": {}, "delete": []}),
        (
            {
                "policies": {
                    "policy": [
                        {"name": "a]b\\c", "action": "deny"},
                        {"name": "keep", "action": "permit"},
                    ]
                }
            },
            {"policies": {"policy": [{"name": "keep", "action": "permit"}]}},
            {"update": {}, "delete": ["policies/policy[name=a\\]b\\\\c]"]},
        ),
    ),
)
def test_gnmi_remediation_payloads(
    running_data: dict[str, object],
    generated_data: dict[str, object],
    expected: dict[str, object],
) -> None:
    running = HConfig.from_json(Platform.GENERIC, running_data)
    generated = HConfig.from_json(Platform.GENERIC, generated_data)
    assert WorkflowRemediation(running, generated).remediation_json() == expected


def test_gnmi_special_modes() -> None:
    # Custom list_keys
    r_vlan = HConfig.from_json(
        Platform.GENERIC,
        {"vlans": {"vlan": [{"vid": 100}, {"vid": 200}]}},
        list_keys=("vid",),
    )
    g_vlan = HConfig.from_json(
        Platform.GENERIC, {"vlans": {"vlan": [{"vid": 200}]}}, list_keys=("vid",)
    )
    assert hconfig_to_gnmi_json(
        r_vlan.remediation(g_vlan), running=r_vlan, list_keys=("vid",)
    ) == {"update": {}, "delete": ["vlans/vlan[vid=100]"]}

    # Identity leaf re-injection and re-ingestion
    r_if = HConfig.from_json(
        Platform.GENERIC,
        {"interfaces": {"interface": [{"name": "eth0", "config": {"mtu": 9000}}]}},
    )
    g_if = HConfig.from_json(
        Platform.GENERIC,
        {"interfaces": {"interface": [{"name": "eth0", "config": {"mtu": 1500}}]}},
    )
    res_if = WorkflowRemediation(r_if, g_if).remediation_json()
    assert res_if["update"] == {
        "interfaces": {"interface": [{"name": "eth0", "config": {"mtu": 1500}}]}
    }
    assert HConfig.from_json(Platform.GENERIC, res_if["update"]) is not None

    # No running context fallbacks
    assert hconfig_to_gnmi_json(
        HConfig.from_json(Platform.GENERIC, GNMI_RUNNING).remediation(
            HConfig.from_json(Platform.GENERIC, GNMI_GENERATED)
        )
    ) == {
        "update": {"system": {"config": {"hostname": "new"}}},
        "delete": ["system/config/hostname", "interfaces/interface"],
    }
    assert hconfig_to_gnmi_json(r_if.remediation(g_if)) == {
        "update": {"interfaces": {"interface": [{"config": {"mtu": 1500}}]}},
        "delete": ["interfaces/interface[name=eth0]/config/mtu"],
    }
