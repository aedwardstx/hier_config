from hier_config import HConfig
from hier_config.models import Platform
from hier_config.platforms.hp_procurve.driver import (
    HConfigDriverHPProcurve,
    fixup_hp_procurve_aaa_port_access,
    fixup_hp_procurve_device_profile,
    fixup_hp_procurve_vlan,
)


def test_fixup_aaa_port_access_ranges() -> None:
    config = HConfig.from_text(
        Platform.HP_PROCURVE,
        "aaa port-access authenticator 1/15-1/20,1/26-1/28\n"
        "aaa port-access mac-based 2/14-2/16\n"
        "aaa port-access authenticator 1/1",
    )
    expected = (
        *(
            f"aaa port-access authenticator 1/{p}"
            for p in (*range(15, 21), 26, 27, 28, 1)
        ),
        *(f"aaa port-access mac-based 2/{p}" for p in range(14, 17)),
    )
    for line in expected:
        assert config.get_child(equals=line) is not None
    assert (
        config.get_child(equals="aaa port-access authenticator 1/15-1/20,1/26-1/28")
        is None
    )
    assert config.get_child(equals="aaa port-access mac-based 2/14-2/16") is None


def test_fixup_vlan_transformation() -> None:
    config = HConfig.from_text(
        Platform.HP_PROCURVE,
        "vlan 80\n   untagged 2/43-2/44,3/43-3/44\n   tagged 1/23,2/23,Trk1\n"
        "vlan 90\n   untagged 5/29\n   no untagged 1/2-1/5",
    )
    for iface, line in (
        ("2/43", "untagged vlan 80"),
        ("2/44", "untagged vlan 80"),
        ("3/43", "untagged vlan 80"),
        ("3/44", "untagged vlan 80"),
        ("5/29", "untagged vlan 90"),
        ("1/23", "tagged vlan 80"),
        ("2/23", "tagged vlan 80"),
        ("Trk1", "tagged vlan 80"),
    ):
        node = config.get_child(equals=f"interface {iface}")
        assert node is not None
        assert node.get_child(equals=line) is not None
    for vid, prefixes in (
        (80, ("untagged ", "tagged ")),
        (90, ("untagged ", "no untagged ")),
    ):
        vlan = config.get_child(equals=f"vlan {vid}")
        assert vlan is not None
        for prefix in prefixes:
            assert vlan.get_child(startswith=prefix) is None


def test_fixup_device_profile_and_public_callbacks() -> None:
    config = HConfig.from_text(
        Platform.HP_PROCURVE,
        'device-profile name "phone"\n   tagged-vlan 10,20,30\n'
        'device-profile name "printer"\n   tagged-vlan 40',
    )
    phone = config.get_child(equals='device-profile name "phone"')
    assert phone is not None
    assert [c.text for c in phone.children] == [
        "tagged-vlan 10",
        "tagged-vlan 20",
        "tagged-vlan 30",
    ]
    printer = config.get_child(equals='device-profile name "printer"')
    assert printer is not None
    assert printer.get_child(equals="tagged-vlan 40") is not None

    callbacks = HConfigDriverHPProcurve().rules.post_load_callbacks
    for cb in (
        fixup_hp_procurve_aaa_port_access,
        fixup_hp_procurve_device_profile,
        fixup_hp_procurve_vlan,
    ):
        assert cb in callbacks
