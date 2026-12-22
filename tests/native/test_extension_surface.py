"""Behavioral coverage for the two documented extension surfaces."""

from collections.abc import Callable

import pytest

from hier_config import (
    HConfig,
    Platform,
    get_hconfig,
    get_hconfig_driver,
    get_hconfig_fast_load,
)
from hier_config.constructors import get_hconfig_from_dump
from hier_config.experimental import NetworkSnapshot, NeutralConfig
from hier_config.models import (
    Dump,
    DumpLine,
    FullTextSubRule,
    IdempotentCommandsAvoidRule,
    IdempotentCommandsRule,
    IndentAdjustRule,
    MatchRule,
    NegationDefaultWhenRule,
    NegationDefaultWithRule,
    NegationSubRule,
    OrderingRule,
    ParentAllowsDuplicateChildRule,
    PerLineSubRule,
    SectionalExitingRule,
    SectionalOverwriteNoNegateRule,
    SectionalOverwriteRule,
)
from hier_config.platforms.cisco_ios.driver import HConfigDriverCiscoIOS
from hier_config.platforms.driver_base import (
    HConfigDriverBase,
    HConfigDriverRules,
    load_platform_rules,
)
from hier_config.platforms.hp_procurve.driver import HConfigDriverHPProcurve


def _driver() -> HConfigDriverBase:
    return get_hconfig_driver(Platform.GENERIC)


def _remediate(
    driver: HConfigDriverBase, running: str, intended: str
) -> tuple[str, ...]:
    return (
        get_hconfig(driver, running)
        .config_to_get_to(get_hconfig(driver, intended))
        .dump_simple()
    )


def test_extension_surface_is_fully_enumerated() -> None:
    injectable_rule_fields = {
        "full_text_sub",
        "idempotent_commands",
        "idempotent_commands_avoid",
        "indent_adjust",
        "negate_with",
        "negation",
        "negation_default_when",
        "negation_sub",
        "ordering",
        "parent_allows_duplicate_child",
        "per_line_sub",
        "sectional_exiting",
        "sectional_overwrite",
        "sectional_overwrite_no_negate",
        "unused_objects",
    }
    callback_fields = {"post_load_callbacks", "remediation_transform_callbacks"}
    assert set(HConfigDriverRules.model_fields) == (
        injectable_rule_fields | callback_fields | {"indentation"}
    )
    assert len(injectable_rule_fields) == 15
    rules = load_platform_rules(Platform.GENERIC)
    for field in injectable_rule_fields | callback_fields:
        assert isinstance(getattr(rules, field), list), field
    assert rules.post_load_callbacks == []


def test_custom_callbacks_and_registration_paths() -> None:
    seen: list[int] = []

    def _cb(config: HConfig) -> None:
        seen.append(len(tuple(config.all_children())))
        config.add_child("from-callback")

    # Full parse and fast load
    driver = _driver()
    driver.rules.post_load_callbacks.append(_cb)
    assert get_hconfig(driver, "hostname sw1\n").dump_simple() == (
        "hostname sw1",
        "from-callback",
    )
    assert seen == [1]
    assert get_hconfig_fast_load(driver, ["hostname sw1"]).dump_simple() == (
        "hostname sw1",
        "from-callback",
    )

    # Registration order
    order: list[str] = []

    def _first(config: HConfig) -> None:
        order.append("first")
        config.add_child("first")

    def _second(config: HConfig) -> None:
        order.append("second")
        assert config.get_child(equals="first") is not None
        config.add_child("second")

    d2 = _driver()
    d2.rules.post_load_callbacks.extend((_first, _second))
    assert get_hconfig(d2, "hostname sw1\n").dump_simple() == (
        "hostname sw1",
        "first",
        "second",
    )
    assert order == ["first", "second"]

    def _add_child(text: str) -> Callable[[HConfig], None]:
        def _cb_inner(config: HConfig) -> None:
            config.add_child(text)

        return _cb_inner

    # Additive to stock behavior
    ios = get_hconfig_driver(Platform.CISCO_IOS)
    ios.rules.post_load_callbacks.append(_add_child("user-callback-marker"))
    assert get_hconfig(
        ios, "ipv6 access-list ACL1\n sequence 10 permit ipv6 any any\n"
    ).dump_simple() == (
        "ipv6 access-list ACL1",
        "  permit ipv6 any any",
        "user-callback-marker",
    )

    # Via load_platform_rules and _instantiate_rules override
    d3 = _driver()
    d3.rules = load_platform_rules(
        Platform.GENERIC, post_load_callbacks=[_add_child("from-loader")]
    )
    assert get_hconfig(d3, "hostname sw1\n").dump_simple() == (
        "hostname sw1",
        "from-loader",
    )
    assert not load_platform_rules(Platform.GENERIC).post_load_callbacks

    class _CustomDriver(HConfigDriverBase):
        platform = Platform.GENERIC

        @staticmethod
        def _instantiate_rules() -> HConfigDriverRules:
            return load_platform_rules(
                Platform.GENERIC,
                post_load_callbacks=[_add_child("from-subclass")],
            )

    assert get_hconfig(_CustomDriver(), "hostname sw1\n").dump_simple() == (
        "hostname sw1",
        "from-subclass",
    )


def test_callbacks_do_not_run_for_get_hconfig_from_dump() -> None:
    driver = _driver()
    observed: list[tuple[str, ...]] = []

    def _callback(config: HConfig) -> None:
        observed.append(config.dump_simple())
        config.add_child("added-by-callback")

    driver.rules.post_load_callbacks.append(_callback)
    dump = Dump(
        lines=(
            DumpLine(
                depth=1,
                text="hostname sw1",
                tags=frozenset(),
                comments=frozenset(),
                new_in_config=False,
            ),
        )
    )
    assert get_hconfig_from_dump(driver, dump).dump_simple() == ("hostname sw1",)
    assert not observed

    ios = get_hconfig_driver(Platform.CISCO_IOS)
    original = get_hconfig(ios, "ip access-list extended TEST\n  permit ip any any\n")
    assert (
        get_hconfig_from_dump(ios, original.dump()).dump_simple()
        == original.dump_simple()
    )


def test_custom_callback_mutations() -> None:
    ios = HConfigDriverCiscoIOS()

    def _drop_empty(config: HConfig) -> None:
        for interface in tuple(config.get_children(startswith="interface ")):
            if not interface.children:
                interface.delete()

    ios.rules.post_load_callbacks.append(_drop_empty)
    assert get_hconfig(
        ios,
        "hostname sw1\ninterface GigabitEthernet1/0/1\n shutdown\n"
        "interface GigabitEthernet1/0/2\ninterface TenGigabitEthernet1/0/49\n",
    ).dump_simple() == ("hostname sw1", "interface GigabitEthernet1/0/1", "  shutdown")

    hp = HConfigDriverHPProcurve()

    def _flatten_banner(config: HConfig) -> None:
        for banner in config.get_children(startswith="banner motd "):
            banner.text = banner.text.replace("\\n", " ").replace("\\'", "'")

    hp.rules.post_load_callbacks.append(_flatten_banner)
    assert get_hconfig(
        hp, 'banner motd "Property of ACME\\nNo access. Don\\\'t try."\n!\n'
    ).dump_simple() == ('banner motd "Property of ACME No access. Don\'t try."',)


@pytest.mark.parametrize(
    ("field", "rule", "raw", "expected", "check_fast_load"),
    (
        (
            "full_text_sub",
            FullTextSubRule(search="SECRET", replace="REDACTED"),
            "hostname SECRET\n",
            ("hostname REDACTED",),
            False,
        ),
        (
            "per_line_sub",
            PerLineSubRule(search=r"^\s*#.*$", replace=""),
            "# a banner comment\nhostname sw1",
            ("hostname sw1",),
            True,
        ),
        (
            "indent_adjust",
            IndentAdjustRule(start_expression=r"^\s*banner", end_expression=r"^\s*EOF"),
            "banner motd\nline one\nEOF\nhostname sw1\n",
            ("banner motd\nline one\nEOF", "hostname sw1"),
            False,
        ),
        (
            "parent_allows_duplicate_child",
            ParentAllowsDuplicateChildRule(
                match_rules=(MatchRule(startswith="route-map"),)
            ),
            "route-map RM permit 10\n match ip address 1\n match ip address 1\n",
            ("route-map RM permit 10", "  match ip address 1", "  match ip address 1"),
            False,
        ),
    ),
)
def test_inject_parse_time_rules(
    field: str,
    rule: object,
    raw: str,
    expected: tuple[str, ...],
    *,
    check_fast_load: bool,
) -> None:
    driver = _driver()
    getattr(driver.rules, field).append(rule)
    assert get_hconfig(driver, raw).dump_simple() == expected
    if check_fast_load:
        assert get_hconfig_fast_load(driver, raw.splitlines()).dump_simple() == expected


def test_inject_indentation_via_instantiate_rules() -> None:
    driver = _driver()
    setter: Callable[[str, int], None] = driver.rules.__setattr__
    with pytest.raises(ValueError, match="frozen"):
        setter("indentation", 4)
    driver.rules = load_platform_rules(Platform.GENERIC).model_copy(
        update={"indentation": 4}
    )
    assert driver.rules.indentation == 4
    assert get_hconfig(
        driver, "interface Ethernet1\n    description uplink\n"
    ).dump_simple() == ("interface Ethernet1", "    description uplink")


@pytest.mark.parametrize(
    ("rules_to_add", "running", "intended", "expected"),
    (
        (
            (
                (
                    "idempotent_commands",
                    IdempotentCommandsRule(
                        match_rules=(MatchRule(startswith="hostname"),)
                    ),
                ),
            ),
            "hostname old\n",
            "hostname new\n",
            ("hostname new",),
        ),
        (
            (
                (
                    "idempotent_commands",
                    IdempotentCommandsRule(
                        match_rules=(MatchRule(startswith="hostname"),)
                    ),
                ),
                (
                    "idempotent_commands_avoid",
                    IdempotentCommandsAvoidRule(
                        match_rules=(MatchRule(startswith="hostname"),)
                    ),
                ),
            ),
            "hostname old\n",
            "hostname new\n",
            ("no hostname old", "hostname new"),
        ),
        (
            (
                (
                    "negation_default_when",
                    NegationDefaultWhenRule(
                        match_rules=(MatchRule(startswith="logging"),)
                    ),
                ),
            ),
            "logging console\n",
            "",
            ("default logging console",),
        ),
        (
            (
                (
                    "negate_with",
                    NegationDefaultWithRule(
                        match_rules=(MatchRule(startswith="spanning-tree"),),
                        use="default spanning-tree",
                    ),
                ),
            ),
            "spanning-tree mode rapid-pvst\n",
            "",
            ("default spanning-tree",),
        ),
        (
            (
                (
                    "negation_sub",
                    NegationSubRule(
                        match_rules=(MatchRule(startswith="snmp-server user"),),
                        search=r"^(no snmp-server user \S+).*$",
                        replace=r"\1",
                    ),
                ),
            ),
            "snmp-server user bob group1 auth md5 secret\n",
            "",
            ("no snmp-server user bob",),
        ),
        (
            (
                (
                    "sectional_overwrite",
                    SectionalOverwriteRule(
                        match_rules=(MatchRule(startswith="template"),)
                    ),
                ),
            ),
            "template T1\n a 1\n",
            "template T1\n b 2\n",
            ("no template T1", "template T1", "  b 2"),
        ),
        (
            (
                (
                    "sectional_overwrite_no_negate",
                    SectionalOverwriteNoNegateRule(
                        match_rules=(MatchRule(startswith="template"),)
                    ),
                ),
            ),
            "template T1\n a 1\n",
            "template T1\n b 2\n",
            ("template T1", "  b 2"),
        ),
    ),
)
def test_inject_remediation_time_rules(
    rules_to_add: tuple[tuple[str, object], ...],
    running: str,
    intended: str,
    expected: tuple[str, ...],
) -> None:
    driver = _driver()
    for field, rule in rules_to_add:
        getattr(driver.rules, field).append(rule)
    assert _remediate(driver, running, intended) == expected


def test_inject_sectional_exiting_and_ordering_rules() -> None:
    driver = _driver()
    driver.rules.sectional_exiting.append(
        SectionalExitingRule(
            match_rules=(MatchRule(startswith="router bgp"),), exit_text="exit"
        )
    )
    remediation = get_hconfig(driver, "").config_to_get_to(
        get_hconfig(driver, "router bgp 65000\n neighbor 1.1.1.1 remote-as 1\n")
    )
    assert remediation.dump_simple(sectional_exiting=True) == (
        "router bgp 65000",
        "  neighbor 1.1.1.1 remote-as 1",
        "  exit",
    )

    driver2 = _driver()
    driver2.rules.ordering.append(
        OrderingRule(match_rules=(MatchRule(startswith="zzz"),), weight=-500)
    )
    rem2 = get_hconfig(driver2, "").config_to_get_to(
        get_hconfig(driver2, "aaa command\nzzz command\n")
    )
    rem2.set_order_weight()
    assert tuple(child.text for child in rem2.all_children_sorted()) == (
        "zzz command",
        "aaa command",
    )


def test_negation_prefix_override_and_explicit_preprocessing() -> None:
    class Driver(HConfigDriverCiscoIOS):
        """Driver overriding negation_prefix."""

        @property
        def negation_prefix(self) -> str:
            return "undo "

    assert _remediate(Driver(), "vlan 5\n", "") == ("undo vlan 5",)
    assert get_hconfig(
        HConfigDriverCiscoIOS(), "hostname SECRET\n".replace("SECRET", "REDACTED")
    ).dump_simple() == ("hostname REDACTED",)


def _unreachable_hook(*_args: object, **_kwargs: object) -> None:
    raise NotImplementedError


@pytest.mark.parametrize(
    ("base", "hook"),
    (
        (HConfigDriverHPProcurve, "idempotent_for"),
        (HConfigDriverCiscoIOS, "negate_with"),
        (HConfigDriverCiscoIOS, "sectional_exit"),
        (HConfigDriverCiscoIOS, "swap_negation"),
    ),
)
def test_removed_driver_hook_override_raises(
    base: type[HConfigDriverBase], hook: str
) -> None:
    with pytest.raises(TypeError, match=rf"{hook}\(\)"):
        type("Driver", (base,), {hook: _unreachable_hook})


def _procurve_tacacs_key_driver() -> HConfigDriverHPProcurve:
    driver = HConfigDriverHPProcurve()
    driver.rules.idempotent_commands.append(
        IdempotentCommandsRule(
            match_rules=(
                MatchRule(re_search=r"^(tacacs-server host \S+ encrypted-key) \S+$"),
            )
        )
    )
    return driver


@pytest.mark.parametrize(
    ("running", "intended", "expected"),
    (
        (
            "tacacs-server host 10.0.0.1 encrypted-key OLDKEY\n",
            "tacacs-server host 10.0.0.1 encrypted-key NEWKEY\n",
            ("tacacs-server host 10.0.0.1 encrypted-key NEWKEY",),
        ),
        (
            "tacacs-server host 10.0.0.1 encrypted-key AAA\n",
            "tacacs-server host 10.0.0.2 encrypted-key BBB\n",
            (
                "no tacacs-server host 10.0.0.1",
                "tacacs-server host 10.0.0.2 encrypted-key BBB",
            ),
        ),
        (
            "interface 1\n  tacacs-server host 10.0.0.1 encrypted-key OLD\n",
            "interface 1\n  tacacs-server host 10.0.0.1 encrypted-key NEW\n",
            (
                "interface 1",
                "  no tacacs-server host 10.0.0.1 encrypted-key OLD",
                "  tacacs-server host 10.0.0.1 encrypted-key NEW",
            ),
        ),
        (
            "tacacs-server host 1.1.1.1 encrypted-key OLD\ntacacs-server host 2.2.2.2 encrypted-key SAME\n",
            "tacacs-server host 1.1.1.1 encrypted-key NEW\ntacacs-server host 2.2.2.2 encrypted-key SAME\n",
            ("tacacs-server host 1.1.1.1 encrypted-key NEW",),
        ),
    ),
)
def test_idempotent_commands_rule_replaces_idempotent_for_override(
    running: str, intended: str, expected: tuple[str, ...]
) -> None:
    assert _remediate(_procurve_tacacs_key_driver(), running, intended) == expected


def test_negate_with_rule_supports_capture_group_templates() -> None:
    driver = HConfigDriverCiscoIOS()
    driver.rules.negate_with.insert(
        0,
        NegationDefaultWithRule(
            match_rules=(MatchRule(re_search=r"^(radius-server timeout) \d+$"),),
            use=r"\1 5",
        ),
    )
    assert _remediate(driver, "radius-server timeout 30\n", "") == (
        "radius-server timeout 5",
    )


def test_pyo3_minesweeper_rich_constraints() -> None:
    cfg_text = (
        "hostname r-py\n"
        "ip prefix-list PL_A seq 10 permit 192.0.2.0/24\n"
        "ip prefix-list PL_B seq 10 permit 198.51.100.0/24\n"
        "ip community-list standard CL_KEEP permit 65100:100\n"
        "ip as-path access-list 10 permit ^65100_\n"
        "route-map RM_A permit 10\n"
        " match ip address prefix-list PL_A\n"
        " match community CL_KEEP\n"
        " match as-path 10\n"
        " set local-preference 200\n"
        " set metric 50\n"
        " set tag 77\n"
        "route-map RM_A permit 20\n"
        " match ip address prefix-list PL_B\n"
        " set local-preference 150\n"
        "route-map RM_B permit 10\n"
        " match ip address prefix-list PL_A\n"
        " match community CL_KEEP\n"
        " match as-path 10\n"
        " set local-preference 200\n"
        " set metric 50\n"
        " set tag 77\n"
        "route-map RM_B permit 20\n"
        " match ip address prefix-list PL_B\n"
        " set local-preference 140\n"
        "router bgp 65001\n"
        " bgp router-id 192.0.2.1\n"
    )
    cfg = NeutralConfig.from_text(Platform.CISCO_IOS, cfg_text)
    snap = NetworkSnapshot()
    snap.add_device("r-py", cfg)

    found = snap.search_route_policies(
        "RM_A",
        action="permit",
        prefix="192.0.2.0/24",
        node="r-py",
        communities=["65100:100"],
        forbidden_communities=["65100:666"],
        as_path_regex="^65100_",
        local_preference=(100, 120),
        med=(0, 20),
        output_constraints={"local_preference": (200, 200), "med": (50, 50)},
    )
    assert len(found) == 1

    # Inverted output constraint: RM_A permits 198.51.100.0/24 with LP 150 != 200.
    viol = snap.search_route_policies(
        "RM_A",
        action="permit",
        node="r-py",
        output_constraints={"local_preference": (200, 200)},
        invert_output=True,
    )
    assert len(viol) == 1

    # compare_route_policies restricted to 192.0.2.0/24 proves equivalence (0 rows).
    equiv = snap.compare_route_policies(
        "r-py",
        "RM_A",
        "RM_B",
        prefix="192.0.2.0/24",
        communities=["65100:100"],
        as_path_regex="^65100_",
    )
    assert len(equiv) == 0

    # Restricted to 198.51.100.0/24 finds LP 150 vs 140 divergence (1 row).
    diff = snap.compare_route_policies(
        "r-py",
        "RM_A",
        "RM_B",
        prefix="198.51.100.0/24",
    )
    assert len(diff) == 1
