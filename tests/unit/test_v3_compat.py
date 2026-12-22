"""Tests for the permanent v3 name compatibility surface."""

import warnings
from pathlib import Path

import pytest

from hier_config import (
    HConfig,
    HConfigDriverBase,
    HConfigDriverRules,
    MatchRule,
    NegationDefaultWhenRule,
    NegationDefaultWithRule,
    NegationSubRule,
    Platform,
    get_hconfig,
    get_hconfig_fast_generic_load,
    get_hconfig_fast_load,
    get_hconfig_from_dump,
)
from hier_config.constructors import (
    get_hconfig_driver as get_hconfig_driver_from_constructors,
)
from hier_config.models import NegationRule, NegationStrategy
from hier_config.registry import get_hconfig_driver
from hier_config.utils import (
    HCONFIG_PLATFORM_V2_TO_V3_MAPPING,
    hconfig_v2_os_v3_platform_mapper,
    hconfig_v3_platform_v2_os_mapper,
    load_driver_rules,
    load_hconfig_v2_options,
    load_hconfig_v2_options_from_file,
    load_hconfig_v2_tags,
    load_tag_rules,
)

RUNNING = "interface Vlan2\n  ip address 10.0.0.1 255.255.255.0\n  no shutdown\n"
RUNNING_LINES: tuple[str, ...] = tuple(RUNNING.splitlines())
GENERATED = "interface Vlan2\n  ip address 10.0.0.2 255.255.255.0\n  shutdown\n"


def test_constructor_aliases(tmp_path: Path) -> None:
    """Verify v3 constructor aliases delegate identically to v4 equivalents."""
    driver = get_hconfig_driver(Platform.CISCO_IOS)
    path = tmp_path / "running.conf"
    path.write_text(RUNNING, encoding="utf8")

    expected = HConfig.from_text(Platform.CISCO_IOS, RUNNING).to_lines()
    assert get_hconfig(Platform.CISCO_IOS, RUNNING).to_lines() == expected
    assert get_hconfig(driver, RUNNING).to_lines() == expected
    assert get_hconfig(Platform.CISCO_IOS, path).to_lines() == expected
    assert not get_hconfig(Platform.CISCO_IOS).to_lines()

    assert (
        get_hconfig_fast_load(Platform.CISCO_IOS, RUNNING_LINES).to_lines()
        == HConfig.from_lines(Platform.CISCO_IOS, RUNNING_LINES).to_lines()
    )
    assert (
        get_hconfig_fast_load(Platform.CISCO_IOS, RUNNING).to_lines()
        == HConfig.from_lines(Platform.CISCO_IOS, RUNNING).to_lines()
    )
    assert (
        get_hconfig_fast_generic_load(RUNNING_LINES).to_lines()
        == HConfig.from_lines(Platform.GENERIC, RUNNING).to_lines()
    )

    dump = get_hconfig(Platform.CISCO_IOS, RUNNING).dump()
    assert (
        get_hconfig_from_dump(Platform.CISCO_IOS, dump).to_lines()
        == HConfig.from_dump(Platform.CISCO_IOS, dump).to_lines()
    )

    assert get_hconfig_driver_from_constructors is get_hconfig_driver
    assert isinstance(
        get_hconfig_driver_from_constructors(Platform.CISCO_IOS), HConfigDriverBase
    )


def test_tree_method_aliases() -> None:
    """Verify v3 HConfig/HConfigChild method aliases delegate to v4 methods."""
    running = get_hconfig(Platform.CISCO_IOS, RUNNING)
    generated = get_hconfig(Platform.CISCO_IOS, GENERATED)
    assert (
        running.config_to_get_to(generated).to_lines()
        == running.remediation(generated).to_lines()
    )
    delta = HConfig(running.driver)
    assert running.config_to_get_to(generated, delta) is delta

    assert running.dump_simple() == running.to_lines()
    assert running.dump_simple(sectional_exiting=True) == running.to_lines(
        sectional_exiting=True
    )

    for child in running.all_children():
        assert child.cisco_style_text() == child.indented_text()

    first = next(iter(running.all_children()))
    first.comments.add("a comment")
    assert first.cisco_style_text("with_comments") == first.indented_text(
        "with_comments"
    )
    assert first.cisco_style_text("merged", "safe") == first.indented_text(
        "merged", "safe"
    )

    first.tags_add("safe")
    assert "safe" in first.tags
    first.tags_remove("safe")
    assert "safe" not in first.tags
    first.tags_add({"safe", "risky"})
    assert {"safe", "risky"}.issubset(first.tags)


@pytest.mark.parametrize(
    ("os_name", "expected"),
    (
        *HCONFIG_PLATFORM_V2_TO_V3_MAPPING.items(),
        (" iosxe ", Platform.CISCO_IOS),
        ("not_a_platform", Platform.GENERIC),
    ),
)
def test_v2_os_mapper(os_name: str, expected: Platform) -> None:
    assert hconfig_v2_os_v3_platform_mapper(os_name) is expected


@pytest.mark.parametrize(
    ("platform", "expected"),
    (
        (Platform.CISCO_IOS, "ios"),
        (Platform.NOKIA_SRL, "nokia_srl"),
        (Platform.GENERIC, "generic"),
    ),
)
def test_v3_platform_mapper(platform: Platform, expected: str) -> None:
    assert hconfig_v3_platform_v2_os_mapper(platform) == expected


def test_utils_v2_loaders(tmp_path: Path, tags_file_path: str) -> None:
    assert HCONFIG_PLATFORM_V2_TO_V3_MAPPING["iosxe"] is Platform.CISCO_IOS
    assert HCONFIG_PLATFORM_V2_TO_V3_MAPPING["aruba_aoscx"] is Platform.ARUBA_AOSCX

    options = {"negation_default_when": [{"lineage": [{"startswith": "interface"}]}]}
    assert (
        load_hconfig_v2_options(options, Platform.CISCO_IOS).rules.negation
        == load_driver_rules(options, Platform.CISCO_IOS).rules.negation
    )
    assert isinstance(
        load_hconfig_v2_options(v2_options=options, platform=Platform.CISCO_IOS),
        HConfigDriverBase,
    )

    yml = tmp_path / "opts.yml"
    yml.write_text(
        "negation_default_when:\n- lineage:\n  - startswith: interface\n",
        encoding="utf8",
    )
    driver = load_hconfig_v2_options_from_file(str(yml), Platform.CISCO_IOS)
    assert any(
        rule.strategy is NegationStrategy.DEFAULT
        for rule in driver.rules.all_negation_rules()
    )

    assert load_hconfig_v2_tags(tags_file_path) == load_tag_rules(tags_file_path)
    assert load_hconfig_v2_tags(v2_tags=tags_file_path) == load_tag_rules(
        tags_file_path
    )


def _legacy_rules() -> HConfigDriverRules:
    return HConfigDriverRules(
        negate_with=[
            NegationDefaultWithRule(
                match_rules=(MatchRule(startswith="ip route"),),
                use="no ip route all",
            )
        ],
        negation_default_when=[
            NegationDefaultWhenRule(match_rules=(MatchRule(startswith="interface"),))
        ],
        negation_sub=[
            NegationSubRule(
                match_rules=(MatchRule(startswith="snmp-server user"),),
                search=r"^(no snmp-server user \S+).*$",
                replace=r"\1",
            )
        ],
    )


def _unified_rules() -> HConfigDriverRules:
    return HConfigDriverRules(
        negation=[
            NegationRule(
                match_rules=(MatchRule(startswith="interface"),),
                strategy=NegationStrategy.DEFAULT,
            ),
            NegationRule(
                match_rules=(MatchRule(startswith="ip route"),),
                strategy=NegationStrategy.REPLACE,
                use="no ip route all",
            ),
            NegationRule(
                match_rules=(MatchRule(startswith="snmp-server user"),),
                strategy=NegationStrategy.REGEX_SUB,
                search=r"^(no snmp-server user \S+).*$",
                replace=r"\1",
            ),
        ]
    )


def _driver_for(rules: HConfigDriverRules) -> HConfigDriverBase:
    class _Driver(HConfigDriverBase):
        @staticmethod
        def _instantiate_rules() -> HConfigDriverRules:
            return rules

    return _Driver()


def test_legacy_negation_models_and_rules() -> None:
    """Verify legacy negation models convert and integrate with HConfigDriverRules."""
    assert _legacy_rules().all_negation_rules() == _unified_rules().negation

    validated = HConfigDriverRules.model_validate(
        {"negation_default_when": [{"match_rules": [{"startswith": "interface"}]}]}
    )
    assert validated.all_negation_rules() == [
        NegationRule(
            match_rules=(MatchRule(startswith="interface"),),
            strategy=NegationStrategy.DEFAULT,
        )
    ]

    unified = NegationRule(
        match_rules=(MatchRule(startswith="vlan"),), strategy=NegationStrategy.DEFAULT
    )
    combined = HConfigDriverRules(
        negation=[unified],
        negation_default_when=[
            NegationDefaultWhenRule(match_rules=(MatchRule(startswith="interface"),))
        ],
    ).all_negation_rules()
    assert combined[0] == unified
    assert combined[1].match_rules == (MatchRule(startswith="interface"),)

    unified_only = _unified_rules()
    assert unified_only.all_negation_rules() is unified_only.negation

    legacy = _legacy_rules()
    round_tripped = HConfigDriverRules.model_validate(legacy.model_dump())
    assert round_tripped.all_negation_rules() == legacy.all_negation_rules()

    for mutate_v3 in (True, False):
        driver = get_hconfig_driver(Platform.CISCO_IOS)
        if mutate_v3:
            driver.rules.negate_with.append(
                NegationDefaultWithRule(
                    match_rules=(MatchRule(startswith="ip route"),),
                    use="no ip route all",
                )
            )
        else:
            driver.rules.negation.append(
                NegationRule(
                    match_rules=(MatchRule(startswith="ip route"),),
                    strategy=NegationStrategy.REPLACE,
                    use="no ip route all",
                )
            )
        child = HConfig(driver).add_child("ip route 0.0.0.0 0.0.0.0 10.0.0.1")
        assert child.negate().text == "no ip route all"

    cfg = HConfig(_driver_for(_legacy_rules()))
    iface = cfg.add_child("interface Vlan2")
    route = cfg.add_child("ip route 0.0.0.0 0.0.0.0 10.0.0.1")
    assert iface.use_default_for_negation(iface)
    assert not route.use_default_for_negation(route)


@pytest.mark.parametrize(
    ("text", "expected"),
    (
        ("ip route 0.0.0.0 0.0.0.0 10.0.0.1", "no ip route all"),
        ("interface Vlan2", "default interface Vlan2"),
        (
            "snmp-server user admin network-admin auth md5 secret",
            "no snmp-server user admin",
        ),
        ("hostname router", "no hostname router"),
    ),
)
def test_legacy_negation_fields_negate_like_the_unified_list(
    text: str, expected: str
) -> None:
    assert (
        HConfig(_driver_for(_legacy_rules())).add_child(text).negate().text == expected
    )
    assert (
        HConfig(_driver_for(_unified_rules())).add_child(text).negate().text == expected
    )


def test_the_v3_surface_raises_no_deprecation_warning(tags_file_path: str) -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        running = get_hconfig(Platform.CISCO_IOS, RUNNING)
        generated = get_hconfig(Platform.CISCO_IOS, GENERATED)
        running.config_to_get_to(generated).dump_simple()
        get_hconfig_fast_load(Platform.CISCO_IOS, RUNNING)
        get_hconfig_fast_generic_load(RUNNING)
        get_hconfig_from_dump(Platform.CISCO_IOS, running.dump())
        hconfig_v2_os_v3_platform_mapper("ios")
        hconfig_v3_platform_v2_os_mapper(Platform.CISCO_IOS)
        load_hconfig_v2_tags(tags_file_path)
        _legacy_rules()

    assert not [w for w in caught if issubclass(w.category, DeprecationWarning)]


def test_documented_keyword_names_are_accepted_by_the_native_methods() -> None:
    """The stubs promise these keyword names, so the extension must accept them."""
    config = get_hconfig(Platform.CISCO_IOS, RUNNING)
    config.tags_add(tag="alpha")
    config.tags_remove(tag="alpha")
    config.add_tags(tag="beta")
    config.remove_tags(tag="beta")

    match_rules = (MatchRule(startswith="interface"),)
    assert config.get_children_deep(match_rules=match_rules)
    assert config.get_child_deep(match_rules=match_rules) is not None
