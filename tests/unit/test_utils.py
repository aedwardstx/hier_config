"""Unit tests for hier_config/utils.py."""

from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from hier_config import Platform
from hier_config.models import MatchRule, NegationStrategy, TagRule
from hier_config.utils import (
    _set_match_rule,  # pyright: ignore[reportPrivateUsage]
    load_driver_rules,
    load_hier_config_tags,
    load_tag_rules,
    read_text_from_file,
)


def test_read_text_from_file(tmp_path: Path) -> None:
    """Test reading valid, empty, and missing files."""
    content = "interface GigabitEthernet0/1\n ip address 192.168.1.1 255.255.255.0\n no shutdown"
    valid = tmp_path / "temp_config.conf"
    valid.write_text(content)
    assert read_text_from_file(str(valid)) == content

    empty = tmp_path / "empty.conf"
    empty.write_text("")
    assert not read_text_from_file(str(empty))

    with pytest.raises(FileNotFoundError):
        read_text_from_file("non_existent_file.conf")


def test_load_hier_config_tags(tmp_path: Path, tags_file_path: str) -> None:
    """Test loading valid, missing, invalid YAML, and empty tag files."""
    result = load_hier_config_tags(tags_file_path)
    assert isinstance(result, tuple)
    assert len(result) == 4
    assert isinstance(result[0], TagRule)
    assert result[0].apply_tags == {"safe"}
    assert result[3].apply_tags == {"manual"}

    with pytest.raises(FileNotFoundError):
        load_hier_config_tags("non_existent_file.yml")

    invalid = tmp_path / "invalid_tags.yml"
    invalid.write_text(
        "- match_rules:\n  - equals: no ip http server\n    apply_tags [safe]\n"
    )
    with pytest.raises(yaml.YAMLError):
        load_hier_config_tags(str(invalid))

    empty = tmp_path / "empty.yml"
    empty.write_text("")
    with pytest.raises(ValidationError):
        load_hier_config_tags(str(empty))


def test_load_driver_rules(platform_generic: Platform) -> None:
    options: dict[str, Any] = {
        "negation": "no",
        "sectional_overwrite": [{"lineage": [{"startswith": "template"}]}],
        "sectional_overwrite_no_negate": [{"lineage": [{"startswith": "as-path-set"}]}],
        "ordering": [{"lineage": [{"startswith": "ntp"}], "order": 700}],
        "indent_adjust": [
            {
                "start_expression": "^\\s*template",
                "end_expression": "^\\s*end-template",
            }
        ],
        "parent_allows_duplicate_child": [
            {"lineage": [{"startswith": "route-policy"}]}
        ],
        "sectional_exiting": [
            {"lineage": [{"startswith": "router bgp"}], "exit_text": "exit"}
        ],
        "full_text_sub": [{"search": "banner motd # replace me #", "replace": ""}],
        "per_line_sub": [{"search": "^!.*Generated.*$", "replace": ""}],
        "idempotent_commands_blacklist": [
            {
                "lineage": [
                    {"startswith": "interface"},
                    {"re_search": "ip address.*secondary"},
                ]
            }
        ],
        "idempotent_commands": [{"lineage": [{"startswith": "interface"}]}],
        "negation_negate_with": [
            {
                "lineage": [
                    {"startswith": "interface Ethernet"},
                    {"startswith": "spanning-tree port type"},
                ],
                "use": "no spanning-tree port type",
            }
        ],
    }

    rules = load_driver_rules(options, platform_generic).rules
    assert rules.sectional_overwrite[0].match_rules[0].startswith == "template"
    assert (
        rules.sectional_overwrite_no_negate[0].match_rules[0].startswith
        == "as-path-set"
    )
    assert (rules.ordering[0].match_rules[0].startswith, rules.ordering[0].weight) == (
        "ntp",
        200,
    )
    assert (
        rules.indent_adjust[0].start_expression,
        rules.indent_adjust[0].end_expression,
    ) == ("^\\s*template", "^\\s*end-template")
    assert (
        rules.parent_allows_duplicate_child[0].match_rules[0].startswith
        == "route-policy"
    )
    assert (
        rules.sectional_exiting[0].match_rules[0].startswith,
        rules.sectional_exiting[0].exit_text,
    ) == ("router bgp", "exit")
    assert (rules.per_line_sub[0].search, rules.per_line_sub[0].replace) == (
        "^!.*Generated.*$",
        "",
    )
    assert (rules.full_text_sub[0].search, rules.full_text_sub[0].replace) == (
        "banner motd # replace me #",
        "",
    )
    assert (
        rules.idempotent_commands_avoid[0].match_rules[0].startswith,
        rules.idempotent_commands_avoid[0].match_rules[1].re_search,
    ) == ("interface", "ip address.*secondary")
    assert rules.idempotent_commands[0].match_rules[0].startswith == "interface"

    neg = rules.negation[0]
    assert neg.strategy == NegationStrategy.REPLACE
    assert (neg.match_rules[0].startswith, neg.match_rules[1].startswith, neg.use) == (
        "interface Ethernet",
        "spanning-tree port type",
        "no spanning-tree port type",
    )


_TAG_RULE_CASES: tuple[tuple[list[dict[str, Any]], tuple[TagRule, ...]], ...] = (
    (
        [
            {
                "lineage": [
                    {
                        "startswith": [
                            "ip name-server",
                            "no ip name-server",
                            "ntp",
                            "no ntp",
                        ]
                    }
                ],
                "add_tags": "ntp",
            },
            {
                "lineage": [{"startswith": ["router bgp", "address-family ipv4"]}],
                "add_tags": "bgp",
            },
        ],
        (
            TagRule(
                match_rules=(
                    MatchRule(
                        startswith=(
                            "ip name-server",
                            "no ip name-server",
                            "ntp",
                            "no ntp",
                        )
                    ),
                ),
                apply_tags=frozenset(["ntp"]),
            ),
            TagRule(
                match_rules=(
                    MatchRule(startswith=("router bgp", "address-family ipv4")),
                ),
                apply_tags=frozenset(["bgp"]),
            ),
        ),
    ),
    ([], ()),
    (
        [
            {
                "lineage": [
                    {"startswith": ["ip name-server"]},
                    {"endswith": ["version 2"]},
                ],
                "add_tags": "ntp",
            }
        ],
        (
            TagRule(
                match_rules=(
                    MatchRule(startswith=("ip name-server",)),
                    MatchRule(endswith=("version 2",)),
                ),
                apply_tags=frozenset(["ntp"]),
            ),
        ),
    ),
    (
        [{"lineage": [], "add_tags": "empty"}],
        (TagRule(match_rules=(), apply_tags=frozenset(["empty"])),),
    ),
)


@pytest.mark.parametrize(("tags", "expected"), _TAG_RULE_CASES)
def test_load_tag_rules_variants(
    tags: list[dict[str, Any]], expected: tuple[TagRule, ...]
) -> None:
    assert load_tag_rules(tags) == expected


def test_load_driver_rules_from_file_and_errors(tmp_path: Path) -> None:
    valid = tmp_path / "options.yml"
    valid.write_text(
        "ordering:\n  - lineage:\n      - startswith: ntp\n    order: 700\n"
        "sectional_overwrite:\n  - lineage:\n      - startswith: template\n"
        'indent_adjust:\n  - start_expression: "start expression"\n'
        '    end_expression: "end expression"\n'
    )
    rules = load_driver_rules(options=str(valid), platform=Platform.GENERIC).rules
    assert (rules.ordering[0].match_rules[0].startswith, rules.ordering[0].weight) == (
        "ntp",
        200,
    )
    assert rules.sectional_overwrite[0].match_rules[0].startswith == "template"
    assert (
        rules.indent_adjust[0].start_expression,
        rules.indent_adjust[0].end_expression,
    ) == ("start expression", "end expression")

    invalid = tmp_path / "invalid_options.yml"
    invalid.write_text("ordering:\n  - lineage:\n      - startswith: ntp\n    order:\n")
    with pytest.raises(TypeError):
        load_driver_rules(options=str(invalid), platform=Platform.GENERIC)

    with pytest.raises(
        TypeError, match="options must be a dictionary or a valid file path"
    ):
        load_driver_rules(options=123, platform=Platform.CISCO_IOS)  # type: ignore[arg-type]


def test_load_tag_rules_from_file_and_errors(tmp_path: Path) -> None:
    valid = tmp_path / "tags.yml"
    valid.write_text(
        "- lineage:\n    - startswith: ip name-server\n  add_tags: dns\n"
        "- lineage:\n    - startswith: router bgp\n  add_tags: bgp\n"
    )
    result = load_tag_rules(tags=str(valid))
    assert [r.apply_tags for r in result] == [frozenset(["dns"]), frozenset(["bgp"])]

    invalid = tmp_path / "invalid_tags.yml"
    invalid.write_text("- lineage:\n    - startswith: ip name-server\n  add_tags dns\n")
    with pytest.raises(yaml.YAMLError):
        load_tag_rules(tags=str(invalid))

    empty = tmp_path / "empty_tags.yml"
    empty.write_text("")
    with pytest.raises(TypeError):
        load_tag_rules(tags=str(empty))


@pytest.mark.parametrize(
    ("lineage", "expected"),
    (
        ({"endswith": "Ethernet0/0"}, MatchRule(endswith="Ethernet0/0")),
        ({"contains": "GigabitEthernet"}, MatchRule(contains="GigabitEthernet")),
        (
            {"equals": "interface GigabitEthernet0/0"},
            MatchRule(equals="interface GigabitEthernet0/0"),
        ),
        ({}, None),
    ),
)
def test_set_match_rule(lineage: dict[str, Any], expected: MatchRule | None) -> None:
    assert _set_match_rule(lineage) == expected
