import pytest

from hier_config import HConfig
from hier_config.models import Platform


@pytest.mark.parametrize(
    ("running", "generated", "expected"),
    (
        (
            ("test_for_undo", "undo test_for_redo"),
            ("undo test_for_undo", "test_for_redo"),
            ("undo test_for_undo", "test_for_redo"),
        ),
        (
            ("interface GigabitEthernet0/0/0", " description some old blabla"),
            ("interface GigabitEthernet0/0/0",),
            ("interface GigabitEthernet0/0/0", "  undo description"),
        ),
        (
            ("acl number 2000", " rule 5 remark some old remark"),
            ("acl number 2000",),
            ("acl number 2000", "  undo rule 5 remark"),
        ),
        (
            ("interface GigabitEthernet0/0/0", " alias some old alias"),
            ("interface GigabitEthernet0/0/0",),
            ("interface GigabitEthernet0/0/0", "  undo alias"),
        ),
        (
            ("snmp-agent community read cipher %^%#blabla%^%# acl 2000",),
            (),
            ("undo snmp-agent community read cipher %^%#blabla%^%#",),
        ),
    ),
)
def test_huawei_vrp_remediation(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    running_config = HConfig.from_lines(Platform.HUAWEI_VRP, running)
    generated_config = (
        HConfig.from_lines(Platform.HUAWEI_VRP, generated)
        if generated
        else HConfig.from_text(Platform.HUAWEI_VRP)
    )
    assert running_config.remediation(generated_config).to_lines() == expected


def test_comments_stripped() -> None:
    config = HConfig.from_lines(
        Platform.HUAWEI_VRP,
        (
            "#",
            "! this is a comment",
            "interface GigabitEthernet0/0/0",
            " # another comment",
            " description test",
            "! yet another comment",
        ),
    )
    assert config.to_lines() == ("interface GigabitEthernet0/0/0", "  description test")


def test_multiple_peer_public_keys_no_duplicate_child_error() -> None:
    config = HConfig.from_text(
        Platform.HUAWEI_VRP,
        "rsa peer-public-key user1 encoding-type openssh\n"
        " public-key-code begin\n  AAAAB3Nza1\n  C1yc2EAAA\n public-key-code end\n"
        "peer-public-key end\n#\n"
        "rsa peer-public-key user2 encoding-type openssh\n"
        " public-key-code begin\n  DDDDB3Nza2\n public-key-code end\n"
        "peer-public-key end\n#\n",
    )
    assert config.to_lines() == (
        "rsa peer-public-key user1 encoding-type openssh",
        "  public-key-code begin",
        "    AAAAB3Nza1",
        "    C1yc2EAAA",
        "  public-key-code end",
        "  peer-public-key end",
        "rsa peer-public-key user2 encoding-type openssh",
        "  public-key-code begin",
        "    DDDDB3Nza2",
        "  public-key-code end",
        "  peer-public-key end",
    )


def test_sectional_exit_is_quit() -> None:
    config = HConfig.from_lines(
        Platform.HUAWEI_VRP,
        ("interface GigabitEthernet0/0/0", " description test"),
    )
    assert config.to_lines(sectional_exiting=True) == (
        "interface GigabitEthernet0/0/0",
        "  description test",
        "  quit",
    )
