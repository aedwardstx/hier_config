"""Regression coverage for the PyO3 binding findings raised on PR #302."""

from __future__ import annotations

import functools
import gc
import pickle  # ruff: ignore[suspicious-pickle-import]
import subprocess  # ruff: ignore[suspicious-subprocess-import]
import sys
import textwrap
import weakref
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import pytest

from hier_config import (
    HConfig,
    HConfigChild,
    HConfigDriverBase,
    MatchRule,
    Platform,
    WorkflowRemediation,
    get_hconfig,
    get_hconfig_driver,
)
from hier_config.models import Instance, OrderingRule, SectionalExitingRule

if TYPE_CHECKING:
    from collections.abc import Callable

RUNNING = (
    "interface Vlan2",
    "  ip address 10.0.0.1 255.255.255.0",
    "  no shutdown",
)
GENERATED = (
    "interface Vlan2",
    "  ip address 10.0.0.2 255.255.255.0",
    "  no shutdown",
)
_POST_LOAD_CALLS: list[int] = []


def _driver() -> HConfigDriverBase:
    return get_hconfig_driver(Platform.GENERIC)


def _recording_post_load_callback(config: HConfig) -> None:
    del config
    _POST_LOAD_CALLS.append(1)


def _marker_callback(config: HConfig, marker: str) -> None:
    config.add_child(marker)


def _run_isolated(code: str, *, timeout: float = 30.0) -> None:
    result = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]
        [sys.executable, "-c", textwrap.dedent(code)],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_mf1_parsed_derived_and_workflow_configs_are_collected() -> None:
    config = HConfig.from_lines(Platform.GENERIC, RUNNING)
    ref = weakref.ref(config)
    assert ref() is not None
    del config
    gc.collect()
    assert ref() is None

    running = HConfig.from_lines(Platform.GENERIC, RUNNING)
    generated = HConfig.from_lines(Platform.GENERIC, GENERATED)
    derived = {
        "deep_copy": running.deep_copy(),
        "config_to_get_to": running.config_to_get_to(generated),
        "future": running.future(generated),
        "difference": running.difference(generated),
    }
    refs = {name: weakref.ref(value) for name, value in derived.items()}
    derived.clear()
    gc.collect()
    assert [name for name, r in refs.items() if r() is not None] == []

    workflow = WorkflowRemediation(running, generated)
    wf_ref = weakref.ref(workflow.remediation_config)
    del workflow
    gc.collect()
    assert wf_ref() is None


def test_mf1_repeated_parses_do_not_accumulate() -> None:
    _run_isolated(
        """
        import gc, weakref
        from hier_config import HConfig, Platform, WorkflowRemediation
        running = ("interface Vlan2", "  ip address 10.0.0.1 255.255.255.0")
        generated = ("interface Vlan2", "  ip address 10.0.0.2 255.255.255.0")
        refs = []
        for _ in range(50):
            wf = WorkflowRemediation(
                HConfig.from_lines(Platform.GENERIC, running),
                HConfig.from_lines(Platform.GENERIC, generated),
            )
            refs.append(weakref.ref(wf.remediation_config))
            del wf
        gc.collect()
        alive = [r for r in refs if r() is not None]
        assert not alive, f"{len(alive)} of {len(refs)} remediation trees leaked"
        """
    )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Known limitation: cycles closing through `HConfigChild.facts` are not "
        "collectable. `PyHConfig.__traverse__` cannot safely report the fact "
        "objects, because they live behind the shared tree's `RwLock` and "
        "`__traverse__` must never block while the GC is running."
    ),
)
def test_mf1_config_in_python_cycle_is_collectable() -> None:
    _run_isolated(
        """
        import gc, weakref
        from hier_config import HConfig, Platform
        config = HConfig.from_lines(Platform.GENERIC, ("acl", "  permit any"))
        config.children["acl"].facts["cycle"] = {"config": config}
        ref = weakref.ref(config)
        del config
        gc.collect()
        assert ref() is None, "cycle through the config was not collected"
        """
    )


def test_sf1_nameless_post_load_callbacks_are_accepted() -> None:
    class _Callable:  # pylint: disable=too-few-public-methods
        def __call__(self, config: HConfig) -> None:
            config.add_child("from-callable")

    def _noop(_config: HConfig) -> None:
        return None

    partial_cb = functools.partial(_marker_callback, marker="from-partial")
    callbacks: tuple[Callable[[HConfig], None], ...] = (
        partial_cb,
        _Callable(),
        _noop,
    )
    for cb in callbacks:
        driver = _driver()
        driver.rules.post_load_callbacks.append(cb)
        assert HConfig(driver).to_lines() == ()

    driver = _driver()
    driver.rules.post_load_callbacks.append(partial_cb)
    assert get_hconfig(driver, "hostname sw1\n").dump_simple() == (
        "hostname sw1",
        "from-partial",
    )


def test_sf2_post_parse_rule_changes_apply() -> None:
    config = HConfig.from_lines(Platform.GENERIC, ("aaa", "zzz"))
    config.driver.rules = config.driver.rules.model_copy(
        update={
            "ordering": [
                *config.driver.rules.ordering,
                OrderingRule(match_rules=(MatchRule(equals="zzz"),), weight=-500),
            ]
        }
    )
    config.set_order_weight()
    assert config.to_lines() == ("zzz", "aaa")

    acl_cfg = HConfig.from_lines(Platform.GENERIC, ("acl", "  permit any"))
    acl_cfg.driver.rules = acl_cfg.driver.rules.model_copy(
        update={
            "sectional_exiting": [
                *acl_cfg.driver.rules.sectional_exiting,
                SectionalExitingRule(
                    match_rules=(MatchRule(equals="acl"),), exit_text="exit-foo"
                ),
            ]
        }
    )
    assert acl_cfg.children["acl"].sectional_exit == "exit-foo"
    assert any(
        "exit-foo" in line for line in acl_cfg.dump_simple(sectional_exiting=True)
    )


def test_sf8_instances_property_and_per_line_scaling() -> None:
    _run_isolated(
        """
        import time
        from hier_config import HConfig, Platform

        config = HConfig.from_lines(Platform.GENERIC, ("acl", "  permit any"))
        child = config.children["acl"]

        class Reentrant:
            def __init__(self, node):
                self._node = node
            @property
            def id(self):
                return len(self._node.children) or 1
            @property
            def comments(self):
                return {self._node.text}
            @property
            def tags(self):
                return set(self._node.tags)

        child.instances = [Reentrant(child)]
        assert config.to_lines()
        assert child.cisco_style_text()

        lines = [
            line
            for idx in range(400)
            for line in (f"interface Ethernet{idx}", f"  description port-{idx}")
        ]
        big = HConfig.from_lines(Platform.GENERIC, lines)
        for c in big.children:
            c.facts["seen"] = True
        start = time.perf_counter()
        for c in big.children:
            c.cisco_style_text()
        elapsed = time.perf_counter() - start
        assert elapsed < 10.0, f"per-line rendering took {elapsed:.2f}s"
        """,
        timeout=60.0,
    )


def test_sf9_comments_single_source_of_truth() -> None:
    config = HConfig.from_lines(Platform.GENERIC, ("acl", "  permit any"))
    child = config.children["acl"]
    view = child.comments
    view.add("note")
    assert set(config.deep_copy().children["acl"].comments) == {"note"}
    assert next(
        line for line in config.dump().lines if line.text == "acl"
    ).comments == frozenset({"note"})
    child.comments.discard("note")
    assert (
        next(line for line in config.dump().lines if line.text == "acl").comments
        == frozenset()
    )
    assert set(child.comments) == set()

    child.comments = {"second"}
    assert set(view) == {"second"}
    view.clear()
    view.update({"a", "b"})
    view -= {"a"}
    view |= {"c"}
    view.discard("missing")
    view.remove("b")
    assert set(view) == {"c"}
    view.clear()
    assert not view
    assert len(view) == 0

    running = HConfig.from_lines(Platform.GENERIC, RUNNING)
    running.children["interface Vlan2"].comments.add("note")
    assert "note" in set(
        running.future(HConfig.from_lines(Platform.GENERIC, GENERATED))
        .children["interface Vlan2"]
        .comments
    )
    copied = running.deep_copy()
    copied.children["interface Vlan2"].comments.add("copy-only")
    assert set(running.children["interface Vlan2"].comments) == {"note"}
    assert set(copied.children["interface Vlan2"].comments) == {"note", "copy-only"}


def test_sf10_dump_tags_and_fields_set() -> None:
    config = HConfig.from_lines(Platform.GENERIC, ("interface Vlan2", "  no shutdown"))
    config.children["interface Vlan2"].children["no shutdown"].add_tags("t")
    parent = next(
        line for line in config.dump().lines if line.text == "interface Vlan2"
    )
    assert parent.tags == frozenset({"t"})

    first, second = HConfig.from_lines(Platform.GENERIC, ("a", "b")).dump().lines
    updated = first.model_copy(update={"text": "changed"})
    assert updated.text == "changed"
    assert first.text == "a"
    assert second.text == "b"
    assert first.__pydantic_fields_set__ is not second.__pydantic_fields_set__


def test_sf11_pickling_round_trips() -> None:
    config = HConfig.from_lines(Platform.GENERIC, ("acl", "  permit any"))
    child = config.children["acl"]
    child.facts["role"] = "edge"
    child.order_weight = 321
    child.comments.add("note")
    child.instances = [Instance(id=7, comments=frozenset(), tags=frozenset({"t"}))]
    restored = pickle.loads(pickle.dumps(config))  # ruff: ignore[suspicious-pickle-usage]
    rc = restored.children["acl"]
    assert restored.to_lines() == config.to_lines()
    assert rc.facts == {"role": "edge"}
    assert rc.order_weight == 321
    assert set(rc.comments) == {"note"}
    assert [i.id for i in rc.instances] == [7]
    assert rc.instances[0].tags == frozenset({"t"})

    leaf = child.children["permit any"]
    leaf.facts["role"] = "leaf"
    leaf.order_weight = 77
    r_leaf = pickle.loads(pickle.dumps(leaf))  # ruff: ignore[suspicious-pickle-usage]
    assert (r_leaf.text, r_leaf.facts, r_leaf.order_weight, r_leaf.parent.text) == (
        "permit any",
        {"role": "leaf"},
        77,
        "acl",
    )

    workflow = WorkflowRemediation(
        HConfig.from_lines(Platform.GENERIC, RUNNING),
        HConfig.from_lines(Platform.GENERIC, GENERATED),
    )
    r_wf = pickle.loads(pickle.dumps(workflow))  # ruff: ignore[suspicious-pickle-usage]
    assert r_wf.running_config.to_lines() == RUNNING
    assert r_wf.generated_config.to_lines() == GENERATED
    assert r_wf.remediation_config.to_lines() == workflow.remediation_config.to_lines()

    driver = _driver()
    _POST_LOAD_CALLS.clear()
    driver.rules.post_load_callbacks.append(_recording_post_load_callback)
    cb_cfg = HConfig(driver)
    cb_cfg.add_children_deep(("acl", "permit any"))
    cb_cfg.children["acl"].facts["role"] = "edge"
    before = len(_POST_LOAD_CALLS)
    r_cb = pickle.loads(pickle.dumps(cb_cfg))  # ruff: ignore[suspicious-pickle-usage]
    assert r_cb.to_lines() == cb_cfg.to_lines()
    assert r_cb.children["acl"].facts == {"role": "edge"}
    assert len(_POST_LOAD_CALLS) == before


def test_sf12_child_construction_deduplication() -> None:
    config = HConfig.from_lines(Platform.GENERIC, ("no hostname r1",))
    HConfigChild(config, "no hostname r1")
    assert len(config.children) == 1
    assert config.to_lines() == ("no hostname r1",)
    HConfigChild(config, "hostname r2")
    assert len(config.children) == 2


def test_cf8_subclasses_with_extra_init_arguments() -> None:
    class LabelledConfig(HConfig):
        """An HConfig subclass with an extra __init__ argument."""

        def __init__(  # pyright: ignore[reportInconsistentConstructor]
            self, driver: HConfigDriverBase, label: str
        ) -> None:
            super().__init__(driver)
            self.label = label

    cfg = LabelledConfig(_driver(), "site-a")
    assert cfg.label == "site-a"
    assert cfg.to_lines() == ()

    class LabelledWorkflow(WorkflowRemediation):
        """A WorkflowRemediation subclass with an extra __init__ argument."""

        def __init__(  # pyright: ignore[reportInconsistentConstructor]
            self, running_config: HConfig, generated_config: HConfig, label: str
        ) -> None:
            super().__init__(running_config, generated_config)
            self.label = label

    wf = LabelledWorkflow(
        HConfig.from_lines(Platform.GENERIC, RUNNING),
        HConfig.from_lines(Platform.GENERIC, GENERATED),
        "site-a",  # pyright: ignore[reportArgumentType]
    )
    assert wf.label == "site-a"
    assert wf.remediation_config.to_lines()

    with pytest.raises(TypeError):
        WorkflowRemediation(
            HConfig.from_lines(Platform.GENERIC, RUNNING),
            HConfig.from_lines(Platform.GENERIC, GENERATED),
            plugins=42,  # type: ignore[arg-type] # pyright: ignore[reportArgumentType]
        )


@pytest.mark.parametrize("operand", (1, None, 2.5, object()))
def test_cf9_contains_non_string_returns_false(operand: object) -> None:
    config = HConfig.from_lines(Platform.GENERIC, ("acl",))
    assert (operand in config.children) is False


def test_cf9_contains_string_and_append_update_mapping() -> None:
    source = HConfig.from_lines(Platform.GENERIC, ("acl",))
    assert "acl" in source.children
    assert "missing" not in source.children

    target1 = HConfig(_driver())
    target1.children.append(source.children["acl"], update_mapping=False)
    assert target1.to_lines() == ("acl",)

    target2 = HConfig(_driver())
    target2.children.append(source.children["acl"])
    assert "acl" in target2.children


def test_n4_magicmock_driver_and_max_depth() -> None:
    mock_driver = MagicMock(spec=HConfigDriverBase)
    mock_driver.platform = None
    cfg = HConfig(mock_driver)
    assert cfg.to_lines() == ()
    cfg.add_children_deep(("acl", "permit any"))
    assert cfg.to_lines() == ("acl", "  permit any")

    with pytest.raises(ValueError, match="platform"):
        HConfig(MagicMock(spec=HConfigDriverBase))

    def _descend(node: HConfig | HConfigChild, depth: int) -> None:
        for index in range(depth):
            node = node.add_child(f"level-{index}")

    deep_cfg = HConfig(_driver())
    with pytest.raises(RecursionError):
        _descend(deep_cfg, 1_500)
