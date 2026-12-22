"""Back-compatibility guarantees for the public import surface."""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

import hier_config
from hier_config.exceptions import DuplicateChildError, HierConfigError

_hier_config_rust = importlib.import_module("hier_config._hier_config_rust")

SHIM_MODULES = (
    ("hier_config.base", "HConfigBase"),
    ("hier_config.child", "HConfigChild"),
    ("hier_config.children", "HConfigChildren"),
    ("hier_config.root", "HConfig"),
)

CONSUMER_IMPORTS = (
    ("hier_config", "HConfig"),
    ("hier_config", "HConfigChild"),
    ("hier_config", "Platform"),
    ("hier_config", "get_hconfig"),
    ("hier_config", "get_hconfig_fast_load"),
    ("hier_config", "get_hconfig_view"),
    ("hier_config.constructors", "get_hconfig_fast_generic_load"),
    ("hier_config.constructors", "get_hconfig_from_dump"),
    ("hier_config.models", "Dump"),
    ("hier_config.models", "IdempotentCommandsRule"),
    ("hier_config.models", "MatchRule"),
    ("hier_config.models", "NegationDefaultWithRule"),
    ("hier_config.models", "OrderingRule"),
    ("hier_config.platforms.arista_eos.driver", "HConfigDriverAristaEOS"),
    ("hier_config.platforms.cisco_ios.driver", "HConfigDriverCiscoIOS"),
    ("hier_config.platforms.cisco_nxos.driver", "HConfigDriverCiscoNXOS"),
    ("hier_config.platforms.cisco_xr.driver", "HConfigDriverCiscoIOSXR"),
    ("hier_config.platforms.driver_base", "HConfigDriverBase"),
    ("hier_config.platforms.functions", "expand_range"),
    ("hier_config.platforms.generic.driver", "HConfigDriverGeneric"),
    ("hier_config.platforms.hp_procurve.driver", "HConfigDriverHPProcurve"),
    ("hier_config.platforms.juniper_junos.driver", "HConfigDriverJuniperJUNOS"),
    ("hier_config.platforms.models", "InterfaceDot1qMode"),
    ("hier_config.platforms.models", "InterfaceDuplex"),
    ("hier_config.platforms.models", "NACHostMode"),
    ("hier_config.platforms.models", "StackMember"),
    ("hier_config.platforms.view_base", "ConfigViewInterfaceBase"),
    ("hier_config.platforms.view_base", "HConfigViewBase"),
)


@pytest.mark.parametrize(("module_name", "attribute"), SHIM_MODULES)
def test_shim_module_exports_native_type(module_name: str, attribute: str) -> None:
    module = importlib.import_module(module_name)
    assert attribute in module.__all__
    assert getattr(module, attribute) is getattr(_hier_config_rust, attribute)


@pytest.mark.parametrize(("module_name", "attribute"), CONSUMER_IMPORTS)
def test_documented_consumer_import_path_resolves(
    module_name: str, attribute: str
) -> None:
    module = importlib.import_module(module_name)
    assert getattr(module, attribute, None) is not None, f"{module_name}.{attribute}"


def test_package_metadata_and_native_surface() -> None:
    for name in hier_config.__all__:
        assert hasattr(hier_config, name), name
    for name in ("HConfig", "HConfigBase", "HConfigChild", "HConfigChildren"):
        assert (
            getattr(_hier_config_rust, name).__module__
            == "hier_config._hier_config_rust"
        )
    assert "children" in vars(_hier_config_rust.HConfigBase)
    assert "children" in dir(_hier_config_rust.HConfigChild)
    assert issubclass(DuplicateChildError, HierConfigError)
    assert issubclass(HierConfigError, Exception)
    package = Path(hier_config.__file__).parent
    assert (package / "_hier_config_rust.pyi").is_file()
    assert (package / "py.typed").is_file()
