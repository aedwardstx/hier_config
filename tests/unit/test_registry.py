"""Tests for the driver registration system (#226, #229)."""

from collections.abc import Generator
from contextlib import contextmanager

import pytest

from hier_config import (
    HConfig,
    HConfigDriverBase,
    HConfigDriverRules,
    Platform,
    get_hconfig_driver,
    get_hconfig_view,
    get_registered_platforms,
    register_driver,
    unregister_driver,
)
from hier_config.exceptions import DriverNotFoundError
from hier_config.platforms.cisco_ios.driver import HConfigDriverCiscoIOS
from hier_config.platforms.cisco_ios.view import HConfigViewCiscoIOS


class _CustomDriver(HConfigDriverBase):
    @staticmethod
    def _instantiate_rules() -> HConfigDriverRules:
        return HConfigDriverRules()


class _CustomIOSDriver(HConfigDriverCiscoIOS):
    """Override of the built-in IOS driver."""


_CISCO_IOS_VALUE = str(Platform.CISCO_IOS.value)


@contextmanager
def _registered(
    platform: Platform | str,
    driver_cls: type[HConfigDriverBase],
    unregister_key: Platform | str | None = None,
) -> Generator[None]:
    register_driver(platform, driver_cls)
    try:
        yield
    finally:
        unregister_driver(platform if unregister_key is None else unregister_key)


def test_register_and_lookup_custom_platforms() -> None:
    with _registered("MY_NOS", _CustomDriver):
        assert isinstance(get_hconfig_driver("MY_NOS"), _CustomDriver)
        assert (
            HConfig.from_text("MY_NOS", "hostname test\n").get_child(
                equals="hostname test"
            )
            is not None
        )

    with _registered("my_nos", _CustomDriver, "MY_NOS"):
        assert isinstance(get_hconfig_driver("MY_NOS"), _CustomDriver)
        assert isinstance(get_hconfig_driver("my_nos"), _CustomDriver)
        assert [
            p for p in get_registered_platforms() if not isinstance(p, Platform)
        ] == ["MY_NOS"]

    with _registered("CUSTOM_IOS", _CustomIOSDriver):
        assert isinstance(
            get_hconfig_view(HConfig.from_text("CUSTOM_IOS", "hostname test\n")),
            HConfigViewCiscoIOS,
        )


@pytest.mark.parametrize(
    ("reg_key", "driver_cls"),
    ((Platform.CISCO_IOS, _CustomIOSDriver), ("cisco_ios", _CustomDriver)),
)
def test_override_builtin_driver_and_restore(
    reg_key: Platform | str, driver_cls: type[HConfigDriverBase]
) -> None:
    with _registered(reg_key, driver_cls, Platform.CISCO_IOS):
        assert isinstance(get_hconfig_driver(Platform.CISCO_IOS), driver_cls)
    assert get_hconfig_driver(Platform.CISCO_IOS).__class__ is HConfigDriverCiscoIOS


def test_builtins_and_value_string_isolation() -> None:
    registered = get_registered_platforms()
    assert {p for p in registered if isinstance(p, Platform)} == set(Platform)
    with _registered(_CISCO_IOS_VALUE, _CustomDriver):
        assert get_hconfig_driver(Platform.CISCO_IOS).__class__ is HConfigDriverCiscoIOS


@pytest.mark.parametrize(
    ("fn", "arg", "match"),
    (
        (get_hconfig_driver, "NOT_REGISTERED", "Unsupported platform"),
        (get_hconfig_driver, _CISCO_IOS_VALUE, "Unsupported platform"),
        (unregister_driver, "NOT_REGISTERED", "Unsupported platform"),
        (unregister_driver, Platform.CISCO_XR, "not overridden"),
    ),
)
def test_registry_errors(fn: object, arg: Platform | str, match: str) -> None:
    assert callable(fn)
    with pytest.raises(DriverNotFoundError, match=match):
        fn(arg)
