"""PEP 517 backend requesting mypy only when the extensions get built."""

from _build_config import USE_MYPYC
from setuptools.build_meta import *  # noqa: F401, F403

_ConfigSettings = dict[str, object] | None

_REQUIREMENTS = ["mypy >= 2.5"] if USE_MYPYC else []


def get_requires_for_build_wheel(config_settings: _ConfigSettings = None) -> list[str]:
    return _REQUIREMENTS


def get_requires_for_build_editable(
    config_settings: _ConfigSettings = None,
) -> list[str]:
    return _REQUIREMENTS


def get_requires_for_build_sdist(config_settings: _ConfigSettings = None) -> list[str]:
    return _REQUIREMENTS
