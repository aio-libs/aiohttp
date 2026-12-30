import importlib
import os
import sys
from unittest import mock

import pytest

import aiohttp._websocket as websocket_pkg


def test_no_extensions_without_reader_py_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AIOHTTP_NO_EXTENSIONS must not fail when reader.py is not on disk.

    This is the PyInstaller bundle case: only the compiled reader ships,
    so the package init falls back to importing it normally.
    """
    monkeypatch.setenv("AIOHTTP_NO_EXTENSIONS", "1")
    real_exists = os.path.exists

    def fake_exists(path: str) -> bool:
        if path.endswith("reader.py"):
            return False
        return real_exists(path)

    try:
        with mock.patch.object(os.path, "exists", fake_exists):
            importlib.reload(websocket_pkg)
        assert websocket_pkg.reader is sys.modules["aiohttp._websocket.reader"]
    finally:
        monkeypatch.delenv("AIOHTTP_NO_EXTENSIONS", raising=False)
        importlib.reload(websocket_pkg)
