import importlib
import os
import sys
from unittest import mock

import pytest

import aiohttp._websocket as websocket_pkg

_real_exists = os.path.exists


def _exists_without_reader_py(path: str) -> bool:
    if path.endswith("reader.py"):
        return False
    return _real_exists(path)


def test_no_extensions_without_reader_py_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AIOHTTP_NO_EXTENSIONS must not fail when reader.py is not on disk.

    This is the PyInstaller bundle case: only the compiled reader ships,
    so the package init falls back to importing it normally.
    """
    assert not _exists_without_reader_py("/nonexistent/reader.py")
    assert _exists_without_reader_py(__file__)
    monkeypatch.setenv("AIOHTTP_NO_EXTENSIONS", "1")
    try:
        with mock.patch.object(os.path, "exists", _exists_without_reader_py):
            importlib.reload(websocket_pkg)
        assert websocket_pkg.reader is sys.modules["aiohttp._websocket.reader"]
    finally:
        monkeypatch.delenv("AIOHTTP_NO_EXTENSIONS", raising=False)
        importlib.reload(websocket_pkg)
