import importlib
import os
import subprocess
import sys
from unittest import mock

import pytest

import aiohttp._websocket as websocket_pkg
import aiohttp._websocket.reader as reader_module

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
    so the package init falls back to importing it normally. The reader
    attribute is evicted first so the fallback import itself is what
    restores it; without the fallback, the reload would leave no reader
    attribute behind. The compiled reader cannot be evicted from
    sys.modules and re-imported in-process, so a fresh interpreter
    below proves the same path from a clean import.
    """
    assert not _exists_without_reader_py("/nonexistent/reader.py")
    assert _exists_without_reader_py(__file__)
    monkeypatch.setenv("AIOHTTP_NO_EXTENSIONS", "1")
    monkeypatch.delattr(websocket_pkg, "reader", raising=False)
    try:
        with mock.patch.object(os.path, "exists", _exists_without_reader_py):
            importlib.reload(websocket_pkg)
        assert websocket_pkg.reader is reader_module
    finally:
        monkeypatch.delenv("AIOHTTP_NO_EXTENSIONS", raising=False)
        importlib.reload(websocket_pkg)


@pytest.mark.skipif(
    sys.platform in ("android", "ios"), reason="subprocess not supported"
)
def test_no_extensions_without_reader_py_fresh_import() -> None:
    """A fresh interpreter must import aiohttp without reader.py on disk."""
    code = (
        "import os, sys\n"
        "_real_exists = os.path.exists\n"
        "os.path.exists = lambda p: False if str(p).endswith('reader.py')"
        " else _real_exists(p)\n"
        "os.environ['AIOHTTP_NO_EXTENSIONS'] = '1'\n"
        "import aiohttp._websocket as pkg\n"
        "assert pkg.reader is sys.modules['aiohttp._websocket.reader']\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
