"""WebSocket protocol versions 13 and 8."""

import importlib.util
import os
import sys

# The mypyc-compiled reader shadows reader.py on import, so force .py import.
if os.environ.get("AIOHTTP_NO_EXTENSIONS"):
    _reader_py = os.path.join(os.path.dirname(__file__), "reader.py")
    if os.path.exists(_reader_py):
        _spec = importlib.util.spec_from_file_location(f"{__name__}.reader", _reader_py)
        assert _spec is not None and _spec.loader is not None
        reader = importlib.util.module_from_spec(_spec)
        sys.modules[_spec.name] = reader
        _spec.loader.exec_module(reader)
        del _spec
    else:
        # reader.py is not on disk (e.g. a PyInstaller bundle, which only
        # ships the compiled reader); fall back to the compiled module
        # instead of failing the import.
        from . import reader
    del _reader_py
else:
    # The compiled reader imports its mypyc helper module and _wrbase
    # from C code, so static bundlers such as PyInstaller cannot see
    # those dependencies and leave them out of the bundle, breaking
    # `import aiohttp` in frozen applications. Import them explicitly
    # so they are picked up. reader__mypyc does not exist in
    # pure-Python installs, hence the guard around it.
    from . import _wrbase  # noqa: F401

    try:
        from . import reader__mypyc  # noqa: F401  # type: ignore[attr-defined]
    except ImportError:
        # Pure-Python install: there is no mypyc helper module to import.
        pass
