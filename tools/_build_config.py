"""Build-time switches shared by setup.py and the PEP 517 backend."""

import os
import sys

__all__ = ("NO_EXTENSIONS", "USE_MYPYC")

NO_EXTENSIONS: bool = (
    bool(os.environ.get("AIOHTTP_NO_EXTENSIONS"))
    or sys.implementation.name != "cpython"
)
# Mobile platforms have no wheels for mypy's compiled dependencies.
USE_MYPYC: bool = not NO_EXTENSIONS and sys.platform not in {"ios", "android"}
