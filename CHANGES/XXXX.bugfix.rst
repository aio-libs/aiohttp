Fixed ``import aiohttp`` failing in PyInstaller bundles (including the
OSS-Fuzz fuzzers) after the WebSocket reader started being compiled with
mypyc: the ``reader__mypyc`` helper module is now imported explicitly so
bundlers pick it up, and ``AIOHTTP_NO_EXTENSIONS`` no longer fails when
``reader.py`` is not present on disk -- by :user:`gofursp`.
