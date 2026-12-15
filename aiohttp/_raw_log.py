"""Optional logging of the raw bytes exchanged over the transport."""

from __future__ import annotations

import os
import sys

from .log import raw_logger

# A single module-level flag keeps the check cheap on hot paths (data_received
# and the stream writer) when raw logging is disabled.
ENABLED = not sys.flags.ignore_environment and bool(os.environ.get("AIOHTTP_RAW_LOG"))


def log(
    prefix: str, data: bytes | bytearray | memoryview[int] | memoryview[bytes]
) -> None:
    """Log one chunk of raw traffic, one line per newline-terminated line.

    ``prefix`` is ``"C"`` for bytes sent by the client and ``"S"`` for bytes
    sent by the server, so the direction is unambiguous on both sides of a
    connection.
    """
    if not data:
        return

    text = bytes(data).decode("latin-1")
    for line in text.splitlines():
        raw_logger.info("%s> %s", prefix, line)
