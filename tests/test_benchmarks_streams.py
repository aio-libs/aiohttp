"""codspeed benchmarks for StreamReader."""

import asyncio
from typing import TYPE_CHECKING

import pytest

from aiohttp.base_protocol import BaseProtocol
from aiohttp.helpers import DEFAULT_CHUNK_SIZE
from aiohttp.streams import StreamReader

if TYPE_CHECKING:
    from pytest_codspeed import BenchmarkFixture
else:
    pytest_codspeed = pytest.importorskip("pytest_codspeed")
    BenchmarkFixture = pytest_codspeed.BenchmarkFixture


class _NoFlowControlProtocol(BaseProtocol):
    """The whole body is fed up front, so there is nothing to pause or resume."""

    def pause_reading(self) -> None:
        """Swallow pause."""

    def resume_reading(self, resume_parser: bool = True) -> None:
        """Swallow resume."""


def test_readline_from_small_pieces(
    event_loop: asyncio.AbstractEventLoop, benchmark: BenchmarkFixture
) -> None:
    """Read a 128 KiB line that was received in 16-byte pieces.

    The stream keeps every piece it is fed, and a chunked body feeds it one
    piece per HTTP chunk, so the peer decides how many pieces a line arrives
    in. Joining them should take time in proportion to the line's length, not
    to its length times the number of pieces.
    """
    pieces = [b"x" * 16] * (8 * 1024) + [b"\n"]

    async def readline() -> None:
        stream = StreamReader(
            _NoFlowControlProtocol(event_loop), DEFAULT_CHUNK_SIZE, loop=event_loop
        )
        for piece in pieces:
            stream.feed_data(piece)
        stream.feed_eof()
        await stream.readline()

    @benchmark
    def _run() -> None:
        event_loop.run_until_complete(readline())
