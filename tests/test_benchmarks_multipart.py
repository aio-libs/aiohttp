"""codspeed benchmarks for multipart reading."""

import asyncio
import base64
from typing import TYPE_CHECKING

import pytest
from multidict import CIMultiDict

from aiohttp.base_protocol import BaseProtocol
from aiohttp.hdrs import CONTENT_TRANSFER_ENCODING, CONTENT_TYPE
from aiohttp.helpers import DEFAULT_CHUNK_SIZE, HeadersDictProxy
from aiohttp.multipart import BodyPartReader, MultipartReader
from aiohttp.streams import StreamReader

if TYPE_CHECKING:
    from pytest_codspeed import BenchmarkFixture
else:
    pytest_codspeed = pytest.importorskip("pytest_codspeed")
    BenchmarkFixture = pytest_codspeed.BenchmarkFixture

BOUNDARY = b"--:"
BASE64_HEADERS: CIMultiDict[str] = CIMultiDict({CONTENT_TRANSFER_ENCODING: "base64"})


class _NoFlowControlProtocol(BaseProtocol):
    """The whole body is fed up front, so there is nothing to pause or resume."""

    def pause_reading(self) -> None:
        """Swallow pause."""

    def resume_reading(self, resume_parser: bool = True) -> None:
        """Swallow resume."""


def _stream(body: bytes, loop: asyncio.AbstractEventLoop) -> StreamReader:
    stream = StreamReader(_NoFlowControlProtocol(loop), DEFAULT_CHUNK_SIZE, loop=loop)
    stream.feed_data(body)
    stream.feed_eof()
    return stream


def _part(body: bytes, loop: asyncio.AbstractEventLoop) -> BodyPartReader:
    return BodyPartReader(
        BOUNDARY,
        HeadersDictProxy(BASE64_HEADERS),
        _stream(body, loop),
        client_max_size=10 * 1024**2,
    )


def _reader(body: bytes, loop: asyncio.AbstractEventLoop) -> MultipartReader:
    return MultipartReader(
        {CONTENT_TYPE: 'multipart/form-data;boundary=":"'}, _stream(body, loop)
    )


def test_read_base64_part(
    event_loop: asyncio.AbstractEventLoop, benchmark: BenchmarkFixture
) -> None:
    """Read a line-wrapped base64 part to completion chunk by chunk.

    Every 8 KiB chunk lands mid-quartet, so this covers the common cost of
    the base64 realignment in ``read_chunk`` on well-formed input.

    The chunks are deliberately dropped rather than accumulated: growing one
    large buffer inside the measured region made the measurement depend on
    whether realloc could extend it in place -- allocator luck, which showed
    up as double-digit swings between unrelated CodSpeed runs.
    """
    body = base64.encodebytes(b"x" * (256 * 1024)).replace(b"\n", b"\r\n")
    body += b"\r\n--:--"

    async def read_all_chunks(part: BodyPartReader) -> None:
        while not part.at_eof():
            await part.read_chunk(BodyPartReader.chunk_size)

    @benchmark
    def _run() -> None:
        event_loop.run_until_complete(read_all_chunks(_part(body, event_loop)))


def test_read_chunk_base64_realignment(
    event_loop: asyncio.AbstractEventLoop, benchmark: BenchmarkFixture
) -> None:
    """Complete a base64 quartet across the longest run it will tolerate.

    ``read_chunk`` extends a chunk until its significant-character count is a
    multiple of 4. Insignificant bytes never advance that count, so this walks
    close to the whole allowance in one call -- the worst legitimate case, and
    the shape that used to cost quadratic time.
    """
    body = b"A" + b" " * (12 * 1024) + b"BBB\r\n--:--"

    @benchmark
    def _run() -> None:
        event_loop.run_until_complete(
            _part(body, event_loop).read_chunk(BodyPartReader.chunk_size)
        )


def test_read_first_part_after_preamble(
    event_loop: asyncio.AbstractEventLoop, benchmark: BenchmarkFixture
) -> None:
    """Skip a preamble of blank lines to reach the first part.

    Whatever precedes the first boundary is preamble, which the reader has to
    get through before it can hand out a part, and the peer decides how much
    of it there is. Blank lines pack the most lines into the fewest bytes,
    which is the costliest shape for a reader that skips them line by line.
    """
    preamble = b"\r\n" * (32 * 1024)
    body = preamble + (
        b"--:\r\n"
        b'Content-Disposition: form-data; name="field"\r\n\r\n'
        b"value\r\n"
        b"--:--\r\n"
    )

    @benchmark
    def _run() -> None:
        event_loop.run_until_complete(_reader(body, event_loop).next())
