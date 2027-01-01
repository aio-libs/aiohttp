import asyncio
import base64
import binascii
import gzip
import io
import json
import pathlib
import sys
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from types import TracebackType
from typing import Self
from unittest import mock

import pytest
from multidict import CIMultiDict

import aiohttp
from aiohttp import payload
from aiohttp.abc import AbstractStreamWriter
from aiohttp.base_protocol import BaseProtocol
from aiohttp.compression_utils import ZLibBackend
from aiohttp.hdrs import (
    CONTENT_DISPOSITION,
    CONTENT_ENCODING,
    CONTENT_LENGTH,
    CONTENT_TRANSFER_ENCODING,
    CONTENT_TYPE,
)
from aiohttp.helpers import DEFAULT_CHUNK_SIZE, HeadersDictProxy, parse_mimetype
from aiohttp.http_exceptions import BadHttpMessage, LineTooLong
from aiohttp.multipart import (
    _QP_BLOCK_SIZE,
    BodyPartReader,
    BodyPartReaderPayload,
    MultipartPayloadWriter,
    MultipartReader,
    MultipartResponseWrapper,
    _encode_quoted_printable_line,
)
from aiohttp.streams import StreamReader
from aiohttp.web_exceptions import HTTPRequestEntityTooLarge

BOUNDARY: bytes = b"--:"


@pytest.fixture
def buf() -> bytearray:
    return bytearray()


@pytest.fixture
def stream(buf: bytearray) -> AbstractStreamWriter:
    writer = mock.create_autospec(AbstractStreamWriter, instance=True, spec_set=True)

    async def write(chunk: bytes) -> None:
        buf.extend(chunk)

    writer.write.side_effect = write
    return writer  # type: ignore[no-any-return]


@pytest.fixture
def buf2() -> bytearray:
    return bytearray()


@pytest.fixture
def stream2(buf2: bytearray) -> mock.Mock:
    writer = mock.Mock()

    async def write(chunk: bytes) -> None:
        buf2.extend(chunk)

    writer.write.side_effect = write
    return writer


@pytest.fixture
def writer() -> aiohttp.MultipartWriter:
    return aiohttp.MultipartWriter(boundary=":")


class Stream(StreamReader):
    def __init__(self, content: bytes) -> None:
        self.content = io.BytesIO(content)
        # The real StreamReader counts bytes when they arrive, not when they
        # are read, so a fixed body is banked as it is consumed and bytes
        # handed back through unread_data() are taken out again instead of
        # being counted twice.
        self.total_bytes = 0

    async def read(self, size: int | None = None) -> bytes:
        data = self.content.read(size)
        self.total_bytes += len(data)
        return data

    def at_eof(self) -> bool:
        with self.content.getbuffer() as buf:
            return self.content.tell() == len(buf)

    async def readline(self, *, max_line_length: int | None = None) -> bytes:
        line = self.content.readline()
        self.total_bytes += len(line)
        return line

    def unread_data(self, data: bytes) -> None:
        self.content = io.BytesIO(data + self.content.read())
        self.total_bytes -= len(data)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.content.close()


class Response:
    def __init__(self, headers: HeadersDictProxy, content: Stream) -> None:
        self.headers = headers
        self.content = content


class StreamWithShortenRead(Stream):
    def __init__(self, content: bytes) -> None:
        self._first = True
        super().__init__(content)

    async def read(self, size: int | None = None) -> bytes:
        if size is not None and self._first:
            self._first = False
            size = size // 2
        return await super().read(size)


class TestMultipartResponseWrapper:
    async def test_at_eof(self) -> None:
        m_resp = mock.create_autospec(aiohttp.ClientResponse, spec_set=True)
        m_stream = mock.create_autospec(MultipartReader, spec_set=True)
        wrapper = MultipartResponseWrapper(m_resp, m_stream)
        wrapper.at_eof()
        assert m_resp.content.at_eof.called

    async def test_next(self) -> None:
        m_resp = mock.create_autospec(aiohttp.ClientResponse, spec_set=True)
        m_stream = mock.create_autospec(MultipartReader, spec_set=True)
        wrapper = MultipartResponseWrapper(m_resp, m_stream)
        m_stream.next.return_value = b""
        m_stream.at_eof.return_value = False
        await wrapper.next()
        assert m_stream.next.called

    async def test_release(self) -> None:
        m_resp = mock.create_autospec(aiohttp.ClientResponse, spec_set=True)
        m_stream = mock.create_autospec(MultipartReader, spec_set=True)
        wrapper = MultipartResponseWrapper(m_resp, m_stream)
        await wrapper.release()
        assert m_resp.release.called

    async def test_release_when_stream_at_eof(self) -> None:
        m_resp = mock.create_autospec(aiohttp.ClientResponse, spec_set=True)
        m_stream = mock.create_autospec(MultipartReader, spec_set=True)
        wrapper = MultipartResponseWrapper(m_resp, m_stream)
        m_stream.next.return_value = b""
        m_stream.at_eof.return_value = True
        await wrapper.next()
        assert m_stream.next.called
        assert m_resp.release.called

    async def test_aiter(self) -> None:
        m_resp = mock.create_autospec(aiohttp.ClientResponse, spec_set=True)
        m_stream = mock.create_autospec(MultipartReader, spec_set=True)
        wrapper = MultipartResponseWrapper(m_resp, m_stream)
        first = object()
        m_stream.next.side_effect = [first, None]
        m_stream.at_eof.return_value = False
        assert [part async for part in wrapper] == [first]


class TestPartReader:
    async def test_next(self) -> None:
        with Stream(b"Hello, world!\r\n--:") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.next()
            assert b"Hello, world!" == result
            assert obj.at_eof()

    async def test_next_next(self) -> None:
        with Stream(b"Hello, world!\r\n--:") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.next()
            assert b"Hello, world!" == result
            assert obj.at_eof()
            result = await obj.next()
            assert result is None

    async def test_read(self) -> None:
        with Stream(b"Hello, world!\r\n--:") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.read()
            assert b"Hello, world!" == result
            assert obj.at_eof()

    async def test_read_chunk_at_eof(self) -> None:
        with Stream(b"--:") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            obj._at_eof = True
            result = await obj.read_chunk()
        assert b"" == result

    async def test_readline_at_eof(self) -> None:
        with Stream(b"--:") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            obj._at_eof = True
            result = await obj.readline()
            assert result == b""
            assert await stream.read() == BOUNDARY

    async def test_read_chunk_truncated_content_length(self) -> None:
        d = HeadersDictProxy(CIMultiDict({CONTENT_LENGTH: "100"}))
        with Stream(b"0123456789") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            with pytest.raises(ValueError):
                await obj.read_chunk()
            assert obj.at_eof()

    async def test_read_chunk_without_content_length(self) -> None:
        with Stream(b"Hello, world!\r\n--:") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            c1 = await obj.read_chunk(8)
            c2 = await obj.read_chunk(8)
            c3 = await obj.read_chunk(8)
        assert c1 + c2 == b"Hello, world!"
        assert c3 == b""

    async def test_read_chunk_with_zero_content_length(self) -> None:
        with Stream(b"\r\n--:--\r\n") as stream:
            d = HeadersDictProxy(CIMultiDict({"Content-Length": "0"}))
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.read_chunk(4)
            assert obj.at_eof()
        assert b"" == result

    async def test_read_incomplete_chunk(self) -> None:
        with Stream(b"") as stream:

            def prepare(data: bytes) -> bytes:
                return data

            with mock.patch.object(
                stream,
                "read",
                side_effect=[
                    prepare(b"Hello, "),
                    prepare(b"World"),
                    prepare(b"!\r\n--:"),
                    prepare(b""),
                ],
            ):
                d = HeadersDictProxy(CIMultiDict())
                obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
                c1 = await obj.read_chunk(8)
                assert c1 == b"Hello, "
                c2 = await obj.read_chunk(8)
                assert c2 == b"World"
                c3 = await obj.read_chunk(8)
                assert c3 == b"!"

    async def test_read_all_at_once(self) -> None:
        with Stream(b"Hello, World!\r\n--:--\r\n") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.read_chunk()
            assert b"Hello, World!" == result
            result = await obj.read_chunk()
            assert b"" == result
            assert obj.at_eof()

    async def test_read_incomplete_body_chunked(self) -> None:
        with Stream(b"Hello, World!\r\n-") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = b""
            with pytest.raises(ValueError):
                for _ in range(4):  # pragma: no branch
                    result += await obj.read_chunk(7)
        assert b"Hello, World!\r\n-" == result

    async def test_read_with_content_length_malformed_crlf(self) -> None:
        # Content-Length is correct but data after content is not \r\n
        content = b"Hello"
        h = HeadersDictProxy(CIMultiDict({"CONTENT-LENGTH": str(len(content))}))
        # Malformed: "XX" instead of "\r\n" after content
        with Stream(content + b"XX--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            with pytest.raises(ValueError, match="malformed"):
                await obj.read()

    async def test_read_boundary_with_incomplete_chunk(self) -> None:
        with Stream(b"") as stream:

            def prepare(data: bytes) -> bytes:
                return data

            with mock.patch.object(
                stream,
                "read",
                side_effect=[
                    prepare(b"Hello, World"),
                    prepare(b"!\r\n"),
                    prepare(b"--:"),
                    prepare(b""),
                ],
            ):
                d = HeadersDictProxy(CIMultiDict())
                obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
                c1 = await obj.read_chunk(12)
                assert c1 == b"Hello, World"
                c2 = await obj.read_chunk(8)
                assert c2 == b"!"
                c3 = await obj.read_chunk(8)
                assert c3 == b""

    async def test_multi_read_chunk(self) -> None:
        with Stream(b"Hello,\r\n--:\r\n\r\nworld!\r\n--:--") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.read_chunk(8)
            assert b"Hello," == result
            result = await obj.read_chunk(8)
            assert b"" == result
            assert obj.at_eof()

    @pytest.mark.parametrize("value", ["-1", "+5", "1_0", " 5", "0x5", "５"])
    async def test_rejects_malformed_content_length(self, value: str) -> None:
        h = HeadersDictProxy(CIMultiDict({"CONTENT-LENGTH": value}))
        with Stream(b"Hello, world!\r\n--:--") as stream:
            with pytest.raises(ValueError, match="Content-Length"):
                aiohttp.BodyPartReader(BOUNDARY, h, stream)

    async def test_read_chunk_properly_counts_read_bytes(self) -> None:
        expected = b"." * 10
        size = len(expected)
        h = HeadersDictProxy(CIMultiDict({"CONTENT-LENGTH": str(size)}))
        with StreamWithShortenRead(expected + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = bytearray()
            while True:
                chunk = await obj.read_chunk()
                if not chunk:
                    break
                result.extend(chunk)
        assert size == len(result)
        assert b"." * size == result
        assert obj.at_eof()

    async def test_read_does_not_read_boundary(self) -> None:
        with Stream(b"Hello, world!\r\n--:") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.read()
            assert b"Hello, world!" == result
            assert b"--:" == (await stream.read())

    async def test_multiread(self) -> None:
        with Stream(b"Hello,\r\n--:\r\n\r\nworld!\r\n--:--") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.read()
            assert b"Hello," == result
            result = await obj.read()
            assert b"" == result
            assert obj.at_eof()

    async def test_read_multiline(self) -> None:
        with Stream(b"Hello\n,\r\nworld!\r\n--:--") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.read()
            assert b"Hello\n,\r\nworld!" == result
            result = await obj.read()
            assert b"" == result
            assert obj.at_eof()

    async def test_read_respects_content_length(self) -> None:
        h = HeadersDictProxy(CIMultiDict({"CONTENT-LENGTH": "100500"}))
        with Stream(b"." * 100500 + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.read()
            assert b"." * 100500 == result
            assert obj.at_eof()

    async def test_read_with_content_encoding_gzip(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "gzip"}))
        with Stream(
            b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x0b\xc9\xccMU"
            b"(\xc9W\x08J\xcdI\xacP\x04\x00$\xfb\x9eV\x0e\x00\x00\x00"
            b"\r\n--:--"
        ) as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.read(decode=True)
        assert b"Time to Relax!" == result

    async def test_read_with_content_encoding_deflate(self) -> None:
        content = b"A" * 1_000_000  # Large enough to exceed max_length.
        compressed = ZLibBackend.compress(content, wbits=-ZLibBackend.MAX_WBITS)

        h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "deflate"}))
        with Stream(compressed + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.read(decode=True)
        assert len(result) == len(content)  # Simplifies diff on failure
        assert result == content

    async def test_read_with_content_encoding_identity(self) -> None:
        thing = (
            b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x0b\xc9\xccMU"
            b"(\xc9W\x08J\xcdI\xacP\x04\x00$\xfb\x9eV\x0e\x00\x00\x00"
            b"\r\n"
        )
        h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "identity"}))
        with Stream(thing + b"--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.read(decode=True)
        assert thing[:-2] == result

    async def test_read_with_content_encoding_unknown(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "snappy"}))
        with Stream(b"\x0e4Time to Relax!\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            with pytest.raises(RuntimeError):
                await obj.read(decode=True)

    async def test_read_decode_compressed_exceeds_max_size(self) -> None:
        # Compressed data is small, but decompresses beyond client_max_size.
        original = b"A" * 1024
        compressed = gzip.compress(original)
        h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "gzip"}))
        with Stream(compressed + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(
                BOUNDARY,
                h,
                stream,
                client_max_size=256,
                max_size_error_cls=HTTPRequestEntityTooLarge,
            )
            with pytest.raises(HTTPRequestEntityTooLarge):
                await obj.read(decode=True)

    async def test_read_with_content_transfer_encoding_base64(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TRANSFER_ENCODING: "base64"}))
        with Stream(b"VGltZSB0byBSZWxheCE=\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.read(decode=True)
        assert b"Time to Relax!" == result

    async def test_decode_with_content_transfer_encoding_base64(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TRANSFER_ENCODING: "base64"}))
        with Stream(b"VG\r\r\nltZSB0byBSZ\r\nWxheCE=\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = b""
            while not obj.at_eof():
                chunk = await obj.read_chunk(size=8)
                result += obj.decode(chunk)
        assert b"Time to Relax!" == result

    async def test_decode_iter_with_content_transfer_encoding_base64(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TRANSFER_ENCODING: "base64"}))
        with Stream(b"VG\r\r\nltZSB0byBSZ\r\nWxheCE=\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = b""
            while not obj.at_eof():
                chunk = await obj.read_chunk(size=8)
                async for decoded_chunk in obj.decode_iter(chunk):
                    result += decoded_chunk
        assert b"Time to Relax!" == result

    async def test_read_chunk_base64_content_length_no_overread(self) -> None:
        # A base64 part whose Content-Length is not a multiple of 4 must not
        # let the base64 realignment loop read past the declared length into
        # the boundary and the parts that follow (regression for a negative
        # `_read_chunk_from_length` chunk_size / StreamReader.read(-1) bypass
        # of client_max_size).
        b64 = b"VGltZSB0byBSZWxheCE"  # 19 chars, 19 % 4 == 3 (unpadded)
        secret = b"secret-from-next-part"
        rest = b"\r\n--:\r\nContent-Length: %d\r\n\r\n%s\r\n--:--\r\n" % (
            len(secret),
            secret,
        )
        h = HeadersDictProxy(
            CIMultiDict(
                {"CONTENT-LENGTH": str(len(b64)), CONTENT_TRANSFER_ENCODING: "base64"}
            )
        )
        with Stream(b64 + rest) as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            chunk = await obj.read_chunk(8192)
            assert chunk == b64
            assert obj.at_eof()
            assert secret not in chunk
            # The following part is left intact on the stream.
            assert secret in await stream.read()

    async def test_read_chunk_base64_bounded_by_requested_size(self) -> None:
        # Whole quartets are handed back and the trailing partial quartet is
        # carried into the next read, so size acts as a cap rather than a
        # starting point. The carry is subtracted from the next read instead
        # of being pushed back, so nothing accumulates over a long part: the
        # lookahead would otherwise gain a couple of bytes on every call.
        payload = b"x" * 8192
        h = HeadersDictProxy(CIMultiDict({CONTENT_TRANSFER_ENCODING: "base64"}))
        body = base64.encodebytes(payload).replace(b"\n", b"\r\n")
        with Stream(body + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            decoded = b""
            chunks = []
            carried = 0
            while not obj.at_eof():
                chunks.append(await obj.read_chunk(64))
                decoded += obj.decode(chunks[-1])
                carried += bool(obj._b64_carry)
                assert len(obj._prev_chunk or b"") <= 64
                assert len(obj._b64_carry) < 64
        assert decoded == payload
        assert all(len(c) <= 64 for c in chunks[:-1])
        # The bound above is only meaningful if the carry is exercised, and
        # over enough calls for a per-call drift to become visible.
        assert len(chunks) > 100
        assert carried > len(chunks) // 2

    async def test_read_chunk_base64_padding_run_does_not_amplify(self) -> None:
        # A part padded with a long run of insignificant bytes used to make a
        # single call swallow the whole run. Such a run holds no whole quartet,
        # so this covers the branch that hands the chunk straight back: it must
        # still cap the chunk at the size asked for, and must hand back
        # something every time so callers looping on a truthy chunk make
        # progress. Nothing is carried here, so this says nothing about the
        # deferral path -- that is bounded by
        # test_read_chunk_base64_bounded_by_requested_size.
        h = HeadersDictProxy(CIMultiDict({CONTENT_TRANSFER_ENCODING: "base64"}))
        body = b"A" + b" " * (64 * 1024) + b"BBB\r\n--:--"
        with Stream(body) as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            while not obj.at_eof():
                chunk = await obj.read_chunk(8192)
                assert chunk
                assert len(chunk) <= 8192

    async def test_read_chunk_base64_length_delimited_carries_quartet(self) -> None:
        # A length-delimited part has no lookahead (_prev_chunk stays None), so
        # this covers carrying a partial quartet on that path. The carry is
        # subtracted from the next read, which the Content-Length accounting
        # has to agree with, or the part overruns its declared length and the
        # trailing CRLF check rejects it. Sizes are chosen to land mid-quartet.
        payload = b"z" * 300
        b64 = base64.b64encode(payload)
        h = HeadersDictProxy(
            CIMultiDict(
                {"CONTENT-LENGTH": str(len(b64)), CONTENT_TRANSFER_ENCODING: "base64"}
            )
        )
        for size in (6, 7, 9, 13):
            with Stream(b64 + b"\r\n--:--") as stream:
                obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
                assert obj._prev_chunk is None
                decoded = b""
                carried = 0
                while not obj.at_eof():
                    decoded += obj.decode(await obj.read_chunk(size))
                    carried += bool(obj._b64_carry)
                assert decoded == payload, size
                # Guard against this quietly becoming a no-op: the point is
                # that the carry is exercised, not merely that reading works.
                assert carried > 10, (size, carried)

    @pytest.mark.parametrize("size", (5, 6, 7, 8))
    async def test_read_chunk_base64_small_size_carry_drains(self, size: int) -> None:
        # _read_chunk_from_stream refuses to read fewer than boundary_len
        # bytes, so for a size this small the carry cannot always be
        # subtracted from the next read. The chunk then has to be allowed over
        # size: capping it back would read more than it hands back on every
        # call, and the carry would climb without ever draining.
        payload = b"q" * 600
        h = HeadersDictProxy(CIMultiDict({CONTENT_TRANSFER_ENCODING: "base64"}))
        body = base64.encodebytes(payload).replace(b"\n", b"\r\n")
        with Stream(body + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            decoded = b""
            while not obj.at_eof():
                decoded += obj.decode(await obj.read_chunk(size))
                assert len(obj._b64_carry) <= size + obj._boundary_len
        assert decoded == payload

    async def test_decode_with_content_encoding_deflate(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "deflate"}))
        data = b"\x0b\xc9\xccMU(\xc9W\x08J\xcdI\xacP\x04\x00"
        with Stream(data + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            chunk = await obj.read_chunk(size=len(data))
            result = obj.decode(chunk)
        assert b"Time to Relax!" == result

    async def test_decode_with_content_encoding_identity(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "identity"}))
        data = b"Time to Relax!"
        with Stream(data + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            chunk = await obj.read_chunk(size=len(data))
            result = obj.decode(chunk)
        assert data == result

    async def test_decode_with_content_encoding_unknown(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "snappy"}))
        data = b"Time to Relax!"
        with Stream(data + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            chunk = await obj.read_chunk(size=len(data))
            with pytest.raises(RuntimeError, match="unknown content encoding"):
                obj.decode(chunk)

    async def test_read_with_content_transfer_encoding_quoted_printable(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TRANSFER_ENCODING: "quoted-printable"})
        )
        with Stream(
            b"=D0=9F=D1=80=D0=B8=D0=B2=D0=B5=D1=82, =D0=BC=D0=B8=D1=80!\r\n--:--"
        ) as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.read(decode=True)
        expected = (
            b"\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82,"
            b" \xd0\xbc\xd0\xb8\xd1\x80!"
        )
        assert result == expected

    @pytest.mark.parametrize("encoding", ("binary", "8bit", "7bit"))
    async def test_read_with_content_transfer_encoding_binary(
        self, encoding: str
    ) -> None:
        data = (
            b"\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82,"
            b" \xd0\xbc\xd0\xb8\xd1\x80!"
        )
        h = HeadersDictProxy(CIMultiDict({CONTENT_TRANSFER_ENCODING: encoding}))
        with Stream(data + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.read(decode=True)
        assert data == result

    async def test_read_with_content_transfer_encoding_unknown(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TRANSFER_ENCODING: "unknown"}))
        with Stream(b"\x0e4Time to Relax!\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            with pytest.raises(RuntimeError):
                await obj.read(decode=True)

    async def test_read_text(self) -> None:
        with Stream(b"Hello, world!\r\n--:--") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.text()
        assert "Hello, world!" == result

    async def test_read_text_default_encoding(self) -> None:
        with Stream("Привет, Мир!\r\n--:--".encode()) as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.text()
        assert "Привет, Мир!" == result

    async def test_read_text_encoding(self) -> None:
        with Stream("Привет, Мир!\r\n--:--".encode("cp1251")) as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.text(encoding="cp1251")
        assert "Привет, Мир!" == result

    async def test_read_text_guess_encoding(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "text/plain;charset=cp1251"}))
        with Stream("Привет, Мир!\r\n--:--".encode("cp1251")) as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.text()
        assert "Привет, Мир!" == result

    async def test_read_text_compressed(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_ENCODING: "deflate", CONTENT_TYPE: "text/plain"})
        )
        with Stream(b"\x0b\xc9\xccMU(\xc9W\x08J\xcdI\xacP\x04\x00\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.text()
        assert "Time to Relax!" == result

    async def test_read_text_while_closed(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "text/plain"}))
        with Stream(b"") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            obj._at_eof = True
            result = await obj.text()
        assert "" == result

    async def test_read_json(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "application/json"}))
        with Stream(b'{"test": "passed"}\r\n--:--') as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.json()
        assert {"test": "passed"} == result

    async def test_read_json_encoding(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "application/json"}))
        with Stream('{"тест": "пассед"}\r\n--:--'.encode("cp1251")) as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.json(encoding="cp1251")
        assert {"тест": "пассед"} == result

    async def test_read_json_guess_encoding(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: "application/json; charset=cp1251"})
        )
        with Stream('{"тест": "пассед"}\r\n--:--'.encode("cp1251")) as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.json()
        assert {"тест": "пассед"} == result

    async def test_read_json_compressed(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_ENCODING: "deflate", CONTENT_TYPE: "application/json"})
        )
        with Stream(b"\xabV*I-.Q\xb2RP*H,.NMQ\xaa\x05\x00\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.json()
        assert {"test": "passed"} == result

    async def test_read_json_while_closed(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "application/json"}))
        with Stream(b"") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            obj._at_eof = True
            result = await obj.json()
        assert result is None

    async def test_read_form(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: "application/x-www-form-urlencoded"})
        )
        with Stream(b"foo=bar&foo=baz&boo=\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.form()
        assert [("foo", "bar"), ("foo", "baz"), ("boo", "")] == result

    async def test_read_form_invalid_utf8(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: "application/x-www-form-urlencoded"})
        )
        with Stream(b"\xff\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            with pytest.raises(
                ValueError, match="data cannot be decoded with utf-8 encoding"
            ):
                await obj.form()

    async def test_read_form_encoding(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: "application/x-www-form-urlencoded"})
        )
        with Stream("foo=bar&foo=baz&boo=\r\n--:--".encode("cp1251")) as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.form(encoding="cp1251")
        assert [("foo", "bar"), ("foo", "baz"), ("boo", "")] == result

    async def test_read_form_guess_encoding(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict(
                {CONTENT_TYPE: "application/x-www-form-urlencoded; charset=utf-8"}
            )
        )
        with Stream(b"foo=bar&foo=baz&boo=\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            result = await obj.form()
        assert [("foo", "bar"), ("foo", "baz"), ("boo", "")] == result

    async def test_read_form_while_closed(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: "application/x-www-form-urlencoded"})
        )
        with Stream(b"") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            obj._at_eof = True
            result = await obj.form()
        assert not result

    async def test_readline(self) -> None:
        with Stream(b"Hello\n,\r\nworld!\r\n--:--") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            result = await obj.readline()
            assert b"Hello\n" == result
            result = await obj.readline()
            assert b",\r\n" == result
            result = await obj.readline()
            assert b"world!" == result
            result = await obj.readline()
            assert b"" == result
            assert obj.at_eof()

    @pytest.mark.parametrize(
        ("data", "lines"),
        (
            pytest.param(b"", [], id="empty-stream"),
            pytest.param(
                b"Hello\r\nworld!\r\n",
                [b"Hello\r\n", b"world!\r\n"],
                id="after-last-line",
            ),
        ),
    )
    async def test_readline_without_boundary(
        self, data: bytes, lines: list[bytes]
    ) -> None:
        with Stream(data) as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            for line in lines:
                assert await obj.readline() == line
            assert await obj.readline() == b""
            assert obj.at_eof()

    async def test_release(self) -> None:
        with Stream(b"Hello,\r\n--:\r\n\r\nworld!\r\n--:--") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            await obj.release()
            assert obj.at_eof()
            assert b"--:\r\n\r\nworld!\r\n--:--" == stream.content.read()

    async def test_release_respects_content_length(self) -> None:
        h = HeadersDictProxy(CIMultiDict({"CONTENT-LENGTH": "100500"}))
        with Stream(b"." * 100500 + b"\r\n--:--") as stream:
            obj = aiohttp.BodyPartReader(BOUNDARY, h, stream)
            await obj.release()
            assert obj.at_eof()

    async def test_release_release(self) -> None:
        with Stream(b"Hello,\r\n--:\r\n\r\nworld!\r\n--:--") as stream:
            d = HeadersDictProxy(CIMultiDict())
            obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
            await obj.release()
            await obj.release()
            assert b"--:\r\n\r\nworld!\r\n--:--" == stream.content.read()

    async def test_filename(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_DISPOSITION: "attachment; filename=foo.html"})
        )
        part = aiohttp.BodyPartReader(BOUNDARY, h, mock.Mock())
        assert "foo.html" == part.filename

    async def test_reading_long_part(self) -> None:
        size = 2 * DEFAULT_CHUNK_SIZE
        protocol = mock.Mock(_reading_paused=False)
        stream = StreamReader(
            protocol, DEFAULT_CHUNK_SIZE, loop=asyncio.get_running_loop()
        )
        stream.feed_data(b"0" * size + b"\r\n--:--")
        stream.feed_eof()
        d = HeadersDictProxy(CIMultiDict())
        obj = aiohttp.BodyPartReader(BOUNDARY, d, stream)
        data = await obj.read()
        assert len(data) == size


class TestMultipartReader:
    def test_from_response(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: 'multipart/related;boundary=":"'})
        )
        with Stream(b"--:\r\n\r\nhello\r\n--:--") as stream:
            resp = Response(h, stream)
            res = aiohttp.MultipartReader.from_response(resp)  # type: ignore[arg-type]
        assert isinstance(res, MultipartResponseWrapper)
        assert isinstance(res.stream, aiohttp.MultipartReader)

    def test_bad_boundary(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: "multipart/related;boundary=" + "a" * 80})
        )
        with Stream(b"") as stream:
            resp = Response(h, stream)
            with pytest.raises(ValueError):
                aiohttp.MultipartReader.from_response(resp)  # type: ignore[arg-type]

    def test_missing_boundary(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "multipart/mixed"}))
        with Stream(b"") as stream:
            with pytest.raises(ValueError, match="boundary missed"):
                aiohttp.MultipartReader(h, stream)

    def test_dispatch(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "text/plain"}))
        with Stream(b"--:\r\n\r\necho\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            res = reader._get_part_reader(h)
        assert isinstance(res, reader.part_reader_cls)

    def test_dispatch_bodypart(self) -> None:
        h = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "text/plain"}))
        with Stream(b"--:\r\n\r\necho\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            res = reader._get_part_reader(h)
        assert isinstance(res, reader.part_reader_cls)

    def test_dispatch_multipart(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: "multipart/related;boundary=--:--"})
        )
        with Stream(
            b"----:--\r\n"
            b"\r\n"
            b"test\r\n"
            b"----:--\r\n"
            b"\r\n"
            b"passed\r\n"
            b"----:----\r\n"
            b"--:--"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            res = reader._get_part_reader(h)
        assert isinstance(res, reader.__class__)

    def test_dispatch_custom_multipart_reader(self) -> None:
        class CustomReader(aiohttp.MultipartReader):
            pass

        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: "multipart/related;boundary=--:--"})
        )
        with Stream(
            b"----:--\r\n"
            b"\r\n"
            b"test\r\n"
            b"----:--\r\n"
            b"\r\n"
            b"passed\r\n"
            b"----:----\r\n"
            b"--:--"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            reader.multipart_reader_cls = CustomReader
            res = reader._get_part_reader(h)
        assert isinstance(res, CustomReader)

    async def test_emit_next(self) -> None:
        h = HeadersDictProxy(
            CIMultiDict({CONTENT_TYPE: 'multipart/related;boundary=":"'})
        )
        with Stream(b"--:\r\n\r\necho\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(h, stream)
            res = await reader.next()
        assert isinstance(res, reader.part_reader_cls)

    async def test_invalid_boundary(self) -> None:
        with Stream(b"---:\r\n\r\necho\r\n---:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            with pytest.raises(ValueError):
                await reader.next()

    async def test_read_boundary_invalid_line(self) -> None:
        with Stream(b"--:\r\nContent-Length: 1\r\n\r\nx\r\nJUNK\r\n") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            await reader.next()
            with pytest.raises(ValueError, match="Invalid boundary"):
                await reader.next()

    async def test_read_boundary_across_chunks(self) -> None:
        class SplitBoundaryStream(StreamReader):
            def __init__(self) -> None:
                self.content = [
                    b"--foobar\r\n\r\n",
                    b"Hello,\r\n-",
                    b"-fo",
                    b"ob",
                    b"ar\r\n",
                    b"\r\nwor",
                    b"ld!",
                    b"\r\n--f",
                    b"oobar--",
                ]
                self.total_bytes = sum(map(len, self.content))

            async def read(self, size: int | None = None) -> bytes:
                chunk = self.content.pop(0)
                assert size is not None and len(chunk) <= size
                return chunk

            def at_eof(self) -> bool:
                return not self.content

            async def readline(self, *, max_line_length: int | None = None) -> bytes:
                line = b""
                while self.content and b"\n" not in line:
                    line += self.content.pop(0)
                line, *extra = line.split(b"\n", maxsplit=1)
                if extra and extra[0]:
                    self.content.insert(0, extra[0])
                return line + b"\n"

            def unread_data(self, data: bytes) -> None:
                if self.content:
                    self.content[0] = data + self.content[0]
                else:
                    self.content.append(data)

        stream = SplitBoundaryStream()
        reader = aiohttp.MultipartReader(
            {CONTENT_TYPE: 'multipart/related;boundary="foobar"'}, stream
        )
        part = await anext(reader)
        assert isinstance(part, BodyPartReader)
        result = await part.read_chunk(10)
        assert result == b"Hello,"
        result = await part.read_chunk(10)
        assert result == b""
        assert part.at_eof()

        part = await anext(reader)
        assert isinstance(part, BodyPartReader)
        result = await part.read_chunk(10)
        assert result == b"world!"
        result = await part.read_chunk(10)
        assert result == b""
        assert part.at_eof()

        with pytest.raises(StopAsyncIteration):
            await anext(reader)

    async def test_release(self) -> None:
        with Stream(
            b"--:\r\n"
            b"Content-Type: multipart/related;boundary=--:--\r\n"
            b"\r\n"
            b"----:--\r\n"
            b"\r\n"
            b"test\r\n"
            b"----:--\r\n"
            b"\r\n"
            b"passed\r\n"
            b"----:----\r\n"
            b"\r\n"
            b"--:--"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/mixed;boundary=":"'},
                stream,
            )
            await reader.release()
            assert reader.at_eof()

    async def test_release_release(self) -> None:
        with Stream(b"--:\r\n\r\necho\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            await reader.release()
            assert reader.at_eof()
            await reader.release()
            assert reader.at_eof()

    async def test_release_next(self) -> None:
        with Stream(b"--:\r\n\r\necho\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            await reader.release()
            assert reader.at_eof()
            res = await reader.next()
            assert res is None

    async def test_total_body_larger_than_client_max_size(self) -> None:
        body = b"--:\r\n\r\nfoo\r\n--:\r\n\r\nbar\r\n--:--"
        with Stream(body) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
                client_max_size=20,
            )
            # Each part is below the limit, the whole body is not.
            first = await reader.next()
            assert isinstance(first, aiohttp.BodyPartReader)
            with pytest.raises(ValueError, match="^20$"):
                while await reader.next() is not None:
                    pass

    async def test_total_body_over_limit_while_reading_part_headers(self) -> None:
        body = b'--:\r\nContent-Disposition: form-data; name="a"\r\n\r\nx\r\n--:--'
        with Stream(body) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
                client_max_size=20,
            )
            # The opening boundary fits under the limit, the part headers do
            # not: the body goes over as they are read, so the part is never
            # handed out.
            with pytest.raises(ValueError, match="^20$"):
                await reader.next()

    async def test_client_max_size_counts_the_closing_boundary(self) -> None:
        body = b"--:\r\n\r\nfoo\r\n--:\r\n\r\nbar\r\n--:--"
        closing = b"--:--"
        limit = len(body) - len(closing)
        with Stream(body) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
                client_max_size=limit,
            )
            # Both parts arrive below the limit; it is the closing boundary
            # that pushes the body over, so reading it has to raise instead
            # of reporting the end of the body.
            first = await reader.next()
            assert isinstance(first, aiohttp.BodyPartReader)
            second = await reader.next()
            assert isinstance(second, aiohttp.BodyPartReader)
            with pytest.raises(ValueError, match=f"^{limit}$"):
                await reader.next()

    async def test_second_next_releases_previous_object(self) -> None:
        with Stream(b"--:\r\n\r\ntest\r\n--:\r\n\r\npassed\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            first = await reader.next()
            assert isinstance(first, aiohttp.BodyPartReader)
            second = await reader.next()
            assert second is not None
            assert first.at_eof()
            assert not second.at_eof()

    async def test_release_without_read_the_last_object(self) -> None:
        with Stream(b"--:\r\n\r\ntest\r\n--:\r\n\r\npassed\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            first = await reader.next()
            second = await reader.next()
            third = await reader.next()

            assert first is not None
            assert second is not None
            assert first.at_eof()
            assert second.at_eof()
            assert second.at_eof()
            assert third is None

    async def test_read_chunk_by_length_doesnt_break_reader(self) -> None:
        with Stream(
            b"--:\r\n"
            b"Content-Length: 4\r\n\r\n"
            b"test"
            b"\r\n--:\r\n"
            b"Content-Length: 6\r\n\r\n"
            b"passed"
            b"\r\n--:--"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            body_parts = []
            while True:
                read_part = b""
                part = await reader.next()
                if part is None:
                    break
                assert isinstance(part, BodyPartReader)
                while not part.at_eof():
                    read_part += await part.read_chunk(3)
                body_parts.append(read_part)

        assert body_parts == [b"test", b"passed"]

    async def test_read_chunk_from_stream_doesnt_break_reader(self) -> None:
        with Stream(
            b"--:\r\n"
            b"\r\n"
            b"chunk"
            b"\r\n--:\r\n"
            b"\r\n"
            b"two_chunks"
            b"\r\n--:--"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            body_parts = []
            while True:
                read_part = b""
                part = await reader.next()
                if part is None:
                    break
                assert isinstance(part, BodyPartReader)
                while not part.at_eof():
                    chunk = await part.read_chunk(5)
                    assert chunk
                    read_part += chunk
                body_parts.append(read_part)

        assert body_parts == [b"chunk", b"two_chunks"]

    async def test_reading_skips_prelude(self) -> None:
        with Stream(
            b"Multi-part data is not supported.\r\n"
            b"\r\n"
            b"--:\r\n"
            b"\r\n"
            b"test\r\n"
            b"--:\r\n"
            b"\r\n"
            b"passed\r\n"
            b"--:--"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            first = await reader.next()
            assert isinstance(first, aiohttp.BodyPartReader)
            second = await reader.next()

            assert isinstance(second, BodyPartReader)
            assert first.at_eof()
            assert not second.at_eof()

    async def test_reading_prelude_too_long(self) -> None:
        with Stream(b"\n" * 11 + b"--:\r\n\r\ntest\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
                max_field_size=10,
            )
            with pytest.raises(BadHttpMessage, match="preamble is longer than 10"):
                await reader.next()

    async def test_read_empty_body_part(self) -> None:
        with Stream(b"--:\r\n\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            body_parts = []
            async for part in reader:
                assert isinstance(part, BodyPartReader)
                body_parts.append(await part.read())

        assert body_parts == [b""]

    async def test_read_body_part_headers_only(self) -> None:
        with Stream(b"--:\r\nContent-Type: text/plain\r\n\r\n--:--") as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/related;boundary=":"'},
                stream,
            )
            body_parts = []
            async for part in reader:
                assert isinstance(part, BodyPartReader)
                assert "Content-Type" in part.headers
                body_parts.append(await part.read())

        assert body_parts == [b""]

    @pytest.mark.parametrize(
        "epilogue", (b"", b"\r\n"), ids=("no-epilogue", "empty-epilogue")
    )
    async def test_read_part_after_nested_multipart(self, epilogue: bytes) -> None:
        protocol = mock.create_autospec(
            BaseProtocol, spec_set=True, instance=True, _reading_paused=False
        )
        stream = StreamReader(
            protocol, DEFAULT_CHUNK_SIZE, loop=asyncio.get_running_loop()
        )
        # max_field_size limits the header lines and the preamble, not the
        # 74-byte boundary lines or the 130-byte line of the epilogue.
        boundary = b"b" * 70
        stream.feed_data(
            b"--" + boundary + b"\r\n"
            b"Content-Type: multipart/mixed; boundary=inner\r\n"
            b"\r\n"
            b"--inner\r\n"
            b"\r\n"
            b"nested\r\n"
            b"--inner--\r\n" + epilogue + b"--" + boundary + b"\r\n"
            b'Content-Disposition: attachment; filename="sibling.txt"\r\n'
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"sibling\r\n"
            b"--" + boundary + b"--\r\n"
            b"epilogue\r\n" + b"a" * 128 + b"\r\n"
        )
        stream.feed_eof()
        reader = aiohttp.MultipartReader(
            {CONTENT_TYPE: f"multipart/mixed; boundary={boundary.decode()}"},
            stream,
            max_field_size=64,
        )
        nested = await reader.next()
        assert isinstance(nested, MultipartReader)
        part = await nested.next()
        assert isinstance(part, BodyPartReader)
        assert await part.read() == b"nested"
        assert await nested.next() is None

        sibling = await reader.next()
        assert isinstance(sibling, BodyPartReader)
        assert list(sibling.headers) == [CONTENT_DISPOSITION, CONTENT_TYPE]
        assert sibling.filename == "sibling.txt"
        assert await sibling.read() == b"sibling"
        assert await reader.next() is None

    async def test_read_part_after_nested_multipart_header_too_long(self) -> None:
        protocol = mock.create_autospec(
            BaseProtocol, spec_set=True, instance=True, _reading_paused=False
        )
        stream = StreamReader(
            protocol, DEFAULT_CHUNK_SIZE, loop=asyncio.get_running_loop()
        )
        # Content-Length keeps the nested part from buffering past its own end.
        stream.feed_data(
            b"--outer\r\n"
            b"Content-Type: multipart/mixed; boundary=inner\r\n"
            b"\r\n"
            b"--inner\r\n"
            b"Content-Length: 6\r\n"
            b"\r\n"
            b"nested\r\n"
            b"--inner--\r\n"
            b"--outer\r\n"
            b"X-Long: " + b"a" * 64
        )
        rest_of_line = b"a" * 64 + b"\r\n"
        stream.feed_data(rest_of_line)
        stream.feed_eof()
        reader = aiohttp.MultipartReader(
            {CONTENT_TYPE: "multipart/mixed; boundary=outer"},
            stream,
            max_field_size=64,
        )
        nested = await reader.next()
        assert isinstance(nested, MultipartReader)
        # The nested reader reads X-Long ahead, so it has to apply the limit
        # itself, and give up without reading the rest of the line.
        with pytest.raises(LineTooLong, match="Got more than 64 bytes"):
            await reader.next()
        assert stream.read_nowait() == rest_of_line

    async def test_read_form_default_encoding(self) -> None:
        with Stream(
            b"--:\r\n"
            b'Content-Disposition: form-data; name="_charset_"\r\n\r\n'
            b"ascii"
            b"\r\n"
            b"--:\r\n"
            b'Content-Disposition: form-data; name="field1"\r\n\r\n'
            b"foo"
            b"\r\n"
            b"--:\r\n"
            b"Content-Type: text/plain;charset=UTF-8\r\n"
            b'Content-Disposition: form-data; name="field2"\r\n\r\n'
            b"foo"
            b"\r\n"
            b"--:\r\n"
            b'Content-Disposition: form-data; name="field3"\r\n\r\n'
            b"foo"
            b"\r\n"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/form-data;boundary=":"'},
                stream,
            )
            field1 = await reader.next()
            assert isinstance(field1, BodyPartReader)
            assert field1.name == "field1"
            assert list(field1.headers) == [CONTENT_DISPOSITION]
            assert field1.get_charset("default") == "ascii"
            field2 = await reader.next()
            assert isinstance(field2, BodyPartReader)
            assert field2.name == "field2"
            assert field2.get_charset("default") == "UTF-8"
            field3 = await reader.next()
            assert isinstance(field3, BodyPartReader)
            assert field3.name == "field3"
            assert field3.get_charset("default") == "ascii"

    async def test_read_form_default_encoding_boundary_without_colon(self) -> None:
        with Stream(
            b"--WebKitFormBoundary\r\n"
            b'Content-Disposition: form-data; name="_charset_"\r\n\r\n'
            b"ascii"
            b"\r\n"
            b"--WebKitFormBoundary\r\n"
            b'Content-Disposition: form-data; name="field1"\r\n\r\n'
            b"foo"
            b"\r\n"
            b"--WebKitFormBoundary--\r\n"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: "multipart/form-data;boundary=WebKitFormBoundary"},
                stream,
            )
            field1 = await reader.next()
            assert isinstance(field1, BodyPartReader)
            assert field1.name == "field1"
            assert list(field1.headers) == [CONTENT_DISPOSITION]
            assert field1.get_charset("default") == "ascii"
            assert await field1.read() == b"foo"
            assert await reader.next() is None

    async def test_read_form_default_encoding_as_last_part(self) -> None:
        with Stream(
            b"--WebKitFormBoundary\r\n"
            b'Content-Disposition: form-data; name="_charset_"\r\n\r\n'
            b"ascii"
            b"\r\n"
            b"--WebKitFormBoundary--\r\n"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: "multipart/form-data;boundary=WebKitFormBoundary"},
                stream,
            )
            assert await reader.next() is None
            assert reader.at_eof()

    async def test_read_form_invalid_default_encoding(self) -> None:
        with Stream(
            b"--:\r\n"
            b'Content-Disposition: form-data; name="_charset_"\r\n\r\n'
            b"this-value-is-too-long-to-be-a-charset"
            b"\r\n"
            b"--:\r\n"
            b'Content-Disposition: form-data; name="field1"\r\n\r\n'
            b"foo"
            b"\r\n"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/form-data;boundary=":"'},
                stream,
            )
            with pytest.raises(RuntimeError, match="Invalid default charset"):
                await reader.next()

    async def test_read_form_invalid_default_encoding_not_read_in_full(self) -> None:
        boundary = b":" * 70
        value = b"x" * 2**20
        body = (
            b"--%b\r\n"
            b'Content-Disposition: form-data; name="_charset_"\r\n\r\n'
            b"%b"
            b"\r\n"
            b"--%b--\r\n"
        ) % (boundary, value, boundary)
        with Stream(body) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: f'multipart/form-data;boundary="{boundary.decode()}"'},
                stream,
            )
            with pytest.raises(RuntimeError, match="Invalid default charset"):
                await reader.next()
            assert len(await stream.read()) > len(value) - 256

    async def test_read_form_default_encoding_long_boundary(self) -> None:
        boundary = b":" * 70
        body = (
            b"--%b\r\n"
            b'Content-Disposition: form-data; name="_charset_"\r\n\r\n'
            b"ascii"
            b"\r\n"
            b"--%b\r\n"
            b'Content-Disposition: form-data; name="field1"\r\n\r\n'
            b"foo"
            b"\r\n"
            b"--%b--\r\n"
        ) % (boundary, boundary, boundary)
        with Stream(body) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: f'multipart/form-data;boundary="{boundary.decode()}"'},
                stream,
            )
            field1 = await reader.next()
            assert isinstance(field1, BodyPartReader)
            assert field1.name == "field1"
            assert field1.get_charset("default") == "ascii"

    async def test_read_form_default_encoding_split_across_reads(self) -> None:
        class TwoByteReadStream(Stream):
            async def read(self, size: int | None = None) -> bytes:
                assert size is not None and size >= 2
                return await super().read(2)

        with TwoByteReadStream(
            b"--:\r\n"
            b'Content-Disposition: form-data; name="_charset_"\r\n\r\n'
            b"ascii"
            b"\r\n"
            b"--:\r\n"
            b'Content-Disposition: form-data; name="field1"\r\n\r\n'
            b"foo"
            b"\r\n"
            b"--:--\r\n"
        ) as stream:
            reader = aiohttp.MultipartReader(
                {CONTENT_TYPE: 'multipart/form-data;boundary=":"'},
                stream,
            )
            field1 = await reader.next()
            assert isinstance(field1, BodyPartReader)
            assert field1.name == "field1"
            assert field1.get_charset("default") == "ascii"


async def test_writer(writer: aiohttp.MultipartWriter) -> None:
    assert writer.size == 7
    assert writer.boundary == ":"


async def test_writer_serialize_io_chunk(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    with io.BytesIO(b"foobarbaz") as file_handle:
        writer.append(file_handle)
        await writer.write(stream)
    assert (
        buf == b"--:\r\nContent-Type: application/octet-stream"
        b"\r\nContent-Length: 9\r\n\r\nfoobarbaz\r\n--:--\r\n"
    )


async def test_writer_serialize_json(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    writer.append_json({"привет": "мир"})
    await writer.write(stream)
    assert (
        b'{"\\u043f\\u0440\\u0438\\u0432\\u0435\\u0442":'
        b' "\\u043c\\u0438\\u0440"}' in buf
    )


async def test_writer_serialize_form(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    data = [("foo", "bar"), ("foo", "baz"), ("boo", "zoo")]
    writer.append_form(data)
    await writer.write(stream)

    assert b"foo=bar&foo=baz&boo=zoo" in buf


async def test_writer_serialize_form_dict(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    data = {"hello": "мир"}
    writer.append_form(data)
    await writer.write(stream)

    assert b"hello=%D0%BC%D0%B8%D1%80" in buf


async def test_writer_write(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    writer.append("foo-bar-baz")
    writer.append_json({"test": "passed"})
    writer.append_form({"test": "passed"})
    writer.append_form([("one", "1"), ("two", "2")])

    sub_multipart = aiohttp.MultipartWriter(boundary="::")
    sub_multipart.append("nested content")
    sub_multipart.headers["X-CUSTOM"] = "test"
    writer.append(sub_multipart)
    await writer.write(stream)

    assert (
        b"--:\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Length: 11\r\n\r\n"
        b"foo-bar-baz"
        b"\r\n"
        b"--:\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 18\r\n\r\n"
        b'{"test": "passed"}'
        b"\r\n"
        b"--:\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: 11\r\n\r\n"
        b"test=passed"
        b"\r\n"
        b"--:\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: 11\r\n\r\n"
        b"one=1&two=2"
        b"\r\n"
        b"--:\r\n"
        b'Content-Type: multipart/mixed; boundary="::"\r\n'
        b"X-CUSTOM: test\r\nContent-Length: 93\r\n\r\n"
        b"--::\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Length: 14\r\n\r\n"
        b"nested content\r\n"
        b"--::--\r\n"
        b"\r\n"
        b"--:--\r\n"
    ) == bytes(buf)


async def test_writer_write_no_close_boundary(
    buf: bytearray, stream: AbstractStreamWriter
) -> None:
    writer = aiohttp.MultipartWriter(boundary=":")
    writer.append("foo-bar-baz")
    writer.append_json({"test": "passed"})
    writer.append_form({"test": "passed"})
    writer.append_form([("one", "1"), ("two", "2")])
    await writer.write(stream, close_boundary=False)

    assert (
        b"--:\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Length: 11\r\n\r\n"
        b"foo-bar-baz"
        b"\r\n"
        b"--:\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 18\r\n\r\n"
        b'{"test": "passed"}'
        b"\r\n"
        b"--:\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: 11\r\n\r\n"
        b"test=passed"
        b"\r\n"
        b"--:\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: 11\r\n\r\n"
        b"one=1&two=2"
        b"\r\n"
    ) == bytes(buf)


async def test_writer_write_no_parts(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    await writer.write(stream)
    assert b"--:--\r\n" == bytes(buf)


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_writer_serialize_with_content_encoding_gzip(
    buf: bytearray,
    stream: AbstractStreamWriter,
    writer: aiohttp.MultipartWriter,
) -> None:
    writer.append("Time to Relax!", {CONTENT_ENCODING: "gzip"})
    await writer.write(stream)
    headers, message = bytes(buf).split(b"\r\n\r\n", 1)

    assert (
        b"--:\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Encoding: gzip" == headers
    )

    decompressor = ZLibBackend.decompressobj(wbits=16 + ZLibBackend.MAX_WBITS)
    data = decompressor.decompress(message.split(b"\r\n")[0])
    data += decompressor.flush()
    assert b"Time to Relax!" == data


async def test_writer_serialize_with_content_encoding_deflate(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    writer.append("Time to Relax!", {CONTENT_ENCODING: "deflate"})
    await writer.write(stream)
    headers, message = bytes(buf).split(b"\r\n\r\n", 1)

    assert (
        b"--:\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Encoding: deflate" == headers
    )

    thing = b"\x0b\xc9\xccMU(\xc9W\x08J\xcdI\xacP\x04\x00\r\n--:--\r\n"
    assert thing == message


async def test_writer_serialize_with_content_encoding_identity(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    thing = b"\x0b\xc9\xccMU(\xc9W\x08J\xcdI\xacP\x04\x00"
    writer.append(thing, {CONTENT_ENCODING: "identity"})
    await writer.write(stream)
    headers, message = bytes(buf).split(b"\r\n\r\n", 1)

    assert (
        b"--:\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Encoding: identity\r\n"
        b"Content-Length: 16" == headers
    )

    assert thing == message.split(b"\r\n")[0]


def test_writer_serialize_with_content_encoding_unknown(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    with pytest.raises(RuntimeError):
        writer.append("Time to Relax!", {CONTENT_ENCODING: "snappy"})


@pytest.mark.parametrize("keeps_writing", (True, False))
async def test_writer_compressed_part_write_cancelled(
    keeps_writing: bool,
    buf: bytearray,
    stream: AbstractStreamWriter,
    writer: aiohttp.MultipartWriter,
    slow_executor: ThreadPoolExecutor,
) -> None:
    """Cancelling compress() loses its output, so the part must not continue."""

    class CancelledWritePayload(payload.BytesPayload):
        async def write(self, writer: AbstractStreamWriter) -> None:
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0):
                    await writer.write(self._value)
            if keeps_writing:
                await writer.write(b"more")

    asyncio.get_running_loop().set_default_executor(slow_executor)
    writer.append_payload(
        CancelledWritePayload(b"data" * 4096, headers={CONTENT_ENCODING: "deflate"})
    )

    with pytest.raises(
        aiohttp.ClientConnectionResetError, match="compressed write was cancelled"
    ):
        await writer.write(stream)
    assert bytes(buf) == (
        b"--:\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Encoding: deflate\r\n\r\n"
    )


async def test_writer_with_content_transfer_encoding_base64(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    writer.append("Time to Relax!", {CONTENT_TRANSFER_ENCODING: "base64"})
    await writer.write(stream)
    headers, message = bytes(buf).split(b"\r\n\r\n", 1)

    assert (
        b"--:\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: base64" == headers
    )

    assert b"VGltZSB0byBSZWxheCE=" == message.split(b"\r\n")[0]


async def test_writer_content_transfer_encoding_quote_printable(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    writer.append("Привет, мир!", {CONTENT_TRANSFER_ENCODING: "quoted-printable"})
    await writer.write(stream)
    headers, message = bytes(buf).split(b"\r\n\r\n", 1)

    assert (
        b"--:\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable" == headers
    )

    assert (
        b"=D0=9F=D1=80=D0=B8=D0=B2=D0=B5=D1=82,"
        b" =D0=BC=D0=B8=D1=80!" == message.split(b"\r\n")[0]
    )


def test_writer_content_transfer_encoding_unknown(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    with pytest.raises(RuntimeError):
        writer.append("Time to Relax!", {CONTENT_TRANSFER_ENCODING: "unknown"})


class TestMultipartWriter:
    def test_default_subtype(self, writer: aiohttp.MultipartWriter) -> None:
        mimetype = parse_mimetype(writer.headers.get(CONTENT_TYPE))

        assert "multipart" == mimetype.type
        assert "mixed" == mimetype.subtype

    def test_unquoted_boundary(self) -> None:
        writer = aiohttp.MultipartWriter(boundary="abc123")
        expected = {CONTENT_TYPE: "multipart/mixed; boundary=abc123"}
        assert expected == writer.headers

    def test_quoted_boundary(self) -> None:
        writer = aiohttp.MultipartWriter(boundary=R"\"")
        expected = {CONTENT_TYPE: R'multipart/mixed; boundary="\\\""'}
        assert expected == writer.headers

    def test_bad_boundary(self) -> None:
        with pytest.raises(ValueError):
            aiohttp.MultipartWriter(boundary="тест")
        with pytest.raises(ValueError):
            aiohttp.MultipartWriter(boundary="test\n")
        with pytest.raises(ValueError):
            aiohttp.MultipartWriter(boundary="X" * 71)

    def test_default_headers(self, writer: aiohttp.MultipartWriter) -> None:
        expected = {CONTENT_TYPE: 'multipart/mixed; boundary=":"'}
        assert expected == writer.headers

    def test_iter_parts(self, writer: aiohttp.MultipartWriter) -> None:
        writer.append("foo")
        writer.append("bar")
        writer.append("baz")
        assert 3 == len(list(writer))

    def test_append(self, writer: aiohttp.MultipartWriter) -> None:
        assert 0 == len(writer)
        writer.append("hello, world!")
        assert 1 == len(writer)
        assert isinstance(writer._parts[0][0], payload.Payload)

    def test_append_with_headers(self, writer: aiohttp.MultipartWriter) -> None:
        writer.append("hello, world!", {"x-foo": "bar"})
        assert 1 == len(writer)
        assert "x-foo" in writer._parts[0][0].headers
        assert writer._parts[0][0].headers["x-foo"] == "bar"

    def test_append_json(self, writer: aiohttp.MultipartWriter) -> None:
        writer.append_json({"foo": "bar"})
        assert 1 == len(writer)
        part = writer._parts[0][0]
        assert part.headers[CONTENT_TYPE] == "application/json"

    def test_append_part(self, writer: aiohttp.MultipartWriter) -> None:
        part = payload.get_payload("test", headers={CONTENT_TYPE: "text/plain"})
        writer.append(part, {CONTENT_TYPE: "test/passed"})
        assert 1 == len(writer)
        part = writer._parts[0][0]
        assert part.headers[CONTENT_TYPE] == "test/passed"

    def test_append_json_overrides_content_type(
        self, writer: aiohttp.MultipartWriter
    ) -> None:
        writer.append_json({"foo": "bar"}, {CONTENT_TYPE: "test/passed"})
        assert 1 == len(writer)
        part = writer._parts[0][0]
        assert part.headers[CONTENT_TYPE] == "test/passed"

    def test_append_form(self, writer: aiohttp.MultipartWriter) -> None:
        writer.append_form({"foo": "bar"}, {CONTENT_TYPE: "test/passed"})
        assert 1 == len(writer)
        part = writer._parts[0][0]
        assert part.headers[CONTENT_TYPE] == "test/passed"

    def test_size_of_encoded_part(self, writer: aiohttp.MultipartWriter) -> None:
        writer.append("hello", {CONTENT_TRANSFER_ENCODING: "base64"})
        assert writer.size is None

    def test_append_multipart(self, writer: aiohttp.MultipartWriter) -> None:
        subwriter = aiohttp.MultipartWriter(boundary=":")
        subwriter.append_json({"foo": "bar"})
        writer.append(subwriter, {CONTENT_TYPE: "test/passed"})
        assert 1 == len(writer)
        part = writer._parts[0][0]
        assert part.headers[CONTENT_TYPE] == "test/passed"

    def test_set_content_disposition_after_append(self) -> None:
        writer = aiohttp.MultipartWriter("form-data")
        part = writer.append("some-data")
        part.set_content_disposition("form-data", name="method")
        assert 'name="method"' in part.headers[CONTENT_DISPOSITION]

    def test_automatic_content_disposition(self) -> None:
        writer = aiohttp.MultipartWriter("form-data")
        writer.append_json(())
        part = payload.StringPayload("foo")
        part.set_content_disposition("form-data", name="second")
        writer.append_payload(part)
        writer.append("foo")

        disps = tuple(p[0].headers[CONTENT_DISPOSITION] for p in writer._parts)
        assert 'name="section-0"' in disps[0]
        assert 'name="second"' in disps[1]
        assert 'name="section-2"' in disps[2]

    def test_with(self) -> None:
        with aiohttp.MultipartWriter(boundary=":") as writer:
            writer.append("foo")
            writer.append(b"bar")
            writer.append_json({"baz": True})
        assert 3 == len(writer)

    def test_append_int_not_allowed(self) -> None:
        with pytest.raises(TypeError):
            with aiohttp.MultipartWriter(boundary=":") as writer:
                writer.append(1)

    def test_append_float_not_allowed(self) -> None:
        with pytest.raises(TypeError):
            with aiohttp.MultipartWriter(boundary=":") as writer:
                writer.append(1.1)

    def test_append_none_not_allowed(self) -> None:
        with pytest.raises(TypeError):
            with aiohttp.MultipartWriter(boundary=":") as writer:
                writer.append(None)

    async def test_write_preserves_content_disposition(
        self, buf: bytearray, stream: AbstractStreamWriter
    ) -> None:
        with aiohttp.MultipartWriter(boundary=":") as writer:
            part = writer.append(b"foo", headers={CONTENT_TYPE: "test/passed"})
            part.set_content_disposition("form-data", filename="bug")
        await writer.write(stream)

        headers, message = bytes(buf).split(b"\r\n\r\n", 1)

        assert headers == (
            b"--:\r\n"
            b"Content-Type: test/passed\r\n"
            b"Content-Length: 3\r\n"
            b"Content-Disposition:"
            b' form-data; filename="bug"'
        )
        assert message == b"foo\r\n--:--\r\n"

    async def test_preserve_content_disposition_header(
        self, buf: bytearray, stream: AbstractStreamWriter
    ) -> None:
        # https://github.com/aio-libs/aiohttp/pull/3475#issuecomment-451072381
        with pathlib.Path(__file__).open("rb") as fobj:
            with aiohttp.MultipartWriter("form-data", boundary=":") as writer:
                part = writer.append(
                    fobj,
                    headers={
                        CONTENT_DISPOSITION: 'attachments; filename="bug.py"',
                        CONTENT_TYPE: "text/python",
                    },
                )
            await writer.write(stream)

        assert part.headers[CONTENT_TYPE] == "text/python"
        assert part.headers[CONTENT_DISPOSITION] == ('attachments; filename="bug.py"')

        headers, _ = bytes(buf).split(b"\r\n\r\n", 1)

        assert headers == (
            b"--:\r\n"
            b"Content-Type: text/python\r\n"
            b'Content-Disposition: attachments; filename="bug.py"'
        )

    async def test_set_content_disposition_override(
        self, buf: bytearray, stream: AbstractStreamWriter
    ) -> None:
        # https://github.com/aio-libs/aiohttp/pull/3475#issuecomment-451072381
        with pathlib.Path(__file__).open("rb") as fobj:
            with aiohttp.MultipartWriter("form-data", boundary=":") as writer:
                part = writer.append(
                    fobj,
                    headers={
                        CONTENT_DISPOSITION: 'attachments; filename="bug.py"',
                        CONTENT_TYPE: "text/python",
                    },
                )
            await writer.write(stream)

        assert part.headers[CONTENT_TYPE] == "text/python"
        assert part.headers[CONTENT_DISPOSITION] == ('attachments; filename="bug.py"')

        headers, _ = bytes(buf).split(b"\r\n\r\n", 1)

        assert headers == (
            b"--:\r\n"
            b"Content-Type: text/python\r\n"
            b'Content-Disposition: attachments; filename="bug.py"'
        )

    async def test_reset_content_disposition_header(
        self, buf: bytearray, stream: AbstractStreamWriter
    ) -> None:
        # https://github.com/aio-libs/aiohttp/pull/3475#issuecomment-451072381
        with pathlib.Path(__file__).open("rb") as fobj:
            with aiohttp.MultipartWriter("form-data", boundary=":") as writer:
                part = writer.append(
                    fobj,
                    headers={CONTENT_TYPE: "text/plain"},
                )

            assert CONTENT_DISPOSITION in part.headers

            part.set_content_disposition("attachments", filename="bug.py")

            await writer.write(stream)

        headers, _ = bytes(buf).split(b"\r\n\r\n", 1)

        assert headers == (
            b"--:\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Disposition:"
            b' attachments; filename="bug.py"'
        )


async def test_async_for_reader() -> None:
    data: tuple[dict[str, str], int, bytes, bytes, bytes] = (
        {"test": "passed"},
        42,
        b"plain text",
        b"aiohttp\n",
        b"no epilogue",
    )
    with Stream(
        b"\r\n".join(
            [
                b"--:",
                b"Content-Type: application/json",
                b"",
                json.dumps(data[0]).encode(),
                b"--:",
                b"Content-Type: application/json",
                b"",
                json.dumps(data[1]).encode(),
                b"--:",
                b'Content-Type: multipart/related; boundary="::"',
                b"",
                b"--::",
                b"Content-Type: text/plain",
                b"",
                data[2],
                b"--::",
                b'Content-Disposition: attachment; filename="aiohttp"',
                b"Content-Type: text/plain",
                b"Content-Length: 28",
                b"Content-Encoding: gzip",
                b"",
                b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03K\xcc\xcc\xcf())"
                b"\xe0\x02\x00\xd6\x90\xe2O\x08\x00\x00\x00",
                b"--::",
                b'Content-Type: multipart/related; boundary=":::"',
                b"",
                b"--:::",
                b"Content-Type: text/plain",
                b"",
                data[4],
                b"--:::--",
                b"--::--",
                b"",
                b"--:--",
                b"",
            ]
        )
    ) as stream:
        reader = aiohttp.MultipartReader(
            headers={CONTENT_TYPE: 'multipart/mixed; boundary=":"'},
            content=stream,
        )
        idata = iter(data)

        async def check(reader: aiohttp.MultipartReader) -> None:
            async for part in reader:
                assert part is not None
                if isinstance(part, aiohttp.BodyPartReader):
                    if part.headers[CONTENT_TYPE] == "application/json":
                        assert next(idata) == (await part.json())
                    else:
                        assert next(idata) == await part.read(decode=True)
                else:
                    await check(part)

        await check(reader)


async def test_async_for_bodypart() -> None:
    h = HeadersDictProxy(CIMultiDict())
    with Stream(b"foobarbaz\r\n--:--") as stream:
        part = aiohttp.BodyPartReader(boundary=b"--:", headers=h, content=stream)
        async for data in part:
            assert data == b"foobarbaz"


async def test_multipart_writer_reusability(
    buf: bytearray,
    stream: mock.Mock,
    buf2: bytearray,
    stream2: mock.Mock,
    writer: aiohttp.MultipartWriter,
) -> None:
    """Test that MultipartWriter can be written multiple times."""
    # Add some parts
    writer.append("text content")
    writer.append(b"binary content", {"Content-Type": "application/octet-stream"})
    writer.append_json({"key": "value"})

    # Test as_bytes multiple times
    bytes1 = await writer.as_bytes()
    bytes2 = await writer.as_bytes()
    bytes3 = await writer.as_bytes()

    # All as_bytes calls should return identical data
    assert bytes1 == bytes2 == bytes3

    # Verify content is there
    assert b"text content" in bytes1
    assert b"binary content" in bytes1
    assert b'"key": "value"' in bytes1

    # First write
    buf.clear()
    await writer.write(stream)
    result1 = bytes(buf)

    # Second write - should produce identical output
    buf2.clear()
    await writer.write(stream2)
    result2 = bytes(buf2)

    # Results should be identical
    assert result1 == result2

    # Third write to ensure continued reusability
    buf.clear()
    await writer.write(stream)
    result3 = bytes(buf)

    assert result1 == result3

    # as_bytes should still work after writes
    bytes4 = await writer.as_bytes()
    assert bytes1 == bytes4


async def test_multipart_writer_reusability_with_io_payloads(
    buf: bytearray,
    stream: mock.Mock,
    buf2: bytearray,
    stream2: mock.Mock,
    writer: aiohttp.MultipartWriter,
) -> None:
    """Test that MultipartWriter with IO payloads can be reused."""
    # Create IO objects
    bytes_io = io.BytesIO(b"bytes io content")
    string_io = io.StringIO("string io content")

    # Add IO payloads
    writer.append(bytes_io, {"Content-Type": "application/octet-stream"})
    writer.append(string_io, {"Content-Type": "text/plain"})

    # Test as_bytes multiple times
    bytes1 = await writer.as_bytes()
    bytes2 = await writer.as_bytes()

    # All as_bytes calls should return identical data
    assert bytes1 == bytes2
    assert b"bytes io content" in bytes1
    assert b"string io content" in bytes1

    # First write
    buf.clear()
    await writer.write(stream)
    result1 = bytes(buf)

    assert b"bytes io content" in result1
    assert b"string io content" in result1

    # Reset IO objects for reuse
    bytes_io.seek(0)
    string_io.seek(0)

    # Second write
    buf2.clear()
    await writer.write(stream2)
    result2 = bytes(buf2)

    # Should produce identical results
    assert result1 == result2

    # Test as_bytes after writes (IO objects should auto-reset)
    bytes3 = await writer.as_bytes()
    assert bytes1 == bytes3


async def test_as_bytes_async_iterable_part_remains_reusable(
    buf: bytearray,
    stream: AbstractStreamWriter,
    writer: aiohttp.MultipartWriter,
) -> None:
    """as_bytes() must not irreversibly drain parts backed by async iterables."""

    async def gen() -> AsyncIterator[bytes]:
        yield b"chunk one "
        yield b"chunk two"

    writer.append(gen(), {CONTENT_TYPE: "application/octet-stream"})

    bytes1 = await writer.as_bytes()
    bytes2 = await writer.as_bytes()
    assert bytes1 == bytes2
    assert b"chunk one chunk two" in bytes1

    await writer.write(stream)
    assert bytes(buf) == bytes1


async def test_as_bytes_form_data_matches_write(
    buf: bytearray, stream: AbstractStreamWriter
) -> None:
    with aiohttp.MultipartWriter("form-data", boundary=":") as writer:
        writer.append("value")
    await writer.write(stream)

    assert await writer.as_bytes() == bytes(buf)


async def test_writer_decode_deprecated(writer: aiohttp.MultipartWriter) -> None:
    writer.append("foo bar")

    with pytest.warns(DeprecationWarning, match="as_bytes"):
        assert "foo bar" in writer.decode()


async def test_writer_as_bytes_encoding_params_deprecated(
    writer: aiohttp.MultipartWriter,
) -> None:
    writer.append("foo bar")

    with pytest.warns(DeprecationWarning, match="encoding and errors"):
        with_params = await writer.as_bytes("utf-8")
    assert with_params == await writer.as_bytes()


@pytest.mark.usefixtures("parametrize_zlib_backend")
@pytest.mark.parametrize("encoding", ("gzip", "deflate"))
async def test_writer_as_bytes_applies_content_encoding(
    buf: bytearray,
    stream: AbstractStreamWriter,
    writer: aiohttp.MultipartWriter,
    encoding: str,
) -> None:
    """as_bytes() must apply part Content-Encoding just like write() does."""
    writer.append("Time to Relax!", {CONTENT_ENCODING: encoding})
    await writer.write(stream)
    result = await writer.as_bytes()

    assert result == bytes(buf)

    _, message = result.split(b"\r\n\r\n", 1)
    wbits = 16 + ZLibBackend.MAX_WBITS if encoding == "gzip" else -ZLibBackend.MAX_WBITS
    decompressor = ZLibBackend.decompressobj(wbits=wbits)
    data = decompressor.decompress(message.split(b"\r\n")[0])
    data += decompressor.flush()
    assert b"Time to Relax!" == data


async def test_writer_as_bytes_applies_content_transfer_encoding_qp(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    """as_bytes() must apply quoted-printable encoding just like write() does."""
    writer.append("Привет, мир!", {CONTENT_TRANSFER_ENCODING: "quoted-printable"})
    await writer.write(stream)
    result = await writer.as_bytes()

    assert result == bytes(buf)
    _, message = result.split(b"\r\n\r\n", 1)
    assert (
        b"=D0=9F=D1=80=D0=B8=D0=B2=D0=B5=D1=82,"
        b" =D0=BC=D0=B8=D1=80!" == message.split(b"\r\n")[0]
    )


@pytest.mark.parametrize(
    "chunks",
    (
        pytest.param((b"line one\r", b"\nline two\r\n"), id="crlf-split"),
        pytest.param((b"x" * 100, b"y" * 100 + b"\r\n"), id="long-line-split"),
        pytest.param((b"hello ", b"world\r\n"), id="space-at-chunk-end"),
        pytest.param((b"tab\t", b"stop\r\n"), id="tab-at-chunk-end"),
    ),
)
async def test_writer_qp_wire_matches_as_bytes_across_chunk_splits(
    buf: bytearray,
    stream: AbstractStreamWriter,
    writer: aiohttp.MultipartWriter,
    chunks: list[bytes],
) -> None:
    """Quoted-printable output must not depend on payload chunk boundaries.

    Any chunking sensitivity makes the wire bytes diverge from as_bytes()
    (which digest auth hashes for qop=auth-int) and can corrupt line
    endings split across chunks.
    """

    async def gen() -> AsyncIterator[bytes]:
        for chunk in chunks:
            yield chunk

    writer.append(gen(), {CONTENT_TRANSFER_ENCODING: "quoted-printable"})
    result = await writer.as_bytes()
    await writer.write(stream)

    assert result == bytes(buf)
    _, wire_body = bytes(buf).split(b"\r\n\r\n", 1)
    qp_body = wire_body.rsplit(b"\r\n--:--\r\n", 1)[0]
    assert binascii.a2b_qp(qp_body) == b"".join(chunks)


@pytest.mark.parametrize(
    "chunks",
    (
        pytest.param((b"a", b"bc", b"defg"), id="unaligned-groups"),
        pytest.param((b"ab", b"cd", b"ef", b"g"), id="two-byte-chunks"),
    ),
)
async def test_writer_base64_wire_matches_as_bytes_across_chunk_splits(
    buf: bytearray,
    stream: AbstractStreamWriter,
    writer: aiohttp.MultipartWriter,
    chunks: list[bytes],
) -> None:
    """Base64 output must not depend on payload chunk boundaries."""

    async def gen() -> AsyncIterator[bytes]:
        for chunk in chunks:
            yield chunk

    writer.append(gen(), {CONTENT_TRANSFER_ENCODING: "base64"})
    result = await writer.as_bytes()
    await writer.write(stream)

    assert result == bytes(buf)
    _, wire_body = bytes(buf).split(b"\r\n\r\n", 1)
    b64_body = wire_body.rsplit(b"\r\n--:--\r\n", 1)[0]
    assert base64.b64decode(b64_body) == b"".join(chunks)


async def test_writer_qp_bytesio_larger_than_chunk_size(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    """QP output must not depend on the payload's own internal chunking."""
    body = b"x" * (DEFAULT_CHUNK_SIZE + 50) + b"\r\n"
    writer.append(io.BytesIO(body), {CONTENT_TRANSFER_ENCODING: "quoted-printable"})
    result = await writer.as_bytes()
    await writer.write(stream)

    assert result == bytes(buf)
    _, wire_body = bytes(buf).split(b"\r\n\r\n", 1)
    qp_body = wire_body.rsplit(b"\r\n--:--\r\n", 1)[0]
    assert binascii.a2b_qp(qp_body) == body


async def test_writer_qp_newline_free_multi_megabyte_body(
    buf: bytearray, stream: AbstractStreamWriter, writer: aiohttp.MultipartWriter
) -> None:
    """A newline-free multi-megabyte body must not depend on chunking.

    Without a newline the quoted-printable encoder can never complete a
    line, so the wire bytes must still match as_bytes() and decode to the
    original.
    """
    body = b"a=b \xff\x00\tc\r" * 300_000  # 3 MB, no newline
    sizes = [65536, 1, 4095, 4096, 4097, 33333]

    async def gen() -> AsyncIterator[bytes]:
        pos = 0
        while pos < len(body):
            size = sizes[pos % len(sizes)]
            yield body[pos : pos + size]
            pos += size

    writer.append(gen(), {CONTENT_TRANSFER_ENCODING: "quoted-printable"})
    result = await writer.as_bytes()
    await writer.write(stream)

    assert result == bytes(buf)
    _, wire_body = bytes(buf).split(b"\r\n\r\n", 1)
    qp_body = wire_body.rsplit(b"\r\n--:--\r\n", 1)[0]
    assert binascii.a2b_qp(qp_body) == body


async def test_multipart_payload_writer_qp_partial_line_buffer_is_bounded(
    buf: bytearray, stream: AbstractStreamWriter
) -> None:
    """A newline-free body must stream without unbounded buffering.

    The partial-line buffer must never retain more than one
    quoted-printable block between write() calls, and every large input
    chunk must make progress downstream instead of accumulating.
    """
    payload_writer = MultipartPayloadWriter(stream)
    payload_writer.enable_encoding("quoted-printable")

    body = b"no newline here " * 65_536  # 1 MB, no newline
    chunk_size = 65_536
    for pos in range(0, len(body), chunk_size):
        written_before = len(buf)
        await payload_writer.write(body[pos : pos + chunk_size])
        assert payload_writer._encoding_buffer is not None
        assert len(payload_writer._encoding_buffer) <= _QP_BLOCK_SIZE
        assert len(buf) > written_before
    await payload_writer.write_eof()

    assert bytes(buf) == _encode_quoted_printable_line(body)
    assert binascii.a2b_qp(bytes(buf)) == body


@pytest.mark.parametrize(
    "cr_offset",
    (_QP_BLOCK_SIZE - 1, _QP_BLOCK_SIZE, 2 * _QP_BLOCK_SIZE - 1),
)
@pytest.mark.parametrize("chunk_size", (1, _QP_BLOCK_SIZE, _QP_BLOCK_SIZE + 1))
async def test_multipart_payload_writer_qp_block_cut_never_splits_crlf(
    buf: bytearray, stream: AbstractStreamWriter, cr_offset: int, chunk_size: int
) -> None:
    r"""A ``\r\n`` pair straddling a block cut must not be split.

    Splitting it would make binascii.b2a_qp emit a bare CR at the end of
    one block and a bare LF at the start of the next, which RFC 2045
    forbids on the wire.
    """
    body = b"A" * cr_offset + b"\r\n" + b"B" * 100 + b"\n"
    payload_writer = MultipartPayloadWriter(stream)
    payload_writer.enable_encoding("quoted-printable")

    for pos in range(0, len(body), chunk_size):
        await payload_writer.write(body[pos : pos + chunk_size])
    await payload_writer.write_eof()

    wire = bytes(buf)
    assert b"\r" not in wire.replace(b"\r\n", b"")  # every CR is part of a CRLF
    assert binascii.a2b_qp(wire) == body
    # identical to the one-shot per-line encoder regardless of chunking
    segments = body.split(b"\n")
    assert b"" == segments[-1]
    expected = b"".join(
        _encode_quoted_printable_line(segment + b"\n") for segment in segments[:-1]
    )
    assert wire == expected


@pytest.mark.parametrize(
    "body",
    (
        b"x" * 5000 + b"\r\n",  # newline-free block: soft breaks must be CRLF
        b"=" * 15 + b"x" * 4081 + b"z",  # block break after an already full line
    ),
    ids=("crlf_soft_breaks", "no_77_char_line"),
)
@pytest.mark.parametrize("chunk_size", (1, _QP_BLOCK_SIZE, _QP_BLOCK_SIZE + 1))
async def test_multipart_payload_writer_qp_block_output_is_valid(
    buf: bytearray, stream: AbstractStreamWriter, body: bytes, chunk_size: int
) -> None:
    r"""Block-at-a-time encoding must still produce valid quoted-printable.

    binascii.b2a_qp picks LF-only soft breaks for a block without ``\r\n``
    and wraps lines up to 76 characters, so a soft break appended after
    its raw output can exceed the RFC 2045 line limit.
    """
    payload_writer = MultipartPayloadWriter(stream)
    payload_writer.enable_encoding("quoted-printable")

    for pos in range(0, len(body), chunk_size):
        await payload_writer.write(body[pos : pos + chunk_size])
    await payload_writer.write_eof()

    wire = bytes(buf)
    assert binascii.a2b_qp(wire) == body
    lines = wire.split(b"\r\n")
    assert all(len(line) <= 76 for line in lines)
    assert all(b"\n" not in line for line in lines)  # no LF-only soft breaks


async def test_body_part_reader_payload_as_bytes() -> None:
    """Test that BodyPartReaderPayload.as_bytes raises TypeError."""
    # Create a mock BodyPartReader
    headers = HeadersDictProxy(CIMultiDict({CONTENT_TYPE: "text/plain"}))
    protocol = mock.Mock(_reading_paused=False)
    stream = StreamReader(protocol, 2**16, loop=asyncio.get_running_loop())
    body_part = BodyPartReader(BOUNDARY, headers, stream)

    # Create the payload
    payload = BodyPartReaderPayload(body_part)

    # Test that as_bytes raises TypeError
    with pytest.raises(TypeError, match="Unable to read body part as bytes"):
        await payload.as_bytes()

    # Test that decode also raises TypeError
    with pytest.raises(TypeError, match="Unable to decode"):
        payload.decode()


async def test_body_part_reader_payload_write() -> None:
    content = b"A" * 1_000_000  # Large enough to exceed max_length.
    compressed = ZLibBackend.compress(content, wbits=-ZLibBackend.MAX_WBITS)
    output = b""

    async def write(inp: bytes) -> None:
        nonlocal output
        output += inp

    h = HeadersDictProxy(CIMultiDict({CONTENT_ENCODING: "deflate"}))
    if sys.version_info >= (3, 12):
        writer = mock.create_autospec(
            AbstractStreamWriter, write=write, spec_set=True, instance=True
        )
    else:
        writer = mock.create_autospec(
            AbstractStreamWriter, spec_set=True, instance=True
        )
        writer.write.side_effect = write
    with Stream(compressed + b"\r\n--:--") as stream:
        body_part = aiohttp.BodyPartReader(BOUNDARY, h, stream)
        payload = BodyPartReaderPayload(body_part)
        await payload.write(writer)

    assert len(output) == len(content)  # Simplifies diff on failure
    assert output == content


async def test_multipart_writer_close_with_exceptions() -> None:
    """Test that MultipartWriter.close() continues closing all parts even if one raises."""
    writer = aiohttp.MultipartWriter()

    # Create mock payloads
    # First part will raise during close
    part1 = mock.Mock()
    part1.autoclose = False
    part1.consumed = False
    part1.close = mock.AsyncMock(side_effect=RuntimeError("Part 1 close failed"))

    # Second part should still get closed
    part2 = mock.Mock()
    part2.autoclose = False
    part2.consumed = False
    part2.close = mock.AsyncMock()

    # Third part with autoclose=True should not be closed
    part3 = mock.Mock()
    part3.autoclose = True
    part3.consumed = False
    part3.close = mock.AsyncMock()

    # Fourth part already consumed should not be closed
    part4 = mock.Mock()
    part4.autoclose = False
    part4.consumed = True
    part4.close = mock.AsyncMock()

    # Add parts to writer's internal list
    writer._parts = [
        (part1, "", ""),
        (part2, "", ""),
        (part3, "", ""),
        (part4, "", ""),
    ]

    # Close the writer - should not raise despite part1 failing
    await writer.close()

    # Verify close was called on appropriate parts
    part1.close.assert_called_once()
    part2.close.assert_called_once()  # Should still be called despite part1 failing
    part3.close.assert_not_called()  # autoclose=True
    part4.close.assert_not_called()  # consumed=True

    # Verify writer is marked as consumed
    assert writer._consumed is True

    # Calling close again should do nothing
    await writer.close()
    assert part1.close.call_count == 1
    assert part2.close.call_count == 1


async def test_multipart_writer_consumed_follows_parts() -> None:
    """A writer holding an unreplayable part must report itself as consumed."""

    async def gen() -> AsyncIterator[bytes]:
        yield b"chunk1"
        yield b"chunk2"

    writer = aiohttp.MultipartWriter()
    writer.append(b"replayable")
    assert writer.consumed is False

    part = writer.append(gen())
    assert writer.consumed is False

    stream = mock.Mock()
    stream.write = mock.AsyncMock()
    await part.write_with_length(stream, None)

    assert part.consumed is True
    assert writer.consumed is True


async def test_body_part_reader_payload_consumed_after_write() -> None:
    """A drained body part reader must report itself as consumed."""
    with Stream(b"Hello, world!\r\n--:--") as stream:
        body_part = aiohttp.BodyPartReader(
            BOUNDARY, HeadersDictProxy(CIMultiDict()), stream
        )
        payload = BodyPartReaderPayload(body_part)
        assert payload.consumed is False

        writer = mock.Mock()
        writer.write = mock.AsyncMock()
        await payload.write(writer)

        assert payload.consumed is True


async def test_multipart_writer_consumed_follows_body_part_reader() -> None:
    """A writer holding a drained body part reader must report itself consumed."""
    with Stream(b"Hello, world!\r\n--:--") as stream:
        body_part = aiohttp.BodyPartReader(
            BOUNDARY, HeadersDictProxy(CIMultiDict()), stream
        )
        writer = aiohttp.MultipartWriter()
        part = writer.append(body_part)
        assert writer.consumed is False

        out = mock.Mock()
        out.write = mock.AsyncMock()
        await part.write_with_length(out, None)

        assert part.consumed is True
        assert writer.consumed is True
