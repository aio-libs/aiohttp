"""Http related parsers and protocol."""

import asyncio
import re
import sys
from collections.abc import Awaitable, Callable, Iterable
from typing import TYPE_CHECKING, NamedTuple, NoReturn, overload

from multidict import CIMultiDict

from .abc import AbstractStreamWriter
from .base_protocol import BaseProtocol
from .client_exceptions import ClientConnectionResetError
from .compression_utils import ZLibCompressor
from .helpers import NO_EXTENSIONS

__all__ = ("StreamWriter", "HttpVersion", "HttpVersion10", "HttpVersion11")


MIN_PAYLOAD_FOR_WRITELINES = 2048
IS_PY313_BEFORE_313_2 = (3, 13, 0) <= sys.version_info < (3, 13, 2)
IS_PY_BEFORE_312_9 = sys.version_info < (3, 12, 9)
SKIP_WRITELINES = IS_PY313_BEFORE_313_2 or IS_PY_BEFORE_312_9
# writelines is not safe for use
# on Python 3.12+ until 3.12.9
# on Python 3.13+ until 3.13.2
# and on older versions it not any faster than write
# CVE-2024-12254: https://github.com/python/cpython/pull/127656


class HttpVersion(NamedTuple):
    major: int
    minor: int


HttpVersion10 = HttpVersion(1, 0)
HttpVersion11 = HttpVersion(1, 1)


_T_OnChunkSent = (
    Callable[
        ["bytes | bytearray | memoryview[int] | memoryview[bytes]"],
        Awaitable[None],
    ]
    | None
)
_T_OnHeadersSent = Callable[["CIMultiDict[str]"], Awaitable[None]] | None


class StreamWriter(AbstractStreamWriter):

    length: int | None = None
    chunked: bool = False
    _eof: bool = False
    _compress: ZLibCompressor | None = None
    _compress_cancelled: bool = False

    def __init__(
        self,
        protocol: BaseProtocol,
        loop: asyncio.AbstractEventLoop,
        on_chunk_sent: _T_OnChunkSent = None,
        on_headers_sent: _T_OnHeadersSent = None,
    ) -> None:
        self._protocol = protocol
        self.loop = loop
        self._on_chunk_sent: _T_OnChunkSent = on_chunk_sent
        self._on_headers_sent: _T_OnHeadersSent = on_headers_sent
        self._headers_buf: bytes | None = None
        self._headers_written: bool = False
        self.on_body_write = None

    @property
    def transport(self) -> asyncio.Transport | None:
        return self._protocol.transport

    @property
    def protocol(self) -> BaseProtocol:
        return self._protocol

    def enable_chunking(self) -> None:
        self.chunked = True

    def enable_compression(
        self, encoding: str = "deflate", strategy: int | None = None
    ) -> None:
        self._compress = ZLibCompressor(encoding=encoding, strategy=strategy)

    def _raise_compress_cancelled(self) -> NoReturn:
        # The executor can't be interrupted, so the compressor may have
        # consumed a chunk whose output was dropped. Nothing written after
        # that would decompress, so the message can't be completed. Callers
        # that let the cancellation propagate close the connection themselves;
        # this is only reached by one that carried on.
        transport = self._protocol.transport
        if transport is not None:
            transport.close()
        raise ClientConnectionResetError(
            "Cannot write after a compressed write was cancelled"
        )

    def _write(
        self, chunk: "bytes | bytearray | memoryview[int] | memoryview[bytes]"
    ) -> None:
        size = len(chunk)
        self.buffer_size += size
        self.output_size += size
        transport = self._protocol.transport
        if transport is None or transport.is_closing():
            raise ClientConnectionResetError("Cannot write to closing transport")
        transport.write(chunk)

    def _writelines(
        self,
        chunks: Iterable["bytes | bytearray | memoryview[int] | memoryview[bytes]"],
    ) -> None:
        size = 0
        for chunk in chunks:
            size += len(chunk)
        self.buffer_size += size
        self.output_size += size
        transport = self._protocol.transport
        if transport is None or transport.is_closing():
            raise ClientConnectionResetError("Cannot write to closing transport")
        if SKIP_WRITELINES or size < MIN_PAYLOAD_FOR_WRITELINES:
            transport.write(b"".join(chunks))
        else:
            transport.writelines(chunks)

    def _write_chunked_payload(
        self, chunk: "bytes | bytearray | memoryview[int] | memoryview[bytes]"
    ) -> None:
        """Write a chunk with proper chunked encoding."""
        chunk_len_pre = f"{len(chunk):x}\r\n".encode("ascii")
        self._writelines((chunk_len_pre, chunk, b"\r\n"))

    def _send_headers_with_payload(
        self,
        chunk: "bytes | bytearray | memoryview[int] | memoryview[bytes]",
        is_eof: bool,
    ) -> None:
        """Send buffered headers with payload, coalescing into single write."""
        # Mark headers as written
        self._headers_written = True
        headers_buf = self._headers_buf
        self._headers_buf = None

        if TYPE_CHECKING:
            # Safe because callers (write() and write_eof()) only invoke this method
            # after checking that self._headers_buf is truthy
            assert headers_buf is not None

        if not self.chunked:
            # Non-chunked: coalesce headers with body
            if chunk:
                self._writelines((headers_buf, chunk))
            else:
                self._write(headers_buf)
            return

        # Coalesce headers with chunked data
        if chunk:
            chunk_len_pre = f"{len(chunk):x}\r\n".encode("ascii")
            if is_eof:
                self._writelines((headers_buf, chunk_len_pre, chunk, b"\r\n0\r\n\r\n"))
            else:
                self._writelines((headers_buf, chunk_len_pre, chunk, b"\r\n"))
        elif is_eof:
            self._writelines((headers_buf, b"0\r\n\r\n"))
        else:
            self._write(headers_buf)

    @overload
    def _clip_to_length(self, chunk: bytes) -> bytes: ...

    @overload
    def _clip_to_length(self, chunk: bytearray) -> bytearray: ...

    @overload
    def _clip_to_length(self, chunk: "memoryview[int]") -> "memoryview[int]": ...

    @overload
    def _clip_to_length(self, chunk: "memoryview[bytes]") -> "memoryview[bytes]": ...

    def _clip_to_length(
        self, chunk: "bytes | bytearray | memoryview[int] | memoryview[bytes]"
    ) -> "bytes | bytearray | memoryview[int] | memoryview[bytes]":
        """Clip chunk to the remaining declared length, if any.

        Bytes clipped at the declared length are discarded, not sent, so
        they cannot be parsed as the start of the next message on a
        keep-alive connection.
        """
        if self.length is None:
            return chunk
        chunk_len = len(chunk)
        if self.length >= chunk_len:
            self.length -= chunk_len
            return chunk
        clipped = chunk[: self.length]
        self.length = 0
        return clipped

    async def write(
        self,
        chunk: "bytes | bytearray | memoryview[int] | memoryview[bytes]",
        *,
        drain: bool = True,
        LIMIT: int = 0x10000,
    ) -> None:
        """
        Writes chunk of data to a stream.

        write_eof() indicates end of stream.
        writer can't be used after write_eof() method being called.
        write() return drain future.
        """
        if self._on_chunk_sent is not None:
            await self._on_chunk_sent(chunk)

        notify = self.on_body_write
        if isinstance(chunk, memoryview):
            body_size = chunk.nbytes
            if body_size != len(chunk):
                # just reshape it
                chunk = chunk.cast("c")
        else:
            body_size = len(chunk) if notify is not None else 0

        if self._compress is not None:
            if self._compress_cancelled:
                self._raise_compress_cancelled()
            try:
                chunk = await self._compress.compress(chunk)
            except asyncio.CancelledError:
                self._compress_cancelled = True
                raise
            if not chunk:
                if notify is not None and body_size:
                    notify(body_size, self.output_size)
                return

        if self.length is not None and len(chunk) > self.length:
            body_size = self.length
            chunk = self._clip_to_length(chunk)
            if not chunk:
                return
        else:
            chunk = self._clip_to_length(chunk)

        # Handle buffered headers for small payload optimization
        if self._headers_buf and not self._headers_written:
            self._send_headers_with_payload(chunk, False)
        elif chunk:
            if self.chunked:
                self._write_chunked_payload(chunk)
            else:
                self._write(chunk)
        else:
            return

        if notify is not None and body_size:
            notify(body_size, self.output_size)
        if drain and self.buffer_size > LIMIT:
            self.buffer_size = 0
            await self.drain()

    async def write_headers(
        self, status_line: str, headers: "CIMultiDict[str]"
    ) -> None:
        """Write headers to the stream."""
        if self._headers_written:
            raise RuntimeError("Headers have already been sent")
        if self._on_headers_sent is not None:
            await self._on_headers_sent(headers)
        # status + headers
        buf = _serialize_headers(status_line, headers)
        self._headers_buf = buf

    def send_headers(self) -> None:
        """Force sending buffered headers if not already sent."""
        if not self._headers_buf or self._headers_written:
            return

        self._headers_written = True
        headers_buf = self._headers_buf
        self._headers_buf = None

        if TYPE_CHECKING:
            # Safe because we only enter this block when self._headers_buf is truthy
            assert headers_buf is not None

        self._write(headers_buf)

    def reset(self) -> None:
        self.length = None
        self.chunked = False
        self._compress = None

    def set_eof(self) -> None:
        """Indicate that the message is complete."""
        if self._eof:
            return

        # If headers haven't been sent yet, send them now
        # This handles the case where there's no body at all
        if self._headers_buf and not self._headers_written:
            self._headers_written = True
            headers_buf = self._headers_buf
            self._headers_buf = None

            if TYPE_CHECKING:
                # Safe because we only enter this block when self._headers_buf is truthy
                assert headers_buf is not None

            # Combine headers and chunked EOF marker in a single write
            if self.chunked:
                self._writelines((headers_buf, b"0\r\n\r\n"))
            else:
                self._write(headers_buf)
        elif self.chunked and self._headers_written:
            # Headers already sent, just send the final chunk marker
            self._write(b"0\r\n\r\n")

        self._eof = True

    async def write_eof(self, chunk: bytes = b"") -> None:
        if self._eof:
            return

        if chunk and self._on_chunk_sent is not None:
            await self._on_chunk_sent(chunk)

        # Handle body/compression
        if self._compress:
            if self._compress_cancelled:
                self._raise_compress_cancelled()
            chunks: list[bytes] = []
            chunks_len = 0
            if chunk:
                try:
                    compressed_chunk = await self._compress.compress(chunk)
                except asyncio.CancelledError:
                    self._compress_cancelled = True
                    raise
                if compressed_chunk:
                    chunks_len = len(compressed_chunk)
                    chunks.append(compressed_chunk)

            transport = self._protocol.transport
            if transport is None or transport.is_closing():
                # flush() can't be repeated, so fail before it rather than in the write.
                raise ClientConnectionResetError("Cannot write to closing transport")
            flush_chunk = self._compress.flush()
            chunks_len += len(flush_chunk)
            chunks.append(flush_chunk)
            assert chunks_len

            if self.length is not None:
                # Clip compressed wire bytes to the declared length, as
                # write() does, so excess cannot desync the connection.
                chunks = [
                    clipped for c in chunks if (clipped := self._clip_to_length(c))
                ]
                chunks_len = sum(len(c) for c in chunks)

            if not chunks_len:
                if self._headers_buf and not self._headers_written:
                    self._send_headers_with_payload(b"", True)
                elif self.chunked:
                    self._write(b"0\r\n\r\n")
            # Send buffered headers with compressed data if not yet sent
            elif self._headers_buf and not self._headers_written:
                self._headers_written = True
                headers_buf = self._headers_buf
                self._headers_buf = None

                if self.chunked:
                    # Coalesce headers with compressed chunked data
                    chunk_len_pre = f"{chunks_len:x}\r\n".encode("ascii")
                    self._writelines(
                        (headers_buf, chunk_len_pre, *chunks, b"\r\n0\r\n\r\n")
                    )
                else:
                    # Coalesce headers with compressed data
                    self._writelines((headers_buf, *chunks))
            # Headers already sent, just write compressed data
            elif self.chunked:
                chunk_len_pre = f"{chunks_len:x}\r\n".encode("ascii")
                self._writelines((chunk_len_pre, *chunks, b"\r\n0\r\n\r\n"))
            elif len(chunks) > 1:
                self._writelines(chunks)
            else:
                self._write(chunks[0])
        # No compression - send buffered headers if not yet sent
        elif self._headers_buf and not self._headers_written:
            chunk = self._clip_to_length(chunk)
            # Use helper to send headers with payload
            self._send_headers_with_payload(chunk, True)
        # Handle remaining body
        elif self.chunked:
            chunk = self._clip_to_length(chunk)
            if chunk:
                # Write final chunk with EOF marker
                self._writelines(
                    (f"{len(chunk):x}\r\n".encode("ascii"), chunk, b"\r\n0\r\n\r\n")
                )
            else:
                self._write(b"0\r\n\r\n")
        elif chunk:
            chunk = self._clip_to_length(chunk)
            if chunk:
                self._write(chunk)
        else:
            self._eof = True
            return

        if chunk and (notify := self.on_body_write) is not None:
            notify(len(chunk), self.output_size)
        self._eof = True
        await self.drain()

    async def drain(self) -> None:
        """Flush the write buffer.

        The intended use is to write

          await w.write(data)
          await w.drain()
        """
        protocol = self._protocol
        if protocol.transport is not None and protocol._paused:
            await protocol._drain_helper()


# https://www.rfc-editor.org/info/rfc9110/#section-5.5-5
# https://www.rfc-editor.org/info/rfc9112/#section-4-3
_FORBIDDEN_HEADER_CHARS_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _safe_header(string: str) -> str:
    if _FORBIDDEN_HEADER_CHARS_RE.search(string) is not None:
        raise ValueError(
            "Forbidden control character detected in headers. "
            "Potential header injection attack."
        )
    return string


def _py_serialize_headers(status_line: str, headers: "CIMultiDict[str]") -> bytes:
    _safe_header(status_line)
    headers_gen = (_safe_header(k) + ": " + _safe_header(v) for k, v in headers.items())
    line = status_line + "\r\n" + "\r\n".join(headers_gen) + "\r\n\r\n"
    return line.encode("utf-8")


_serialize_headers = _py_serialize_headers

try:
    import aiohttp._http_writer as _http_writer  # type: ignore[import-not-found]

    _c_serialize_headers = _http_writer._serialize_headers
    if not NO_EXTENSIONS:
        _serialize_headers = _c_serialize_headers
except ImportError:
    pass
