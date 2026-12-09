"""HTTP/1.1 to HTTP/2 adapters."""

import asyncio
from collections.abc import Iterable, Mapping
from typing import Any, Union

from multidict import CIMultiDict

from .. import hdrs
from ..abc import AbstractStreamWriter
from ..base_protocol import BaseProtocol
from ..helpers import HeadersDictProxy
from ..http_parser import RawResponseMessage
from ..http_version import HttpVersion2
from ..http_writer import _safe_header
from .errors import ProtocolError


def get_version(protocol: BaseProtocol) -> str:
    """Helper to get the negotiated HTTP version from the protocol."""
    transport = getattr(protocol, "transport", None)
    if transport is None:
        return "http/1.1"
    return _get_version(transport)


def _get_version(transport: asyncio.BaseTransport) -> str:
    ssl_object = transport.get_extra_info("ssl_object")
    if ssl_object is not None:
        alpn_protocol: str | None = ssl_object.selected_alpn_protocol()
        if alpn_protocol:
            return alpn_protocol
    return "http/1.1"


def feed_headers(headers: Iterable[tuple[str, str]]) -> RawResponseMessage:
    header_list = list(headers)

    code = None
    non_pseudo = []
    for key, value in header_list:
        if key == ":status":
            try:
                code = int(value)
            except ValueError:
                raise ProtocolError(f"Invalid :status value: {value!r}") from None
        elif not key.startswith(":"):
            _safe_header(key)     # raises on CTL
            _safe_header(value)
            non_pseudo.append((key, value))

    if code is None:
        raise ProtocolError("Missing :status pseudo-header")

    ci_headers = CIMultiDict(non_pseudo)
    # crashes if these are not latin-1
    # it's difficult to reset the stream here
    raw_headers = [
        (key.encode("latin-1"), value.encode("latin-1")) for key, value in non_pseudo
    ]

    encoding = None
    enc = ci_headers.get(hdrs.CONTENT_ENCODING, "")
    if enc.isascii() and enc.lower() in {"gzip", "deflate", "br", "zstd"}:
        encoding = enc

    msg = RawResponseMessage(
        version=HttpVersion2,
        code=code,
        # HTTP/2 has no reason phrase
        reason="",
        headers=HeadersDictProxy(ci_headers),
        raw_headers=tuple(raw_headers),
        should_close=False,
        compression=encoding,
        upgrade=False,  # not implemented
        chunked=False,  # n/a
    )
    return msg


class Http2StreamWriter(AbstractStreamWriter):
    def __init__(
        self,
        protocol: Any,
        loop: asyncio.AbstractEventLoop,
        stream_id: int,
        *,
        on_chunk_sent: Any | None = None,
        on_headers_sent: Any | None = None,
    ) -> None:
        del on_chunk_sent, on_headers_sent  # skipped for now

        self._protocol = protocol
        self.stream_id: int = stream_id
        self.loop = loop

        self._headers: list[tuple[str, str]] | None = None
        self._headers_sent = False
        self._eof = False
        self.output_size = 0
        # constant
        self.buffer_size = 0

        self.url: Any = None
        self.method: Any = None

    @property
    def protocol(self) -> Any:
        return self._protocol

    @property
    def transport(self) -> Any:
        return self._protocol.transport

    def _send_headers(self, *, end_stream: bool) -> None:
        if self._headers_sent or self._headers is None:
            return

        self._protocol._connection.send_headers(
            self.stream_id,
            self.method,  # could be stored when `write_headers` is called
            self.url,
            self._headers,
            end_stream=end_stream,
        )
        self._headers_sent = True
        self._headers = None

    async def write_headers(self, status_line: str, headers: Mapping[str, str]) -> None:
        # Buffer headers so that we can set END_STREAM on HEADERS
        # when there is no request body.
        self._headers = list(headers.items())

    def send_headers(self, end_stream: bool = False) -> None:
        """Send buffered headers. Does not end the request by default."""
        self._send_headers(end_stream=end_stream)

    async def write(
        self,
        chunk: Union[bytes, bytearray, memoryview, "memoryview[bytes]"],
        *,
        drain: bool = True,
        LIMIT: int = 0x10000,
    ) -> None:
        if self._eof:
            raise RuntimeError("Cannot write after EOF")

        if not self._headers_sent:
            if self._headers is None:
                raise RuntimeError("Headers must be written before body")
            self._send_headers(end_stream=False)

        if chunk:
            await self._protocol._connection.send_data(
                self.stream_id, bytes(chunk), end_stream=False
            )
            self.output_size += len(chunk)
        # we would drain here but
        # drain is no-op in HTTP/2

    async def write_eof(self, chunk: bytes = b"") -> None:
        if self._eof:
            return

        if not self._headers_sent:
            if self._headers is None:
                raise RuntimeError("Headers must be written before body")

            if chunk:
                self._send_headers(end_stream=False)
                await self._protocol._connection.send_data(
                    self.stream_id, chunk, end_stream=True
                )
                self.output_size += len(chunk)
            else:
                # Body-less request: HEADERS frame carries END_STREAM.
                self._send_headers(end_stream=True)
        else:
            # Headers were already sent; send a final DATA frame with END_STREAM.
            await self._protocol._connection.send_data(
                self.stream_id, chunk, end_stream=True
            )
            self.output_size += len(chunk)

        self._eof = True

    def set_eof(self) -> None:
        """Called when there is no body."""
        if self._eof:
            return

        if not self._headers_sent:
            if self._headers is None:
                raise RuntimeError("Headers must be written before EOF")
            self._send_headers(end_stream=True)

        self._eof = True

    async def drain(self) -> None:
        # HTTP/2 flow control is handled inside send_data().
        pass

    def enable_compression(self, *args: Any, **kwargs: Any) -> None:
        # HTTP/2 compresses headers automatically; no body compression here.
        raise ValueError("Payload compression is not supported over HTTP/2")

    def enable_chunking(self) -> None:
        # HTTP/2 does not use chunked transfer encoding (or, rather, chunked transfer encoding is built-in).
        pass
