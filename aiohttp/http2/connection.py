"""
Complete HTTP/2 client implementation (RFC 9113).

This module provides:
- Frame-level binary wire protocol with debug logging.
- HPACK compression/decompression (using the `hpack` library).
- Full stream state machine (idle -> open -> half‑closed -> closed).
- Multiplexed connection handling (concurrent streams, flow control).
- Server settings tracking (MAX_CONCURRENT_STREAMS, INITIAL_WINDOW_SIZE, etc.).
- Integration point for aiohttp's TCPConnector via an asyncio.Protocol subclass.

Dependencies:
- asyncio
- struct
- logging
- enum
- hpack  (install with `pip install hpack`)
- collections.defaultdict

Usage:
    Connector replaces `ResponseHandler` with `Http2Protocol`.
"""

import asyncio
import logging
import struct
from collections.abc import Iterable

try:
    from hpack import Decoder, Encoder
except ModuleNotFoundError as exc:
    if exc.name != "hpack":
        raise
    Decoder = None  # type: ignore[assignment,misc]
    Encoder = None  # type: ignore[assignment,misc]

from yarl import URL

from ..base_protocol import BaseProtocol
from ..client_exceptions import (
    ClientConnectionError,
    ClientConnectionResetError,
    SocketTimeoutError,
)
from ..helpers import (
    _EXC_SENTINEL,
    DEFAULT_CHUNK_SIZE,
    BaseTimerContext,
    set_exception as _set_exc,
    set_result,
)
from ..http_parser import RawResponseMessage
from ..http_version import HttpVersion2
from ..http_writer import _safe_header
from ..streams import StreamReader
from .errors import ErrorCode, ProtocolError
from .settings import (
    DEFAULT_SETTINGS,
    RFC_DEFAULT_SETTINGS,
    FlagData,
    FlagHeaders,
    FlagPing,
    FlagSettings,
    FrameType,
    Setting,
)
from .stream import Stream, StreamConfig, StreamState

# convenience flag
HTTP2_ENABLED = Decoder is not None

# ----------------------------------------------------------------------
# Logging – plaintext wire‑format emission for debugging
# ----------------------------------------------------------------------
logger = logging.getLogger("aiohttp.http2.connection")

FRAME_HEADER_LENGTH = 9  # 9 octets
STREAM_ID_MASK = 0x7FFFFFFF  # to avoid setting the reserved bit to 1
MAX_HEADER_BLOCK_SIZE = 128 * 1024  # 8 * default MAX_FRAME_SIZE


# ----------------------------------------------------------------------
# Connection‑level management
# ----------------------------------------------------------------------
class Http2Connection:
    """Manages a single HTTP/2 connection.

    Handles:
    - Connection preface and SETTINGS handshake.
    - Frame parsing and dispatch.
    - HPACK encoding/decoding.
    - Stream multiplexing and flow control.
    - Server settings tracking.
    """

    def __init__(
        self,
        transport: asyncio.Transport,
        loop: asyncio.AbstractEventLoop,
        protocol: "Http2Protocol",
    ) -> None:
        self._transport = transport
        self._loop = loop
        self._protocol = protocol

        # Settings
        self.remote_settings: dict[Setting, int] = RFC_DEFAULT_SETTINGS.copy()
        self.local_settings: dict[Setting, int] = DEFAULT_SETTINGS.copy()

        # HPACK
        self.hpack_encoder = Encoder()
        # set limits to prevent zip bombs
        self.hpack_decoder = Decoder(
            max_header_list_size=self.local_settings[Setting.MAX_HEADER_LIST_SIZE],
        )
        self.hpack_decoder.header_table_size = self.local_settings[
            Setting.HEADER_TABLE_SIZE
        ]

        # Flow control
        self.session_outbound_window: int = (
            65535  # initial flow control (RFC 7540, 6.9.1)
        )
        self.session_inbound_window: int = 65535
        self._flow_control_updated: asyncio.Event = asyncio.Event()
        self._flow_control_updated.set()  # initially writable

        # Streams
        self.streams: dict[int, Stream] = {}
        self.next_stream_id: int = 1  # client streams are odd
        self.max_concurrent_streams: int = DEFAULT_SETTINGS[
            Setting.MAX_CONCURRENT_STREAMS
        ]
        self._pending_streams: list[
            tuple[asyncio.Future[Stream], StreamConfig | None]
        ] = []

        # Frame buffers
        self._frame_buffer: bytearray = bytearray()

        # GOAWAY state
        self._goaway_received: bool = False
        self._goaway_sent: bool = False
        self._last_stream_id: int = 0
        self._error_code: int = 0

        # Fragmented header block state (RFC 9113 6.2 / 6.10)
        self._pending_headers: bytearray | None = None
        self._pending_headers_stream_id: int = 0
        self._pending_headers_end_stream: bool = False

    @property
    def _last_peer_stream_id(self) -> int:
        if not self.streams:
            return 0
        return max(self.streams)

    # -------------------- Transport callbacks --------------------
    def data_received(self, data: bytes) -> None:
        """Assemble frames from the byte stream and dispatch them."""
        max_frame = self.local_settings[Setting.MAX_FRAME_SIZE]

        self._frame_buffer.extend(data)
        # Consume complete frames while enough bytes for the header exist
        while len(self._frame_buffer) >= FRAME_HEADER_LENGTH:
            # Parse 24-bit length, 8-bit type, 8-bit flags, 32-bit stream ID
            length = (
                self._frame_buffer[0] << 16
                | self._frame_buffer[1] << 8
                | self._frame_buffer[2]
            )
            if length > max_frame:
                logger.error(
                    "Received frame of length %d exceeding MAX_FRAME_SIZE %d",
                    length,
                    max_frame,
                )
                self._send_goaway(0, ErrorCode.FRAME_SIZE_ERROR)
                self._frame_buffer.clear()
                self._transport.close()
                return

            frame_type_val = self._frame_buffer[3]
            flags = self._frame_buffer[4]
            stream_id = struct.unpack("!I", self._frame_buffer[5:9])[0] & STREAM_ID_MASK

            if len(self._frame_buffer) < FRAME_HEADER_LENGTH + length:
                break  # incomplete frame; wait for more data

            payload = bytes(
                self._frame_buffer[FRAME_HEADER_LENGTH : FRAME_HEADER_LENGTH + length]
            )
            del self._frame_buffer[: FRAME_HEADER_LENGTH + length]

            # invalid frames cause a value error
            if 0 <= frame_type_val <= 9:
                logger.debug(
                    "<- %s stream=%d flags=0x%02x len=%d",
                    FrameType(frame_type_val).name,
                    stream_id,
                    flags,
                    length,
                )

            try:
                self._dispatch_frame(frame_type_val, flags, stream_id, payload)
            except Exception as exc:
                logger.error(
                    "Critical error when dispatching frame: %s "
                    "(frame_type=%s, flags=%d, stream_id=%d)",
                    exc,
                    (
                        FrameType(frame_type_val).name
                        if 0 <= frame_type_val <= 9
                        else frame_type_val
                    ),
                    flags,
                    stream_id,
                )
                if stream_id == 0:
                    self._protocol_error()
                else:
                    self._send_rst_stream(stream_id, ErrorCode.PROTOCOL_ERROR)

    def eof_received(self) -> bool:
        logger.debug("EOF received from server")
        self.close()
        return False

    def connection_lost(self, exc: BaseException | None) -> None:
        logger.debug(f"Connection lost: {exc}")
        # Cancel all pending streams (including those in the queue)
        exc = exc or ConnectionError("Connection lost")
        self._cancel_streams(0, exc)

    # -------------------- Frame dispatch --------------------
    def _dispatch_frame(
        self, frame_type: int, flags: int, stream_id: int, payload: bytes
    ) -> None:
        # While a header block is in progress, only CONTINUATION on the
        # same stream is permitted (RFC 9113 6.2).
        if self._pending_headers is not None:
            if (
                frame_type != FrameType.CONTINUATION
                or stream_id != self._pending_headers_stream_id
            ):
                self._protocol_error()
                return
            self._handle_continuation_frame(flags, stream_id, payload)
            return

        if frame_type == FrameType.DATA:
            self._handle_data_frame(flags, stream_id, payload)
        elif frame_type == FrameType.HEADERS:
            self._handle_headers_frame(flags, stream_id, payload)
        elif frame_type == FrameType.CONTINUATION:
            # CONTINUATION without a preceding HEADERS is a protocol error
            self._protocol_error()
        elif frame_type in {
            FrameType.PRIORITY,
            FrameType.PUSH_PROMISE,
        }:
            logger.warning("%d frame ignored (not implemented)", frame_type)
        elif frame_type == FrameType.RST_STREAM:
            self._handle_rst_stream_frame(flags, stream_id, payload)
        elif frame_type == FrameType.SETTINGS:
            self._handle_settings_frame(flags, stream_id, payload)
        elif frame_type == FrameType.PING:
            self._handle_ping_frame(flags, stream_id, payload)
        elif frame_type == FrameType.GOAWAY:
            self._handle_goaway_frame(flags, stream_id, payload)
        elif frame_type == FrameType.WINDOW_UPDATE:
            self._handle_window_update_frame(flags, stream_id, payload)
        else:
            logger.warning("Ignoring unknown frame type %d", frame_type)

    # ---------- Individual frame handlers ----------
    def _handle_data_frame(self, flags: int, stream_id: int, payload: bytes) -> None:
        pad_length = 0
        pos = 0

        if flags & FlagData.PADDED:
            if not payload:
                logger.warning("Empty payload")
                self._protocol_error()
                return

            pad_length = payload[0]
            pos = 1
            # rfc9113, 6.1
            # this must be gated behind
            # the flag otherwise:
            # 0 >= 0
            if pad_length >= len(payload):
                self._protocol_error()
                return
        data = payload[pos : len(payload) - pad_length]
        # (rfc9113, 6.1)
        # The entire DATA frame payload is included in flow control
        payload_len = len(payload)
        end_stream = bool(flags & FlagData.END_STREAM)

        # RFC 9113 5.2.1: exceeding the available window is a connection error.
        if payload_len > self.session_inbound_window:
            logger.error(
                "Session flow-control violation: payload=%d window=%d",
                payload_len,
                self.session_inbound_window,
            )
            self._send_goaway(0, ErrorCode.FLOW_CONTROL_ERROR)
            self._transport.close()
            return

        # Update session flow control
        self.session_inbound_window -= payload_len

        # we check this at this point
        # to avoid the case where a misbehaved server
        # sends data to an unknown stream and silently
        # consumes the whole window
        stream = self.streams.get(stream_id)
        if stream is None:
            logger.error(
                "Invalid stream: %d (last stream: %d)",
                stream_id,
                self._last_peer_stream_id,
            )
            self._send_rst_stream(stream_id, ErrorCode.PROTOCOL_ERROR)
            return

        # Per-stream flow control (RFC 9113 5.2.1). Stream.receive_data
        # performs the decrement; we only check.
        if payload_len > stream.inbound_window:
            logger.error(
                "Stream flow-control violation: payload=%d window=%d",
                payload_len,
                stream.inbound_window,
            )
            self._send_goaway(0, ErrorCode.FLOW_CONTROL_ERROR)
            self._transport.close()
            return

        stream.receive_data(data, end_stream, payload_len=payload_len)

    def _handle_headers_frame(self, flags: int, stream_id: int, payload: bytes) -> None:
        if flags & FlagHeaders.PRIORITY:
            payload = payload[5:]

        if len(payload) > MAX_HEADER_BLOCK_SIZE:
            logger.error("HEADERS block exceeds %d bytes", MAX_HEADER_BLOCK_SIZE)
            self._protocol_error()
            return

        if not (flags & FlagHeaders.END_HEADERS):
            self._pending_headers = bytearray(payload)
            self._pending_headers_stream_id = stream_id
            self._pending_headers_end_stream = bool(flags & FlagHeaders.END_STREAM)
            return

        self._decode_headers(flags, stream_id, payload)

    def _handle_continuation_frame(
        self, flags: int, stream_id: int, payload: bytes
    ) -> None:
        assert self._pending_headers is not None
        if len(self._pending_headers) + len(payload) > MAX_HEADER_BLOCK_SIZE:
            logger.error("CONTINUATION block exceeds %d bytes", MAX_HEADER_BLOCK_SIZE)
            self._protocol_error()
            return

        self._pending_headers.extend(payload)
        if flags & FlagHeaders.END_HEADERS:
            block = bytes(self._pending_headers)
            end_stream = self._pending_headers_end_stream
            self._pending_headers = None
            self._decode_headers(0, stream_id, block, end_stream=end_stream)

    def _decode_headers(
        self,
        flags: int,
        stream_id: int,
        payload: bytes,
        end_stream: bool | None = None,
    ) -> None:
        try:
            headers = self.hpack_decoder.decode(payload)
        except Exception as exc:
            logger.error("HPACK decode error: %s", exc)
            self._send_goaway(self._last_peer_stream_id, ErrorCode.COMPRESSION_ERROR)
            return

        if end_stream is None:
            end_stream = bool(flags & FlagHeaders.END_STREAM)

        stream = self.streams.get(stream_id)
        if stream is None:
            logger.error("Unknown stream_id: %d", stream_id)
            self._send_rst_stream(stream_id, ErrorCode.PROTOCOL_ERROR)
            return
        stream.receive_headers(headers, end_stream)

    def _handle_rst_stream_frame(
        self, flags: int, stream_id: int, payload: bytes
    ) -> None:
        del flags  # rst doesn't use flags

        error_code = struct.unpack("!I", payload)[0]
        stream = self.streams.get(stream_id)
        if stream:
            verbose = (
                ErrorCode(error_code).name
                if error_code in ErrorCode._value2member_map_
                else ""
            )
            exc = RuntimeError(
                f"Stream reset by server (code={error_code}, verbose={str(verbose)})"
            )
            self._close_stream(stream, exc)

    def _handle_settings_frame(
        self, flags: int, stream_id: int, payload: bytes
    ) -> None:
        """Process SETTINGS frame (6.5)"""
        if flags & FlagSettings.ACK:
            logger.debug("Received SETTINGS ACK")
            return  # Our settings were acknowledged
        if stream_id != 0:
            logger.error(
                "SETTING frame received after the first stream in violation of the protocol standard (RFC-9113, 3.4)"
            )
            self._protocol_error()
            return

        if len(payload) % 6 != 0:
            logger.error("SETTINGS payload length not a multiple of 6")
            self._protocol_error()
            return

        # Parse key‑value pairs
        for i in range(0, len(payload), 6):
            identifier, value = struct.unpack("!H I", payload[i : i + 6])
            if (
                identifier not in Setting._value2member_map_
            ):  # ignore: type[attr-defined]
                # ignoring as per the RFC
                logger.warning("Unknown setting identifier %d", identifier)
                continue
            setting = Setting(identifier)

            if setting == Setting.MAX_FRAME_SIZE and not (16384 <= value <= 16777215):
                logger.error("Invalid MAX_FRAME_SIZE: %d", value)
                self._protocol_error()
                return
            if setting == Setting.INITIAL_WINDOW_SIZE and value > 0x7FFFFFFF:
                logger.error("Invalid INITIAL_WINDOW_SIZE: %d", value)
                self._protocol_error()
                return

            old_value = self.remote_settings.get(setting, value)
            self.remote_settings[setting] = value
            logger.debug(f"Server SETTINGS: {setting.name} = {value}")

            # React to certain settings
            if setting == Setting.INITIAL_WINDOW_SIZE and value != old_value:
                # might become negative if window shrinks
                # the server should send a WINDOW_UPDATE
                delta = value - old_value
                for s in self.streams.values():
                    s.outbound_window += delta
                # this is only necessary if the server sends the SETTING
                # after the first ACK (I don't see that happening)
                self._flow_control_updated.set()
            elif setting == Setting.MAX_CONCURRENT_STREAMS:
                self.max_concurrent_streams = value
                self._maybe_unblock_streams()
            elif setting == Setting.HEADER_TABLE_SIZE:
                self.hpack_encoder.header_table_size = value

        # Acknowledge settings
        self._send_settings_ack()

    def _handle_ping_frame(self, flags: int, stream_id: int, payload: bytes) -> None:
        if stream_id != 0:
            self._protocol_error()
            return
        if flags & FlagPing.ACK:
            logger.debug("Received PING ACK")
        else:
            # Respond with ACK
            logger.debug("Received PING, sending ACK")
            self._send_ping(ack=True, opaque_data=payload)

    def _handle_goaway_frame(self, flags: int, stream_id: int, payload: bytes) -> None:
        del flags, stream_id  # interface

        self._goaway_received = True
        last_stream_id, error_code = struct.unpack("!I I", payload[:8])
        extra = payload[8:]
        self._last_stream_id = last_stream_id
        self._error_code = error_code
        logger.info(
            "GOAWAY received: last_stream=%d, error=%d, extra=%s",
            last_stream_id,
            error_code,
            extra.decode(errors="replace"),
        )

        self._cancel_streams(last_stream_id)

    def _cancel_streams(
        self, last_stream_id: int, exc: BaseException | None = None
    ) -> None:
        # all pending streams should be cancelled
        # if we receive a GOAWAY or any other
        # connection-wide error
        #
        # must be done first so self._close_stream
        # doesn't unblock them
        # Cancel streams with higher IDs
        exc = exc or RuntimeError("GOAWAY sent or received")
        for fut, _ in self._pending_streams:
            if not fut.done():
                fut.set_exception(exc)
        self._pending_streams.clear()

        for sid, stream in list(self.streams.items()):
            if sid > last_stream_id:
                self._close_stream(stream, exc)

    def _handle_window_update_frame(
        self, flags: int, stream_id: int, payload: bytes
    ) -> None:
        increment = struct.unpack("!I", payload)[0]
        if stream_id == 0:
            # Session window update
            self.session_outbound_window += increment
        else:
            stream = self.streams.get(stream_id)
            if stream:
                stream.outbound_window += increment
        # Wake up any writer waiting for flow control
        self._flow_control_updated.set()

    # -------------------- Frame sending helpers --------------------
    def _send_frame(
        self,
        frame_type: FrameType,
        flags: int,
        stream_id: int,
        payload: bytes = b"",
    ) -> None:
        if len(payload) > 0xFFFFFF:
            raise ProtocolError(
                f"Frame payload of {len(payload)} bytes exceeds 24-bit maximum"
            )

        length = len(payload) & 0x00FFFFFF  # 24 bits -> 3 bytes
        header = struct.pack("!I", length)[
            1:
        ] + struct.pack(  # drop the first (most‑significant) byte -> 3 bytes
            "!B B I", frame_type, flags, stream_id
        )

        logger.debug(
            f"-> FRAME type={frame_type.name:>15} flags=0x{flags:02x} "
            f"stream_id={stream_id:<5} length={len(payload)}"
        )
        self._transport.write(header + payload)

    def _send_settings_ack(self) -> None:
        self._send_frame(FrameType.SETTINGS, FlagSettings.ACK, 0)

    def _send_ping(self, ack: bool = False, opaque_data: bytes = b"\x00" * 8) -> None:
        flags = FlagPing.ACK if ack else 0
        self._send_frame(FrameType.PING, flags, 0, opaque_data)

    def _send_goaway(self, last_stream_id: int, error_code: int) -> None:
        payload = struct.pack("!I I", last_stream_id, error_code)
        self._send_frame(FrameType.GOAWAY, 0, 0, payload)
        self._goaway_sent = True

        self._cancel_streams(last_stream_id)

    def _send_rst_stream(self, stream_id: int, error_code: int) -> None:
        stream = self.streams.get(stream_id)
        if stream is not None:
            self._close_stream(stream, ProtocolError(ErrorCode(error_code).name))

        payload = struct.pack("!I", error_code)

        logger.info(
            "RST_STREAM sent: last_stream=%d, error=%d",
            self._last_stream_id,
            error_code,
        )
        self._send_frame(FrameType.RST_STREAM, 0, stream_id, payload)

    def _send_window_update(self, stream_id: int, increment: int) -> None:
        payload = struct.pack("!I", increment)
        self._send_frame(FrameType.WINDOW_UPDATE, 0, stream_id, payload)

    # -------------------- Stream lifecycle --------------------
    def _close_stream(
        self, stream: Stream, reason: BaseException | None = None
    ) -> None:
        # if no reason is given
        # it is assumed that the stream
        # was closed gracefully via `stream.close` (internally)
        if reason is not None:
            stream.cancel(reason)

        self.streams.pop(stream.stream_id, None)
        # Release stream concurrency slot
        self._maybe_unblock_streams()
        # server sends RST_STREAM while we are writing
        self._flow_control_updated.set()

    def _maybe_unblock_streams(self) -> None:
        """Create streams from pending requests if concurrency allows."""
        while (
            self._pending_streams
            and len(self.streams) < self.max_concurrent_streams
            # to not wake them up if we are closing
            and not self.should_close
        ):
            fut, config = self._pending_streams.pop(0)
            if not fut.done():
                stream = self._create_stream_internal(config)
                fut.set_result(stream)

    def _create_stream_internal(self, config: StreamConfig | None = None) -> Stream:
        sid = self.next_stream_id
        self.next_stream_id += 2  # next client stream
        stream = Stream(sid, self, self._loop, self._protocol, config=config)
        self.streams[sid] = stream
        return stream

    async def create_stream(self, config: StreamConfig | None = None) -> Stream:
        """Return a new client stream, waiting if concurrency limit is reached."""
        if self._goaway_sent or self._goaway_received:
            raise ConnectionError("Connection is shutting down")

        # this is a violation of the RFC (rfc9113, 6.5.2, SETTINGS_MAX_CONCURRENT_STREAMS)
        # "A value of 0 for SETTINGS_MAX_CONCURRENT_STREAMS SHOULD NOT be treated as special by endpoints"
        # we should set a timeout instead
        if self.max_concurrent_streams == 0:
            raise ConnectionError(
                "The server does not allow the creation of new streams"
            )

        if len(self.streams) < self.max_concurrent_streams:
            return self._create_stream_internal(config)
        # Queue the request
        fut: asyncio.Future[Stream] = self._loop.create_future()
        self._pending_streams.append((fut, config))
        return await fut

    # -------------------- Request sending --------------------
    async def send_data(
        self, stream_id: int, data: bytes, end_stream: bool = True
    ) -> None:
        """Asynchronously send DATA frames, respecting flow control windows."""
        stream = self.streams[stream_id]
        offset = 0
        total = len(data)

        if (
            self.remote_settings[Setting.INITIAL_WINDOW_SIZE] == 0
            or self.remote_settings[Setting.MAX_FRAME_SIZE] == 0
        ):
            raise ConnectionError("The server does not allow sending data")

        while offset < total or (total == 0 and end_stream):
            # Wait until both session and stream windows have capacity
            while total and (
                stream.outbound_window <= 0 or self.session_outbound_window <= 0
            ):
                self._flow_control_updated.clear()
                await self._flow_control_updated.wait()

                # stream might have been reset while we were blocked
                # so we stop sending data
                # NOTE perhaps this should be something like "stream.is_closed"
                if stream_id not in self.streams:
                    # if the stream is not present
                    # we already called fut.set_exception
                    # so we don't have to do anything else here
                    return

            # this might change dynamically
            max_frame_size = self.remote_settings[Setting.MAX_FRAME_SIZE]

            chunk_size = min(
                max_frame_size,
                stream.outbound_window,
                self.session_outbound_window,
                total - offset,
            )
            flags = 0
            if offset + chunk_size >= total and end_stream:
                flags |= FlagData.END_STREAM

                if stream.state == StreamState.OPEN:
                    stream.transition(StreamState.HALF_CLOSED_LOCAL)
                elif stream.state == StreamState.HALF_CLOSED_REMOTE:
                    stream.transition(StreamState.CLOSED)
                    self._close_stream(stream)
                # else: error

            self._send_frame(
                FrameType.DATA,
                flags,
                stream.stream_id,
                data[offset : offset + chunk_size],
            )
            stream.outbound_window -= chunk_size
            self.session_outbound_window -= chunk_size
            offset += chunk_size

            # avoid sending infinite zero-length DATA frames
            if total == 0 and end_stream:
                break

            # there is space available
            if self.session_outbound_window and stream.outbound_window:
                self._flow_control_updated.set()

    def send_headers(
        self,
        stream_id: int,
        method: str,
        url: URL,
        headers: Iterable[tuple[str, str]],
        end_stream: bool = False,
    ) -> None:
        stream = self.streams[stream_id]
        path_and_query = url.raw_path_qs

        # Build pseudo‑headers
        assert url.scheme
        assert url.host
        assert url.raw_host

        authority = url.raw_host
        if url.port is not None and not url.is_default_port():
            authority += f":{url.port}"

        req_headers = [
            (":method", method),
            (":path", path_and_query),
            (":scheme", url.scheme),
            (":authority", authority),
        ]

        for name, value in headers:
            lname = name.lower()
            # HTTP/2 forbids connection-specific headers and the Host header
            if lname in {
                "host",
                "connection",
                "keep-alive",
                "proxy-connection",
                "transfer-encoding",
                "upgrade",
            }:
                continue
            _safe_header(lname)
            _safe_header(value)
            req_headers.append((lname, value))

        hdrs = self.hpack_encoder.encode(req_headers)

        flags = FlagHeaders.END_HEADERS

        # stream transitions
        stream.transition(StreamState.OPEN)
        if end_stream:
            flags |= FlagHeaders.END_STREAM
            stream.transition(StreamState.HALF_CLOSED_LOCAL)
        self._send_frame(FrameType.HEADERS, flags, stream.stream_id, hdrs)

    def initiate_connection(self) -> None:
        """Send the connection preface and initial SETTINGS."""
        # Connection preface (RFC 7540, 3.5)
        self._transport.write(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

        # Send local SETTINGS
        settings_payload = b"".join(
            struct.pack("!H I", setting, value)
            for setting, value in self.local_settings.items()
        )
        self._send_frame(FrameType.SETTINGS, 0, 0, settings_payload)
        self.hpack_encoder.header_table_size = self.local_settings[
            Setting.HEADER_TABLE_SIZE
        ]

        logger.debug("Connection preface and initial SETTINGS sent")

    def maybe_reset_window(self) -> None:
        window_size = self.local_settings[Setting.INITIAL_WINDOW_SIZE]
        # HTTP/2 is multiplexed so we might send updates from
        # multiple connections and reset the window multiple times
        # If we reset the window with a 0, the server resets the connection (protocol error)
        # creating a hard-to-catch bug
        updated = window_size - self.session_inbound_window
        if updated > 0:
            self._send_window_update(0, updated)
            self.session_inbound_window = window_size

    def _protocol_error(self) -> None:
        self._send_goaway(0, ErrorCode.PROTOCOL_ERROR)
        self._transport.close()

    # -------------------- Shutdown --------------------
    def close(self) -> None:
        """Perform graceful shutdown."""
        # cancel pending streams
        self._cancel_streams(0, RuntimeError("ConnectionClosed"))
        self._transport.close()

    @property
    def should_close(self) -> bool:
        return self._goaway_sent or self._goaway_received

    def is_connected(self) -> bool:
        return not self._transport.is_closing()


class Http2Protocol(BaseProtocol):
    """BaseProtocol subclass bridging transport and Http2Connection."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        super().__init__(loop, None)

        self._connection: Http2Connection | None = None
        self._closed_future: asyncio.Future[None] | None = None
        self._connection_lost_called = False

        self._should_close = False
        self._upgraded = False

        self._read_timeout: float | None = None
        self._read_timeout_handle: asyncio.TimerHandle | None = None

        self._timeout_ceil_threshold: float = 5

        self.version = HttpVersion2

    # ------------------------------------------------------------------
    # Properties expected by connector
    # ------------------------------------------------------------------
    @property
    def closed(self) -> asyncio.Future[None] | None:
        """Future that completes when the connection is closed.

        Mirrors ``ResponseHandler.closed``. The future is created lazily
        to avoid creating unused futures.
        """
        if self._closed_future is None and not self._connection_lost_called:
            self._closed_future = self._loop.create_future()
        return self._closed_future

    @property
    def upgraded(self) -> bool:
        return self._upgraded

    @property
    def should_close(self) -> bool:
        return bool(
            self._should_close
            or (self._connection is not None and self._connection.should_close)
        )

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------
    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        self._connection = Http2Connection(self.transport, self._loop, self)  # type: ignore[arg-type]
        self._connection.initiate_connection()

    def data_received(self, data: bytes) -> None:
        if data:
            self._reschedule_timeout()

        if self._connection is not None:
            self._connection.data_received(data)

    def eof_received(self) -> bool:
        self._drop_timeout()
        if self._connection is not None:
            self._connection.eof_received()
        return False

    def connection_lost(self, exc: BaseException | None) -> None:
        self._connection_lost_called = True
        self._drop_timeout()

        original_connection_error = exc
        reraised_exc = exc
        connection_closed_cleanly = exc is None

        # Complete the closed future if anyone is waiting on it.
        if self._closed_future is not None:
            if connection_closed_cleanly:
                set_result(self._closed_future, None)
            else:
                assert original_connection_error is not None
                _set_exc(
                    self._closed_future,
                    ClientConnectionError(
                        f"Connection lost: {original_connection_error !s}"
                    ),
                    original_connection_error,
                )

        # Let the HTTP/2 connection clean up its streams.
        if self._connection is not None:
            self._connection.connection_lost(exc)

        self._should_close = True
        self._connection = None
        self._reading_paused = False

        super().connection_lost(reraised_exc)

    # ------------------------------------------------------------------
    # Explicit close / abort
    # ------------------------------------------------------------------
    def force_close(self) -> None:
        self._should_close = True

    def close(self) -> None:
        self._drop_timeout()

        if self._connection is not None:
            self._connection.close()
        # we need to null transport here
        # multiplexed connections all use the same
        # transport unlike in HTTP/1.1
        # this means that when connections
        # are released en masse, `close` will be
        # called multiple times
        # `close` is not idempotent (i.e., multiple calls over the same protocol instance do
        # not produce the same results and state) so multiple closes cause null pointer exceptions
        # when we try to clean up an attribute of an object that's already nulled
        self.transport = None

    def abort(self) -> None:
        self._should_close = True
        self._drop_timeout()
        transport = self.transport
        if transport is not None:
            transport.abort()
        self.transport = None
        if self._connection is not None:
            self._connection._cancel_streams(0, ConnectionError("Connection aborted"))

    def is_connected(self) -> bool:
        if self._connection is not None:
            return self._connection.is_connected()
        return False

    # ------------------------------------------------------------------
    # Timeout handling
    # ------------------------------------------------------------------
    def start_timeout(self) -> None:
        self._reschedule_timeout()

    def _drop_timeout(self) -> None:
        if self._read_timeout_handle is not None:
            self._read_timeout_handle.cancel()
            self._read_timeout_handle = None

    def _reschedule_timeout(self) -> None:
        timeout = self._read_timeout
        if self._read_timeout_handle is not None:
            self._read_timeout_handle.cancel()

        if timeout:
            self._read_timeout_handle = self._loop.call_later(
                timeout, self._on_read_timeout
            )
        else:
            self._read_timeout_handle = None

    def _on_read_timeout(self) -> None:
        exc = SocketTimeoutError("Timeout on reading data from socket")
        self.set_exception(exc)
        # cancel all
        if self._connection is not None:
            self._connection._cancel_streams(0, exc)
            self._connection.close()

    # ------------------------------------------------------------------
    # Backpressure
    # ------------------------------------------------------------------
    def pause_reading(self) -> None:
        # no-op
        # this should never be called in HTTP/2
        # because flow-control management is built-in
        # the size of the window ensures the server never sends too much data
        pass

    def resume_reading(self, resume_parser: bool = True) -> None:
        # even this might be unnecessary because
        # just updating the window size is enough
        super().resume_reading(resume_parser)

        self._reschedule_timeout()

        if self._connection is not None:
            self._connection.maybe_reset_window()

    # ------------------------------------------------------------------
    # Error injection
    # ------------------------------------------------------------------
    def set_exception(
        self,
        exc: BaseException,
        exc_cause: BaseException = _EXC_SENTINEL,
    ) -> None:
        self._should_close = True
        self._drop_timeout()

        if self._connection is not None:
            self._connection._cancel_streams(0, exc)

    def set_response_params(
        self,
        *,
        timer: BaseTimerContext | None = None,
        skip_payload: bool = False,
        read_until_eof: bool = False,
        auto_decompress: bool = True,
        read_timeout: float | None = None,
        read_bufsize: int = DEFAULT_CHUNK_SIZE,
        timeout_ceil_threshold: float = 5,
        max_line_size: int = 8190,
        max_field_size: int = 8190,
        max_headers: int = 128,
    ) -> None:
        """Configure response parameters for an HTTP/2 connection.

        HTTP/2 is multiplexed: this method is only called once per
        *connection* (from ``_connection_factory``). Stream-level
        parameters are supplied separately via :class:`StreamConfig`
        so that concurrent requests do not clobber each other.
        """
        # --- HTTP/1.1-only parameters: not applicable to HTTP/2 -------
        # - skip_payload / read_until_eof: h2 uses END_STREAM to
        #   delimit bodies and has no "skip" concept.
        # - max_line_size / max_field_size / max_headers: h2 does
        #   header-block parsing, bounded by SETTINGS_MAX_HEADER_LIST_SIZE
        #   and MAX_HEADER_BLOCK_SIZE, not by line/field limits.
        del skip_payload, read_until_eof
        del max_line_size, max_field_size, max_headers

        # --- Stream-level parameters: forwarded via StreamConfig ------
        # Accept them here for API compatibility with the HTTP/1.1
        # caller, but do not store them on the connection.
        del timer, auto_decompress, read_bufsize

        # --- Connection-level parameters ------------------------------
        self._read_timeout = read_timeout
        self._timeout_ceil_threshold = timeout_ceil_threshold

    # ------------------------------------------------------------------
    # HTTP/2 API
    # ------------------------------------------------------------------
    async def create_stream(self, config: StreamConfig | None = None) -> Stream:
        if self._connection is None:
            raise ConnectionError("Connection is not active")
        return await self._connection.create_stream(config)

    async def read_stream(
        self, stream_id: int
    ) -> tuple[RawResponseMessage, StreamReader]:
        if self._connection is None:
            raise ConnectionError("Connection is not active")
        stream = self._connection.streams.get(stream_id)
        if stream is None:
            raise ClientConnectionResetError(
                f"Stream {stream_id} was reset or closed before reading"
            )
        return await stream.response_future
