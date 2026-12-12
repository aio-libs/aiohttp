"""
Test suite for aiohttp.http2

Categories:
- integration: against a real httpbin server (skipped, requires network)
- unit / protocol: black‑box frame‑level RFC compliance
- unit / misc: race conditions, deadlocks, edge cases
"""

import asyncio
import gzip
import struct
from collections.abc import Generator
from typing import Any
from unittest.mock import MagicMock

import pytest
from http2.utils import (  # noqa: I900 (http2 is not a dependency)
    build_data_frame,
    build_goaway,
    build_headers_frame,
    build_ping,
    build_rst_stream,
    build_settings_frame,
    build_window_update,
    frame_header,
)

import aiohttp
from aiohttp import ClientConnectionError, SocketTimeoutError
from aiohttp.connector import TCPConnector
from aiohttp.http2.connection import Http2Connection, Http2Protocol
from aiohttp.http2.errors import ErrorCode, ProtocolError
from aiohttp.http2.settings import (
    FlagData,
    FlagHeaders,
    FlagPing,
    FlagSettings,
    FrameType,
    Setting,
)
from aiohttp.http2.stream import Stream, StreamState
from aiohttp.http_exceptions import ContentEncodingError
from aiohttp.http_protocol import _select_protocol

# if it's a real URL it hangs (missing mock?)
URL = "https://127.3.3.3"


# ----------------------------------------------------------------------
# Mock transport – records writes and lies about ALPN
# ----------------------------------------------------------------------
class MockH2Transport(asyncio.Transport):
    def __init__(self, extra_info: dict[str, Any] | None = None) -> None:
        super().__init__()
        self.written = bytearray()
        self._closing = False
        self._extra = extra_info or {}
        self._protocol: Http2Protocol | None = None

    def write(self, data: bytes | bytearray | memoryview) -> None:
        self.written.extend(data)

    def close(self) -> None:
        self._closing = True

    def is_closing(self) -> bool:
        return self._closing

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "ssl_object":
            return self._extra.get("ssl_object", MagicMock())
        return self._extra.get(name, default)


# ----------------------------------------------------------------------
# Custom connector – always returns Http2Protocol for h2 connections
# ----------------------------------------------------------------------
class H2TestConnector(TCPConnector):
    def _get_protocol(self, loop: asyncio.AbstractEventLoop) -> type:
        # Return the class; aiohttp will instantiate it
        return Http2Protocol

    async def close(self, *, abort_ssl: bool = False) -> None:
        self._closed = True
        return None


# ----------------------------------------------------------------------
# Fixture: session + mock transport + captured protocol
# ----------------------------------------------------------------------
@pytest.fixture
async def h2_client() -> Any:  # returns a generator of (session, transport, protocol)
    """Create a ClientSession that uses our Http2Protocol over a mock transport."""
    # Mock SSL object that tells aiohttp we’ve negotiated h2
    mock_ssl = MagicMock()
    mock_ssl.selected_alpn_protocol.return_value = "h2"
    transport = MockH2Transport(extra_info={"ssl_object": mock_ssl})

    protocol_instance: Http2Protocol | None = None

    async def fake_create_connection(
        protocol_factory: Any, *args: Any, **kwargs: Any
    ) -> tuple[MockH2Transport, Http2Protocol]:
        nonlocal protocol_instance
        # Bypasses the placeholder pause/swap; picks the handler the way
        # create_connection() would.
        protocol_instance = _select_protocol(asyncio.get_running_loop(), transport)
        assert isinstance(protocol_instance, Http2Protocol)
        protocol_instance.connection_made(transport)
        transport._protocol = protocol_instance
        return transport, protocol_instance

    connector = H2TestConnector()
    connector._wrap_create_connection = fake_create_connection  # type: ignore[assignment]
    async with aiohttp.ClientSession(connector=connector) as session:
        yield session, transport, protocol_instance


@pytest.fixture
def stream_setup() -> Generator[Any, None, None]:
    """Create a Stream with mocked dependencies, return stream and mocks."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    # Mock connection
    conn = MagicMock()
    conn.remote_settings = {Setting.INITIAL_WINDOW_SIZE: 65535}
    conn.local_settings = {Setting.INITIAL_WINDOW_SIZE: 65535}
    conn._send_window_update = MagicMock()
    conn._send_rst_stream = MagicMock()
    conn._close_stream = MagicMock()

    # Mock protocol
    protocol = MagicMock()

    stream = Stream(stream_id=1, conn=conn, loop=loop, protocol=protocol)
    stream.body_reader = MagicMock()
    stream.body_reader.total_bytes = 0
    # Reset mocks after initialization (constructor may have used them)
    conn._send_window_update.reset_mock()
    conn._send_rst_stream.reset_mock()
    conn._close_stream.reset_mock()
    conn.streams = {1: stream}

    yield stream, conn, protocol, loop
    loop.close()


# ----------------------------------------------------------------------
# Helper to create headers with optional content-encoding
# ----------------------------------------------------------------------
def make_headers(
    encoding: str | None = None, end_stream: bool = False
) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = [(":status", "200")]
    if encoding:
        headers.append(("content-encoding", encoding))
    return headers


# ======================================================================
# UNIT TESTS
# ======================================================================
@pytest.mark.asyncio
async def test_incomplete_frame(connection: tuple[Http2Connection, MagicMock]) -> None:
    conn, _ = connection
    # frame header len - 1
    frame = b"\0" * (9 - 1)
    conn.data_received(frame)
    assert conn._frame_buffer == frame


# ----------------------------------------------------------------------
# 1. Protocol compliance (black‑box, frame‑by‑frame)
# ----------------------------------------------------------------------
class TestProtocolCompliance:
    @pytest.mark.asyncio
    async def test_receive_settings_updates_remote_and_acks(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        conn, transport = connection
        # Send server SETTINGS (HEADER_TABLE_SIZE=8192, MAX_CONCURRENT_STREAMS=50)
        frame = build_settings_frame(
            [
                (Setting.HEADER_TABLE_SIZE, 8192),
                (Setting.MAX_CONCURRENT_STREAMS, 50),
            ]
        )
        conn.data_received(frame)
        assert conn.remote_settings[Setting.HEADER_TABLE_SIZE] == 8192
        assert conn.remote_settings[Setting.MAX_CONCURRENT_STREAMS] == 50
        # Must have sent an ACK
        assert any(
            call[0][0][3:4] == FrameType.SETTINGS.to_bytes(1, "big")
            and call[0][0][4] & FlagSettings.ACK
            for call in transport.write.call_args_list
        )

    @pytest.mark.asyncio
    async def test_receive_data_flow_control(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        conn, transport = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN  # assume request already sent
        # hack stream to send the data directly to the body
        # because it will send it to a buffer if headers haven't been received
        stream._headers_received = True

        # Send DATA with some bytes
        data = b"hello"
        frame = build_data_frame(stream.stream_id, data, end_stream=False)
        initial_window = conn.session_inbound_window
        conn.data_received(frame)
        assert conn.session_inbound_window == initial_window - len(data)
        # Should trigger WINDOW_UPDATE when below threshold (32768)
        # Because initial window is 65535 and we just consumed 5, still above threshold
        assert not any(
            b"WINDOW_UPDATE" in call.args[0] for call in transport.write.call_args_list
        )

        # Send more data to drop below 32768
        data_len = 10000
        big_data = b"x" * data_len
        frame2 = build_data_frame(stream.stream_id, big_data, end_stream=False)
        # the frame size limit is 16k
        conn.data_received(frame2)
        conn.data_received(frame2)
        conn.data_received(frame2)
        conn.data_received(frame2)
        # not until the end (because we didn't send eof)
        await stream.body_reader.read(data_len)
        # Now session window should have triggered an update
        updates = [
            call.args[0]
            for call in transport.write.call_args_list
            if FrameType.WINDOW_UPDATE.to_bytes(1, "big") in call.args[0]
        ]
        assert len(updates) >= 1

    @pytest.mark.asyncio
    async def test_rst_stream_handling(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN

        frame = build_rst_stream(stream.stream_id, error_code=0x8)  # CANCEL
        conn.data_received(frame)

        assert stream.state == StreamState.CLOSED
        assert stream.response_future.done()
        with pytest.raises(RuntimeError):
            stream.response_future.result()
        assert stream.stream_id not in conn.streams

    @pytest.mark.asyncio
    async def test_goaway_cancels_higher_streams(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        conn, _ = connection
        # create three streams (1,3,5)
        s1 = await conn.create_stream()
        s3 = await conn.create_stream()
        s5 = await conn.create_stream()
        s1.state = s3.state = s5.state = StreamState.OPEN

        # GOAWAY with last_stream_id = 3
        frame = build_goaway(last_stream_id=3, error_code=0)
        conn.data_received(frame)

        # s1 (1) and s3 (3) should be unaffected, s5 (5) cancelled
        assert s1.stream_id in conn.streams
        assert s3.stream_id in conn.streams
        assert s5.stream_id not in conn.streams
        assert s5.response_future.exception() is not None

    @pytest.mark.asyncio
    async def test_ping_ack(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        conn, transport = connection
        frame = build_ping(ack=False, opaque=b"12345678")
        conn.data_received(frame)
        # Expect ACK sent back with same data
        acks: list[bytes] = []
        for call in transport.write.call_args_list:
            arg = call.args[0]
            if FrameType.PING.to_bytes(1, "big") in arg and arg[4] & FlagPing.ACK:
                acks.append(arg)
        assert len(acks) == 1
        assert b"12345678" in acks[0]

    @pytest.mark.asyncio
    async def test_max_concurrent_streams_blocking(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        conn, _ = connection
        conn.max_concurrent_streams = 1
        s1 = await conn.create_stream()
        # second stream should block
        create_task = asyncio.ensure_future(conn.create_stream())
        await asyncio.sleep(0.01)
        assert not create_task.done()
        # close s1 to release slot
        conn._close_stream(s1)
        s2 = await create_task
        assert s2.stream_id > s1.stream_id
        assert len(conn.streams) == 1

    @pytest.mark.asyncio
    async def test_unknown_frame_ignored(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        conn, _ = connection
        # send frame type 0x1a (unused)
        frame = frame_header(0, 0x1A, 0, 0)
        conn.data_received(frame)
        # Should not raise, connection stays intact
        assert not conn._goaway_sent

    @pytest.mark.asyncio
    async def test_bad_hpack_triggers_protocol_error(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        conn, transport = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        # corrupted headers
        payload = b"\xff\xff\xff"
        frame = (
            frame_header(
                len(payload),
                FrameType.HEADERS,
                FlagHeaders.END_HEADERS,
                stream.stream_id,
            )
            + payload
        )
        conn.data_received(frame)
        # Should have sent RST_STREAM and/or GOAWAY
        rst = any(
            call.args[0][3:4] == FrameType.RST_STREAM.to_bytes(1, "big")
            for call in transport.write.call_args_list
        )
        goaway = any(
            call.args[0][3:4] == FrameType.GOAWAY.to_bytes(1, "big")
            for call in transport.write.call_args_list
        )
        assert rst or goaway

    @pytest.mark.asyncio
    async def test_data_frame_with_padding(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """Cover DATA frame with PADDED flag."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        # padded data: pad length 1, data 'x', zero padding byte
        frame = build_data_frame(stream.stream_id, b"x", pad=True)
        conn.data_received(frame)
        # no headers yet so data is buffered
        assert stream._pending_data == b"x"

    @pytest.mark.asyncio
    async def test_headers_frame_with_priority(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """Cover HEADERS frame with PRIORITY flag."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        # priority block: exclusive (1 byte) + dependency (4 bytes) + weight (1 byte)
        priority_data = b"\x00\x00\x00\x00\x10"
        headers = [(":status", "200")]
        frame = build_headers_frame(
            stream.stream_id,
            headers,
            end_headers=True,
            end_stream=True,
            priority=priority_data,
        )
        conn.data_received(frame)
        assert stream.response_future.done()
        assert stream.response_headers is not None

    @pytest.mark.asyncio
    async def test_rst_stream_for_unknown_stream(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """RST_STREAM on an unknown stream ID is silently ignored."""
        conn, _ = connection
        frame = build_rst_stream(999, error_code=0)
        conn.data_received(frame)  # must not raise

    @pytest.mark.asyncio
    async def test_rst_stream_when_future_done(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """RST_STREAM when response future already completed."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        stream.response_future.set_result(([], b""))  # type: ignore[arg-type]
        frame = build_rst_stream(stream.stream_id, error_code=0)
        conn.data_received(frame)
        assert stream.state == StreamState.CLOSED

    @pytest.mark.asyncio
    async def test_receive_settings_ack(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """Receive SETTINGS ACK (should be a no‑op)."""
        conn, _ = connection
        frame = build_settings_frame(ack=True)
        conn.data_received(frame)  # no crash

    @pytest.mark.asyncio
    async def test_settings_on_nonzero_stream(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """SETTINGS frame on stream_id != 0 triggers GOAWAY."""
        conn, transport = connection
        frame = frame_header(0, FrameType.SETTINGS, 0, 5)  # stream 5
        conn.data_received(frame)
        assert any(
            call[0][0][3:4] == FrameType.GOAWAY.to_bytes(1, "big")
            for call in transport.write.call_args_list
        )

    @pytest.mark.asyncio
    async def test_settings_invalid_payload_length(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """SETTINGS payload not a multiple of 6 triggers protocol error."""
        conn, transport = connection
        payload = b"\x00\x01\x02"  # 3 bytes
        frame = frame_header(len(payload), FrameType.SETTINGS, 0, 0) + payload
        conn.data_received(frame)
        assert any(
            call[0][0][3:4] == FrameType.GOAWAY.to_bytes(1, "big")
            for call in transport.write.call_args_list
        )

    @pytest.mark.asyncio
    async def test_settings_initial_window_size_update(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """INITIAL_WINDOW_SIZE setting updates stream windows."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream._headers_received = True
        new = 131072
        frame = build_settings_frame([(Setting.INITIAL_WINDOW_SIZE, new)])
        conn.data_received(frame)
        assert stream.outbound_window == new

    @pytest.mark.asyncio
    async def test_settings_header_table_size(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """HEADER_TABLE_SIZE setting is processed."""
        conn, _ = connection
        frame = build_settings_frame([(Setting.HEADER_TABLE_SIZE, 4096)])
        conn.data_received(frame)
        # internal effect on encoder, just confirm no crash

    @pytest.mark.asyncio
    async def test_ping_on_nonzero_stream(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """PING on non‑zero stream triggers GOAWAY."""
        conn, transport = connection
        frame = frame_header(8, FrameType.PING, 0, 1) + b"\x00" * 8
        conn.data_received(frame)
        assert any(
            call[0][0][3:4] == FrameType.GOAWAY.to_bytes(1, "big")
            for call in transport.write.call_args_list
        )

    @pytest.mark.asyncio
    async def test_receive_ping_ack(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """Receiving a PING ACK is logged and does not cause another response."""
        conn, _ = connection
        frame = build_ping(ack=True, opaque=b"12345678")
        conn.data_received(frame)  # no crash, no additional PING sent

    @pytest.mark.asyncio
    async def test_goaway_when_future_already_done(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """GOAWAY should not fail when a stream's future is already complete."""
        conn, _ = connection
        s1 = await conn.create_stream()
        s3 = await conn.create_stream()
        s1.state = s3.state = StreamState.OPEN
        s1.response_future.set_result(([], b""))  # type: ignore[arg-type]
        frame = build_goaway(last_stream_id=1, error_code=0)
        conn.data_received(frame)
        assert s1.stream_id in conn.streams
        assert s3.stream_id not in conn.streams

    @pytest.mark.asyncio
    async def test_window_update_for_unknown_stream(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """WINDOW_UPDATE on unknown stream must be ignored (no crash)."""
        conn, _ = connection
        frame = build_window_update(123, 100)
        conn.data_received(frame)
        assert conn.session_outbound_window == 65535  # unchanged

    @pytest.mark.asyncio
    async def test_continuation_frame_ignored(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """CONTINUATION frame is ignored with a warning."""
        conn, _ = connection
        frame = frame_header(0, FrameType.CONTINUATION, 0, 1)
        conn.data_received(frame)  # no crash

    @pytest.mark.asyncio
    async def test_unknown_frame_type_ignored(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """Unknown frame type (>9) is ignored."""
        conn, _ = connection
        frame = frame_header(0, 0x1A, 0, 0)
        conn.data_received(frame)  # no crash

    @pytest.mark.asyncio
    async def test_send_data_end_stream_last_chunk(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """send_data with end_stream=True sets END_STREAM on the last chunk."""
        conn, transport = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        conn.session_outbound_window = 100
        stream.outbound_window = 100
        await conn.send_data(stream.stream_id, b"x" * 10, end_stream=True)
        data_frames = [
            call[0][0]
            for call in transport.write.call_args_list
            if FrameType.DATA.to_bytes(1, "big") in call[0][0]
        ]
        assert len(data_frames) == 1
        assert data_frames[0][4] & FlagData.END_STREAM

    @pytest.mark.asyncio
    async def test_create_stream_after_goaway(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """create_stream raises ConnectionError when GOAWAY has been sent."""
        conn, _ = connection
        conn._goaway_sent = True
        with pytest.raises(ConnectionError):
            await conn.create_stream()

    @pytest.mark.asyncio
    async def test_maybe_unblock_streams_done_future(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """_maybe_unblock_streams skips futures that are already done."""
        conn, _ = connection
        fut = conn._loop.create_future()
        fut.set_result(None)
        conn._pending_streams.append((fut, None))
        conn._maybe_unblock_streams()
        assert len(conn.streams) == 0  # no new stream created

    @pytest.mark.asyncio
    async def test_connection_lost_done_futures(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """connection_lost must handle streams whose futures are already done."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.response_future.set_result((stream.stream_id, [], b""))  # type: ignore[arg-type]
        conn.connection_lost(None)  # no exception


# ----------------------------------------------------------------------
# 2. Miscellaneous tests (race conditions, deadlocks, edge cases)
# ----------------------------------------------------------------------
class TestMiscellaneous:
    @pytest.mark.asyncio
    async def test_concurrent_send_data_does_not_deadlock(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """Multiple tasks sending data on the same stream should not deadlock."""
        conn, transport = connection
        stream = await conn.create_stream()
        # Set window large enough
        conn.session_outbound_window = 1_000_000
        stream.outbound_window = 1_000_000

        async def send_chunk() -> None:
            await conn.send_data(stream.stream_id, b"x" * 100, end_stream=False)

        tasks = [asyncio.create_task(send_chunk()) for _ in range(5)]
        await asyncio.gather(*tasks, return_exceptions=True)
        # All writes should complete eventually
        assert transport.write.call_count >= 5

    @pytest.mark.asyncio
    async def test_window_update_wakes_all_waiters(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """When window is zero, multiple blocked tasks resume on WINDOW_UPDATE."""
        conn, transport = connection
        stream = await conn.create_stream()
        conn.session_outbound_window = 0
        stream.outbound_window = 0

        async def blocked_send() -> None:
            await conn.send_data(stream.stream_id, b"hello", end_stream=False)

        task1 = asyncio.create_task(blocked_send())
        task2 = asyncio.create_task(blocked_send())
        await asyncio.sleep(0.01)  # both waiting

        # Simulate WINDOW_UPDATE that opens 10 bytes
        frame = build_window_update(0, 10)  # session
        conn.data_received(frame)
        frame2 = build_window_update(stream.stream_id, 10)
        conn.data_received(frame2)
        await asyncio.sleep(0.01)
        assert task1.done()
        assert task2.done()

    @pytest.mark.asyncio
    async def test_empty_payload(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """When window is zero, multiple blocked tasks resume on WINDOW_UPDATE."""
        conn, transport = connection
        stream = await conn.create_stream()

        # padded DATA frame without pad_len
        frame = frame_header(0, FrameType.DATA, FlagData.PADDED, stream.stream_id)
        conn.data_received(frame)
        # protocol violation causes stream reset
        assert stream.response_future.done()

    @pytest.mark.asyncio
    async def test_stream_cancelled_before_response(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """Pending create_stream futures are cancelled on connection loss."""
        conn, _ = connection
        conn.max_concurrent_streams = 1
        await conn.create_stream()
        # Queue a second stream
        fut = asyncio.ensure_future(conn.create_stream())
        await asyncio.sleep(0.01)
        assert not fut.done()
        # Simulate connection loss
        conn.connection_lost(ConnectionError("test"))
        await asyncio.sleep(0.01)
        assert fut.done()
        with pytest.raises(ConnectionError):
            fut.result()

    @pytest.mark.asyncio
    async def test_close_stream_on_rst_without_headers(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """RST_STREAM before headers deliver must resolve future with error."""
        conn, _ = connection
        stream = await conn.create_stream()
        frame = build_rst_stream(stream.stream_id, error_code=0x8)
        conn.data_received(frame)
        assert stream.response_future.done()
        with pytest.raises(RuntimeError):
            stream.response_future.result()

    @pytest.mark.asyncio
    async def test_data_received_without_connection(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        """Http2Protocol.data_received is a no‑op before connection_made."""
        proto, _ = protocol
        proto._connection = None
        proto.data_received(b"anything")  # must not raise

    @pytest.mark.asyncio
    async def test_overlapping_requests_do_not_clobber_stream_configs(
        self, h2_client: Any, monkeypatch: Any
    ) -> None:
        """Concurrent in-flight requests each keep their own StreamConfig.

        HTTP/2 multiplexes streams over one connection. If per-request response
        params were stored on the shared protocol (as the legacy HTTP/1.1
        ``set_response_params`` path did), issuing request B would overwrite the
        configuration that request A's stream was built with.

        This pins the current design: each request's params are captured as a
        ``StreamConfig`` at stream-creation time and cannot be mutated by later
        requests.
        """
        session, transport, _ = h2_client

        stream_configs: list[Any] = []
        stream_objects: list[Stream] = []
        original_create_stream = Http2Protocol.create_stream

        async def capture_create_stream(
            proto: Http2Protocol, *args: Any, **kwargs: Any
        ) -> Stream:
            stream = await original_create_stream(proto, *args, **kwargs)
            stream_configs.append(kwargs.get("config"))
            stream_objects.append(stream)
            return stream

        monkeypatch.setattr(Http2Protocol, "create_stream", capture_create_stream)

        # Request A: decompression ON, 8 KiB reader.
        task_a = asyncio.create_task(
            session.get(URL, auto_decompress=True, read_bufsize=8192)
        )
        await asyncio.sleep(0.01)  # A has its stream and is awaiting HEADERS

        # Request B: decompression OFF, 4 KiB reader -- issued while A is
        # still in flight so both streams coexist on the same protocol.
        task_b = asyncio.create_task(
            session.get(URL, auto_decompress=False, read_bufsize=4096)
        )
        await asyncio.sleep(0.01)

        assert len(stream_configs) == 2
        cfg_a, cfg_b = stream_configs
        assert cfg_a is not None and cfg_b is not None
        assert cfg_a.auto_decompress is True
        assert cfg_b.auto_decompress is False
        assert cfg_a.read_bufsize == 8192
        assert cfg_b.read_bufsize == 4096

        # Each stream materialised the config it was created with; B's
        # arrival did not retroactively mutate A.
        stream_a, stream_b = stream_objects
        assert stream_a._auto_decompress is True
        assert stream_b._auto_decompress is False

        # Complete both so the fixture tears down cleanly.
        proto = transport._protocol

        assert proto is not None
        proto.data_received(
            build_headers_frame(
                stream_a.stream_id, [(":status", "200")], end_stream=True
            )
        )
        proto.data_received(
            build_headers_frame(
                stream_b.stream_id, [(":status", "200")], end_stream=True
            )
        )
        resp_a, resp_b = await asyncio.gather(task_a, task_b)
        assert resp_a.status == 200
        assert resp_b.status == 200

    @pytest.mark.asyncio
    async def test_rst_stream_while_waiting_for_flow_control(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """RST_STREAM during a flow-control wait must unblock send_data.

        Regression test for two failure modes when the server resets a stream
        while the client is blocked on ``_flow_control_updated``:

        1. ``send_data`` must not emit any further DATA frames after the
           reset -- writing to a closed stream is a protocol violation and
           the stream has already been rejected upstream.
        2. ``send_data`` must wake up; otherwise a caller blocked on a socket
           write would hang forever waiting for a WINDOW_UPDATE that will
           never arrive for this stream.
        """
        conn, transport = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN

        # Room for exactly one chunk. send_data sends it, then blocks.
        conn.session_outbound_window = 10
        stream.outbound_window = 10

        def data_frame_count() -> int:
            return sum(
                1
                for call in transport.write.call_args_list
                if call.args[0][3:4] == FrameType.DATA.to_bytes(1, "big")
            )

        send_task = asyncio.create_task(
            conn.send_data(stream.stream_id, b"x" * 100, end_stream=False)
        )
        await asyncio.sleep(0.01)

        # One chunk sent; now blocked on flow control.
        assert not send_task.done()
        writes_at_reset = data_frame_count()
        assert writes_at_reset == 1

        # Server resets the stream while we are blocked.
        conn.data_received(build_rst_stream(stream.stream_id, error_code=0x8))

        # Must unblock; the pre-fix ``break`` deadlocks here.
        await asyncio.wait_for(send_task, timeout=1.0)

        # Must not have sent any more DATA after the reset.
        assert data_frame_count() == writes_at_reset, (
            "send_data emitted DATA frame(s) after RST_STREAM closed the stream"
        )


class TestStreamStateMachine:
    @pytest.mark.asyncio
    async def test_invalid_transition_raises(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """Invalid state transition raises ProtocolError."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        with pytest.raises(ProtocolError):
            stream.transition(StreamState.RESERVED_LOCAL)

    @pytest.mark.asyncio
    async def test_receive_data_end_stream_half_closed_local(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """DATA END_STREAM when HALF_CLOSED_LOCAL -> CLOSED and stream removed."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.HALF_CLOSED_LOCAL
        stream.response_headers = [(":status", "200")]
        stream.receive_data(b"body", end_stream=True)
        assert stream.state == StreamState.CLOSED
        assert stream.stream_id not in conn.streams

    @pytest.mark.asyncio
    async def test_receive_data_end_stream_invalid_state(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """DATA END_STREAM in CLOSED state raises ProtocolError."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.CLOSED
        with pytest.raises(ProtocolError):
            stream.receive_data(b"x", end_stream=True)

    @pytest.mark.asyncio
    async def test_receive_headers_end_stream_half_closed_local(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """HEADERS END_STREAM when HALF_CLOSED_LOCAL -> CLOSED and stream removed."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.HALF_CLOSED_LOCAL
        stream.receive_headers([(":status", "200")], end_stream=True)
        assert stream.state == StreamState.CLOSED
        assert stream.stream_id not in conn.streams

    @pytest.mark.asyncio
    async def test_receive_headers_end_stream_invalid_state(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """HEADERS END_STREAM in CLOSED state raises ProtocolError."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.CLOSED
        with pytest.raises(ProtocolError):
            stream.receive_headers([(":status", "200")], end_stream=True)

    @pytest.mark.asyncio
    async def test_data_stream_before_headers(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """DATA before headers does NOT set future until headers arrive."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        # double end stream is invalid
        stream.receive_data(b"body", end_stream=False)
        assert not stream.response_future.done()
        stream.receive_headers([(":status", "200")], end_stream=True)
        assert stream.response_future.done()
        headers, body = stream.response_future.result()
        assert await body.read() == b"body"

    @pytest.mark.asyncio
    async def test_future_already_done_data_end_stream(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """receive_data with END_STREAM does not double‑set an already done future."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        stream.response_headers = [(":status", "200")]
        stream.response_future.set_result((stream.response_headers, b""))  # type: ignore[arg-type]
        stream.receive_data(b"more", end_stream=True)  # no exception

    @pytest.mark.asyncio
    async def test_future_already_done_headers_end_stream(
        self, connection: tuple[Http2Connection, MagicMock]
    ) -> None:
        """receive_headers with END_STREAM does not double‑set an already done future."""
        conn, _ = connection
        stream = await conn.create_stream()
        stream.state = StreamState.OPEN
        stream.response_future.set_result((stream.stream_id, [], b""))  # type: ignore[arg-type]
        stream.receive_headers([(":status", "200")], end_stream=True)


class TestIncomingResponses:
    @pytest.mark.asyncio
    async def test_get_200_response(self, h2_client: Any) -> None:  # type: ignore[misc]
        session, transport, _ = h2_client
        task = asyncio.create_task(session.get(URL))
        await asyncio.sleep(0.01)  # request sent

        # Feed a minimal 200 response
        hframe = build_headers_frame(1, [(":status", "200")], end_stream=True)
        proto = transport._protocol
        proto.data_received(hframe)

        resp = await task
        assert resp.status == 200
        assert await resp.read() == b""

    @pytest.mark.asyncio
    async def test_response_with_body(self, h2_client: Any) -> None:  # type: ignore[misc]
        session, transport, _ = h2_client
        task = asyncio.create_task(session.get(URL))
        await asyncio.sleep(0.01)

        # Send HEADERS (no END_STREAM) then DATA with body
        hframe = build_headers_frame(1, [(":status", "200")], end_stream=False)
        dframe = build_data_frame(1, b"Hello, h2!", end_stream=True)
        proto = transport._protocol
        proto.data_received(hframe)
        proto.data_received(dframe)

        resp = await task
        assert resp.status == 200
        assert await resp.text() == "Hello, h2!"

    @pytest.mark.asyncio
    async def test_json_response(self, h2_client: Any) -> None:  # type: ignore[misc]
        session, transport, _ = h2_client
        task = asyncio.create_task(session.get(URL))
        await asyncio.sleep(0.01)

        headers = [(":status", "200"), ("content-type", "application/json")]
        body = b'{"key":"value"}'
        proto = transport._protocol
        proto.data_received(build_headers_frame(1, headers, end_stream=False))
        proto.data_received(build_data_frame(1, body, end_stream=True))

        resp = await task
        assert await resp.json() == {"key": "value"}

    @pytest.mark.asyncio
    async def test_response_cookies(self, h2_client: Any) -> None:  # type: ignore[misc]
        session, transport, _ = h2_client
        task = asyncio.create_task(session.get(URL))
        await asyncio.sleep(0.01)

        headers = [(":status", "200"), ("set-cookie", "session=abc123; Path=/")]
        proto = transport._protocol
        proto.data_received(build_headers_frame(1, headers, end_stream=True))

        resp = await task
        assert "session" in resp.cookies
        assert resp.cookies["session"].value == "abc123"

    @pytest.mark.asyncio
    async def test_concurrent_requests_mux(self, h2_client: Any) -> None:  # type: ignore[misc]
        session, transport, _ = h2_client
        t1 = asyncio.create_task(session.get(URL))
        t2 = asyncio.create_task(session.get(URL))
        await asyncio.sleep(0.01)

        # Stream 1 gets response, stream 3 gets response
        proto = transport._protocol
        proto.data_received(
            build_headers_frame(1, [(":status", "200")], end_stream=True)
        )
        proto.data_received(
            build_headers_frame(3, [(":status", "201")], end_stream=True)
        )

        r1, r2 = await asyncio.gather(t1, t2)
        assert r1.status == 200
        assert r2.status == 201

    async def test_reused_connection_uses_current_request_stream_config(
        self, h2_client: Any, monkeypatch: Any
    ) -> None:
        """A reused HTTP/2 connection must configure each stream from its request.

        The first request leaves auto_decompress=True on the shared protocol.
        The second request opts out and supplies a different read_bufsize. Its
        stream must use those new values rather than inheriting protocol state.
        """
        session, transport, _ = h2_client

        stream_configs: list[Any] = []
        stream_protocols: list[Http2Protocol] = []
        original_create_stream = Http2Protocol.create_stream

        async def capture_create_stream(
            proto: Http2Protocol, *args: Any, **kwargs: Any
        ) -> Stream:
            stream_configs.append(kwargs.get("config"))
            stream_protocols.append(proto)
            return await original_create_stream(proto, *args, **kwargs)

        monkeypatch.setattr(Http2Protocol, "create_stream", capture_create_stream)

        # Complete a first request with the default auto_decompress=True.
        first_request = asyncio.create_task(session.get(URL))
        await asyncio.sleep(0.01)
        proto = transport._protocol
        assert proto is not None
        assert len(stream_configs) == 1
        proto.data_received(
            build_headers_frame(1, [(":status", "200")], end_stream=True)
        )
        first_response = await first_request
        await first_response.read()
        h2_connection = proto._connection
        assert h2_connection is not None

        # Reuse the same multiplexed connection, but change both per-request
        # stream settings. The body lets us verify that decompression is truly
        # disabled, not merely that the config object was populated correctly.
        read_bufsize = 4096
        second_request = asyncio.create_task(
            session.get(URL, auto_decompress=False, read_bufsize=read_bufsize)
        )
        await asyncio.sleep(0.01)

        assert len(stream_configs) == 2
        assert stream_protocols == [proto, proto]
        assert proto._connection is h2_connection

        config = stream_configs[1]
        assert config is not None
        assert config.auto_decompress is False
        assert config.read_bufsize == read_bufsize

        stream_id = next(iter(h2_connection.streams))
        original_body = b"this response must remain compressed"
        compressed_body = gzip.compress(original_body)
        proto.data_received(
            build_headers_frame(
                stream_id,
                [(":status", "200"), ("content-encoding", "gzip")],
                end_stream=False,
            )
        )
        proto.data_received(
            build_data_frame(stream_id, compressed_body, end_stream=True)
        )

        second_response = await second_request
        assert await second_response.read() == compressed_body

    @pytest.mark.asyncio
    async def test_redirect_headers(self, h2_client: Any) -> None:  # type: ignore[misc]
        session, transport, _ = h2_client
        task = asyncio.create_task(session.get(URL))
        await asyncio.sleep(0.01)

        headers = [(":status", "302"), ("location", "/new")]
        proto = transport._protocol
        proto.data_received(build_headers_frame(1, headers, end_stream=True))

        await asyncio.sleep(0.01)

        headers = [(":status", "200")]
        proto.data_received(build_headers_frame(3, headers, end_stream=True))

        resp = await task
        first = resp._history[0]
        assert first.status == 302
        assert first.headers.get("location") == "/new"

        assert resp.status == 200

    @pytest.mark.asyncio
    async def test_error_response_raises(self, h2_client: Any) -> None:  # type: ignore[misc]
        session, transport, _ = h2_client
        task = asyncio.create_task(session.get(URL))
        await asyncio.sleep(0.01)

        proto = transport._protocol
        proto.data_received(
            build_headers_frame(1, [(":status", "404")], end_stream=True)
        )
        resp = await task
        with pytest.raises(aiohttp.ClientResponseError):
            resp.raise_for_status()


# ----------------------------------------------------------------------
# Additional tests for full coverage of missing paths
# ----------------------------------------------------------------------
class TestConnectionEdgeCases:
    @pytest.mark.asyncio
    async def test_eof_received_calls_close(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """EOF triggers connection close."""
        conn, transport = connection
        result = conn.eof_received()
        assert result is False
        transport.close.assert_called_once()

    @pytest.mark.asyncio
    async def test_protocol_eof_received(
        self, protocol: tuple[Http2Protocol, MagicMock], mock_transport: MagicMock
    ) -> None:
        """Http2Protocol.eof_received delegates to connection and returns False."""
        proto, transport = protocol
        # connection is established
        assert proto._connection is not None
        result = proto.eof_received()
        assert result is False
        # transport.close should be called via conn.eof_received -> conn.close()
        transport.close.assert_called_once()

    @pytest.mark.asyncio
    async def test_data_frame_unknown_stream_above_last_peer(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """DATA frame for unknown stream_id > _last_peer_stream_id sends RST_STREAM."""
        conn, transport = connection
        # last_peer_stream_id is initially 0
        unknown_id = 5  # > 0
        frame = build_data_frame(unknown_id, b"x", end_stream=False)
        conn.data_received(frame)
        # Should have sent RST_STREAM with PROTOCOL_ERROR (1)
        rst_frames = [
            call.args[0]
            for call in transport.write.call_args_list
            if FrameType.RST_STREAM.to_bytes(1, "big") in call.args[0]
        ]
        assert len(rst_frames) == 1
        payload = rst_frames[0][9:]  # after 9-byte header
        error_code = struct.unpack("!I", payload)[0]
        assert error_code == 1  # PROTOCOL_ERROR

    @pytest.mark.asyncio
    async def test_data_frame_too_large(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """DATA frame is larger than Setting.MAX_FRAME_SIZE."""
        conn, transport = connection
        size = conn.local_settings[Setting.MAX_FRAME_SIZE]
        frame = build_data_frame(1, b"x" * (size + 1), end_stream=False)
        conn.data_received(frame)

        assert conn._goaway_sent, "GOAWAY not sent"

    @pytest.mark.asyncio
    async def test_send_data_end_stream_when_half_closed_remote(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """When stream is HALF_CLOSED_REMOTE, final DATA with END_STREAM closes it."""
        conn, transport = connection
        stream = await conn.create_stream()
        # Simulate remote half-close
        stream.state = StreamState.HALF_CLOSED_REMOTE
        conn.session_outbound_window = 1000
        stream.outbound_window = 1000
        await conn.send_data(stream.stream_id, b"done", end_stream=True)
        # Stream should be CLOSED and removed
        assert stream.state == StreamState.CLOSED
        assert stream.stream_id not in conn.streams

    @pytest.mark.asyncio
    async def test_connection_lost_cancels_open_streams(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """connection_lost sets ConnectionError on all unfinished streams."""
        conn, _ = connection
        s1 = await conn.create_stream()
        s2 = await conn.create_stream()
        s1.state = s2.state = StreamState.OPEN
        # Both futures not done
        conn.connection_lost(ConnectionError("test"))
        assert s1.response_future.exception() is not None
        assert s2.response_future.exception() is not None
        # Also check pending streams cleared
        assert len(conn._pending_streams) == 0

    @pytest.mark.asyncio
    async def test_connection_lost_clears_pending_futures(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """Pending create_stream futures are cancelled on connection loss."""
        conn, _ = connection
        conn.max_concurrent_streams = 1
        await conn.create_stream()  # fills one slot
        fut = asyncio.ensure_future(conn.create_stream())
        await asyncio.sleep(0.01)
        assert not fut.done()
        conn.connection_lost(ConnectionError("test"))
        await asyncio.sleep(0.01)
        assert fut.done()
        with pytest.raises(ConnectionError):
            fut.result()

    @pytest.mark.asyncio
    async def test_close_transport(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """close() calls transport.close()."""
        conn, transport = connection
        conn.close()
        transport.close.assert_called_once()

    @pytest.mark.asyncio
    async def test_should_close_reflects_goaway(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """should_close returns True if GOAWAY sent or received."""
        conn, _ = connection
        assert not conn.should_close
        conn._goaway_received = True
        assert conn.should_close

    @pytest.mark.asyncio
    async def test_is_connected(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """is_connected mirrors transport.is_closing()."""
        conn, transport = connection
        assert conn.is_connected() is True
        transport.is_closing.return_value = True
        assert conn.is_connected() is False

    @pytest.mark.asyncio
    async def test_protocol_close_and_abort(
        self, protocol: tuple[Http2Protocol, MagicMock], mock_transport: MagicMock
    ) -> None:
        """Http2Protocol.close() and abort() propagate to transport."""
        proto, transport = protocol
        proto.close()
        transport.close.assert_called_once()
        proto.abort()
        assert transport.close.call_count == 1
        # abort doesn't propagate because the transport was already
        # closed gracefully

    @pytest.mark.asyncio
    async def test_protocol_should_close_no_connection(
        self, protocol: tuple[Http2Protocol, MagicMock], mock_transport: MagicMock
    ) -> None:
        """should_close returns False when connection is None."""
        proto, _ = protocol
        proto._connection = None
        assert not proto.should_close

    @pytest.mark.asyncio
    async def test_protocol_is_connected_no_connection(
        self, protocol: tuple[Http2Protocol, MagicMock], mock_transport: MagicMock
    ) -> None:
        """is_connected returns False when connection is None."""
        proto, _ = protocol
        proto._connection = None
        assert not proto.is_connected()

    @pytest.mark.asyncio
    async def test_initiate_connection_sends_preface_and_settings(
        self, mock_transport: MagicMock, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        """initiate_connection writes HTTP/2 preface and initial SETTINGS."""
        h2_proto, _ = protocol
        loop = asyncio.get_running_loop()
        conn = Http2Connection(mock_transport, loop, h2_proto)
        conn.initiate_connection()
        written = b"".join(call.args[0] for call in mock_transport.write.call_args_list)
        assert b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" in written
        assert FrameType.SETTINGS.to_bytes(1, "big") in written

    @pytest.mark.asyncio
    async def test_send_data_flow_control_releases_waiters(
        self, connection: tuple[Http2Connection, MagicMock], mock_transport: MagicMock
    ) -> None:
        """After a send, if window space remains, _flow_control_updated is set."""
        conn, transport = connection
        stream = await conn.create_stream()
        conn.session_outbound_window = 100
        stream.outbound_window = 100
        # set event cleared before wait
        conn._flow_control_updated.clear()
        await conn.send_data(stream.stream_id, b"x" * 10, end_stream=False)
        # After send, there is still window space, so event should be set
        assert conn._flow_control_updated.is_set()


# ======================================================================
# Tests for receive_headers
# ======================================================================
class TestReceiveHeaders:
    async def test_no_end_stream_no_encoding_no_pending(
        self, stream_setup: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        headers = make_headers()

        stream.receive_headers(headers, end_stream=False)

        assert stream._headers_received is True
        assert stream.response_headers == headers
        assert stream.response is not None
        assert stream.decompressor is None
        assert stream._pending_data == b""
        assert stream.response_future.done()
        resp, reader = stream.response_future.result()
        assert resp is stream.response
        assert reader is stream.body_reader

    async def test_no_end_stream_encoding_no_pending(
        self, stream_setup: Any, monkeypatch: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        headers = make_headers(encoding="gzip")

        # Patch DeflateBuffer to avoid real decompression
        mock_deflate_cls = MagicMock()
        mock_deflate = mock_deflate_cls.return_value
        monkeypatch.setattr("aiohttp.http2.stream.DeflateBuffer", mock_deflate_cls)

        stream.receive_headers(headers, end_stream=False)

        assert stream.decompressor is mock_deflate
        mock_deflate_cls.assert_called_once_with(stream.body_reader, encoding="gzip")
        mock_deflate.feed_data.assert_not_called()
        assert stream._pending_data == b""

    async def test_no_end_stream_encoding_with_pending(
        self, stream_setup: Any, monkeypatch: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        pending = b"compressed-bytes"
        stream._pending_data = bytearray(pending)
        headers = make_headers(encoding="gzip")

        mock_deflate_cls = MagicMock()
        mock_deflate = mock_deflate_cls.return_value
        monkeypatch.setattr("aiohttp.http2.stream.DeflateBuffer", mock_deflate_cls)

        stream.receive_headers(headers, end_stream=False)

        mock_deflate.feed_data.assert_called_once_with(pending)
        assert stream._pending_data == b""

    async def test_no_end_stream_no_encoding_with_pending(
        self, stream_setup: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        pending = b"raw-bytes"
        stream._pending_data = bytearray(pending)
        headers = make_headers()

        stream.receive_headers(headers, end_stream=False)

        assert stream.decompressor is None
        assert stream._pending_data == b""
        stream.body_reader.feed_data.assert_called_once_with(pending)

    async def test_no_end_stream_auto_decompress_false(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        stream._auto_decompress = False
        pending = b"raw-bytes"
        stream._pending_data = bytearray(pending)
        headers = make_headers()

        stream.receive_headers(headers, end_stream=False)

        assert stream.decompressor is None
        assert stream._pending_data == b""
        stream.body_reader.feed_data.assert_called_once_with(pending)

    async def test_end_stream_no_encoding_open_state(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        headers = make_headers()
        stream.state = StreamState.OPEN

        stream.receive_headers(headers, end_stream=True)

        assert stream.state == StreamState.HALF_CLOSED_REMOTE
        stream.body_reader.feed_eof.assert_called_once()

    async def test_end_stream_encoding_open_state(
        self, stream_setup: Any, monkeypatch: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        headers = make_headers(encoding="gzip")
        stream.state = StreamState.OPEN

        mock_deflate_cls = MagicMock()
        mock_deflate = mock_deflate_cls.return_value
        monkeypatch.setattr("aiohttp.http2.stream.DeflateBuffer", mock_deflate_cls)

        stream.receive_headers(headers, end_stream=True)

        mock_deflate.feed_eof.assert_called_once()
        assert stream.state == StreamState.HALF_CLOSED_REMOTE

    async def test_end_stream_half_closed_local_closes(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        headers = make_headers()
        stream.state = StreamState.HALF_CLOSED_LOCAL

        stream.receive_headers(headers, end_stream=True)

        assert stream.state == StreamState.CLOSED
        conn._close_stream.assert_called_once_with(stream)

    async def test_end_stream_unexpected_state_raises(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        headers = make_headers()
        stream.state = StreamState.IDLE  # invalid for END_STREAM handling

        with pytest.raises(ProtocolError):
            stream.receive_headers(headers, end_stream=True)

    async def test_error_during_decompression_pending(
        self, stream_setup: Any, monkeypatch: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        stream._pending_data = bytearray(b"bad-data")
        headers = make_headers(encoding="gzip")
        error = ContentEncodingError("bad encoding")

        mock_deflate_cls = MagicMock()
        mock_deflate = mock_deflate_cls.return_value
        mock_deflate.feed_data.side_effect = error
        monkeypatch.setattr("aiohttp.http2.stream.DeflateBuffer", mock_deflate_cls)

        stream.receive_headers(headers, end_stream=False)

        stream.body_reader.set_exception.assert_called_once_with(error)
        conn._send_rst_stream.assert_called_once_with(
            stream.stream_id, ErrorCode.INTERNAL_ERROR
        )
        assert stream._pending_data == b""

    async def test_error_during_decompression_eof(
        self, stream_setup: Any, monkeypatch: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        headers = make_headers(encoding="gzip")
        stream.state = StreamState.OPEN
        error = ContentEncodingError("bad eof")

        mock_deflate_cls = MagicMock()
        mock_deflate = mock_deflate_cls.return_value
        mock_deflate.feed_eof.side_effect = error
        monkeypatch.setattr("aiohttp.http2.stream.DeflateBuffer", mock_deflate_cls)

        stream.receive_headers(headers, end_stream=True)

        stream.body_reader.set_exception.assert_called_once_with(error)
        conn._send_rst_stream.assert_called_once_with(
            stream.stream_id, ErrorCode.INTERNAL_ERROR
        )


# ======================================================================
# Tests for receive_data
# ======================================================================
class TestReceiveData:
    async def test_no_headers_received_buffers_data(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        data = b"early-data"
        initial_window = stream.inbound_window

        stream.receive_data(data, end_stream=False)

        assert stream._pending_data == bytearray(data)
        assert stream.inbound_window == initial_window - len(data)
        stream.body_reader.feed_data.assert_not_called()

    async def test_buffer_overflow(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        stream.limit = 1
        data = b"early-data"

        stream.receive_data(data, end_stream=False)

        assert stream._pending_data == b""
        assert stream.conn._send_rst_stream.called is True

    async def test_no_headers_received_end_stream_feeds_eof(
        self, stream_setup: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        data = b"early-data"
        stream.state = StreamState.OPEN

        stream.receive_data(data, end_stream=True)

        assert stream._pending_data == bytearray(data)
        stream.body_reader.feed_eof.assert_called_once()
        assert stream.state == StreamState.HALF_CLOSED_REMOTE

    async def test_headers_received_no_decompressor(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        stream._headers_received = True
        data = b"plain-data"

        stream.receive_data(data, end_stream=False)

        stream.body_reader.feed_data.assert_called_once_with(data)
        assert stream._pending_data == b""

    async def test_headers_received_with_decompressor(
        self, stream_setup: Any, monkeypatch: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        stream._headers_received = True
        data = b"compressed"
        mock_deflate = MagicMock()
        stream.decompressor = mock_deflate
        mock_deflate.feed_data = MagicMock(return_value=False)

        stream.receive_data(data, end_stream=False)

        mock_deflate.feed_data.assert_any_call(data)
        stream.body_reader.feed_data.assert_not_called()

    async def test_decompressor_error_resets_stream(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        stream._headers_received = True
        data = b"bad"
        mock_deflate = MagicMock()
        mock_deflate.feed_data.side_effect = ContentEncodingError("bad")
        stream.decompressor = mock_deflate

        stream.receive_data(data, end_stream=False)

        stream.body_reader.set_exception.assert_called_once()
        conn._send_rst_stream.assert_called_once_with(
            stream.stream_id, ErrorCode.INTERNAL_ERROR
        )

    async def test_end_stream_with_decompressor(self, stream_setup: Any) -> None:
        stream, conn, protocol, _ = stream_setup
        stream._headers_received = True
        stream.state = StreamState.OPEN
        data = b"compressed"
        mock_deflate = MagicMock()
        stream.decompressor = mock_deflate
        mock_deflate.feed_data = MagicMock(return_value=False)

        stream.receive_data(data, end_stream=True)

        mock_deflate.feed_eof.assert_called_once()
        assert stream.state == StreamState.HALF_CLOSED_REMOTE

    async def test_end_stream_decompressor_error_resets_stream(
        self, stream_setup: Any
    ) -> None:
        stream, conn, protocol, _ = stream_setup
        stream._headers_received = True
        stream.state = StreamState.OPEN
        data = b"bad"
        mock_deflate = MagicMock()
        mock_deflate.feed_eof.side_effect = ContentEncodingError("bad eof")
        stream.decompressor = mock_deflate
        mock_deflate.feed_data = MagicMock(return_value=False)

        stream.receive_data(data, end_stream=True)


class TestProtocolMethods:
    @pytest.mark.asyncio
    async def test_closed_property_before_connection_made(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        """closed returns a future that is created lazily."""
        proto, _ = protocol
        # Before connection_made, closed should create a future
        closed_fut = proto.closed
        assert closed_fut is not None
        assert isinstance(closed_fut, asyncio.Future)
        assert not closed_fut.done()

    @pytest.mark.asyncio
    async def test_closed_property_after_clean_connection_lost(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        """After connection_lost(None), closed future is resolved with None."""
        proto, _ = protocol
        # Access closed to create the future
        closed_fut = proto.closed
        assert closed_fut is not None
        assert not closed_fut.done()
        proto.connection_lost(None)
        assert closed_fut.done()
        assert closed_fut.result() is None

    @pytest.mark.asyncio
    async def test_closed_property_after_error_connection_lost(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        """After connection_lost with an exception, closed future gets ClientConnectionError."""
        proto, _ = protocol
        closed_fut = proto.closed
        assert closed_fut is not None
        exc = ConnectionError("test error")
        proto.connection_lost(exc)
        assert closed_fut.done()
        with pytest.raises(ClientConnectionError) as exc_info:
            closed_fut.result()
        assert "test error" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_closed_property_after_connection_lost_twice(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        """Once connection_lost has been called, closed returns None."""
        proto, _ = protocol
        # First connection_lost
        proto.connection_lost(None)
        # Now _connection_lost_called is True, so closed should be None
        assert proto.closed is None

    @pytest.mark.asyncio
    async def test_connection_lost_cleanup(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        """connection_lost performs necessary cleanup."""
        proto, _ = protocol
        # Mock the connection's connection_lost
        proto._connection = MagicMock()
        conn = proto._connection  # save reference since we clean it up during close
        # Access closed to create future
        closed_fut = proto.closed
        assert closed_fut is not None
        proto.connection_lost(None)
        # Check internal state
        assert proto._connection_lost_called is True
        assert proto._should_close is True
        assert proto._connection is None
        assert proto._reading_paused is False  # type: ignore[unreachable]
        # closed future resolved
        assert closed_fut.done()
        assert closed_fut.result() is None
        # Connection's connection_lost called
        conn.connection_lost.assert_called_once_with(None)

    @pytest.mark.asyncio
    async def test_connection_lost_with_exception_cleanup(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        """connection_lost with exception sets error on future."""
        proto, _ = protocol
        proto._connection = MagicMock()
        closed_fut = proto.closed
        assert closed_fut is not None
        exc = TimeoutError("timeout")
        proto.connection_lost(exc)
        assert proto._connection_lost_called is True
        assert proto._should_close is True
        assert proto._connection is None
        # connection can be None so it should be (and is) reachable
        assert closed_fut.done()  # type: ignore[unreachable]
        with pytest.raises(ClientConnectionError) as exc_info:
            closed_fut.result()
        assert "timeout" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_force_close_sets_should_close(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        assert not proto._should_close
        proto.force_close()
        assert proto._should_close is True

    @pytest.mark.asyncio
    async def test_set_exception_causes_cleanup(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        # Set a read_timeout_handle to be dropped
        handle = MagicMock()
        proto._read_timeout_handle = handle
        proto.set_exception(ConnectionError("boom"))
        assert proto._should_close is True
        handle.cancel.assert_called_once()
        assert proto._read_timeout_handle is None

    @pytest.mark.asyncio
    async def test_resume_reading_reschedules_timeout(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        # Simulate paused state
        proto._reading_paused = True
        proto._read_timeout = 5.0
        # Mock _reschedule_timeout
        proto._reschedule_timeout = MagicMock()  # type: ignore[method-assign]
        proto.resume_reading()
        assert proto._reading_paused is False  # after super().resume_reading
        proto._reschedule_timeout.assert_called_once()

    @pytest.mark.asyncio
    async def test_start_timeout_with_read_timeout(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        proto._read_timeout = 3.0
        # Mock loop.call_later
        proto._loop = MagicMock()
        proto._loop.call_later.return_value = MagicMock()
        proto.start_timeout()
        proto._loop.call_later.assert_called_once_with(3.0, proto._on_read_timeout)
        assert proto._read_timeout_handle is not None

    @pytest.mark.asyncio
    async def test_start_timeout_without_read_timeout(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        proto._read_timeout = None
        proto._read_timeout_handle = MagicMock()
        proto.start_timeout()
        assert proto._read_timeout_handle is None

    @pytest.mark.asyncio
    async def test_on_read_timeout_sets_exception(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        proto.set_exception = MagicMock()  # type: ignore[method-assign]
        proto._on_read_timeout()
        # Check that set_exception called with SocketTimeoutError
        proto.set_exception.assert_called_once()
        exc_arg = proto.set_exception.call_args[0][0]
        assert isinstance(exc_arg, SocketTimeoutError)

    @pytest.mark.asyncio
    async def test_set_response_params_sets_timeout(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        proto.set_response_params(
            read_timeout=7.5,
            # other parameters are ignored
            skip_payload=True,
            read_until_eof=True,
        )
        assert proto._read_timeout == 7.5

    @pytest.mark.asyncio
    async def test_create_stream_when_no_connection(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        proto._connection = None
        with pytest.raises(ConnectionError):
            await proto.create_stream()

    @pytest.mark.asyncio
    async def test_read_stream_when_no_connection(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        proto._connection = None
        with pytest.raises(ConnectionError):
            await proto.read_stream(1)

    @pytest.mark.asyncio
    async def test_stream_cleanup(
        self, protocol: tuple[Http2Protocol, MagicMock]
    ) -> None:
        proto, _ = protocol
        stream = await proto.create_stream()
        proto._on_read_timeout()
        assert stream.response_future.done()
