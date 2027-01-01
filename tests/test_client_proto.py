import asyncio
import gzip
from unittest import mock

import pytest
from multidict import CIMultiDict
from pytest_mock import MockerFixture
from yarl import URL

from aiohttp import http
from aiohttp.abc import AbstractStreamWriter
from aiohttp.client_exceptions import (
    ClientOSError,
    ClientPayloadError,
    ServerDisconnectedError,
    SocketTimeoutError,
)
from aiohttp.client_proto import ResponseHandler
from aiohttp.client_reqrep import ClientResponse
from aiohttp.helpers import DEFAULT_CHUNK_SIZE, TimerNoop
from aiohttp.http_parser import HttpParser, RawResponseMessage
from aiohttp.streams import StreamReader


async def test_force_close() -> None:
    """Ensure that the force_close method sets the should_close attribute to True.

    This is used externally in aiodocker
    https://github.com/aio-libs/aiodocker/issues/920
    """
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.force_close()
    assert proto.should_close


async def test_oserror() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    transport = mock.Mock()
    proto.connection_made(transport)
    proto.connection_lost(OSError())

    assert proto.should_close
    assert isinstance(proto.exception(), ClientOSError)


async def test_pause_resume_on_error() -> None:
    parser = mock.create_autospec(HttpParser, spec_set=True, instance=True)
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto._parser = parser
    transport = mock.Mock()
    proto.connection_made(transport)

    proto.pause_reading()
    assert proto._reading_paused

    proto.resume_reading()
    assert not proto._reading_paused


async def test_client_proto_bad_message() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    transport = mock.Mock()
    proto.connection_made(transport)
    proto.set_response_params()

    proto.data_received(b"HTTP\r\n\r\n")
    assert proto.should_close
    assert transport.close.called
    assert isinstance(proto.exception(), http.HttpProcessingError)


async def test_uncompleted_message() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    transport = mock.Mock()
    proto.connection_made(transport)
    proto.set_response_params(read_until_eof=True)

    proto.data_received(
        b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://python.org/"
    )
    proto.connection_lost(None)

    exc = proto.exception()
    assert isinstance(exc, ServerDisconnectedError)
    assert isinstance(exc.message, RawResponseMessage)
    assert exc.message.code == 301
    assert dict(exc.message.headers) == {"Location": "http://python.org/"}


async def test_data_received_after_close() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    transport = mock.Mock()
    proto.connection_made(transport)
    proto.set_response_params(read_until_eof=True)
    proto.close()
    assert transport.close.called
    transport.close.reset_mock()
    proto.data_received(b"HTTP\r\n\r\n")
    assert proto.should_close
    assert not transport.close.called
    assert isinstance(proto.exception(), http.HttpProcessingError)


async def test_multiple_responses_one_byte_at_a_time() -> None:
    loop = asyncio.get_running_loop()
    proto = ResponseHandler(loop=loop)
    proto.connection_made(mock.Mock())
    conn = mock.Mock(protocol=proto)
    proto.set_response_params(read_until_eof=True)

    for _ in range(2):
        messages = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\ncd"
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nef"
        )
        for i in range(len(messages)):
            proto.data_received(messages[i : i + 1])

        expected = [b"ab", b"cd", b"ef"]
        url = URL("http://def-cl-resp.org")
        for payload in expected:
            response = ClientResponse(
                "get",
                url,
                writer=mock.Mock(),
                continue100=None,
                timer=TimerNoop(),
                traces=[],
                loop=loop,
                session=mock.Mock(),
                request_headers=CIMultiDict[str](),
                original_url=url,
                stream_writer=mock.create_autospec(
                    AbstractStreamWriter, spec_set=True, instance=True
                ),
            )
            await response.start(conn)
            assert await response.read() == payload


async def test_unexpected_exception_during_data_received() -> None:
    loop = asyncio.get_running_loop()
    proto = ResponseHandler(loop=loop)

    class PatchableHttpResponseParser(http.HttpResponseParser):
        """Subclass of HttpResponseParser to make it patchable."""

    with mock.patch(
        "aiohttp.client_proto.HttpResponseParser", PatchableHttpResponseParser
    ):
        proto.connection_made(mock.Mock())
        conn = mock.Mock(protocol=proto)
        proto.set_response_params(read_until_eof=True)
        proto.data_received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab")
        url = URL("http://def-cl-resp.org")
        response = ClientResponse(
            "get",
            url,
            writer=mock.Mock(),
            continue100=None,
            timer=TimerNoop(),
            traces=[],
            loop=loop,
            session=mock.Mock(),
            request_headers=CIMultiDict[str](),
            original_url=url,
            stream_writer=mock.create_autospec(
                AbstractStreamWriter, spec_set=True, instance=True
            ),
        )
        await response.start(conn)
        assert await response.read() == b"ab"
        with mock.patch.object(proto._parser, "feed_data", side_effect=ValueError):
            proto.data_received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\ncd")

    assert isinstance(proto.exception(), http.HttpProcessingError)


async def test_base_exception_during_data_received_closes_transport() -> None:
    loop = asyncio.get_running_loop()
    proto = ResponseHandler(loop=loop)

    class PatchableHttpResponseParser(http.HttpResponseParser):
        """Subclass of HttpResponseParser to make it patchable."""

    with mock.patch(
        "aiohttp.client_proto.HttpResponseParser", PatchableHttpResponseParser
    ):
        transport = mock.create_autospec(
            asyncio.Transport, spec_set=True, instance=True
        )
        proto.connection_made(transport)
        proto.set_response_params(read_until_eof=True)
        # Prime the parser so feed_data has been called once with valid data.
        proto.data_received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab")
        transport.close.reset_mock()

        with mock.patch.object(
            proto._parser, "feed_data", side_effect=asyncio.CancelledError
        ):
            with pytest.raises(asyncio.CancelledError):
                proto.data_received(b"more")

        assert transport.close.called


async def test_client_protocol_readuntil_eof() -> None:
    loop = asyncio.get_running_loop()
    proto = ResponseHandler(loop=loop)
    transport = mock.Mock()
    proto.connection_made(transport)
    conn = mock.Mock()
    conn.protocol = proto

    proto.data_received(b"HTTP/1.1 200 Ok\r\n\r\n")

    url = URL("http://def-cl-resp.org")
    response = ClientResponse(
        "get",
        url,
        writer=mock.Mock(),
        continue100=None,
        timer=TimerNoop(),
        traces=[],
        loop=loop,
        session=mock.Mock(),
        request_headers=CIMultiDict[str](),
        original_url=url,
        stream_writer=mock.create_autospec(
            AbstractStreamWriter, spec_set=True, instance=True
        ),
    )
    proto.set_response_params(read_until_eof=True)
    await response.start(conn)

    assert not response.content.is_eof()

    proto.data_received(b"0000")
    data = await response.content.readany()
    assert data == b"0000"

    proto.data_received(b"1111")
    data = await response.content.readany()
    assert data == b"1111"

    proto.connection_lost(None)
    assert response.content.is_eof()


async def test_empty_data() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.data_received(b"")

    # do nothing


async def test_schedule_timeout() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.set_response_params(read_timeout=1)
    assert proto._read_timeout_handle is None
    proto.start_timeout()
    assert proto._read_timeout_handle is not None


async def test_drop_timeout() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.set_response_params(read_timeout=1)
    proto.start_timeout()
    assert proto._read_timeout_handle is not None
    proto._drop_timeout()
    assert proto._read_timeout_handle is None


async def test_reschedule_timeout() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.set_response_params(read_timeout=1)
    proto.start_timeout()
    assert proto._read_timeout_handle is not None
    h = proto._read_timeout_handle
    proto._reschedule_timeout()
    assert proto._read_timeout_handle is h


async def test_early_read_timeout_reschedules_to_latest_deadline() -> None:
    loop = asyncio.get_running_loop()
    proto = _upgraded_proto(loop, mock.Mock())
    proto.read_timeout = 1
    first_handle, second_handle = mock.Mock(), mock.Mock()
    first_handle.when.return_value = 11
    second_handle.when.return_value = 11.5
    with mock.patch.object(loop, "time", side_effect=[10, 10.5, 11, 12]):
        with mock.patch.object(
            loop, "call_later", side_effect=[first_handle, second_handle]
        ) as schedule:
            proto.start_timeout()
            proto.data_received(b"received")
            first_callback = schedule.call_args.args[1]
            first_callback()

            assert proto._read_timeout_handle is second_handle
            schedule.assert_called_with(0.5, proto._on_read_timeout)
            second_callback = proto._on_read_timeout
            second_callback()

    assert isinstance(proto.exception(), SocketTimeoutError)
    assert proto._read_timeout_handle is None


async def test_read_timeout_reuses_timer_on_receive() -> None:
    loop = asyncio.get_running_loop()
    proto = _upgraded_proto(loop, mock.Mock())
    proto.read_timeout = 1
    first_handle = mock.Mock()
    first_handle.when.return_value = 11
    with mock.patch.object(loop, "time", side_effect=[10, 10.25, 10.5]):
        with mock.patch.object(
            loop, "call_later", return_value=first_handle
        ) as schedule:
            proto.start_timeout()
            proto.data_received(b"first")
            proto.data_received(b"second")

    assert proto._read_timeout_handle is first_handle
    assert schedule.call_count == 1
    first_handle.cancel.assert_not_called()
    assert proto._read_timeout_deadline == 11.5


async def test_read_timeout_change_applies_on_next_receive() -> None:
    loop = asyncio.get_running_loop()
    proto = _upgraded_proto(loop, mock.Mock())
    proto.read_timeout = 1
    handle = mock.Mock()
    handle.when.return_value = 11
    with mock.patch.object(loop, "time", side_effect=[10, 10.5]):
        with mock.patch.object(loop, "call_later", return_value=handle) as schedule:
            proto.start_timeout()
            proto.read_timeout = 2

            assert proto._read_timeout_handle is handle
            assert proto._read_timeout_deadline == 11

            proto.data_received(b"after change")

    assert proto._read_timeout_handle is handle
    assert proto._read_timeout_deadline == 12.5
    assert schedule.call_count == 1


async def test_shortened_read_timeout_replaces_later_timer() -> None:
    loop = asyncio.get_running_loop()
    proto = _upgraded_proto(loop, mock.Mock())
    proto.read_timeout = 10
    first_handle, second_handle = mock.Mock(), mock.Mock()
    first_handle.when.return_value = 20
    second_handle.when.return_value = 11.5
    with mock.patch.object(loop, "time", side_effect=[10, 10.5]):
        with mock.patch.object(
            loop, "call_later", side_effect=[first_handle, second_handle]
        ) as schedule:
            proto.start_timeout()
            proto.read_timeout = 1
            proto.data_received(b"after shortening")

    assert first_handle.cancel.call_count == 1
    assert proto._read_timeout_handle is second_handle
    assert proto._read_timeout_deadline == 11.5
    schedule.assert_called_with(1, proto._on_read_timeout)


@pytest.mark.parametrize("has_payload", (False, True))
async def test_resume_reading_restarts_timeout_for_incomplete_response(
    has_payload: bool,
) -> None:
    loop = asyncio.get_running_loop()
    proto = ResponseHandler(loop=loop)
    transport = mock.create_autospec(asyncio.Transport, spec_set=True, instance=True)
    proto.connection_made(transport)
    proto.set_response_params(read_timeout=30)
    parser = mock.create_autospec(HttpParser, spec_set=True, instance=True)
    parser.feed_data.return_value = ([], False, b"")
    proto._parser = parser
    if has_payload:
        proto._payload = StreamReader(proto, limit=100, loop=loop)
    try:
        proto.start_timeout()
        proto.pause_reading()
        paused_handle = proto._read_timeout_handle
        assert paused_handle is None

        proto.resume_reading()

        assert not proto._reading_paused
        assert proto._read_timeout_handle is not None
        assert not proto._read_timeout_handle.cancelled()
    finally:
        proto.close()


async def test_reading_buffered_payload_preserves_active_timeout() -> None:
    loop = asyncio.get_running_loop()
    proto = ResponseHandler(loop=loop)
    transport = mock.create_autospec(asyncio.Transport, spec_set=True, instance=True)
    proto.connection_made(transport)
    proto.set_response_params(read_timeout=30)
    try:
        proto.start_timeout()
        # Half of the body has arrived; the peer still owes the rest.
        proto.data_received(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nbody")
        _, payload = await proto.read()
        handle = proto._read_timeout_handle
        assert handle is not None
        deadline = handle.when()

        # Consuming buffered data is not progress by the peer.
        assert await payload.read(4) == b"body"

        assert not payload.is_eof()
        assert proto._read_timeout_handle is handle
        assert not handle.cancelled()
        assert handle.when() == deadline
    finally:
        proto.close()


async def test_eof_received() -> None:
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.set_response_params(read_timeout=1)
    proto.start_timeout()
    assert proto._read_timeout_handle is not None
    proto.eof_received()
    assert proto._read_timeout_handle is None


async def test_connection_lost_sets_transport_to_none(mocker: MockerFixture) -> None:
    """Ensure that the transport is set to None when the connection is lost.

    This ensures the writer knows that the connection is closed.
    """
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.connection_made(mocker.Mock())
    assert proto.transport is not None

    proto.connection_lost(OSError())

    assert proto.transport is None


async def test_connection_lost_exception_is_marked_retrieved() -> None:
    """Test that connection_lost properly handles exceptions without warnings."""
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.connection_made(mock.Mock())

    # Access closed property before connection_lost to ensure future is created
    closed_future = proto.closed
    assert closed_future is not None

    # Simulate an SSL shutdown timeout error
    ssl_error = TimeoutError("SSL shutdown timed out")
    proto.connection_lost(ssl_error)

    # Verify the exception was set on the closed future
    assert closed_future.done()
    exc = closed_future.exception()
    assert exc is not None
    assert "Connection lost: SSL shutdown timed out" in str(exc)
    assert exc.__cause__ is ssl_error


async def test_closed_property_lazy_creation() -> None:
    """Test that closed future is created lazily."""
    proto = ResponseHandler(loop=asyncio.get_running_loop())

    # Initially, the closed future should not be created
    assert proto._closed is None

    # Accessing the property should create the future
    closed_future = proto.closed
    assert closed_future is not None
    assert isinstance(closed_future, asyncio.Future)
    assert not closed_future.done()

    # Subsequent access should return the same future
    assert proto.closed is closed_future


async def test_closed_property_after_connection_lost() -> None:
    """Test that closed property returns None after connection_lost if never accessed."""
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.connection_made(mock.Mock())

    # Don't access proto.closed before connection_lost
    proto.connection_lost(None)

    # After connection_lost, closed should return None if it was never accessed
    assert proto.closed is None


async def test_abort() -> None:
    """Test the abort() method."""
    proto = ResponseHandler(loop=asyncio.get_running_loop())

    # Create a mock transport
    transport = mock.Mock()
    proto.connection_made(transport)

    # Set up some state
    proto._payload = mock.Mock()

    # Mock _drop_timeout method using patch.object
    with mock.patch.object(proto, "_drop_timeout") as mock_drop_timeout:
        # Call abort
        proto.abort()

        # Verify transport.abort() was called
        transport.abort.assert_called_once()

        # Verify cleanup
        assert proto.transport is None
        assert proto._payload is None
        assert proto._exception is None  # type: ignore[unreachable]
        mock_drop_timeout.assert_called_once()


async def test_abort_without_transport() -> None:
    """Test abort() when transport is None."""
    proto = ResponseHandler(loop=asyncio.get_running_loop())

    # Mock _drop_timeout method using patch.object
    with mock.patch.object(proto, "_drop_timeout") as mock_drop_timeout:
        # Call abort without transport
        proto.abort()

        # Should not raise and should still clean up
        assert proto._exception is None
        mock_drop_timeout.assert_not_called()


@pytest.mark.parametrize(
    ("connection", "expected"),
    [(b"upgrade, keep-alive", True), (b"keep-alive", False)],
)
async def test_response_start_records_upgrade(
    connection: bytes, expected: bool
) -> None:
    """ClientResponse.start() preserves the parser's Connection upgrade flag."""
    loop = asyncio.get_running_loop()
    proto = ResponseHandler(loop=loop)
    proto.connection_made(mock.Mock())
    conn = mock.Mock(protocol=proto)
    proto.set_response_params(read_until_eof=True)
    proto.data_received(
        b"HTTP/1.1 101 Switching Protocols\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: " + connection + b"\r\n\r\n"
    )

    url = URL("http://ws-upgrade.org")
    response = ClientResponse(
        "get",
        url,
        writer=mock.Mock(),
        continue100=None,
        timer=TimerNoop(),
        traces=[],
        loop=loop,
        session=mock.Mock(),
        request_headers=CIMultiDict[str](),
        original_url=url,
        stream_writer=mock.create_autospec(
            AbstractStreamWriter, spec_set=True, instance=True
        ),
    )
    await response.start(conn)
    assert response._upgraded is expected
    response.close()


def _upgraded_proto(
    loop: asyncio.AbstractEventLoop,
    transport: mock.Mock,
    read_bufsize: int = DEFAULT_CHUNK_SIZE,
) -> ResponseHandler:
    """A protocol that has completed the upgrade but has no parser installed."""
    proto = ResponseHandler(loop=loop)
    proto.connection_made(transport)
    proto.set_response_params(read_bufsize=read_bufsize)
    proto._upgraded = True
    return proto


def _failed_proto(
    loop: asyncio.AbstractEventLoop, transport: mock.Mock
) -> ResponseHandler:
    """An upgraded protocol whose reader has reported a protocol error."""
    proto = _upgraded_proto(loop, transport)
    parser = mock.Mock()
    parser.feed_data.return_value = (False, b"")
    proto.set_parser(parser, mock.Mock())
    parser.feed_data.return_value = (True, b"")
    proto.data_received(b"bad frame")
    return proto


async def test_websocket_parser_error_discards_later_data() -> None:
    """A WebSocket protocol error drops what follows instead of buffering it.

    EOF is only ever reported for a protocol error, and the connection stays
    upgraded, so without this the peer can stream unbounded data into ``_tail``.
    """
    transport = mock.Mock()
    proto = _failed_proto(asyncio.get_running_loop(), transport)

    assert proto._payload_parser_failed

    # The peer keeps streaming; none of it is kept.
    proto.data_received(b"x" * 65536)
    assert proto._tail == b""
    transport.close.assert_not_called()
    transport.pause_reading.assert_not_called()


async def test_parser_error_while_draining_tail_discards_data() -> None:
    """A parser that errors on the drained tail still discards what follows.

    The bad frame usually arrives with the handshake, so it is already in
    ``_tail`` when ``set_parser()`` runs and the error fires during the drain
    rather than on a later read.
    """
    transport = mock.Mock()
    proto = _upgraded_proto(asyncio.get_running_loop(), transport)
    proto._tail = b"bad frame"

    parser = mock.Mock()
    parser.feed_data.return_value = (True, b"")
    proto.set_parser(parser, mock.Mock())

    assert proto.should_close
    assert proto._payload_parser_failed
    proto.data_received(b"y" * 65536)
    assert proto._tail == b""
    transport.close.assert_not_called()


@pytest.mark.parametrize("parser_eof", [False, True])
async def test_tail_bounded_until_parser_is_installed(parser_eof: bool) -> None:
    """Data buffered before ``set_parser()`` pauses reading, and always resumes.

    An await after the 101, such as a tracing callback doing I/O, holds off
    ``set_parser()`` while the peer keeps sending, so this buffer needs a bound.
    The resume must happen whether the parser then accepts the drained bytes or
    fails on them, or the transport is left paused with nothing to restart it.
    """
    transport = mock.Mock()
    proto = _upgraded_proto(asyncio.get_running_loop(), transport, read_bufsize=1024)

    proto.data_received(b"x" * 2048)
    transport.pause_reading.assert_called_once_with()

    parser = mock.Mock()
    parser.feed_data.return_value = (parser_eof, b"")
    proto.set_parser(parser, mock.Mock())

    assert not proto._buffer_paused
    transport.resume_reading.assert_called_once_with()
    # Whatever arrives next is parsed or discarded, never accumulated.
    proto.data_received(b"z" * 65536)
    assert proto._tail == b""


async def test_drain_elsewhere_does_not_lift_the_tail_pause() -> None:
    """A resume from elsewhere must not lift the pause the tail bound took.

    ``WebSocketDataQueue`` and ``StreamReader`` both call ``resume_reading()``
    as they drain. Nothing would re-arm the bound afterwards, since it checks
    ``_buffer_paused``, so the peer could refill the buffer it paused for.
    """
    transport = mock.Mock()
    proto = _upgraded_proto(asyncio.get_running_loop(), transport, read_bufsize=1024)
    proto.read_timeout = 30
    proto.data_received(b"x" * 2048)
    transport.pause_reading.assert_called_once_with()

    proto.pause_reading()
    proto.resume_reading()

    assert proto._buffer_paused
    assert not proto._reading_paused
    transport.resume_reading.assert_not_called()
    assert proto._read_timeout_handle is None
    proto.close()


async def test_discarded_data_does_not_hold_off_the_read_timeout() -> None:
    """Bytes dropped after a protocol error are not progress.

    Rescheduling on them would let a peer flood a dead connection forever
    without ``sock_read`` ever reaping it.
    """
    transport = mock.Mock()
    proto = _upgraded_proto(asyncio.get_running_loop(), transport)
    parser = mock.Mock()
    parser.feed_data.return_value = (False, b"")
    proto.set_parser(parser, mock.Mock())
    parser.feed_data.return_value = (True, b"")
    proto.data_received(b"bad frame")
    assert proto._payload_parser_failed

    with mock.patch.object(proto, "_reschedule_timeout") as reschedule:
        proto.data_received(b"x" * 65536)

    reschedule.assert_not_called()


async def test_tail_resume_leaves_the_timeout_stopped_for_another_pause() -> None:
    """Draining the tail must not restart sock_read for someone else's pause.

    The drain runs through ``data_received()``, which reschedules, so the
    resume has to undo that while the queue still holds the transport.
    """
    transport = mock.Mock()
    proto = _upgraded_proto(asyncio.get_running_loop(), transport, read_bufsize=1024)
    proto.read_timeout = 30
    proto.data_received(b"x" * 2048)
    transport.pause_reading.assert_called_once_with()

    # What WebSocketDataQueue does when it hits its high-water mark.
    proto.pause_reading()

    parser = mock.Mock()
    parser.feed_data.return_value = (False, b"")
    proto.set_parser(parser, mock.Mock())

    assert proto._reading_paused
    assert proto._read_timeout_handle is None
    transport.resume_reading.assert_not_called()


async def test_drain_that_refills_the_tail_stays_paused() -> None:
    """A drain that cannot empty the buffer must leave the bound in force.

    ``set_response_params()`` drains through ``data_received()``, which can
    hand an upgraded tail straight back to the buffer it came from.
    """
    transport = mock.Mock()
    proto = _upgraded_proto(asyncio.get_running_loop(), transport, read_bufsize=1024)
    proto.read_timeout = 30
    proto.data_received(b"x" * 2048)
    transport.pause_reading.assert_called_once_with()

    # No parser is installed, so the drain feeds the tail back to itself.
    proto._drain_tail()

    assert proto._tail == b"x" * 2048
    assert proto._buffer_paused
    transport.resume_reading.assert_not_called()
    # The drain restarted sock_read on the way through; the pause is ours.
    assert proto._read_timeout_handle is None


async def test_drain_that_completes_a_response_leaves_the_clock_stopped() -> None:
    """Resuming must not revive a timeout the drain deliberately dropped.

    ``data_received()`` owns the read clock: it stops it when a response
    completes with no body. Re-arming here would leave ``sock_read`` running
    against a connection with nothing outstanding.
    """
    transport = mock.Mock()
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.connection_made(transport)
    # A peer that speaks before the request fills the tail past the bound.
    proto._read_bufsize = 64
    proto.data_received(b"z" * 128)
    assert proto._buffer_paused

    # The drain then parses a complete, body-less response out of that tail.
    proto._tail = b"HTTP/1.1 204 No Content\r\n\r\n"
    proto.set_response_params(read_timeout=30)

    assert proto._read_timeout_handle is None


async def test_drain_leaves_the_clock_stopped_for_a_flow_control_pause() -> None:
    """The drain restarts sock_read; any hold on the transport must stop it.

    The tail bound is not the only reason reading can be held, so the rule is
    about the transport rather than about which pause the drain just lifted.
    """
    transport = mock.Mock()
    proto = _upgraded_proto(asyncio.get_running_loop(), transport)
    proto.read_timeout = 30
    proto._tail = b"frames"
    # Held by flow control rather than the bound, so nothing here lifts it.
    proto._reading_paused = True

    parser = mock.Mock()
    parser.feed_data.return_value = (False, b"")
    proto.set_parser(parser, mock.Mock())

    assert proto._read_timeout_handle is None


async def test_truncated_compressed_body_fails_a_waiting_reader() -> None:
    """A reader parked on the body is failed when the terminating chunk errors.

    The final chunk arrives on its own, so the body's truncated-stream check
    fires while a reader waits in ``readany()``. The parser drops its payload
    reference there and ``connection_lost()`` then has nothing left to
    complete, so unless the error reaches the body first that reader waits
    for the whole read timeout, or forever when timeouts are disabled.
    """
    proto = ResponseHandler(loop=asyncio.get_running_loop())
    proto.connection_made(
        mock.create_autospec(asyncio.Transport, spec_set=True, instance=True)
    )
    proto.set_response_params()

    # Cutting the gzip trailer leaves the data decodable but the stream short.
    truncated = gzip.compress(b"Hello, world! " * 4)[:-8]
    proto.data_received(
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Content-Encoding: gzip\r\n"
        b"\r\n" + b"%x\r\n" % len(truncated) + truncated + b"\r\n"
    )
    _, payload = await proto.read()
    assert await payload.readany() == b"Hello, world! " * 4

    reader = asyncio.create_task(payload.readany())
    await asyncio.sleep(0)
    assert not reader.done()

    proto.data_received(b"0\r\n\r\n")
    proto.connection_lost(None)

    with pytest.raises(ClientPayloadError):
        await asyncio.wait_for(reader, 1)
