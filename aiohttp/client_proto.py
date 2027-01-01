import asyncio
from collections.abc import Callable
from contextlib import suppress
from typing import Protocol

from ._websocket.reader import WebSocketDataQueue
from .base_protocol import BaseProtocol
from .client_exceptions import (
    ClientConnectionError,
    ClientOSError,
    ClientPayloadError,
    ServerDisconnectedError,
    SocketTimeoutError,
)
from .helpers import (
    _EXC_SENTINEL,
    DEFAULT_CHUNK_SIZE,
    EMPTY_BODY_STATUS_CODES,
    BaseTimerContext,
    ErrorableProtocol,
    set_exception,
    set_result,
)
from .http import HttpResponseParser, RawResponseMessage, WebSocketReader
from .http_exceptions import HttpProcessingError
from .streams import EMPTY_PAYLOAD, DataQueue, StreamReader


class _Payload(ErrorableProtocol, Protocol):
    def is_eof(self) -> bool: ...


class ResponseHandler(BaseProtocol, DataQueue[tuple[RawResponseMessage, StreamReader]]):
    """Helper class to adapt between Protocol and StreamReader."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        BaseProtocol.__init__(self, loop=loop, parser=None)
        DataQueue.__init__(self, loop)

        self._should_close = False

        self._payload: _Payload | None = None
        self._skip_payload = False
        self._payload_parser: WebSocketReader | None = None
        self._data_received_cb: Callable[[], None] | None = None

        self._timer = None
        self._tail = b""
        self._payload_parser_failed = False
        self._read_bufsize = DEFAULT_CHUNK_SIZE

        self._read_timeout: float | None = None
        self._read_timeout_handle: asyncio.TimerHandle | None = None
        self._read_timeout_deadline: float | None = None

        self._timeout_ceil_threshold: float | None = 5

        self._closed: None | asyncio.Future[None] = None
        self._connection_lost_called = False

    @property
    def closed(self) -> None | asyncio.Future[None]:
        """Future that is set when the connection is closed.

        This property returns a Future that will be completed when the connection
        is closed. The Future is created lazily on first access to avoid creating
        futures that will never be awaited.

        Returns:
            - A Future[None] if the connection is still open or was closed after
              this property was accessed
            - None if connection_lost() was already called before this property
              was ever accessed (indicating no one is waiting for the closure)
        """
        if self._closed is None and not self._connection_lost_called:
            self._closed = self._loop.create_future()
        return self._closed

    @property
    def upgraded(self) -> bool:
        return self._upgraded

    @property
    def should_close(self) -> bool:
        return bool(
            self._should_close
            or (self._payload is not None and not self._payload.is_eof())
            or self._upgraded
            or self._exception is not None
            or self._payload_parser is not None
            or self._buffer
            or self._tail
        )

    def force_close(self) -> None:
        self._should_close = True

    def close(self) -> None:
        self._exception = None  # Break cyclic references
        transport = self.transport
        if transport is not None:
            transport.close()
            self.transport = None
            self._payload = None
            self._drop_timeout()

    def abort(self) -> None:
        self._exception = None  # Break cyclic references
        transport = self.transport
        if transport is not None:
            transport.abort()
            self.transport = None
            self._payload = None
            self._drop_timeout()

    def is_connected(self) -> bool:
        return self.transport is not None and not self.transport.is_closing()

    def connection_lost(self, exc: BaseException | None) -> None:
        self._connection_lost_called = True
        self._drop_timeout()

        original_connection_error = exc
        reraised_exc = original_connection_error

        connection_closed_cleanly = original_connection_error is None

        if self._closed is not None:
            # If someone is waiting for the closed future,
            # we should set it to None or an exception. If
            # self._closed is None, it means that
            # connection_lost() was called already
            # or nobody is waiting for it.
            if connection_closed_cleanly:
                set_result(self._closed, None)
            else:
                assert original_connection_error is not None
                set_exception(
                    self._closed,
                    ClientConnectionError(
                        f"Connection lost: {original_connection_error !s}",
                    ),
                    original_connection_error,
                )

        if self._payload_parser is not None:
            with suppress(Exception):  # FIXME: log this somehow?
                self._payload_parser.feed_eof()

        uncompleted = None
        if self._parser is not None:
            try:
                uncompleted = self._parser.feed_eof()
            except Exception as underlying_exc:
                if self._payload is not None:
                    client_payload_exc_msg = (
                        f"Response payload is not completed: {underlying_exc !r}"
                    )
                    if not connection_closed_cleanly:
                        client_payload_exc_msg = (
                            f"{client_payload_exc_msg !s}. "
                            f"{original_connection_error !r}"
                        )
                    set_exception(
                        self._payload,
                        ClientPayloadError(client_payload_exc_msg),
                        underlying_exc,
                    )

        if not self.is_eof():
            if isinstance(original_connection_error, OSError):
                reraised_exc = ClientOSError(*original_connection_error.args)
            if connection_closed_cleanly:
                reraised_exc = ServerDisconnectedError(uncompleted)
            # assigns self._should_close to True as side effect,
            # we do it anyway below
            underlying_non_eof_exc = (
                _EXC_SENTINEL
                if connection_closed_cleanly
                else original_connection_error
            )
            assert underlying_non_eof_exc is not None
            assert reraised_exc is not None
            self.set_exception(reraised_exc, underlying_non_eof_exc)

        self._should_close = True
        self._parser = None
        self._payload = None
        self._payload_parser = None
        self._payload_parser_failed = False
        self._reading_paused = False
        self._buffer_paused = False

        super().connection_lost(reraised_exc)

    def eof_received(self) -> None:
        # should call parser.feed_eof() most likely
        self._drop_timeout()

    def pause_reading(self) -> None:
        super().pause_reading()
        self._drop_timeout()

    def resume_reading(self, resume_parser: bool = True) -> None:
        was_paused = self._reading_paused
        super().resume_reading(resume_parser)
        # Resuming buffered parsing can reach EOF or pause reading again.
        # sock_read measures the peer, so it stays stopped in either case.
        if (
            was_paused
            and not self._reading_paused
            and not self._buffer_paused
            and (self._payload is None or not self._payload.is_eof())
        ):
            self._reschedule_timeout()

    def _drain_tail(self) -> None:
        if self._tail:
            data, self._tail = self._tail, b""
            self.data_received(data)
        # Tested empty-first so a read_bufsize of 0 cannot wedge the connection.
        still_bound = bool(self._tail) and len(self._tail) >= self._read_bufsize
        if self._buffer_paused and not still_bound:
            self._resume_reading_for_buffer()
        if self._reading_paused or self._buffer_paused:
            # The drain restarted sock_read through data_received(); anything
            # still holding the transport means it stays stopped.
            self._drop_timeout()

    def set_exception(
        self,
        exc: type[BaseException] | BaseException,
        exc_cause: BaseException = _EXC_SENTINEL,
    ) -> None:
        self._should_close = True
        self._drop_timeout()
        super().set_exception(exc, exc_cause)

    def set_parser(
        self,
        parser: WebSocketReader,
        payload: WebSocketDataQueue,
        data_received_cb: Callable[[], None] | None = None,
    ) -> None:
        self._payload = payload
        self._payload_parser = parser
        self._data_received_cb = data_received_cb

        self._drop_timeout()

        self._drain_tail()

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
        self._skip_payload = skip_payload

        self._read_bufsize = read_bufsize
        self._read_timeout = read_timeout

        self._timeout_ceil_threshold = timeout_ceil_threshold

        self._parser = HttpResponseParser(
            self,
            self._loop,
            read_bufsize,
            timer=timer,
            payload_exception=ClientPayloadError,
            response_with_body=not skip_payload,
            read_until_eof=read_until_eof,
            auto_decompress=auto_decompress,
            max_line_size=max_line_size,
            max_field_size=max_field_size,
            max_headers=max_headers,
        )

        self._drain_tail()

    def _drop_timeout(self) -> None:
        if self._read_timeout_handle is not None:
            self._read_timeout_handle.cancel()
            self._read_timeout_handle = None
        self._read_timeout_deadline = None

    def _reschedule_timeout(self) -> None:
        timeout = self._read_timeout
        if timeout:
            deadline = self._loop.time() + timeout
            self._read_timeout_deadline = deadline
            handle = self._read_timeout_handle
            if handle is not None and handle.when() <= deadline:
                return

            if handle is not None:
                handle.cancel()
                self._read_timeout_handle = None

            self._read_timeout_handle = self._loop.call_later(
                timeout, self._on_read_timeout
            )
        else:
            self._drop_timeout()

    def start_timeout(self) -> None:
        self._reschedule_timeout()

    @property
    def read_timeout(self) -> float | None:
        return self._read_timeout

    @read_timeout.setter
    def read_timeout(self, read_timeout: float | None) -> None:
        self._read_timeout = read_timeout

    def _on_read_timeout(self) -> None:
        self._read_timeout_handle = None
        deadline = self._read_timeout_deadline
        assert deadline is not None
        remaining = deadline - self._loop.time()
        if remaining > 0:
            self._read_timeout_handle = self._loop.call_later(
                remaining, self._on_read_timeout
            )
            return

        exc = SocketTimeoutError("Timeout on reading data from socket")
        self.set_exception(exc)
        if self._payload is not None:
            set_exception(self._payload, exc)

    def data_received(self, data: bytes) -> None:
        if self._payload_parser_failed:
            # Dropped, not closed on, so queued messages stay answerable and
            # the peer's FIN still arrives. Discarded bytes are not progress,
            # so they must not hold off sock_read either.
            return

        # If no data, then we are resuming decompression. We haven't received
        # data from the socket, so we can avoid the reschedule overhead.
        if data:
            self._reschedule_timeout()

        # custom payload parser - currently always WebSocketReader
        if self._payload_parser is not None:
            if self._data_received_cb is not None:
                self._data_received_cb()
            # WebSocketReader signals EOF only for a protocol error, never
            # for a clean close, and has already put the error on the queue.
            protocol_error, _ = self._payload_parser.feed_data(data)
            if protocol_error:
                self._payload = None
                self._payload_parser = None
                self._payload_parser_failed = True
            return

        if self._upgraded or self._parser is None:
            # i.e. websocket connection, websocket parser is not set yet
            self._tail += data
            # Nothing drains this until set_parser() runs, and an await
            # after the 101 can hold that off; stop reading instead.
            # Tested non-empty so a read_bufsize of 0 cannot pause on nothing.
            if (
                not self._buffer_paused
                and self._tail
                and len(self._tail) >= self._read_bufsize
            ):
                self._pause_reading_for_buffer()
                # sock_read measures the peer; this pause is ours.
                self._drop_timeout()
            return

        # parse http messages
        try:
            messages, upgraded, tail = self._parser.feed_data(data)
        except BaseException as underlying_exc:
            if self.transport is not None:
                # connection.release() could be called BEFORE
                # data_received(), the transport is already
                # closed in this case
                self.transport.close()
            if not isinstance(underlying_exc, Exception):
                raise
            # should_close is True after the call
            if isinstance(underlying_exc, HttpProcessingError):
                exc = HttpProcessingError(
                    code=underlying_exc.code,
                    message=underlying_exc.message,
                    headers=underlying_exc.headers,
                )
            else:
                exc = HttpProcessingError()
            self.set_exception(exc, underlying_exc)
            return

        self._upgraded = upgraded

        payload: StreamReader | None = None
        for message, payload in messages:
            if message.should_close:
                self._should_close = True

            self._payload = payload

            if self._skip_payload or message.code in EMPTY_BODY_STATUS_CODES:
                self.feed_data((message, EMPTY_PAYLOAD))
            else:
                self.feed_data((message, payload))

        if payload is not None:
            # new message(s) was processed
            # register timeout handler unsubscribing
            # either on end-of-stream or immediately for
            # EMPTY_PAYLOAD
            if payload is not EMPTY_PAYLOAD:
                payload.on_eof(self._drop_timeout)
            else:
                self._drop_timeout()

        if upgraded and tail:
            self.data_received(tail)
