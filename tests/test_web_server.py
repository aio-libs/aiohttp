import asyncio
import gc
import logging
import os
import socket
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from typing import Any, NoReturn
from unittest import mock

import pytest

from aiohttp import client, web
from aiohttp.http import StreamWriter
from aiohttp.http_exceptions import BadHttpMethod, BadStatusLine
from aiohttp.pytest_plugin import AiohttpClient, AiohttpRawServer, AiohttpServer


async def test_simple_server(aiohttp_raw_server, aiohttp_client) -> None:
    async def handler(request):
        return web.Response(text=str(request.rel_url))

    server = await aiohttp_raw_server(handler)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to")
    assert resp.status == 200
    txt = await resp.text()
    assert txt == "/path/to"


@pytest.mark.parametrize("read_body", (True, False), ids=("read", "unread"))
async def test_keepalive_releases_request_state(
    aiohttp_raw_server: AiohttpRawServer, aiohttp_client: AiohttpClient, read_body: bool
) -> None:
    """An idle connection should release the previous request's objects."""
    refs: dict[str, weakref.ReferenceType[object]] = {}

    async def handler(request: web.BaseRequest) -> web.Response:
        if read_body:
            await request.read()
        else:
            # Wait for the whole body without consuming the buffered bytes.
            await request.content.wait_eof()
            assert not request.content.at_eof()

        response = web.Response(text="ok")
        refs["request"] = weakref.ref(request)
        refs["response"] = weakref.ref(response)
        # StreamReader itself does not support weak references.
        refs["payload buffer"] = weakref.ref(request.content._buffer)
        return response

    server = await aiohttp_raw_server(handler)
    cli = await aiohttp_client(server)  # type: ignore[var-annotated]
    for count in (1, 2):
        resp = await cli.post("/", data=b"x" * 65536)
        assert await resp.text() == "ok"
        await asyncio.sleep(0)
        gc.collect()
        (connection,) = server.handler.connections
        assert connection._request_count == count
        assert not [name for name, ref in refs.items() if ref() is not None]


@pytest.mark.parametrize("lingering_time", (0.0, 0.05))
async def test_incomplete_body_ends_keepalive(
    aiohttp_raw_server: AiohttpRawServer, lingering_time: float
) -> None:
    """An early response must close the connection if the body never arrives."""

    async def handler(request: web.BaseRequest) -> web.Response:
        return web.Response(text="ok")

    server = await aiohttp_raw_server(handler, lingering_time=lingering_time)
    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\n")
        await writer.drain()
        # Reading through EOF verifies the server didn't wait for another request.
        response = await asyncio.wait_for(reader.read(), timeout=5)
        assert response.startswith(b"HTTP/1.1 200 ")
        assert response.endswith(b"\r\n\r\nok")
    finally:
        writer.close()
        await writer.wait_closed()


async def test_unsupported_upgrade(
    aiohttp_raw_server: AiohttpRawServer, aiohttp_client: AiohttpClient
) -> None:
    # don't fail if a client probes for an unsupported protocol upgrade
    # https://github.com/aio-libs/aiohttp/issues/6446#issuecomment-999032039
    async def handler(request: web.Request):
        return web.Response(body=await request.read())

    upgrade_headers = {"Connection": "Upgrade", "Upgrade": "unsupported_proto"}
    server = await aiohttp_raw_server(handler)
    cli = await aiohttp_client(server)
    test_data = b"Test"
    resp = await cli.post("/path/to", data=test_data, headers=upgrade_headers)
    assert resp.status == 200
    data = await resp.read()
    assert data == test_data


async def test_raw_server_not_http_exception(aiohttp_raw_server, aiohttp_client):
    exc = RuntimeError("custom runtime error")

    async def handler(request):
        raise exc

    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger, debug=False)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to")
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/plain")

    txt = await resp.text()
    assert txt.startswith("500 Internal Server Error")
    assert "Traceback" not in txt

    logger.exception.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )


async def test_raw_server_logs_invalid_method_with_loop_debug(
    aiohttp_raw_server: AiohttpRawServer,
    aiohttp_client: AiohttpClient,
    loop: asyncio.AbstractEventLoop,
) -> None:
    exc = BadHttpMethod(b"\x16\x03\x03\x01F\x01".decode(), "error")

    async def handler(request: web.BaseRequest) -> NoReturn:
        raise exc

    loop = asyncio.get_event_loop()
    loop.set_debug(True)
    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to")
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/plain")

    txt = await resp.text()
    assert "Traceback (most recent call last):\n" in txt

    # BadHttpMethod should be logged as debug
    # on the first request since the client may
    # be probing for TLS/SSL support which is
    # expected to fail
    logger.debug.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )
    logger.debug.reset_mock()

    # Now make another connection to the server
    # to make sure that the exception is logged
    # at debug on a second fresh connection
    cli2 = await aiohttp_client(server)
    resp = await cli2.get("/path/to")
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/plain")
    # BadHttpMethod should be logged as debug
    # on the first request since the client may
    # be probing for TLS/SSL support which is
    # expected to fail
    logger.debug.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )


async def test_raw_server_logs_invalid_method_without_loop_debug(
    aiohttp_raw_server: AiohttpRawServer,
    aiohttp_client: AiohttpClient,
    loop: asyncio.AbstractEventLoop,
) -> None:
    exc = BadHttpMethod(b"\x16\x03\x03\x01F\x01".decode(), "error")

    async def handler(request: web.BaseRequest) -> NoReturn:
        raise exc

    loop = asyncio.get_event_loop()
    loop.set_debug(False)
    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger, debug=False)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to")
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/plain")

    txt = await resp.text()
    assert "Traceback (most recent call last):\n" not in txt

    # BadHttpMethod should be logged as debug
    # on the first request since the client may
    # be probing for TLS/SSL support which is
    # expected to fail
    logger.debug.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )


async def test_raw_server_logs_invalid_method_second_request(
    aiohttp_raw_server: AiohttpRawServer,
    aiohttp_client: AiohttpClient,
    loop: asyncio.AbstractEventLoop,
) -> None:
    exc = BadHttpMethod(b"\x16\x03\x03\x01F\x01".decode(), "error")
    request_count = 0

    async def handler(request: web.BaseRequest) -> web.Response:
        nonlocal request_count
        request_count += 1
        if request_count == 2:
            raise exc
        return web.Response()

    loop = asyncio.get_event_loop()
    loop.set_debug(False)
    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to")
    assert resp.status == 200
    resp = await cli.get("/path/to")
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/plain")
    # BadHttpMethod should be logged as an exception
    # if its not the first request since we know
    # that the client already was speaking HTTP
    logger.exception.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )


async def test_raw_server_logs_bad_status_line_as_exception(
    aiohttp_raw_server: AiohttpRawServer,
    aiohttp_client: AiohttpClient,
    loop: asyncio.AbstractEventLoop,
) -> None:
    exc = BadStatusLine(b"\x16\x03\x03\x01F\x01".decode(), "error")

    async def handler(request: web.BaseRequest) -> NoReturn:
        raise exc

    loop = asyncio.get_event_loop()
    loop.set_debug(False)
    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger, debug=False)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to")
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/plain")

    txt = await resp.text()
    assert "Traceback (most recent call last):\n" not in txt

    logger.exception.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )


async def test_raw_server_handler_timeout(
    aiohttp_raw_server: AiohttpRawServer, aiohttp_client: AiohttpClient
) -> None:
    loop = asyncio.get_event_loop()
    loop.set_debug(True)
    exc = asyncio.TimeoutError("error")

    async def handler(request):
        raise exc

    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to")
    assert resp.status == 504

    await resp.text()
    logger.debug.assert_called_with("Request handler timed out.", exc_info=exc)


async def test_raw_server_do_not_swallow_exceptions(aiohttp_raw_server, aiohttp_client):
    async def handler(request):
        raise asyncio.CancelledError()

    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger)
    cli = await aiohttp_client(server)

    with pytest.raises(client.ServerDisconnectedError):
        await cli.get("/path/to")

    logger.debug.assert_called_with("Ignored premature client disconnection")


async def test_raw_server_does_not_swallow_base_exceptions(
    aiohttp_raw_server: AiohttpRawServer, aiohttp_client: AiohttpClient
) -> None:
    class UnexpectedException(BaseException):
        """Dummy base exception."""

    async def handler(request: web.BaseRequest) -> NoReturn:
        raise UnexpectedException()

    loop = asyncio.get_event_loop()
    loop.set_debug(True)
    server = await aiohttp_raw_server(handler)
    cli = await aiohttp_client(server)

    with pytest.raises(client.ServerDisconnectedError):
        await cli.get("/path/to", timeout=client.ClientTimeout(10))


@pytest.mark.parametrize(
    ("exc_type", "logged"),
    (
        (
            asyncio.CancelledError,
            mock.call.debug("Ignored premature client disconnection"),
        ),
        (RuntimeError, mock.call.exception("Unhandled exception", exc_info=mock.ANY)),
    ),
    ids=("cancelled", "unhandled"),
)
async def test_raw_server_exception_in_write_eof(
    exc_type: type[BaseException],
    logged: mock._Call,
    aiohttp_raw_server: AiohttpRawServer,
    aiohttp_client: AiohttpClient,
) -> None:
    class MyResponse(web.Response):
        async def write_eof(self, data: bytes = b"") -> NoReturn:
            raise exc_type("error")

    async def handler(request: web.BaseRequest) -> MyResponse:
        resp = MyResponse(text=str(request.rel_url))
        return resp

    loop = asyncio.get_running_loop()
    loop.set_debug(True)
    logger = mock.create_autospec(logging.Logger, spec_set=True, instance=True)
    server = await aiohttp_raw_server(handler, logger=logger)
    cli = await aiohttp_client(server)

    with pytest.raises(client.ServerDisconnectedError):
        await cli.get("/path/to")

    assert logged in logger.mock_calls


@pytest.mark.parametrize(
    "compressed", (True, False), ids=("compressed", "uncompressed")
)
@pytest.mark.parametrize("keeps_writing", (True, False))
async def test_write_cancelled_in_handler(
    compressed: bool,
    keeps_writing: bool,
    aiohttp_client: AiohttpClient,
    slow_executor: ThreadPoolExecutor,
) -> None:
    sent = 0
    transports: list[asyncio.Transport | None] = []

    async def handler(request: web.Request) -> web.StreamResponse:
        nonlocal sent
        transports.append(request.transport)
        resp = web.StreamResponse()
        if compressed:
            resp.enable_compression(web.ContentCoding.gzip)
        writer = await resp.prepare(request)
        if compressed:
            assert isinstance(writer, StreamWriter)
            assert writer._compress is not None
            writer._compress._executor = slow_executor
        chunk = os.urandom(65536)
        with suppress(TimeoutError):
            async with asyncio.timeout(0):
                # Compression yields to the executor straight away. Without it,
                # nothing yields to the event loop until writing is paused.
                while True:
                    sent += len(chunk)
                    await resp.write(chunk)
        if keeps_writing:
            with suppress(ConnectionResetError):
                # Large enough to need another drain.
                sent += len(chunk) * 2
                await resp.write(chunk * 2)
        return resp

    async def ping(request: web.Request) -> web.Response:
        transports.append(request.transport)
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    app.router.add_get("/ping", ping)
    # Without decompression a corrupt body would be read without complaint.
    cli = await aiohttp_client(app, auto_decompress=False)

    async with cli.get("/") as resp:
        assert resp.status == 200
        if compressed:
            with pytest.raises(client.ClientPayloadError):
                await resp.read()
        else:
            assert len(await resp.read()) == sent
    async with cli.get("/ping") as resp:
        assert resp.status == 200

    cancelled, following = transports
    assert (cancelled is following) is not compressed


async def test_raw_server_not_http_exception_debug(
    aiohttp_raw_server: AiohttpRawServer, aiohttp_client: AiohttpClient
) -> None:
    exc = RuntimeError("custom runtime error")

    async def handler(request):
        raise exc

    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger, debug=True)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to")
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/plain")

    txt = await resp.text()
    assert "Traceback (most recent call last):\n" in txt

    logger.exception.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )


async def test_raw_server_html_exception(aiohttp_raw_server, aiohttp_client):
    exc = RuntimeError("custom runtime error")

    async def handler(request):
        raise exc

    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger, debug=False)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to", headers={"Accept": "text/html"})
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/html")

    txt = await resp.text()
    assert txt == (
        "<html><head><title>500 Internal Server Error</title></head><body>\n"
        "<h1>500 Internal Server Error</h1>\n"
        "Server got itself in trouble\n"
        "</body></html>\n"
    )

    logger.exception.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )


async def test_raw_server_html_exception_debug(aiohttp_raw_server, aiohttp_client):
    exc = RuntimeError("custom runtime error")

    async def handler(request):
        raise exc

    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger, debug=True)
    cli = await aiohttp_client(server)
    resp = await cli.get("/path/to", headers={"Accept": "text/html"})
    assert resp.status == 500
    assert resp.headers["Content-Type"].startswith("text/html")

    txt = await resp.text()
    assert txt.startswith(
        "<html><head><title>500 Internal Server Error</title></head><body>\n"
        "<h1>500 Internal Server Error</h1>\n"
        "<h2>Traceback:</h2>\n"
        "<pre>Traceback (most recent call last):\n"
    )

    logger.exception.assert_called_with(
        "Error handling request from %s", cli.host, exc_info=exc
    )


async def test_handler_cancellation(unused_port_socket: socket.socket) -> None:
    event = asyncio.Event()
    sock = unused_port_socket
    port = sock.getsockname()[1]

    async def on_request(_: web.Request) -> web.Response:
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            event.set()
            raise
        else:
            raise web.HTTPInternalServerError()

    app = web.Application()
    app.router.add_route("GET", "/", on_request)

    runner = web.AppRunner(app, handler_cancellation=True)
    await runner.setup()

    site = web.SockSite(runner, sock=sock)

    await site.start()
    try:
        assert runner.server.handler_cancellation, "Flag was not propagated"

        async with client.ClientSession(
            timeout=client.ClientTimeout(total=0.1)
        ) as sess:
            with pytest.raises(asyncio.TimeoutError):
                await sess.get(f"http://127.0.0.1:{port}/")

        with suppress(asyncio.TimeoutError):
            await asyncio.wait_for(event.wait(), timeout=1)
        assert event.is_set(), "Request handler hasn't been cancelled"
    finally:
        await asyncio.gather(runner.shutdown(), site.stop())


async def test_no_handler_cancellation(unused_port_socket: socket.socket) -> None:
    timeout_event = asyncio.Event()
    done_event = asyncio.Event()
    sock = unused_port_socket
    port = sock.getsockname()[1]
    started = False

    async def on_request(_: web.Request) -> web.Response:
        nonlocal started
        started = True
        await asyncio.wait_for(timeout_event.wait(), timeout=5)
        done_event.set()
        return web.Response()

    app = web.Application()
    app.router.add_route("GET", "/", on_request)

    runner = web.AppRunner(app)
    await runner.setup()

    site = web.SockSite(runner, sock=sock)

    await site.start()
    try:
        async with client.ClientSession(
            timeout=client.ClientTimeout(total=0.2)
        ) as sess:
            with pytest.raises(asyncio.TimeoutError):
                await sess.get(f"http://127.0.0.1:{port}/")
        await asyncio.sleep(0.1)
        timeout_event.set()

        with suppress(asyncio.TimeoutError):
            await asyncio.wait_for(done_event.wait(), timeout=1)
        assert started
        assert done_event.is_set()
    finally:
        await asyncio.gather(runner.shutdown(), site.stop())


async def test_response_returned_after_cancelled_prepare(
    aiohttp_client: AiohttpClient, slow_executor: ThreadPoolExecutor
) -> None:
    """Test a handler that returns a response whose prepare() was cancelled.

    The cancelled attempt wrote no headers, so the response must not count as
    prepared, or the peer gets a body with no status line or headers on a
    connection that is then reused.
    """
    body_thread_size = 1024
    body = b"answer" * body_thread_size
    transports: list[asyncio.Transport | None] = []

    async def handler(request: web.Request) -> web.Response:
        transports.append(request.transport)
        resp = web.Response(
            body=body, zlib_executor_size=body_thread_size, zlib_executor=slow_executor
        )
        resp.enable_compression(web.ContentCoding.gzip)
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0):
                await resp.prepare(request)
        return resp

    async def ping(request: web.Request) -> web.Response:
        transports.append(request.transport)
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    app.router.add_get("/ping", ping)
    cli = await aiohttp_client(app)

    async with cli.get("/") as resp:
        assert resp.status == 200
        assert resp.headers["Content-Encoding"] == "gzip"
        assert await resp.read() == body
    async with cli.get("/ping") as resp:
        assert resp.status == 200

    cancelled, reused = transports
    assert cancelled is reused


@pytest.mark.parametrize("compress", (False, True))
async def test_raw_server_error_page_after_failed_prepare(
    compress: bool, aiohttp_raw_server: AiohttpRawServer, aiohttp_client: AiohttpClient
) -> None:
    """Test the error page sent after prepare() failed on a streaming response.

    The failed response had already set the writer up for its own body, which
    must not carry over to the error page that is sent instead.
    """
    # disable debug mode not to print traceback
    asyncio.get_running_loop().set_debug(False)

    async def handler(request: web.BaseRequest) -> web.StreamResponse:
        resp = web.StreamResponse(headers={"X-Injected": "a\r\nb"})
        if compress:
            resp.enable_compression(web.ContentCoding.gzip)
        await resp.prepare(request)
        assert False

    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger, debug=False)
    cli = await aiohttp_client(server)  # type: ignore[var-annotated]
    resp = await cli.get("/path/to")
    assert resp.status == 500
    txt = await resp.text()
    assert txt == "500 Internal Server Error\n\nServer got itself in trouble"


@pytest.mark.parametrize("leftover", ("chunked", "compressed", "length"))
async def test_other_response_after_failed_prepare(
    leftover: str, aiohttp_client: AiohttpClient
) -> None:
    """Test a handler that sends another response after prepare() failed.

    The failed response had already set the writer up for its own body, which
    must not carry over, or the response sent instead is chunked, compressed
    or cut short like it on a connection that is then reused.
    """
    transports: list[asyncio.Transport | None] = []
    failures = [RuntimeError("signal failed")]

    async def on_prepare(request: web.Request, response: web.StreamResponse) -> None:
        if failures:
            raise failures.pop()

    async def handler(request: web.Request) -> web.StreamResponse:
        transports.append(request.transport)
        failed = web.StreamResponse()
        if leftover == "compressed":
            failed.enable_compression(web.ContentCoding.gzip)
        elif leftover == "length":
            failed.content_length = 2
        with pytest.raises(RuntimeError, match="signal failed"):
            await failed.prepare(request)

        if leftover != "length":
            return web.Response(text="fallback")
        # Only an explicitly chunked response does not set a length of its own.
        resp = web.StreamResponse()
        resp.enable_chunked_encoding()
        await resp.prepare(request)
        await resp.write(b"fallback")
        return resp

    async def ping(request: web.Request) -> web.Response:
        transports.append(request.transport)
        return web.Response()

    app = web.Application()
    app.on_response_prepare.append(on_prepare)
    app.router.add_get("/", handler)
    app.router.add_get("/ping", ping)
    cli = await aiohttp_client(app)

    async with cli.get("/") as resp:
        assert resp.status == 200
        assert await resp.text() == "fallback"
    async with cli.get("/ping") as resp:
        assert resp.status == 200

    first, reused = transports
    assert first is reused


@pytest.mark.parametrize("compress", (False, True))
async def test_raw_server_error_page_after_abandoned_response(
    compress: bool, aiohttp_raw_server: AiohttpRawServer, aiohttp_client: AiohttpClient
) -> None:

    async def handler(request: web.BaseRequest) -> NoReturn:
        resp = web.Response(text="abandoned")
        resp.enable_chunked_encoding()
        if compress:
            resp.enable_compression(web.ContentCoding.gzip)
        await resp.prepare(request)
        raise RuntimeError("handler failed")

    logger = mock.Mock()
    server = await aiohttp_raw_server(handler, logger=logger)
    cli = await aiohttp_client(server)  # type: ignore[var-annotated]
    resp = await cli.get("/path/to")
    assert resp.status == 500
    txt = await resp.text()
    # Whether a traceback follows depends on the debug mode.
    assert txt.startswith("500 Internal Server Error\n\n")


@pytest.mark.parametrize("leftover", ("chunked", "compressed", "length"))
async def test_other_response_after_abandoned_response(
    leftover: str, aiohttp_client: AiohttpClient
) -> None:
    transports: list[asyncio.Transport | None] = []

    async def handler(request: web.Request) -> web.StreamResponse:
        transports.append(request.transport)
        abandoned = web.Response(text="ab")
        if leftover != "length":
            abandoned.enable_chunked_encoding()
        if leftover == "compressed":
            abandoned.enable_compression(web.ContentCoding.gzip)
        await abandoned.prepare(request)

        if leftover != "length":
            return web.Response(text="fallback")
        # Only an explicitly chunked response does not set a length of its own.
        resp = web.StreamResponse()
        resp.enable_chunked_encoding()
        await resp.prepare(request)
        await resp.write(b"fallback")
        return resp

    async def ping(request: web.Request) -> web.Response:
        transports.append(request.transport)
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    app.router.add_get("/ping", ping)
    cli = await aiohttp_client(app)

    async with cli.get("/") as resp:
        assert resp.status == 200
        assert await resp.text() == "fallback"
    async with cli.get("/ping") as resp:
        assert resp.status == 200

    first, reused = transports
    assert first is reused


@pytest.mark.parametrize("raises", (True, False))
async def test_raw_server_other_response_after_started_response(
    raises: bool, aiohttp_raw_server: AiohttpRawServer, aiohttp_client: AiohttpClient
) -> None:
    async def handler(request: web.BaseRequest) -> web.StreamResponse:
        resp = web.StreamResponse(headers={"Content-Length": "4"})
        await resp.prepare(request)
        if raises:
            raise web.HTTPBadRequest()
        return web.Response()

    logger = mock.create_autospec(logging.Logger, spec_set=True, instance=True)
    server = await aiohttp_raw_server(handler, logger=logger)
    cli = await aiohttp_client(server)  # type: ignore[var-annotated]
    async with cli.get("/path/to") as resp:
        assert resp.status == 200
        # The other response must not be sent as the body.
        with pytest.raises(client.ClientPayloadError):
            await resp.read()

    logger.exception.assert_called_with("Unhandled exception", exc_info=mock.ANY)


async def test_no_future_warning_on_disconnect_during_backpressure(
    aiohttp_server: AiohttpServer,
) -> None:
    loop = asyncio.get_running_loop()
    exc_handler_calls: list[dict[str, Any]] = []
    original_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, ctx: exc_handler_calls.append(ctx))
    protocol = None

    async def handler(request: web.Request) -> NoReturn:
        nonlocal protocol
        protocol = request.protocol
        resp = web.StreamResponse()
        await resp.prepare(request)
        while True:
            await resp.write(b"x" * 65536)

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    # aiohttp_server enables handler_cancellation by default so the handler
    # task is cancelled when connection_lost() fires.
    server = await aiohttp_server(app)

    # Open a raw asyncio connection so we control exactly when the client
    # side closes.
    reader, writer = await asyncio.open_connection(server.host, server.port)
    writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    await writer.drain()

    try:
        # Poll until the server protocol reports that writing is paused.
        async def wait_for_backpressure() -> None:
            while protocol is None or not protocol.writing_paused:
                await asyncio.sleep(0.01)

        await asyncio.wait_for(wait_for_backpressure(), timeout=5.0)

        writer.close()
        await asyncio.sleep(0.1)

        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(original_handler)

    assert not exc_handler_calls


async def test_idle_connection_closed_before_first_request(
    aiohttp_raw_server: AiohttpRawServer,
) -> None:
    """A connection that never sends a request must not be held open forever."""

    async def handler(request: web.BaseRequest) -> web.Response:
        assert False

    server = await aiohttp_raw_server(handler, keepalive_timeout=0.2)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        # The server must close the connection once keepalive_timeout
        # expires without a complete request having arrived.
        assert await asyncio.wait_for(reader.read(), timeout=5) == b""
    finally:
        writer.close()
        await writer.wait_closed()


async def test_trickled_headers_closed_at_first_request_deadline(
    aiohttp_raw_server: AiohttpRawServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Partial header bytes must not extend the first-request deadline."""

    async def handler(request: web.BaseRequest) -> web.Response:
        assert False

    server = await aiohttp_raw_server(handler, keepalive_timeout=0.4)
    runner = server.runner
    assert runner is not None
    server_impl = runner.server
    assert server_impl is not None

    disconnected = asyncio.Event()
    original_connection_lost = server_impl.connection_lost

    def connection_lost(protocol: Any, exc: BaseException | None = None) -> None:
        original_connection_lost(protocol, exc)
        disconnected.set()

    monkeypatch.setattr(server_impl, "connection_lost", connection_lost)

    _, writer = await asyncio.open_connection(server.host, server.port)

    async def trickle_until_closed() -> None:
        writer.write(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Slow: ")
        # asyncio's drain() raises a ConnectionError once the connection is
        # lost; uvloop's write() raises RuntimeError on the closed transport.
        with pytest.raises((ConnectionError, RuntimeError)):
            while True:
                await writer.drain()
                await asyncio.sleep(0.05)
                writer.write(b"a")

    try:
        # The deadline must fire despite the steady trickle of bytes.
        await asyncio.wait_for(trickle_until_closed(), timeout=5)
        await asyncio.wait_for(disconnected.wait(), timeout=5)
        assert not server_impl.connections
        assert server_impl.requests_count == 0
    finally:
        writer.close()
        with suppress(ConnectionError, RuntimeError):
            await writer.wait_closed()


async def test_keepalive_timeout_zero_no_first_request_deadline(
    aiohttp_raw_server: AiohttpRawServer,
) -> None:
    """keepalive_timeout=0 must not impose a deadline on the first request."""

    async def handler(request: web.BaseRequest) -> web.Response:
        return web.Response(text="ok")

    server = await aiohttp_raw_server(handler, keepalive_timeout=0)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        # A zero timeout must not arm a deadline that fires at accept time:
        # the connection has to survive an idle pause and serve the request.
        await asyncio.sleep(0.1)
        writer.write(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert head.startswith(b"HTTP/1.1 200 ")
        # Between requests a zero timeout still closes the idle connection
        # right after the response, so the body is followed by EOF.
        assert await asyncio.wait_for(reader.read(), timeout=5) == b"ok"
    finally:
        writer.close()
        await writer.wait_closed()


async def test_handler_slower_than_first_request_deadline(
    aiohttp_raw_server: AiohttpRawServer,
) -> None:
    """A parsed request being handled is not subject to the idle deadline."""

    async def handler(request: web.BaseRequest) -> web.Response:
        await asyncio.sleep(0.4)  # Longer than keepalive_timeout.
        return web.Response(text="ok")

    server = await aiohttp_raw_server(handler, keepalive_timeout=0.2)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        assert head.startswith(b"HTTP/1.1 200 ")
    finally:
        writer.close()
        await writer.wait_closed()
