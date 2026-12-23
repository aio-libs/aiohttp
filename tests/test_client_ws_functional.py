import asyncio
import base64
import contextlib
import gc
import hashlib
import json
import socket
import ssl
import struct
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable
from types import SimpleNamespace
from typing import Literal, NoReturn
from unittest import mock

import pytest
from pytest_aiohttp import AiohttpClient, AiohttpServer

import aiohttp
from aiohttp import (
    ClientConnectionResetError,
    ServerTimeoutError,
    WSMessageTypeError,
    WSMsgType,
    hdrs,
    web,
)
from aiohttp._websocket.models import WS_DEFLATE_TRAILING, WSMessageBinary
from aiohttp._websocket.reader import WebSocketDataQueue
from aiohttp.client_proto import ResponseHandler
from aiohttp.client_ws import ClientWSTimeout
from aiohttp.helpers import DEFAULT_CHUNK_SIZE
from aiohttp.http import WS_KEY, WebSocketError, WSCloseCode


@contextlib.asynccontextmanager
async def _raw_ws_server(
    handler: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]],
    sock: socket.socket,
    *,
    ssl_context: ssl.SSLContext | None = None,
) -> AsyncIterator[int]:
    """Serve one raw WebSocket peer and tear it down without waiting on it."""
    writers: list[asyncio.StreamWriter] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writers.append(writer)
        await handler(reader, writer)

    server = await asyncio.start_server(serve, sock=sock, ssl=ssl_context)
    try:
        yield sock.getsockname()[1]
    finally:
        for writer in writers:
            # Abort: a paused peer never drains what is still queued.
            writer.transport.abort()
        server.close()
        await server.wait_closed()


async def _accept_ws(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """Complete a raw WebSocket handshake; the caller writes the frames."""
    request = await reader.readuntil(b"\r\n\r\n")
    key = next(
        line.split(b":", 1)[1].strip()
        for line in request.split(b"\r\n")
        if line.lower().startswith(b"sec-websocket-key")
    )
    accept = base64.b64encode(hashlib.sha1(key + WS_KEY).digest())
    writer.write(
        b"HTTP/1.1 101 Switching Protocols\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
    )


async def _read_ws_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    """Read one (possibly masked) WebSocket frame from a raw peer."""
    header = await reader.readexactly(2)
    masked = bool(header[1] & 0x80)
    length = header[1] & 0x7F
    if length == 126:
        length = int.from_bytes(await reader.readexactly(2), "big")
    elif length == 127:
        length = int.from_bytes(await reader.readexactly(8), "big")
    mask = await reader.readexactly(4) if masked else b""
    payload = bytearray(await reader.readexactly(length))
    if masked:
        for i in range(length):
            payload[i] ^= mask[i % 4]
    return header[0] & 0x0F, bytes(payload)


class PatchableWebSocketDataQueue(WebSocketDataQueue):
    """A WebSocketDataQueue that can be patched."""


async def test_stashed_frames_survive_connection_loss(
    unused_port_socket: socket.socket,
) -> None:
    """Frames stashed by receive-queue backpressure outlive the connection.

    Mirror of the server-side test: a peer can pack more complete frames into
    one read than the queue's high-water mark allows, so the parser stalls
    with the rest in its tail. ``connection_lost()`` drops the protocol's
    reference to the parser, so only ``ClientWebSocketResponse._parser`` keeps
    it alive; without that the queue's weak link dies and the stash is lost.
    """
    sent = 8000

    writers: list[asyncio.StreamWriter] = []

    async def raw_server(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        writers.append(writer)
        await _accept_ws(reader, writer)
        writer.write(
            # One oversized read: empty unmasked TEXT frames, 2 bytes each.
            b"\x81\x00"
            * sent
        )
        await writer.drain()

    server = await asyncio.start_server(raw_server, sock=unused_port_socket)
    port = unused_port_socket.getsockname()[1]
    try:
        async with aiohttp.ClientSession() as session:
            ws = await session.ws_connect(f"http://127.0.0.1:{port}/")
            queue = ws._reader
            # Usually the whole burst rides along with the 101 response and
            # is parsed before ws_connect() returns, so the wait is a
            # fallback for split reads only.
            for _ in range(1000):  # pragma: no cover
                if queue._stalled_reader is not None:
                    break
                await asyncio.sleep(0.01)
            assert queue._stalled_reader is not None, "parser never stalled"
            stalled = len(queue._buffer)

            # Tear the connection down for real: closing the transport is what
            # drives connection_lost(), which drops the protocol's reference to
            # the parser. A paused transport never sees the peer's FIN, so this
            # cannot be triggered by the peer going away.
            connection = ws._conn
            assert connection is not None
            protocol = connection.protocol
            assert protocol is not None
            assert protocol.transport is not None
            protocol.transport.close()
            for _ in range(1000):  # pragma: no branch
                if protocol._payload_parser is None:
                    break
                await asyncio.sleep(0)
            assert protocol._payload_parser is None, "connection_lost never ran"

            count = 0
            while (msg := await ws.receive()).type is WSMsgType.TEXT:
                count += 1
            # A clean drain ends with the queue's close, not an error.
            assert msg.type is WSMsgType.CLOSED
    finally:
        for writer in writers:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        server.close()
        await server.wait_closed()

    assert stalled < count <= sent


async def test_send_recv_text(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        await ws.send_str(msg + "/answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    await resp.send_str("ask")

    assert resp.get_extra_info("socket") is not None

    data = await resp.receive_str()
    assert data == "ask/answer"
    await resp.close()

    assert resp.get_extra_info("socket") is None


async def test_send_recv_bytes_bad_type(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        await ws.send_str(msg + "/answer")
        await ws.close()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    await resp.send_str("ask")

    with pytest.raises(WSMessageTypeError):
        await resp.receive_bytes()
    await resp.close()


async def test_recv_bytes_after_close(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.close()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    with pytest.raises(
        WSMessageTypeError,
        match=f"Received message {WSMsgType.CLOSE}:.+ is not WSMsgType.BINARY",
    ):
        await resp.receive_bytes()
    await resp.close()


async def test_send_recv_bytes(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_bytes()
        await ws.send_bytes(msg + b"/answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    await resp.send_bytes(b"ask")

    data = await resp.receive_bytes()
    assert data == b"ask/answer"

    await resp.close()


async def test_send_recv_text_bad_type(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_bytes()
        await ws.send_bytes(msg + b"/answer")
        await ws.close()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    await resp.send_bytes(b"ask")

    with pytest.raises(WSMessageTypeError):
        await resp.receive_str()
    await resp.close()


async def test_recv_text_after_close(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.close()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    with pytest.raises(
        WSMessageTypeError,
        match=f"Received message {WSMsgType.CLOSE}:.+ is not WSMsgType.TEXT",
    ):
        await resp.receive_str()
    await resp.close()


async def test_send_recv_json(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        data = await ws.receive_json()
        await ws.send_json({"response": data["request"]})
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    payload = {"request": "test"}
    await resp.send_json(payload)

    data = await resp.receive_json()
    assert data["response"] == payload["request"]
    await resp.close()


async def test_send_recv_json_bytes(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_bytes(json.dumps({"response": "x"}).encode())
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    data = await resp.receive()
    assert isinstance(data, WSMessageBinary)
    assert data.json() == {"response": "x"}
    await resp.close()


async def test_send_json_bytes_client(aiohttp_client: AiohttpClient) -> None:
    """Test ClientWebSocketResponse.send_json_bytes sends binary frame."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive()
        assert msg.type is WSMsgType.BINARY
        data = json.loads(msg.data)
        await ws.send_json_bytes(
            {"response": data["request"]},
            dumps=lambda x: json.dumps(x).encode("utf-8"),
        )
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    test_payload = {"request": "test"}
    await resp.send_json_bytes(
        test_payload, dumps=lambda x: json.dumps(x).encode("utf-8")
    )

    msg = await resp.receive()
    assert msg.type is WSMsgType.BINARY
    data = json.loads(msg.data)
    assert data["response"] == test_payload["request"]
    await resp.close()


async def test_send_json_bytes_custom_encoder(aiohttp_client: AiohttpClient) -> None:
    """Test send_json_bytes with custom bytes-returning encoder."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive()
        assert msg.type is WSMsgType.BINARY
        # Custom encoder uses compact separators
        assert msg.data == b'{"test":"value"}'
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    await resp.send_json_bytes(
        {"test": "value"},
        dumps=lambda x: json.dumps(x, separators=(",", ":")).encode("utf-8"),
    )
    await resp.close()


async def test_send_recv_frame(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive()
        assert msg.type is WSMsgType.BINARY
        await ws.send_frame(msg.data, msg.type)
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    await resp.send_frame(b"test", WSMsgType.BINARY)

    data = await resp.receive()
    assert data.data == b"test"
    assert data.type is WSMsgType.BINARY
    await resp.close()


async def test_ping_pong(aiohttp_client: AiohttpClient) -> None:
    loop = asyncio.get_running_loop()
    closed = loop.create_future()

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_bytes()
        await ws.ping()
        await ws.send_bytes(msg + b"/answer")
        try:
            await ws.close()
        finally:
            closed.set_result(1)
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    await resp.ping()
    await resp.send_bytes(b"ask")

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.BINARY
    assert msg.data == b"ask/answer"

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.CLOSE

    await resp.close()
    await closed


async def test_ping_pong_manual(aiohttp_client: AiohttpClient) -> None:
    loop = asyncio.get_running_loop()
    closed = loop.create_future()

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_bytes()
        await ws.ping()
        await ws.send_bytes(msg + b"/answer")
        try:
            await ws.close()
        finally:
            closed.set_result(1)
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", autoping=False)

    await resp.ping()
    await resp.send_bytes(b"ask")

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.PONG

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.PING
    await resp.pong()

    msg = await resp.receive()
    assert msg.data == b"ask/answer"

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.CLOSE

    await closed


async def test_close(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.receive_bytes()
        await ws.send_str("test")

        await ws.receive()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    await resp.send_bytes(b"ask")

    closed = await resp.close()
    assert closed
    assert resp.closed
    assert resp.close_code == 1000

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.CLOSED


async def test_concurrent_task_close(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    async with client.ws_connect("/") as resp:
        # wait for the message in a separate task
        task = asyncio.create_task(resp.receive())

        # Make sure we start to wait on receiving message before closing the connection
        await asyncio.sleep(0.1)

        closed = await resp.close()

        await task

        assert closed
        assert resp.closed
        assert resp.close_code == 1000


async def test_concurrent_close(aiohttp_client: AiohttpClient) -> None:
    client_ws: aiohttp.ClientWebSocketResponse | None = None

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.receive_bytes()
        await ws.send_str("test")

        assert client_ws is not None
        await client_ws.close()

        msg = await ws.receive()
        assert msg.type is aiohttp.WSMsgType.CLOSE
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    ws = client_ws = await client.ws_connect("/")

    await ws.send_bytes(b"ask")

    msg = await ws.receive()
    assert msg.type is aiohttp.WSMsgType.CLOSING

    await asyncio.sleep(0.01)
    msg = await ws.receive()
    assert msg.type is aiohttp.WSMsgType.CLOSED


async def test_concurrent_close_multiple_tasks(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.receive_bytes()
        await ws.send_str("test")

        msg = await ws.receive()
        assert msg.type is aiohttp.WSMsgType.CLOSE
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    ws = await client.ws_connect("/")

    await ws.send_bytes(b"ask")

    task1 = asyncio.create_task(ws.close())
    task2 = asyncio.create_task(ws.close())

    msg = await ws.receive()
    assert msg.type is aiohttp.WSMsgType.CLOSED

    await task1
    await task2

    msg = await ws.receive()
    assert msg.type is aiohttp.WSMsgType.CLOSED


async def test_close_from_server(aiohttp_client: AiohttpClient) -> None:
    loop = asyncio.get_running_loop()
    closed = loop.create_future()

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        try:
            await ws.receive_bytes()
            await ws.close()
        finally:
            closed.set_result(1)
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    await resp.send_bytes(b"ask")

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.CLOSE
    assert resp.closed

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.CLOSED

    await closed


async def test_close_manual(aiohttp_client: AiohttpClient) -> None:
    loop = asyncio.get_running_loop()
    closed = loop.create_future()

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.receive_bytes()
        await ws.send_str("test")

        try:
            await ws.close()
        finally:
            closed.set_result(1)
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", autoclose=False)
    await resp.send_bytes(b"ask")

    msg = await resp.receive()
    assert msg.data == "test"

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.CLOSE
    assert msg.data == 1000
    assert msg.extra == ""
    assert not resp.closed

    await resp.close()
    await closed
    assert resp.closed


async def test_close_timeout_sock_close_read(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive_bytes()
        await ws.send_str("test")
        await asyncio.sleep(1)
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    timeout = ClientWSTimeout(ws_close=0.2)
    resp = await client.ws_connect("/", timeout=timeout, autoclose=False)

    await resp.send_bytes(b"ask")

    msg = await resp.receive()
    assert msg.data == "test"
    assert msg.type == aiohttp.WSMsgType.TEXT

    await resp.close()
    assert resp.closed
    assert isinstance(resp.exception(), asyncio.TimeoutError)


async def test_close_timeout_deprecated(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive_bytes()
        await ws.send_str("test")
        await asyncio.sleep(1)
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    with pytest.warns(
        DeprecationWarning,
        match="parameter 'timeout' of type 'float' "
        "is deprecated, please use "
        r"'timeout=ClientWSTimeout\(ws_close=...\)'",
    ):
        resp = await client.ws_connect("/", timeout=0.2, autoclose=False)

    await resp.send_bytes(b"ask")

    msg = await resp.receive()
    assert msg.data == "test"
    assert msg.type == aiohttp.WSMsgType.TEXT

    await resp.close()
    assert resp.closed
    assert isinstance(resp.exception(), asyncio.TimeoutError)


async def test_close_cancel(aiohttp_client: AiohttpClient) -> None:
    loop = asyncio.get_running_loop()

    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive_bytes()
        await ws.send_str("test")
        await asyncio.sleep(10)
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", autoclose=False)

    await resp.send_bytes(b"ask")

    text = await resp.receive()
    assert text.data == "test"

    t = loop.create_task(resp.close())
    await asyncio.sleep(0.1)
    t.cancel()
    await asyncio.sleep(0.1)
    assert resp.closed
    assert resp.exception() is None


async def test_override_default_headers(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        assert request.headers[hdrs.SEC_WEBSOCKET_VERSION] == "8"
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_str("answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    headers = {hdrs.SEC_WEBSOCKET_VERSION: "8"}
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", headers=headers)
    msg = await resp.receive()
    assert msg.data == "answer"
    await resp.close()


async def test_additional_headers(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        assert request.headers["x-hdr"] == "xtra"
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.send_str("answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", headers={"x-hdr": "xtra"})
    msg = await resp.receive()
    assert msg.data == "answer"
    await resp.close()


async def test_recv_protocol_error(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.receive_str()
        assert ws._writer is not None
        ws._writer.transport.write(b"01234" * 100)
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    await resp.send_str("ask")

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.ERROR
    assert type(msg.data) is aiohttp.WebSocketError
    assert msg.data.code == aiohttp.WSCloseCode.PROTOCOL_ERROR
    assert str(msg.data) == "Received frame with non-zero reserved bits"
    assert msg.extra is None
    # Still writable when the error surfaces, so this is 1002, not 1006.
    assert resp.close_code == aiohttp.WSCloseCode.PROTOCOL_ERROR
    assert resp.exception() is None
    await resp.close()


async def test_recv_timeout(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        await ws.receive_str()

        await asyncio.sleep(0.1)
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    await resp.send_str("ask")

    with pytest.raises(asyncio.TimeoutError):
        async with asyncio.timeout(0.01):
            await resp.receive()

    await resp.close()


async def test_receive_timeout_sock_read(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive()
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    receive_timeout = ClientWSTimeout(ws_receive=0.1)
    resp = await client.ws_connect("/", timeout=receive_timeout)

    with pytest.raises(asyncio.TimeoutError):
        await resp.receive(timeout=0.05)

    await resp.close()


async def test_receive_timeout_deprecation(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive()
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    with pytest.warns(
        DeprecationWarning,
        match="float parameter 'receive_timeout' "
        "is deprecated, please use parameter "
        r"'timeout=ClientWSTimeout\(ws_receive=...\)'",
    ):
        resp = await client.ws_connect("/", receive_timeout=0.1)

    with pytest.raises(asyncio.TimeoutError):
        await resp.receive(timeout=0.05)

    await resp.close()


async def test_custom_receive_timeout(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive()
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    with pytest.raises(asyncio.TimeoutError):
        await resp.receive(0.05)

    await resp.close()


async def test_heartbeat(aiohttp_client: AiohttpClient) -> None:
    ping_received = False

    async def handler(request: web.Request) -> NoReturn:
        nonlocal ping_received
        ws = web.WebSocketResponse(autoping=False)
        await ws.prepare(request)
        msg = await ws.receive()
        assert msg.type == aiohttp.WSMsgType.PING
        ping_received = True
        await ws.close()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", heartbeat=0.01)
    await asyncio.sleep(0.1)
    await resp.receive()
    await resp.close()

    assert ping_received


async def test_heartbeat_connection_closed(aiohttp_client: AiohttpClient) -> None:
    """Test that the connection is closed while ping is in progress."""

    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse(autoping=False)
        await ws.prepare(request)
        await ws.receive()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", heartbeat=0.1)
    ping_count = 0
    # We patch write here to simulate a connection reset error
    # since if we closed the connection normally, the client would
    # would cancel the heartbeat task and we wouldn't get a ping
    assert resp._conn is not None
    with (
        mock.patch.object(
            resp._conn.transport, "write", side_effect=ClientConnectionResetError
        ),
        mock.patch.object(
            resp._writer, "send_frame", wraps=resp._writer.send_frame
        ) as send_frame,
    ):
        await resp.receive()
        ping_count = send_frame.call_args_list.count(mock.call(b"", WSMsgType.PING))
    # Connection should be closed roughly after 1.5x heartbeat.
    await asyncio.sleep(0.2)
    assert ping_count == 1
    assert resp.close_code is WSCloseCode.ABNORMAL_CLOSURE


async def test_heartbeat_no_pong(aiohttp_client: AiohttpClient) -> None:
    """Test that the connection is closed if no pong is received without sending messages."""
    ping_received = False

    async def handler(request: web.Request) -> NoReturn:
        nonlocal ping_received
        ws = web.WebSocketResponse(autoping=False)
        await ws.prepare(request)
        msg = await ws.receive()
        assert msg.type == aiohttp.WSMsgType.PING
        ping_received = True
        await ws.receive()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", heartbeat=0.1)

    # Connection should be closed roughly after 1.5x heartbeat.
    await asyncio.sleep(0.2)
    assert ping_received
    assert resp.close_code is WSCloseCode.ABNORMAL_CLOSURE


async def test_heartbeat_does_not_timeout_while_receiving_large_frame(
    aiohttp_client: AiohttpClient,
) -> None:
    """Slowly receiving a single large frame should not trip heartbeat.

    Regression test for the behavior described in
    https://github.com/aio-libs/aiohttp/discussions/12023: on slow connections,
    the websocket heartbeat used to be reset only after a full message was read,
    which could cause a ping/pong timeout while bytes were still being received.
    """
    payload = b"x" * 2048
    heartbeat = 0.1
    chunk_size = 64
    delay = 0.01

    async def handler(request: web.Request) -> web.WebSocketResponse:
        # Disable auto-PONG so a heartbeat PING during frame streaming would
        # surface as a timeout/closure on the client side.
        ws = web.WebSocketResponse(autoping=False)
        await ws.prepare(request)
        # Keep the connection open until the client tears it down.
        await ws.receive()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    async with client.ws_connect("/", heartbeat=heartbeat) as resp:
        assert resp._conn is not None
        protocol = resp._conn.protocol
        assert protocol is not None

        # A server->client BINARY frame (unmasked, 16-bit length form).
        header = bytes((0x82, 126)) + struct.pack("!H", len(payload))
        frame = header + payload

        loop = asyncio.get_running_loop()
        now = loop.time()
        # Drive the clock so the result cannot depend on wall-clock scheduling.
        with (
            mock.patch.object(loop, "time") as loop_time,
            mock.patch.object(
                resp._writer, "send_frame", wraps=resp._writer.send_frame
            ) as sf,
        ):
            loop_time.return_value = now
            # If heartbeat were not reset on incoming bytes, the client would
            # send a PING while this frame is still being streamed.
            for i in range(0, len(frame), chunk_size):
                # Deliver a chunk via the real receive path, then advance the
                # clock by less than the heartbeat so the reset stays ahead.
                protocol.data_received(frame[i : i + chunk_size])
                now += delay
                loop_time.return_value = now
                # Two ticks: run the coalesced reset, then let the heartbeat
                # timer re-evaluate its deadline against the advanced clock.
                await asyncio.sleep(0)
                await asyncio.sleep(0)

            assert (
                sf.call_args_list.count(mock.call(b"", WSMsgType.PING)) == 0
            ), "Heartbeat PING sent while data was still being received"

        # Clock restored: the fully-received frame arrives as one BINARY message.
        msg = await resp.receive()
        assert msg.type is WSMsgType.BINARY
        assert msg.data == payload
        assert not resp.closed


async def test_heartbeat_no_pong_after_receive_many_messages(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test that the connection is closed if no pong is received after receiving many messages."""
    ping_received = False

    async def handler(request: web.Request) -> NoReturn:
        nonlocal ping_received
        ws = web.WebSocketResponse(autoping=False)
        await ws.prepare(request)
        for _ in range(5):
            await ws.send_str("test")
        await asyncio.sleep(0.05)
        for _ in range(5):
            await ws.send_str("test")
        msg = await ws.receive()
        ping_received = msg.type is aiohttp.WSMsgType.PING
        await ws.receive()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", heartbeat=0.1)

    for _ in range(10):
        test_msg = await resp.receive()
        assert test_msg.data == "test"
    # Connection should be closed roughly after 1.5x heartbeat.

    await asyncio.sleep(0.2)
    assert ping_received
    assert resp.close_code is WSCloseCode.ABNORMAL_CLOSURE


async def test_heartbeat_no_pong_after_send_many_messages(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test that the connection is closed if no pong is received after sending many messages."""
    ping_received = False

    async def handler(request: web.Request) -> NoReturn:
        nonlocal ping_received
        ws = web.WebSocketResponse(autoping=False)
        await ws.prepare(request)
        for _ in range(10):
            msg = await ws.receive()
            assert msg.data == "test"
            assert msg.type is aiohttp.WSMsgType.TEXT
        msg = await ws.receive()
        ping_received = msg.type is aiohttp.WSMsgType.PING
        await ws.receive()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", heartbeat=0.1)

    for _ in range(5):
        await resp.send_str("test")
    await asyncio.sleep(0.05)
    for _ in range(5):
        await resp.send_str("test")
    # Connection should be closed roughly after 1.5x heartbeat.
    await asyncio.sleep(0.2)
    assert ping_received
    assert resp.close_code is WSCloseCode.ABNORMAL_CLOSURE


async def test_heartbeat_no_pong_concurrent_receive(
    aiohttp_client: AiohttpClient,
) -> None:
    ping_received = False

    async def handler(request: web.Request) -> NoReturn:
        nonlocal ping_received
        ws = web.WebSocketResponse(autoping=False)
        with mock.patch(
            "aiohttp.web_ws.WebSocketDataQueue", PatchableWebSocketDataQueue
        ):
            await ws.prepare(request)
        msg = await ws.receive()
        ping_received = msg.type is aiohttp.WSMsgType.PING
        with mock.patch.object(
            ws._reader, "feed_eof", autospec=True, spec_set=True, return_value=None
        ):
            await asyncio.sleep(10.0)
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    with mock.patch("aiohttp.client.WebSocketDataQueue", PatchableWebSocketDataQueue):
        client = await aiohttp_client(app)
        resp = await client.ws_connect("/", heartbeat=0.1)
    with mock.patch.object(
        resp._reader, "feed_eof", autospec=True, spec_set=True, return_value=None
    ):
        # Connection should be closed roughly after 1.5x heartbeat.
        msg = await resp.receive(5.0)
        assert ping_received
        assert resp.close_code is WSCloseCode.ABNORMAL_CLOSURE
        assert msg.type is WSMsgType.ERROR
        assert isinstance(msg.data, ServerTimeoutError)
        assert str(msg.data) == "No PONG received after 0.05 seconds"


async def test_close_handshake_does_not_rearm_heartbeat(
    aiohttp_client: AiohttpClient,
) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    resp = await client.ws_connect("/", heartbeat=55)
    original_heartbeat = resp._heartbeat_cb
    await resp.close()
    await client.close()

    assert original_heartbeat is not None
    assert original_heartbeat.cancelled()
    assert resp.closed
    assert resp.close_code == WSCloseCode.OK
    assert resp._heartbeat_cb is None
    assert resp._pong_response_cb is None
    assert resp._ping_task is None
    assert resp._heartbeat_reset_handle is None
    assert not resp._need_heartbeat_reset


async def test_close_websocket_while_ping_inflight(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test closing the websocket while a ping is in-flight."""
    ping_received = False

    async def handler(request: web.Request) -> NoReturn:
        nonlocal ping_received
        ws = web.WebSocketResponse(autoping=False)
        await ws.prepare(request)
        msg = await ws.receive()
        assert msg.type is aiohttp.WSMsgType.BINARY
        msg = await ws.receive()
        ping_received = msg.type is aiohttp.WSMsgType.PING
        await ws.receive()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", heartbeat=0.1)
    await resp.send_bytes(b"ask")

    cancelled = False
    ping_started = asyncio.get_running_loop().create_future()

    async def delayed_send_frame(
        message: bytes, opcode: int, compress: int | None = None
    ) -> None:
        assert opcode == WSMsgType.PING
        nonlocal cancelled
        ping_started.set_result(None)
        try:
            await asyncio.sleep(1)
        except asyncio.CancelledError:
            cancelled = True
            raise

    with mock.patch.object(resp._writer, "send_frame", delayed_send_frame):
        async with asyncio.timeout(1):
            await ping_started

    await resp.close()
    await asyncio.sleep(0)
    assert ping_started.result() is None
    assert cancelled is True


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_send_recv_compress(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        await ws.send_str(msg + "/answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", compress=15)
    await resp.send_str("ask")

    assert resp.compress == 15

    data = await resp.receive_str()
    assert data == "ask/answer"

    await resp.close()
    assert resp.get_extra_info("socket") is None


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_send_recv_compress_wbits(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        await ws.send_str(msg + "/answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/", compress=9)
    await resp.send_str("ask")

    # Client indicates supports wbits 15
    # Server supports wbit 15 for decode
    assert resp.compress == 15

    data = await resp.receive_str()
    assert data == "ask/answer"

    await resp.close()
    assert resp.get_extra_info("socket") is None


async def test_send_recv_compress_wbit_error(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    with pytest.raises(ValueError):
        await client.ws_connect("/", compress=1)


async def test_ws_client_async_for(aiohttp_client: AiohttpClient) -> None:
    items = ["q1", "q2", "q3"]

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        for i in items:
            await ws.send_str(i)
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    it = iter(items)
    async for msg in resp:
        assert msg.data == next(it)

    with pytest.raises(StopIteration):
        next(it)

    assert resp.closed


async def test_ws_async_with(aiohttp_server: AiohttpServer) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        msg = await ws.receive()
        assert msg.type is WSMsgType.TEXT
        await ws.send_str(msg.data + "/answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    server = await aiohttp_server(app)

    async with aiohttp.ClientSession() as client:
        async with client.ws_connect(server.make_url("/")) as ws:
            await ws.send_str("request")
            msg = await ws.receive()
            assert msg.data == "request/answer"

        assert ws.closed


async def test_ws_async_with_send(aiohttp_server: AiohttpServer) -> None:
    # send_xxx methods have to return awaitable objects

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        msg = await ws.receive()
        assert msg.type is WSMsgType.TEXT
        await ws.send_str(msg.data + "/answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    server = await aiohttp_server(app)

    async with aiohttp.ClientSession() as client:
        async with client.ws_connect(server.make_url("/")) as ws:
            await ws.send_str("request")
            msg = await ws.receive()
            assert msg.data == "request/answer"

        assert ws.closed


async def test_ws_async_with_shortcut(aiohttp_server: AiohttpServer) -> None:
    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        msg = await ws.receive()
        assert msg.type is WSMsgType.TEXT
        await ws.send_str(msg.data + "/answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    server = await aiohttp_server(app)

    async with aiohttp.ClientSession() as client:
        async with client.ws_connect(server.make_url("/")) as ws:
            await ws.send_str("request")
            msg = await ws.receive()
            assert msg.data == "request/answer"

        assert ws.closed


async def test_closed_async_for(aiohttp_client: AiohttpClient) -> None:
    loop = asyncio.get_running_loop()
    closed = loop.create_future()

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        try:
            await ws.send_bytes(b"started")
            await ws.receive_bytes()
        finally:
            closed.set_result(1)
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    messages = []
    async for msg in resp:
        messages.append(msg)
        assert b"started" == msg.data
        await resp.send_bytes(b"ask")
        await resp.close()

    assert 1 == len(messages)
    assert messages[0].type == aiohttp.WSMsgType.BINARY
    assert messages[0].data == b"started"
    assert resp.closed

    await closed


async def test_peer_connection_lost(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        assert msg == "ask"
        await ws.send_str("answer")
        assert request.transport is not None
        request.transport.close()
        await asyncio.sleep(10)
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    await resp.send_str("ask")
    assert "answer" == await resp.receive_str()

    msg = await resp.receive()
    assert msg.type == aiohttp.WSMsgType.CLOSED
    await resp.close()


async def test_peer_connection_lost_iter(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        assert msg == "ask"
        await ws.send_str("answer")
        assert request.transport is not None
        request.transport.close()
        await asyncio.sleep(100)
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    await resp.send_str("ask")
    async for msg in resp:
        assert "answer" == msg.data

    await resp.close()


async def test_ws_connect_with_wrong_ssl_type(aiohttp_client: AiohttpClient) -> None:
    app = web.Application()
    session = await aiohttp_client(app)

    with pytest.raises(TypeError, match="ssl should be SSLContext, .*"):
        await session.ws_connect("/", ssl=42)


async def test_websocket_connection_not_closed_properly(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test that closing the connection via __del__ does not raise an exception."""

    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.close()
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")
    assert resp._conn is not None
    # Simulate the connection not being closed properly
    # https://github.com/aio-libs/aiohttp/issues/9880
    resp._conn.release()

    # Clean up so the test does not leak
    await resp.close()


async def test_websocket_connection_cancellation(aiohttp_client: AiohttpClient) -> None:
    """Test canceling the WebSocket connection task does not raise an exception in __del__."""
    loop = asyncio.get_running_loop()

    async def handler(request: web.Request) -> NoReturn:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.close()
        assert False

    loop = asyncio.get_running_loop()
    app = web.Application()
    app.router.add_route("GET", "/", handler)

    sync_future: asyncio.Future[list[aiohttp.ClientWebSocketResponse[bool]]] = (
        loop.create_future()
    )
    client = await aiohttp_client(app)

    async def websocket_task() -> None:
        resp = await client.ws_connect("/")
        assert resp is not None  # ensure we hold a reference to the response
        # The test harness will cleanup the unclosed websocket
        # for us, so we need to copy the websockets to ensure
        # we can control the cleanup
        sync_future.set_result(client._websockets.copy())
        client._websockets.clear()
        await asyncio.sleep(0)

    task = loop.create_task(websocket_task())
    websockets = await sync_future
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    websocket = websockets.pop()
    # Call the `__del__` methods manually since when it gets gc'd it not reproducible
    del websocket._response

    # Cleanup properly
    websocket._response = mock.Mock()
    await websocket.close()


async def test_receive_text_as_bytes_client_side(aiohttp_client: AiohttpClient) -> None:
    """Test client receiving TEXT messages as raw bytes with decode_text=False."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        await ws.send_str(msg + "/answer")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    # Connect with decode_text=False
    resp = await client.ws_connect("/", decode_text=False)
    await resp.send_str("ask")

    # Receive TEXT message as bytes
    msg = await resp.receive()
    assert msg.type is WSMsgType.TEXT
    assert isinstance(msg.data, bytes)
    assert msg.data == b"ask/answer"

    await resp.close()


async def test_receive_text_as_bytes_server_side(aiohttp_client: AiohttpClient) -> None:
    """Test server receiving TEXT messages as raw bytes with decode_text=False."""

    async def handler(request: web.Request) -> web.WebSocketResponse[Literal[False]]:
        ws: web.WebSocketResponse[Literal[False]] = web.WebSocketResponse(
            decode_text=False
        )
        await ws.prepare(request)

        # Receive TEXT message as bytes
        msg = await ws.receive()
        assert msg.type is WSMsgType.TEXT
        assert isinstance(msg.data, bytes)
        assert msg.data == b"test message"

        # Send response
        await ws.send_bytes(msg.data + b"/reply")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    resp = await client.ws_connect("/")
    await resp.send_str("test message")

    msg = await resp.receive()
    assert msg.type is WSMsgType.BINARY
    assert msg.data == b"test message/reply"

    await resp.close()


async def test_receive_text_as_bytes_json_parsing(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test using orjson or similar parsers with raw bytes from TEXT messages."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        data = json.loads(msg)
        await ws.send_str(json.dumps({"response": data["value"] * 2}))
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    # Connect with decode_text=False to get raw bytes
    resp = await client.ws_connect("/", decode_text=False)
    await resp.send_str(json.dumps({"value": 42}))

    # Receive TEXT message as bytes
    msg = await resp.receive()
    assert msg.type is WSMsgType.TEXT
    assert isinstance(msg.data, bytes)

    # Parse JSON using msg.json() method (covers WSMessageTextBytes.json())
    data = msg.json()
    assert data == {"response": 84}

    await resp.close()


async def test_decode_text_default_true(aiohttp_client: AiohttpClient) -> None:
    """Test that decode_text defaults to True for backward compatibility."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        msg = await ws.receive_str()
        await ws.send_str(msg + "/reply")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    # Default behavior (decode_text=True)
    resp = await client.ws_connect("/")
    await resp.send_str("test")

    # Should receive TEXT message as string
    msg = await resp.receive()
    assert msg.type is WSMsgType.TEXT
    assert isinstance(msg.data, str)
    assert msg.data == "test/reply"

    await resp.close()


async def test_receive_str_returns_bytes_with_decode_text_false(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test that receive_str() returns bytes when decode_text=False."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_str("hello world")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    async with client.ws_connect("/", decode_text=False) as ws:
        # receive_str() should return bytes when decode_text=False
        data = await ws.receive_str()
        assert isinstance(data, bytes)
        assert data == b"hello world"


async def test_receive_str_returns_str_with_decode_text_true(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test that receive_str() returns str when decode_text=True (default)."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_str("hello world")
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    async with client.ws_connect("/") as ws:
        # receive_str() should return str when decode_text=True (default)
        data = await ws.receive_str()
        assert isinstance(data, str)
        assert data == "hello world"


async def test_receive_json_with_orjson_style_loads(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test receive_json() with orjson-style loads that accepts bytes."""

    def orjson_style_loads(data: bytes) -> dict[str, int]:
        """Mock orjson.loads that accepts bytes."""
        assert isinstance(data, bytes)
        result: dict[str, int] = json.loads(data)
        return result

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_str('{"value": 42}')
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    async with client.ws_connect("/", decode_text=False) as ws:
        # receive_json() with orjson-style loads should work with bytes
        data = await ws.receive_json(loads=orjson_style_loads)
        assert data == {"value": 42}


async def test_client_rejects_compressed_frame_without_negotiation(
    aiohttp_client: AiohttpClient,
) -> None:
    """A client that never negotiated permessage-deflate must reject RSV1 frames.

    Per RFC 6455 section 5.2, a non-zero reserved bit with no negotiated
    extension defining it MUST fail the connection. The client used to build its
    WebSocketReader without passing ``compress``, so the reader defaulted to
    ``compress=True`` and silently decompressed server frames with compression
    off.
    """
    payload = b"this frame should never be decompressed by the client"

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        transport = request.transport
        assert transport is not None
        # Compress the payload the permessage-deflate way (raw DEFLATE minus the
        # trailing 00 00 ff ff) and frame it with FIN + RSV1 set, even though the
        # handshake never negotiated permessage-deflate.
        compressor = zlib.compressobj(
            zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -zlib.MAX_WBITS
        )
        compressed = compressor.compress(payload)
        compressed += compressor.flush(zlib.Z_SYNC_FLUSH)
        compressed = compressed.removesuffix(WS_DEFLATE_TRAILING)
        first_byte = 0x80 | 0x40 | WSMsgType.TEXT.value  # FIN + RSV1 + TEXT
        frame = struct.pack("!BB", first_byte, len(compressed)) + compressed
        transport.write(frame)
        # Keep the connection open until the client tears it down.
        await ws.receive()
        return ws

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    async with client.ws_connect("/") as ws:
        # Default compress=0: no permessage-deflate offered or negotiated.
        assert ws.compress == 0
        msg = await ws.receive()

    assert msg.type is WSMsgType.ERROR, msg
    assert isinstance(msg.data, WebSocketError)
    assert msg.data.code == WSCloseCode.PROTOCOL_ERROR


async def test_stalled_parser_outlives_connection_lost(
    aiohttp_client: AiohttpClient,
) -> None:
    """Frames the parser stopped short of are delivered after the peer vanishes.

    Once the queue is over its high-water mark the parser stops mid-read and
    parks the rest of the read on itself, reachable from the queue only through
    a weak reference. Connection loss releases the protocol's reference to the
    parser, so the response has to be the owner or those frames are collected
    and the application silently sees a short stream.
    """

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        # Hold the connection open. TestServer cancels the handler on
        # connection loss; swallow it so the handler exits normally.
        with contextlib.suppress(asyncio.CancelledError):
            await ws.receive()
        return ws

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)
    ws = await client.ws_connect("/")

    # Empty server->client TEXT frames: two bytes on the wire, but each one is
    # charged MSG_SIZE_OVERHEAD in the queue, so a single read crosses the
    # high-water mark and the parser stalls part way through it.
    sent = 8000
    assert ws._conn is not None
    protocol = ws._conn.protocol
    assert protocol is not None
    transport = protocol.transport
    assert transport is not None
    protocol.data_received(b"\x81\x00" * sent)
    assert ws._reader._stalled_reader is not None, "parser never stalled"

    # Simulate the peer vanishing: the socket is gone and the protocol drops
    # its reference to the parser, exactly as the event loop would do it.
    transport.abort()
    protocol.connection_lost(None)
    for _ in range(3):  # PyPy can need more than one pass
        gc.collect()

    count = 0
    while (await ws.receive()).type is not WSMsgType.CLOSED:
        count += 1
    assert count == sent
    # Exhausting the queue releases the parser and the stash it retains.
    assert ws._parser is None


async def test_close_releases_parser(aiohttp_client: AiohttpClient) -> None:
    """A normal close handshake releases the parser and the state it holds."""

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive()  # the peer's CLOSE
        return ws

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)
    resp = await client.ws_connect("/")

    assert resp._parser is not None
    await resp.close()
    assert resp._parser is None


async def test_data_discarded_after_protocol_error(
    unused_port_socket: socket.socket,
) -> None:
    """A frame error drops what follows instead of buffering it.

    The connection stays upgraded with no parser installed, so every later byte
    used to land in ``ResponseHandler._tail``; an application that never called
    ``receive()`` never closed the connection, so the peer could stream until
    the client ran out of memory.
    """
    flooded = asyncio.Event()

    async def raw_server(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await _accept_ws(reader, writer)
        writer.write(
            # A valid frame, then a protocol error in the same read.
            b"\x81\x04ping"
            # RSV1 set without permessage-deflate: a protocol error.
            + b"\x41\x01x"
        )
        await writer.drain()
        # 2 MiB in one write; buffering any of it would be obvious.
        writer.write(b"A" * (2 * 1024 * 1024))
        with contextlib.suppress(Exception):
            await writer.drain()
        flooded.set()

    async with _raw_ws_server(raw_server, unused_port_socket) as port:
        async with aiohttp.ClientSession() as session:
            # No receive() call: the long-lived idle client of the report.
            ws = await session.ws_connect(f"http://127.0.0.1:{port}/")
            connection = ws._conn
            assert connection is not None
            protocol = connection.protocol
            assert protocol is not None

            # The drain only completes if the client read it all.
            async with asyncio.timeout(10):
                await flooded.wait()

            # Nothing the peer sent after the error was kept.
            assert protocol._tail == b""
            # Still open and reading, so the peer's FIN still arrives, and a
            # frame queued before the error can still be answered.
            assert protocol.transport is not None
            msg = await ws.receive()
            assert msg.type is WSMsgType.TEXT and msg.data == "ping"
            await ws.send_str(msg.data)
            await ws.close()


async def test_tail_bounded_while_a_trace_callback_suspends(
    unused_port_socket: socket.socket,
) -> None:
    """A tracing callback must not let the peer fill the pre-parser buffer.

    ``_tail`` starts filling when the 101 is parsed, inside ``resp.start()``,
    and nothing drains it until ``set_parser()`` runs. ``on_request_end`` is
    public API and runs in between, so a handler doing any real I/O holds that
    window open for as long as it takes.
    """
    paused = asyncio.Event()
    tail_at_pause: list[int] = []
    pause_for_buffer = ResponseHandler._pause_reading_for_buffer

    def spy(self: ResponseHandler) -> None:
        # The tail bound is this protocol's only buffer pause.
        pause_for_buffer(self)
        # set_parser() drains _tail moments later, so record it here.
        tail_at_pause.append(len(self._tail))
        paused.set()

    async def raw_server(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await _accept_ws(reader, writer)
        # Valid frames, well past the bound, that only a reader may eat.
        writer.write((b"\x81\x7e\xff\xff" + b"y" * 65535) * 32)
        with contextlib.suppress(Exception):
            await writer.drain()

    trace = aiohttp.TraceConfig()

    async def on_request_end(
        session: aiohttp.ClientSession,
        context: SimpleNamespace,
        params: aiohttp.TraceRequestEndParams,
    ) -> None:
        # A handler shipping a metric, say. Hold the window open until the
        # bound fires; an unbounded buffer never pauses, so let that case fall
        # through to the assertion below rather than raising from here.
        with contextlib.suppress(asyncio.TimeoutError):
            async with asyncio.timeout(5):
                await paused.wait()

    trace.on_request_end.append(on_request_end)

    async with _raw_ws_server(raw_server, unused_port_socket) as port:
        with mock.patch.object(ResponseHandler, "_pause_reading_for_buffer", spy):
            async with aiohttp.ClientSession(trace_configs=[trace]) as session:
                async with session.ws_connect(
                    f"http://127.0.0.1:{port}/",
                    # This peer never answers a close frame; do not wait for it.
                    timeout=ClientWSTimeout(ws_close=0.1),
                ):
                    assert tail_at_pause, "the buffer was never bounded"
                    # One read may already be in flight when the pause lands.
                    assert tail_at_pause[0] <= 2 * DEFAULT_CHUNK_SIZE


async def test_wss_close_aborts_when_peer_skips_tls_shutdown(
    unused_port_socket: socket.socket,
    ssl_ctx: ssl.SSLContext,
    client_ssl_ctx: ssl.SSLContext,
) -> None:
    """Closing a WSS client must not leak the socket if TLS shutdown never finishes.

    After the WebSocket close handshake, ``ClientWebSocketResponse.close()``
    used to start a graceful TLS shutdown and drop the connection from the
    connector. ``session.close()`` then had nothing left to abort, so a peer
    that keeps TCP open without sending close_notify left the selector
    transport unclosed (#14700).
    """
    shutdown = asyncio.Event()
    parked = asyncio.Event()

    async def raw_server(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            await _accept_ws(reader, writer)
            await writer.drain()
            _opcode, payload = await _read_ws_frame(reader)
            writer.write(bytes((0x81, len(payload))) + payload)
            await writer.drain()
            await _read_ws_frame(reader)
            writer.write(b"\x88\x02" + WSCloseCode.OK.to_bytes(2, "big"))
            await writer.drain()
            # Stop reading so the client's TLS close_notify is never answered.
            transport = writer.transport
            assert isinstance(transport, asyncio.ReadTransport)
            transport.pause_reading()
            parked.set()
            await shutdown.wait()
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            return

    async with _raw_ws_server(
        raw_server, unused_port_socket, ssl_context=ssl_ctx
    ) as port:
        try:
            async with aiohttp.ClientSession() as session:
                ws = await session.ws_connect(
                    f"wss://127.0.0.1:{port}/", ssl=client_ssl_ctx
                )
                await ws.send_str("hello")
                assert await ws.receive_str() == "hello"
                sock = ws.get_extra_info("socket")
                assert sock is not None
                await ws.close()
                await session.close()
                # abort()/connection_lost is scheduled with call_soon.
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                assert parked.is_set()
                assert sock.fileno() == -1
        finally:
            shutdown.set()
