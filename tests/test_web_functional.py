import asyncio
import base64
import io
import json
import logging
import os
import pathlib
import socket
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Generator
from contextlib import suppress
from functools import partial
from typing import NoReturn
from unittest import mock

import pytest
from multidict import MultiDict
from pytest_aiohttp import AiohttpClient, AiohttpServer
from pytest_mock import MockerFixture
from yarl import URL

import aiohttp
from aiohttp import (
    FormData,
    HttpVersion,
    HttpVersion10,
    HttpVersion11,
    TraceConfig,
    multipart,
    web,
)
from aiohttp._websocket.writer import WebSocketWriter
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.base_protocol import BaseProtocol
from aiohttp.compression_utils import ZLibBackend, ZLibCompressObjProtocol
from aiohttp.hdrs import CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING
from aiohttp.helpers import DEFAULT_CHUNK_SIZE, HeadersDictProxy
from aiohttp.http import WSMsgType
from aiohttp.streams import StreamReader
from aiohttp.typedefs import Handler, Middleware
from aiohttp.web_protocol import MAX_MSG_QUEUE_SIZE, RequestHandler
from aiohttp.web_request import _FILE_SPOOL_MAX_SIZE

try:
    import brotlicffi as brotli
except ImportError:
    try:
        import brotli
    except ImportError:
        brotli = None

try:
    import ssl
except ImportError:
    ssl = None  # type: ignore[assignment]


@pytest.fixture
def here() -> pathlib.Path:
    return pathlib.Path(__file__).parent


@pytest.fixture
def fname(here: pathlib.Path) -> pathlib.Path:
    return here / "conftest.py"


def new_dummy_form() -> FormData:
    form = FormData()
    form.add_field("name", b"123")
    return form


async def test_simple_get(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        body = await request.read()
        assert b"" == body
        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    txt = await resp.text()
    assert "OK" == txt

    resp.release()


async def test_simple_get_with_text(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        body = await request.read()
        assert b"" == body
        return web.Response(text="OK", headers={"content-type": "text/plain"})

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    txt = await resp.text()
    assert "OK" == txt

    resp.release()


async def test_handler_returns_not_response(
    aiohttp_server: AiohttpServer,
    aiohttp_client: AiohttpClient,
    loop_debug_mode: None,
) -> None:
    logger = mock.Mock()

    async def handler(request: web.Request) -> str:
        return "abc"

    app = web.Application()
    app.router.add_get("/", handler)  # type: ignore[arg-type]
    server = await aiohttp_server(app, logger=logger)
    client = await aiohttp_client(server)  # type: ignore[var-annotated]

    async with client.get("/") as resp:
        assert resp.status == 500


async def test_handler_returns_none(
    aiohttp_server: AiohttpServer,
    aiohttp_client: AiohttpClient,
    loop_debug_mode: None,
) -> None:
    logger = mock.Mock()

    async def handler(request: web.Request) -> None:
        return None

    app = web.Application()
    app.router.add_get("/", handler)  # type: ignore[arg-type]
    server = await aiohttp_server(app, logger=logger)
    client = await aiohttp_client(server)  # type: ignore[var-annotated]

    async with client.get("/") as resp:
        assert resp.status == 500


async def test_handler_returns_not_response_after_100expect(
    aiohttp_server: AiohttpServer, aiohttp_client: AiohttpClient
) -> None:
    async def handler(request: web.Request) -> NoReturn:
        raise Exception("foo")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    async with client.get("/", expect100=True) as resp:
        assert resp.status == 500


async def test_head_returns_empty_body(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(body=b"test")

    app = web.Application()
    app.router.add_head("/", handler)
    client = await aiohttp_client(app, version=HttpVersion11)

    resp = await client.head("/")
    assert 200 == resp.status
    txt = await resp.text()
    assert "" == txt
    # The Content-Length header should be set to 4 which is
    # the length of the response body if it would have been
    # returned by a GET request.
    assert resp.headers["Content-Length"] == "4"


@pytest.mark.parametrize("status", (201, 204, 404))
async def test_default_content_type_no_body(
    aiohttp_client: AiohttpClient, status: int
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(status=status)

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    async with client.get("/") as resp:
        assert resp.status == status
        assert await resp.read() == b""
        assert "Content-Type" not in resp.headers


async def test_response_before_complete(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    data = b"0" * 1024 * 1024

    resp = await client.post("/", data=data)
    assert 200 == resp.status
    text = await resp.text()
    assert "OK" == text

    resp.release()


async def test_cancel_shutdown(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        t = asyncio.create_task(request.protocol.shutdown())
        # Ensure it's started waiting
        await asyncio.sleep(0)

        t.cancel()
        # Cancellation should not be suppressed
        with pytest.raises(asyncio.CancelledError):
            await t

        # Repeat for second waiter in shutdown()
        with mock.patch.object(request.protocol, "_request_in_progress", False):
            with mock.patch.object(request.protocol, "_current_request", None):
                t = asyncio.create_task(request.protocol.shutdown())
                await asyncio.sleep(0)

                t.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await t

        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    async with client.get("/") as resp:
        assert resp.status == 200
        txt = await resp.text()
        assert txt == "OK"


async def test_post_form(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        assert {"a": "1", "b": "2", "c": ""} == data
        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data={"a": "1", "b": "2", "c": ""})
    assert 200 == resp.status
    txt = await resp.text()
    assert "OK" == txt

    resp.release()


async def test_query_form(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        assert {"a": "1", "b": "2", "c": ""} == data
        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_query("/", handler)
    client = await aiohttp_client(app)

    async with client.request("QUERY", "/", data={"a": "1", "b": "2", "c": ""}) as resp:
        assert 200 == resp.status
        txt = await resp.text()
        assert "OK" == txt


async def test_post_text(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        data = await request.text()
        assert "русский" == data
        data2 = await request.text()
        assert data == data2
        return web.Response(text=data)

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data="русский")
    assert 200 == resp.status
    txt = await resp.text()
    assert "русский" == txt

    resp.release()


async def test_post_json(aiohttp_client: AiohttpClient) -> None:
    dct = {"key": "текст"}

    async def handler(request: web.Request) -> web.Response:
        data = await request.json()
        assert dct == data
        data2 = await request.json(loads=json.loads)
        assert data == data2
        resp = web.Response()
        resp.content_type = "application/json"
        resp.body = json.dumps(data).encode("utf8")
        return resp

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    headers = {"Content-Type": "application/json"}
    resp = await client.post("/", data=json.dumps(dct), headers=headers)
    assert 200 == resp.status
    data = await resp.json()
    assert dct == data

    resp.release()


async def test_multipart(aiohttp_client: AiohttpClient) -> None:
    with multipart.MultipartWriter() as writer:
        writer.append("test")
        writer.append_json({"passed": True})

    async def handler(request: web.Request) -> web.Response:
        reader = await request.multipart()
        assert isinstance(reader, multipart.MultipartReader)

        part = await reader.next()
        assert isinstance(part, multipart.BodyPartReader)
        thing = await part.text()
        assert thing == "test"

        part = await reader.next()
        assert isinstance(part, multipart.BodyPartReader)
        assert part.headers["Content-Type"] == "application/json"
        json_thing = await part.json()
        assert json_thing == {"passed": True}

        resp = web.Response()
        resp.content_type = "application/json"
        resp.body = b""
        return resp

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data=writer)
    assert 200 == resp.status
    resp.release()


async def test_multipart_client_max_size(aiohttp_client: AiohttpClient) -> None:
    with multipart.MultipartWriter() as writer:
        writer.append("A" * 1020)

    async def handler(request: web.Request) -> web.Response:
        reader = await request.multipart()
        assert isinstance(reader, multipart.MultipartReader)

        part = await reader.next()
        assert isinstance(part, multipart.BodyPartReader)
        await part.text()  # Should raise HttpRequestEntityTooLarge
        assert False

    app = web.Application(client_max_size=1000)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    async with client.post("/", data=writer) as resp:
        assert resp.status == 413


async def test_malformed_body_error_middleware(aiohttp_client: AiohttpClient) -> None:
    async def error_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        try:
            return await handler(request)
        except web.HTTPException as exc:
            return web.json_response({"error": exc.reason}, status=exc.status)

    async def handler(request: web.Request) -> web.Response:
        await request.post()  # Should raise HTTPBadRequest
        assert False

    app = web.Application(middlewares=[error_middleware])
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    many = b"".join(b"X-%d: a\r\n" % i for i in range(130))
    body = b"--b\r\n" + many + b"\r\n1\r\n--b--\r\n"
    headers = {"Content-Type": "multipart/form-data; boundary=b"}
    async with client.post("/", data=body, headers=headers) as resp:
        assert resp.status == 400
        assert await resp.json() == {"error": "Bad Request"}

    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Content-Encoding": "deflate",
    }
    async with client.post("/", data=b"not deflate", headers=headers) as resp:
        assert resp.status == 400
        assert await resp.json() == {"error": "Bad Request"}


async def test_multipart_empty(aiohttp_client: AiohttpClient) -> None:
    with multipart.MultipartWriter() as writer:
        pass

    async def handler(request: web.Request) -> web.Response:
        reader = await request.multipart()
        assert isinstance(reader, multipart.MultipartReader)
        async for part in reader:
            assert False, f"Unexpected part found in reader: {part!r}"
        return web.Response()

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data=writer)
    assert 200 == resp.status
    resp.release()


async def test_multipart_content_transfer_encoding(
    aiohttp_client: AiohttpClient,
) -> None:
    # For issue #1168
    with multipart.MultipartWriter() as writer:
        writer.append(
            b"\x00" * 10,
            headers={"Content-Transfer-Encoding": "binary"},
        )

    async def handler(request: web.Request) -> web.Response:
        reader = await request.multipart()
        assert isinstance(reader, multipart.MultipartReader)

        part = await reader.next()
        assert isinstance(part, multipart.BodyPartReader)
        assert part.headers["Content-Transfer-Encoding"] == "binary"
        thing = await part.read()
        assert thing == b"\x00" * 10

        resp = web.Response()
        resp.content_type = "application/json"
        resp.body = b""
        return resp

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data=writer)
    assert 200 == resp.status
    resp.release()


async def test_render_redirect(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        raise web.HTTPMovedPermanently(location="/path")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/", allow_redirects=False)
    assert 301 == resp.status
    txt = await resp.text()
    assert "301: Moved Permanently" == txt
    assert "/path" == resp.headers["location"]

    resp.release()


async def test_post_single_file(aiohttp_client: AiohttpClient) -> None:
    here = pathlib.Path(__file__).parent

    def check_file(fs: aiohttp.web_request.FileField) -> None:
        fullname = here / fs.filename
        with fullname.open("rb") as f:
            test_data = f.read()
            data = fs.file.read()
            assert test_data == data

    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        assert ["data.unknown_mime_type"] == list(data.keys())
        for fs in data.values():
            assert isinstance(fs, aiohttp.web_request.FileField)
            await asyncio.to_thread(check_file, fs)
            fs.file.close()
        resp = web.Response(body=b"OK")
        return resp

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    fname = here / "data.unknown_mime_type"

    with fname.open("rb") as fd:
        resp = await client.post("/", data=[fd])
    assert 200 == resp.status

    resp.release()


async def test_files_upload_with_same_key(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        files = data.getall("file")
        file_names = set()
        for _file in files:
            assert isinstance(_file, aiohttp.web_request.FileField)
            assert not _file.file.closed
            if _file.filename == "test1.jpeg":
                assert await asyncio.to_thread(_file.file.read) == b"binary data 1"
            if _file.filename == "test2.jpeg":
                assert await asyncio.to_thread(_file.file.read) == b"binary data 2"
            file_names.add(_file.filename)
            _file.file.close()
        assert len(files) == 2
        assert file_names == {"test1.jpeg", "test2.jpeg"}
        resp = web.Response(body=b"OK")
        return resp

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    data = FormData()
    data.add_field(
        "file", b"binary data 1", content_type="image/jpeg", filename="test1.jpeg"
    )
    data.add_field(
        "file", b"binary data 2", content_type="image/jpeg", filename="test2.jpeg"
    )
    resp = await client.post("/", data=data)
    assert 200 == resp.status

    resp.release()


async def test_post_files(aiohttp_client: AiohttpClient) -> None:
    here = pathlib.Path(__file__).parent

    def check_file(fs: aiohttp.web_request.FileField) -> None:
        fullname = here / fs.filename
        with fullname.open("rb") as f:
            test_data = f.read()
            data = fs.file.read()
            assert test_data == data

    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        assert ["data.unknown_mime_type", "conftest.py"] == list(data.keys())
        for fs in data.values():
            assert isinstance(fs, aiohttp.web_request.FileField)
            await asyncio.to_thread(check_file, fs)
            fs.file.close()
        resp = web.Response(body=b"OK")
        return resp

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    with (here / "data.unknown_mime_type").open("rb") as f1:
        with (here / "conftest.py").open("rb") as f2:
            resp = await client.post("/", data=[f1, f2])
            assert 200 == resp.status

            resp.release()


async def test_release_post_data(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        await request.release()
        chunk = await request.content.readany()
        assert chunk == b""
        return web.Response()

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data="post text")
    assert 200 == resp.status

    resp.release()


async def test_post_form_with_duplicate_keys(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        lst = list(data.items())
        assert [("a", "1"), ("a", "2")] == lst
        return web.Response()

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data=MultiDict([("a", "1"), ("a", "2")]))
    assert 200 == resp.status

    resp.release()


def test_repr_for_application() -> None:
    app = web.Application()
    assert f"<Application 0x{id(app):x}>" == repr(app)


async def test_expect_default_handler_unknown(aiohttp_client: AiohttpClient) -> None:
    # Test default Expect handler for unknown Expect value.

    # A server that does not understand or is unable to comply with any of
    # the expectation values in the Expect field of a request MUST respond
    # with appropriate error status. The server MUST respond with a 417
    # (Expectation Failed) status if any of the expectations cannot be met
    # or, if there are other problems with the request, some other 4xx
    # status.

    # http://www.w3.org/Protocols/rfc2616/rfc2616-sec14.html#sec14.20
    async def handler(request: web.Request) -> web.Response:
        assert False

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", headers={"Expect": "SPAM"})
    assert 417 == resp.status

    resp.release()


async def test_100_continue(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        assert b"123" == data["name"]
        return web.Response()

    form = FormData()
    form.add_field("name", b"123")

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data=form, expect100=True)
    assert 200 == resp.status

    resp.release()


async def test_100_continue_custom(aiohttp_client: AiohttpClient) -> None:
    expect_received = False

    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        assert b"123" == data["name"]
        return web.Response()

    async def expect_handler(request: web.Request) -> None:
        nonlocal expect_received
        expect_received = True
        assert request.version == HttpVersion11
        await request.writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")

    app = web.Application()
    app.router.add_post("/", handler, expect_handler=expect_handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data=new_dummy_form(), expect100=True)
    assert 200 == resp.status
    assert expect_received

    resp.release()


async def test_100_continue_custom_response(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        data = await request.post()
        assert data["name"] == b"123"
        return web.Response()

    async def expect_handler(request: web.Request) -> None:
        assert request.version == HttpVersion11
        if auth_err:
            raise web.HTTPForbidden()

        await request.writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")

    app = web.Application()
    app.router.add_post("/", handler, expect_handler=expect_handler)
    client = await aiohttp_client(app)

    auth_err = False
    resp = await client.post("/", data=new_dummy_form(), expect100=True)
    assert 200 == resp.status
    resp.release()

    auth_err = True
    resp = await client.post("/", data=new_dummy_form(), expect100=True)
    assert 403 == resp.status
    resp.release()


async def test_expect_handler_custom_response(aiohttp_client: AiohttpClient) -> None:
    cache = {"foo": "bar"}

    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="handler")

    async def expect_handler(request: web.Request) -> web.Response | None:
        k = request.headers["X-Key"]
        cached_value = cache.get(k)
        return web.Response(text=cached_value) if cached_value else None

    app = web.Application()
    # expect_handler is only typed on add_route().
    app.router.add_route("POST", "/", handler, expect_handler=expect_handler)
    client = await aiohttp_client(app)

    async with client.post("/", expect100=True, headers={"X-Key": "foo"}) as resp:
        assert resp.status == 200
        assert await resp.text() == "bar"

    async with client.post("/", expect100=True, headers={"X-Key": "spam"}) as resp:
        assert resp.status == 200
        assert await resp.text() == "handler"


async def test_100_continue_for_not_found(aiohttp_client: AiohttpClient) -> None:
    app = web.Application()
    client = await aiohttp_client(app)

    resp = await client.post("/not_found", data="data", expect100=True)
    assert 404 == resp.status

    resp.release()


async def test_100_continue_for_not_allowed(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        assert False

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/", expect100=True)
    assert 405 == resp.status

    resp.release()


async def test_http11_keep_alive_default(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app, version=HttpVersion11)

    resp = await client.get("/")
    assert 200 == resp.status
    assert resp.version == HttpVersion11
    assert "Connection" not in resp.headers

    resp.release()


async def test_http10_keep_alive_default(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app, version=HttpVersion10)

    async with client.get("/") as resp:
        assert 200 == resp.status
        assert resp.version == HttpVersion10
        assert resp.headers["Connection"] == "keep-alive"


async def test_http10_keep_alive_with_headers_close(
    aiohttp_client: AiohttpClient,
) -> None:
    async def handler(request: web.Request) -> web.Response:
        await request.read()
        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app, version=HttpVersion10)

    headers = {"Connection": "close"}
    resp = await client.get("/", headers=headers)
    assert 200 == resp.status
    assert resp.version == HttpVersion10
    assert "Connection" not in resp.headers

    resp.release()


async def test_http10_keep_alive_with_headers(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        await request.read()
        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app, version=HttpVersion10)

    headers = {"Connection": "keep-alive"}
    resp = await client.get("/", headers=headers)
    assert 200 == resp.status
    assert resp.version == HttpVersion10
    assert resp.headers["Connection"] == "keep-alive"

    resp.release()


async def test_upload_file(aiohttp_client: AiohttpClient) -> None:
    here = pathlib.Path(__file__).parent
    fname = here / "aiohttp.png"
    with fname.open("rb") as f:
        data = f.read()

    async def handler(request: web.Request) -> web.Response:
        form = await request.post()
        form_file = form["file"]
        assert isinstance(form_file, aiohttp.web_request.FileField)
        raw_data = await asyncio.to_thread(form_file.file.read)
        form_file.file.close()
        assert data == raw_data
        return web.Response()

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data={"file": io.BytesIO(data)})
    assert 200 == resp.status

    resp.release()


async def test_upload_file_object(aiohttp_client: AiohttpClient) -> None:
    here = pathlib.Path(__file__).parent
    fname = here / "aiohttp.png"
    with fname.open("rb") as f:
        data = f.read()

    async def handler(request: web.Request) -> web.Response:
        form = await request.post()
        form_file = form["file"]
        assert isinstance(form_file, aiohttp.web_request.FileField)
        raw_data = await asyncio.to_thread(form_file.file.read)
        form_file.file.close()
        assert data == raw_data
        return web.Response()

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    with fname.open("rb") as f:
        resp = await client.post("/", data={"file": f})
        assert 200 == resp.status

        resp.release()


@pytest.mark.parametrize(
    "method", ["get", "post", "options", "post", "put", "patch", "delete"]
)
async def test_empty_content_for_query_without_body(
    method: str, aiohttp_client: AiohttpClient
) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert not request.body_exists
        assert not request.can_read_body
        return web.Response()

    app = web.Application()
    app.router.add_route(method, "/", handler)
    client = await aiohttp_client(app)

    resp = await client.request(method, "/")
    assert 200 == resp.status


async def test_empty_content_for_query_with_body(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert request.body_exists
        assert request.can_read_body
        body = await request.read()
        return web.Response(body=body)

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    resp = await client.post("/", data=b"data")
    assert 200 == resp.status

    resp.release()


async def test_get_with_empty_arg(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert "arg" in request.query
        assert "" == request.query["arg"]
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/?arg")
    assert 200 == resp.status

    resp.release()


async def test_large_header(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        assert False

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    headers = {"Long-Header": "ab" * 8129}
    resp = await client.get("/", headers=headers)
    assert 400 == resp.status

    resp.release()


async def test_large_header_allowed(
    aiohttp_client: AiohttpClient, aiohttp_server: AiohttpServer
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_post("/", handler)
    server = await aiohttp_server(app, max_field_size=81920)
    client = await aiohttp_client(server)  # type: ignore[var-annotated]

    headers = {"Long-Header": "ab" * 8129}
    resp = await client.post("/", headers=headers)
    assert 200 == resp.status

    resp.release()


async def test_get_with_empty_arg_with_equal(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert "arg" in request.query
        assert "" == request.query["arg"]
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/?arg=")
    assert 200 == resp.status

    resp.release()


async def test_response_with_async_gen(
    aiohttp_client: AiohttpClient, fname: pathlib.Path
) -> None:
    with fname.open("rb") as f:
        data = f.read()

    data_size = len(data)

    async def stream(f_name: pathlib.Path) -> AsyncIterator[bytes]:
        with f_name.open("rb") as f:
            data = await asyncio.to_thread(f.read, 100)
            while data:
                yield data
                data = await asyncio.to_thread(f.read, 100)

    async def handler(request: web.Request) -> web.Response:
        headers = {"Content-Length": str(data_size)}
        return web.Response(body=stream(fname), headers=headers)

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    resp_data = await resp.read()
    assert resp_data == data
    assert resp.headers.get("Content-Length") == str(len(resp_data))

    resp.release()


async def test_response_with_async_gen_no_params(
    aiohttp_client: AiohttpClient, fname: pathlib.Path
) -> None:
    with fname.open("rb") as f:
        data = f.read()

    data_size = len(data)

    async def stream() -> AsyncIterator[bytes]:
        with fname.open("rb") as f:
            data = await asyncio.to_thread(f.read, 100)
            while data:
                yield data
                data = await asyncio.to_thread(f.read, 100)

    async def handler(request: web.Request) -> web.Response:
        headers = {"Content-Length": str(data_size)}
        return web.Response(body=stream(), headers=headers)

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    resp_data = await resp.read()
    assert resp_data == data
    assert resp.headers.get("Content-Length") == str(len(resp_data))

    resp.release()


async def test_response_with_file(
    aiohttp_client: AiohttpClient, fname: pathlib.Path
) -> None:
    outer_file_descriptor = None

    with fname.open("rb") as f:
        data = f.read()

    async def handler(request: web.Request) -> web.Response:
        nonlocal outer_file_descriptor
        outer_file_descriptor = fname.open("rb")
        return web.Response(body=outer_file_descriptor)

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    resp_data = await resp.read()
    expected_content_disposition = 'attachment; filename="conftest.py"'
    assert resp_data == data
    assert resp.headers.get("Content-Type") in (
        "application/octet-stream",
        "text/x-python",
        "text/plain",
    )
    assert resp.headers.get("Content-Length") == str(len(resp_data))
    assert resp.headers.get("Content-Disposition") == expected_content_disposition

    resp.release()

    assert outer_file_descriptor is not None
    outer_file_descriptor.close()


async def test_response_with_file_ctype(
    aiohttp_client: AiohttpClient, fname: pathlib.Path
) -> None:
    outer_file_descriptor = None

    with fname.open("rb") as f:
        data = f.read()

    async def handler(request: web.Request) -> web.Response:
        nonlocal outer_file_descriptor
        outer_file_descriptor = fname.open("rb")

        return web.Response(
            body=outer_file_descriptor, headers={"content-type": "text/binary"}
        )

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    resp_data = await resp.read()
    expected_content_disposition = 'attachment; filename="conftest.py"'
    assert resp_data == data
    assert resp.headers.get("Content-Type") == "text/binary"
    assert resp.headers.get("Content-Length") == str(len(resp_data))
    assert resp.headers.get("Content-Disposition") == expected_content_disposition

    resp.release()

    assert outer_file_descriptor is not None
    outer_file_descriptor.close()


async def test_response_with_payload_disp(
    aiohttp_client: AiohttpClient, fname: pathlib.Path
) -> None:
    outer_file_descriptor = None

    with fname.open("rb") as f:
        data = f.read()

    async def handler(request: web.Request) -> web.Response:
        nonlocal outer_file_descriptor
        outer_file_descriptor = fname.open("rb")
        pl = aiohttp.get_payload(outer_file_descriptor)
        pl.set_content_disposition("inline", filename="test.txt")
        return web.Response(body=pl, headers={"content-type": "text/binary"})

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    resp_data = await resp.read()
    assert resp_data == data
    assert resp.headers.get("Content-Type") == "text/binary"
    assert resp.headers.get("Content-Length") == str(len(resp_data))
    assert resp.headers.get("Content-Disposition") == 'inline; filename="test.txt"'

    resp.release()

    assert outer_file_descriptor is not None
    outer_file_descriptor.close()


async def test_response_with_payload_stringio(
    aiohttp_client: AiohttpClient, fname: pathlib.Path
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(body=io.StringIO("test"))

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    resp_data = await resp.read()
    assert resp_data == b"test"

    resp.release()


@pytest.fixture(params=["gzip", "deflate", "deflate-raw"])
def compressor_case(
    request: pytest.FixtureRequest,
    parametrize_zlib_backend: None,
) -> Generator[tuple[ZLibCompressObjProtocol, str], None, None]:
    encoding: str = request.param
    max_wbits: int = ZLibBackend.MAX_WBITS

    encoding_to_wbits: dict[str, int] = {
        "deflate": max_wbits,
        "deflate-raw": -max_wbits,
        "gzip": 16 + max_wbits,
    }

    compressor = ZLibBackend.compressobj(wbits=encoding_to_wbits[encoding])
    yield (compressor, "deflate" if encoding.startswith("deflate") else encoding)


async def test_response_with_precompressed_body(
    aiohttp_client: AiohttpClient,
    compressor_case: tuple[ZLibCompressObjProtocol, str],
) -> None:
    compressor, encoding = compressor_case

    async def handler(request: web.Request) -> web.Response:
        headers = {"Content-Encoding": encoding}
        data = compressor.compress(b"mydata") + compressor.flush()
        return web.Response(body=data, headers=headers)

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    data = await resp.read()
    assert b"mydata" == data
    assert resp.headers.get("Content-Encoding") == encoding

    resp.release()


@pytest.mark.skipif(brotli is None, reason="brotli not available")
async def test_response_with_precompressed_body_brotli(
    aiohttp_client: AiohttpClient,
) -> None:
    async def handler(request: web.Request) -> web.Response:
        headers = {"Content-Encoding": "br"}
        return web.Response(body=brotli.compress(b"mydata"), headers=headers)

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    data = await resp.read()
    assert b"mydata" == data
    assert resp.headers.get("Content-Encoding") == "br"

    resp.release()


async def test_bad_request_payload(
    aiohttp_server: AiohttpServer, aiohttp_client: AiohttpClient
) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert request.method == "POST"

        with pytest.raises(aiohttp.web.RequestPayloadError):
            await request.content.read()

        return web.Response()

    logger = mock.create_autospec(logging.Logger, spec_set=True, instance=True)
    app = web.Application()
    app.router.add_post("/", handler)
    server = await aiohttp_server(app, logger=logger)
    client = await aiohttp_client(server)  # type: ignore[var-annotated]

    resp = await client.post("/", data=b"test", headers={"content-encoding": "gzip"})
    assert 200 == resp.status

    resp.release()
    logger.exception.assert_not_called()


async def test_stream_response_multiple_chunks(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse()
        resp.enable_chunked_encoding()
        await resp.prepare(request)
        await resp.write(b"x")
        await resp.write(b"y")
        await resp.write(b"z")
        return resp

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    data = await resp.read()
    assert b"xyz" == data

    resp.release()


async def test_stream_response_empty_write_between_chunks(
    aiohttp_client: AiohttpClient,
) -> None:
    """Test that empty writes between real chunks are harmless.

    Simulates a streaming handler that writes empty bytes between data,
    as can happen when piping from a source that produces empty reads.
    """

    async def handler(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse()
        resp.enable_chunked_encoding()
        await resp.prepare(request)
        await resp.write(b"hello")
        await resp.write(b"")
        await resp.write(b"world")
        return resp

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert resp.status == 200
    data = await resp.read()
    assert data == b"helloworld"


async def test_start_without_routes(aiohttp_client: AiohttpClient) -> None:
    app = web.Application()
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 404 == resp.status

    resp.release()


async def test_requests_count(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)
    assert client.server.handler.requests_count == 0

    resp = await client.get("/")
    assert 200 == resp.status
    assert client.server.handler.requests_count == 1
    resp.release()

    resp = await client.get("/")
    assert 200 == resp.status
    assert client.server.handler.requests_count == 2
    resp.release()

    resp = await client.get("/")
    assert 200 == resp.status
    assert client.server.handler.requests_count == 3
    resp.release()


async def test_redirect_url(aiohttp_client: AiohttpClient) -> None:
    async def redirector(request: web.Request) -> NoReturn:
        raise web.HTTPFound(location=URL("/redirected"))

    async def redirected(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/redirector", redirector)
    app.router.add_get("/redirected", redirected)

    client = await aiohttp_client(app)
    resp = await client.get("/redirector")
    assert resp.status == 200

    resp.release()


async def test_simple_subapp(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="OK")

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    app.add_subapp("/path", subapp)

    client = await aiohttp_client(app)
    resp = await client.get("/path/to")
    assert resp.status == 200
    txt = await resp.text()
    assert "OK" == txt

    resp.release()


async def test_subapp_reverse_url(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        raise web.HTTPMovedPermanently(location=subapp.router["name"].url_for())

    async def handler2(request: web.Request) -> web.Response:
        return web.Response(text="OK")

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    subapp.router.add_get("/final", handler2, name="name")
    app.add_subapp("/path", subapp)

    client = await aiohttp_client(app)
    resp = await client.get("/path/to")
    assert resp.status == 200
    txt = await resp.text()
    assert "OK" == txt
    assert resp.url.path == "/path/final"

    resp.release()


async def test_subapp_reverse_variable_url(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        raise web.HTTPMovedPermanently(
            location=subapp.router["name"].url_for(part="final")
        )

    async def handler2(request: web.Request) -> web.Response:
        return web.Response(text="OK")

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    subapp.router.add_get("/{part}", handler2, name="name")
    app.add_subapp("/path", subapp)

    client = await aiohttp_client(app)
    resp = await client.get("/path/to")
    assert resp.status == 200
    txt = await resp.text()
    assert "OK" == txt
    assert resp.url.path == "/path/final"

    resp.release()


async def test_subapp_reverse_static_url(aiohttp_client: AiohttpClient) -> None:
    fname = "aiohttp.png"

    async def handler(request: web.Request) -> NoReturn:
        raise web.HTTPMovedPermanently(
            location=subapp.router["name"].url_for(filename=fname)
        )

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    here = pathlib.Path(__file__).parent
    subapp.router.add_static("/static", here, name="name")
    app.add_subapp("/path", subapp)

    client = await aiohttp_client(app)
    resp = await client.get("/path/to")
    assert resp.url.path == "/path/static/" + fname
    assert resp.status == 200
    body = await resp.read()

    resp.release()

    with (here / fname).open("rb") as f:
        assert body == f.read()


async def test_subapp_app(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert request.app is subapp
        return web.Response(text="OK")

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    app.add_subapp("/path/", subapp)

    client = await aiohttp_client(app)
    resp = await client.get("/path/to")
    assert resp.status == 200
    txt = await resp.text()
    assert "OK" == txt

    resp.release()


async def test_subapp_not_found(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        assert False

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    app.add_subapp("/path/", subapp)

    client = await aiohttp_client(app)
    resp = await client.get("/path/other")
    assert resp.status == 404

    resp.release()


async def test_subapp_not_found2(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        assert False

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    app.add_subapp("/path/", subapp)

    client = await aiohttp_client(app)
    resp = await client.get("/invalid/other")
    assert resp.status == 404

    resp.release()


async def test_subapp_not_allowed(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        assert False

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    app.add_subapp("/path/", subapp)

    client = await aiohttp_client(app)
    resp = await client.post("/path/to")
    assert resp.status == 405
    assert resp.headers["Allow"] == "GET,HEAD"

    resp.release()


async def test_subapp_cannot_add_app_in_handler(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        request.match_info.add_app(app)
        assert False

    app = web.Application()
    subapp = web.Application()
    subapp.router.add_get("/to", handler)
    app.add_subapp("/path/", subapp)

    client = await aiohttp_client(app)
    resp = await client.get("/path/to")
    assert resp.status == 500

    resp.release()


async def test_old_style_subapp_middlewares(aiohttp_client: AiohttpClient) -> None:
    order = []

    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="OK")

    with pytest.deprecated_call(
        match=r"^Middleware decorator is deprecated since 4\.0 and "
        r"its behaviour is default, you can simply remove "
        r"this decorator\.$",
    ):

        @web.middleware
        async def middleware(
            request: web.Request, handler: Handler
        ) -> web.StreamResponse:
            order.append((1, request.app[name]))
            resp = await handler(request)
            assert 200 == resp.status
            order.append((2, request.app[name]))
            return resp

    app = web.Application(middlewares=[middleware])
    name = web.AppKey("app", str)
    subapp1 = web.Application(middlewares=[middleware])
    subapp2 = web.Application(middlewares=[middleware])
    app[name] = "app"
    subapp1[name] = "subapp1"
    subapp2[name] = "subapp2"

    subapp2.router.add_get("/to", handler)
    subapp1.add_subapp("/b/", subapp2)
    app.add_subapp("/a/", subapp1)
    client = await aiohttp_client(app)

    resp = await client.get("/a/b/to")
    assert resp.status == 200
    assert [
        (1, "app"),
        (1, "subapp1"),
        (1, "subapp2"),
        (2, "subapp2"),
        (2, "subapp1"),
        (2, "app"),
    ] == order

    resp.release()


async def test_subapp_on_response_prepare(aiohttp_client: AiohttpClient) -> None:
    order = []

    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="OK")

    def make_signal(
        app: web.Application,
    ) -> Callable[[web.Request, web.StreamResponse], Awaitable[None]]:
        async def on_response(
            request: web.Request, response: web.StreamResponse
        ) -> None:
            order.append(app)

        return on_response

    app = web.Application()
    app.on_response_prepare.append(make_signal(app))
    subapp1 = web.Application()
    subapp1.on_response_prepare.append(make_signal(subapp1))
    subapp2 = web.Application()
    subapp2.on_response_prepare.append(make_signal(subapp2))
    subapp2.router.add_get("/to", handler)
    subapp1.add_subapp("/b/", subapp2)
    app.add_subapp("/a/", subapp1)

    client = await aiohttp_client(app)
    resp = await client.get("/a/b/to")
    assert resp.status == 200
    assert [app, subapp1, subapp2] == order

    resp.release()


async def test_subapp_on_startup(aiohttp_server: AiohttpServer) -> None:
    order = []

    async def on_signal(app: web.Application) -> None:
        order.append(app)

    app = web.Application()
    app.on_startup.append(on_signal)
    subapp1 = web.Application()
    subapp1.on_startup.append(on_signal)
    subapp2 = web.Application()
    subapp2.on_startup.append(on_signal)
    subapp1.add_subapp("/b/", subapp2)
    app.add_subapp("/a/", subapp1)

    await aiohttp_server(app)

    assert [app, subapp1, subapp2] == order


async def test_subapp_on_shutdown(aiohttp_server: AiohttpServer) -> None:
    order = []

    async def on_signal(app: web.Application) -> None:
        order.append(app)

    app = web.Application()
    app.on_shutdown.append(on_signal)
    subapp1 = web.Application()
    subapp1.on_shutdown.append(on_signal)
    subapp2 = web.Application()
    subapp2.on_shutdown.append(on_signal)
    subapp1.add_subapp("/b/", subapp2)
    app.add_subapp("/a/", subapp1)

    server = await aiohttp_server(app)
    await server.close()

    assert [app, subapp1, subapp2] == order


async def test_subapp_on_cleanup(aiohttp_server: AiohttpServer) -> None:
    order = []

    async def on_signal(app: web.Application) -> None:
        order.append(app)

    app = web.Application()
    app.on_cleanup.append(on_signal)
    subapp1 = web.Application()
    subapp1.on_cleanup.append(on_signal)
    subapp2 = web.Application()
    subapp2.on_cleanup.append(on_signal)
    subapp1.add_subapp("/b/", subapp2)
    app.add_subapp("/a/", subapp1)

    server = await aiohttp_server(app)
    await server.close()

    assert [app, subapp1, subapp2] == order


@pytest.mark.parametrize(
    "route,expected,middlewares",
    [
        ("/sub/", ["A: root", "C: sub", "D: sub"], "AC"),
        ("/", ["A: root", "B: root"], "AC"),
        ("/sub/", ["A: root", "D: sub"], "A"),
        ("/", ["A: root", "B: root"], "A"),
        ("/sub/", ["C: sub", "D: sub"], "C"),
        ("/", ["B: root"], "C"),
        ("/sub/", ["D: sub"], ""),
        ("/", ["B: root"], ""),
    ],
)
async def test_subapp_middleware_context(
    aiohttp_client: AiohttpClient, route: str, expected: list[str], middlewares: str
) -> None:
    values = []

    def show_app_context(appname: str) -> Middleware:
        async def middleware(
            request: web.Request, handler: Handler
        ) -> web.StreamResponse:
            values.append(f"{appname}: {request.app[my_value]}")
            return await handler(request)

        return middleware

    def make_handler(appname: str) -> Handler:
        async def handler(request: web.Request) -> web.Response:
            values.append(f"{appname}: {request.app[my_value]}")
            return web.Response(text="Ok")

        return handler

    app = web.Application()
    my_value = web.AppKey("my_value", str)
    app[my_value] = "root"
    if "A" in middlewares:
        app.middlewares.append(show_app_context("A"))
    app.router.add_get("/", make_handler("B"))

    subapp = web.Application()
    subapp[my_value] = "sub"
    if "C" in middlewares:
        subapp.middlewares.append(show_app_context("C"))
    subapp.router.add_get("/", make_handler("D"))
    app.add_subapp("/sub/", subapp)

    client = await aiohttp_client(app)
    resp = await client.get(route)
    assert 200 == resp.status
    assert "Ok" == await resp.text()
    assert expected == values

    resp.release()


async def test_custom_date_header(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(headers={"Date": "Sun, 30 Oct 2016 03:13:52 GMT"})

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    assert resp.headers["Date"] == "Sun, 30 Oct 2016 03:13:52 GMT"

    resp.release()


async def test_response_prepared_with_clone(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.StreamResponse:
        cloned = request.clone()
        resp = web.StreamResponse()
        await resp.prepare(cloned)
        return resp

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status

    resp.release()


async def test_http1_pipelined_requests_are_count_limited(
    aiohttp_server: AiohttpServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requests pipelined behind a busy handler must not grow unbounded.

    A client can keep one handler active and pipeline many complete requests
    behind it; the per-connection queue stays bounded by MAX_MSG_QUEUE_SIZE.
    """
    pipelined_requests = 500
    slow_handler_started = asyncio.Event()
    queue_observed = asyncio.Event()
    max_queued = 0
    data_received = RequestHandler.data_received

    def observe_data_received(self: RequestHandler[web.Request], data: bytes) -> None:
        nonlocal max_queued
        data_received(self, data)
        if self._request_in_progress and self._messages:
            max_queued = max(max_queued, len(self._messages))
            queue_observed.set()

    monkeypatch.setattr(RequestHandler, "data_received", observe_data_received)

    async def slow_handler(request: web.Request) -> web.Response:
        slow_handler_started.set()
        await asyncio.sleep(0.5)
        return web.Response(text="slow")

    async def fast_handler(request: web.Request) -> NoReturn:
        # The pipelined requests are only counted, never handled: the test
        # closes the connection while the slow handler still holds the loop.
        assert False

    app = web.Application()
    app.router.add_get("/slow", slow_handler)
    app.router.add_get("/x", fast_handler)
    server = await aiohttp_server(app)

    def raw_get(path: str) -> bytes:
        return (
            f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("ascii")

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(raw_get("/slow"))
        await writer.drain()
        await asyncio.wait_for(slow_handler_started.wait(), 1)

        writer.write(raw_get("/x") * pipelined_requests)
        await writer.drain()
        await asyncio.wait_for(queue_observed.wait(), 1)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    # Tight lower bound also catches over-aggressive pausing (e.g. clamping to 1).
    assert MAX_MSG_QUEUE_SIZE // 2 < max_queued <= MAX_MSG_QUEUE_SIZE


async def test_http1_pipelined_queue_resumes_after_drain(
    aiohttp_server: AiohttpServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A paused pipeline queue resumes reading once handlers drain it.

    Once enough requests are pipelined behind a busy handler to fill the queue,
    reading is paused; as the handlers drain the queue past the low-water mark
    reading must resume so the remaining buffered requests are still served.
    """
    # Several times the limit so the queue refills and re-pauses while draining.
    pipelined_requests = MAX_MSG_QUEUE_SIZE * 3
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    resumed = asyncio.Event()
    handled: list[str] = []
    all_handled = asyncio.Event()

    resume = RequestHandler._resume_reading_if_drained

    def observe_resume(self: RequestHandler[web.Request]) -> None:
        resume(self)
        resumed.set()

    monkeypatch.setattr(RequestHandler, "_resume_reading_if_drained", observe_resume)

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/first":
            first_started.set()
            await release_first.wait()
        handled.append(request.path)
        if len(handled) == pipelined_requests + 1:
            all_handled.set()
        return web.Response()

    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    server = await aiohttp_server(app)

    def raw_get(path: str) -> bytes:
        return (
            f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("ascii")

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(raw_get("/first"))
        await writer.drain()
        await asyncio.wait_for(first_started.wait(), 1)

        writer.write(b"".join(raw_get(f"/r{i}") for i in range(pipelined_requests)))
        await writer.drain()

        # Let the busy handler finish so the queue drains and reading resumes.
        release_first.set()
        await asyncio.wait_for(resumed.wait(), 5)
        # Every pipelined request is still served only if reading resumed.
        await asyncio.wait_for(all_handled.wait(), 5)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert len(handled) == pipelined_requests + 1


@pytest.mark.parametrize(
    "headers",
    (b"", b"Connection: Upgrade\r\nUpgrade: websocket\r\n"),
    ids=("plain", "declined-upgrade"),
)
async def test_http1_pipelined_requests_let_other_tasks_run(
    aiohttp_server: AiohttpServer, headers: bytes
) -> None:
    """Pipelined requests leave the event loop to other tasks now and then.

    The whole pipeline is buffered and the handler never suspends, so other
    tasks only get to run if the server yields between requests. The bytes
    behind a declined upgrade are re-fed to the parser after each response,
    which is a different path to the same back to back handling.
    """
    pipelined_requests = MAX_MSG_QUEUE_SIZE * 4
    handled = 0
    handled_when_other_task_ran: list[int] = []
    all_handled = asyncio.Event()

    async def handler(request: web.Request) -> web.Response:
        nonlocal handled
        if not handled:
            asyncio.get_running_loop().call_soon(
                lambda: handled_when_other_task_ran.append(handled)
            )
        handled += 1
        if handled == pipelined_requests:
            all_handled.set()
        return web.Response()

    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    server = await aiohttp_server(app)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(
            b"".join(
                b"GET /r%d HTTP/1.1\r\nHost: localhost\r\n%b\r\n" % (i, headers)
                for i in range(pipelined_requests)
            )
        )
        await writer.drain()
        await asyncio.wait_for(all_handled.wait(), 5)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert handled_when_other_task_ran
    assert handled_when_other_task_ran[0] <= MAX_MSG_QUEUE_SIZE


async def test_http1_pipelined_behind_declined_upgrade_served_once(
    aiohttp_server: AiohttpServer,
) -> None:
    """Requests pipelined behind a declined upgrade are each served once.

    The bytes following an upgrade request are buffered whole, then re-fed once
    the handler answers it normally. More of them than the queue holds must
    still be served, and none of them twice.
    """
    pipelined_requests = MAX_MSG_QUEUE_SIZE + 8
    handled: list[str] = []
    all_handled = asyncio.Event()

    async def handler(request: web.Request) -> web.Response:
        handled.append(request.path)
        if len(handled) == pipelined_requests + 1:
            all_handled.set()
        return web.Response()

    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    server = await aiohttp_server(app)

    def raw_get(path: str) -> bytes:
        return (
            f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("ascii")

    # An upgrade the handler answers normally, then the pipeline, in one write.
    upgrade = (
        b"GET /upgrade HTTP/1.1\r\nHost: localhost\r\n"
        b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    )

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(
            upgrade + b"".join(raw_get(f"/r{i}") for i in range(pipelined_requests))
        )
        await writer.drain()
        await asyncio.wait_for(all_handled.wait(), 10)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert len(handled) == pipelined_requests + 1
    assert len(set(handled)) == len(handled)


async def test_upgrade_tail_is_byte_limited(
    aiohttp_server: AiohttpServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bytes buffered behind an in-flight upgrade must not grow unbounded.

    A request the parser flagged as an upgrade has no payload, so everything
    arriving while its handler runs is buffered whole until the handler either
    prepares a websocket or answers normally. Only ``read_bufsize`` of it may be
    held before reading is paused, regardless of how much is sent.
    """
    # Above the default so a ceiling that ignores read_bufsize fails the lower
    # bound, and well below what is sent so no cap at all fails the upper one.
    read_bufsize = 1024 * 1024
    handler_started = asyncio.Event()
    release_handler = asyncio.Event()
    reading_paused = asyncio.Event()
    max_tail = 0
    data_received = RequestHandler.data_received

    def observe_data_received(self: RequestHandler[web.Request], data: bytes) -> None:
        nonlocal max_tail
        data_received(self, data)
        if self._message_tail:
            max_tail = max(max_tail, len(self._message_tail))
            if self._buffer_paused:
                reading_paused.set()

    monkeypatch.setattr(RequestHandler, "data_received", observe_data_received)

    async def upgrade_handler(request: web.Request) -> web.Response:
        handler_started.set()
        await release_handler.wait()
        return web.Response(text="declined")

    app = web.Application()
    app.router.add_get("/upgrade", upgrade_handler)
    server = await aiohttp_server(app, read_bufsize=read_bufsize)

    chunk = b"A" * (64 * 1024)
    chunks = (4 * 1024 * 1024) // len(chunk)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(
            b"GET /upgrade HTTP/1.1\r\nHost: localhost\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        )
        await writer.drain()
        await asyncio.wait_for(handler_started.wait(), 1)

        async def send_until_paused() -> None:
            for _ in range(chunks):  # pragma: no branch
                if reading_paused.is_set():
                    break
                writer.write(chunk)
                await writer.drain()

        sender = asyncio.create_task(send_until_paused())
        try:
            # Only elapses if nothing caps the buffer, in which case the
            # assertions below report what was actually buffered.
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(reading_paused.wait(), 5)
        finally:
            sender.cancel()
            with suppress(asyncio.CancelledError):
                await sender
    finally:
        release_handler.set()
        # Abort so the server doesn't get stuck waiting for the client to read.
        writer.transport.abort()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert reading_paused.is_set(), f"reading never paused, buffered {max_tail} bytes"
    # pause_reading() only takes effect after the read in flight, and asyncio
    # reads at most DEFAULT_CHUNK_SIZE per call, so one extra chunk may land.
    assert read_bufsize <= max_tail < read_bufsize + DEFAULT_CHUNK_SIZE


async def test_upgrade_tail_resumes_reading_after_websocket_prepare(
    aiohttp_server: AiohttpServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A websocket paused while its tail filled up must keep reading.

    A client may pipeline frames straight after the handshake request, filling
    the tail buffer and pausing reading before the handler prepares. Once the
    websocket owns the connection the tail is handed over, so reading has to
    resume or whatever the client sent meanwhile is never read.
    """
    handshake_seen = asyncio.Event()
    reading_paused = asyncio.Event()
    release_handler = asyncio.Event()
    last_received = asyncio.Event()
    received: list[str] = []
    data_received = RequestHandler.data_received

    def observe_data_received(self: RequestHandler[web.Request], data: bytes) -> None:
        data_received(self, data)
        if self._buffer_paused:
            reading_paused.set()

    monkeypatch.setattr(RequestHandler, "data_received", observe_data_received)

    async def ws_handler(request: web.Request) -> web.WebSocketResponse:
        handshake_seen.set()
        await release_handler.wait()
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:  # pragma: no branch
            assert isinstance(msg.data, str)
            received.append(msg.data)
            if msg.data == "last":
                last_received.set()
                break
        return ws

    app = web.Application()
    app.router.add_get("/ws", ws_handler)
    read_bufsize = 64 * 1024
    server = await aiohttp_server(app, read_bufsize=read_bufsize)

    # Enough pipelined frames to fill the tail, so reading must pause.
    frame_payload = "B" * (32 * 1024)
    frames = (read_bufsize // len(frame_payload)) + 2

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        await writer.drain()
        await asyncio.wait_for(handshake_seen.wait(), 1)

        # Encode client frames off to the side, as tests/test_websocket_writer.py
        # does, and put the bytes on the wire ourselves.
        encoded = bytearray()
        frame_transport = mock.create_autospec(
            asyncio.Transport, spec_set=True, instance=True
        )
        # Defaults to a truthy Mock, which WebSocketWriter reads as closing.
        frame_transport.is_closing.return_value = False
        frame_transport.write.side_effect = encoded.extend
        ws_writer = WebSocketWriter(
            mock.create_autospec(BaseProtocol, spec_set=True, instance=True),
            frame_transport,
            use_mask=True,
        )

        for _ in range(frames):
            await ws_writer.send_frame(frame_payload.encode(), WSMsgType.TEXT)
        # Write an immutable snapshot: zero-copy selector transports hold
        # buffer exports of the written object until flushed, which would
        # make the clear() below raise BufferError.
        writer.write(bytes(encoded))
        await writer.drain()
        await asyncio.wait_for(reading_paused.wait(), 5)

        # Sent while reading is paused, so this frame is only ever read if the
        # handover to the websocket resumes the transport.
        encoded.clear()
        await ws_writer.send_frame(b"last", WSMsgType.TEXT)
        writer.write(bytes(encoded))
        await writer.drain()
        release_handler.set()

        await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        await asyncio.wait_for(last_received.wait(), 5)
    finally:
        release_handler.set()
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert received == [frame_payload] * frames + ["last"]


async def test_bad_pipelined_data_behind_declined_upgrade_answers_400(
    aiohttp_server: AiohttpServer,
) -> None:
    """Junk buffered behind an upgrade must not swallow the upgrade response.

    The tail is only parsed once the handler answers, so a parse error there
    has to be reported as a 400 like it would be from data_received(); letting
    it escape loses the response that was about to be written.
    """

    async def upgrade_handler(request: web.Request) -> web.Response:
        return web.Response(text="declined")

    app = web.Application()
    app.router.add_get("/upgrade", upgrade_handler)
    server = await aiohttp_server(app)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(
            b"GET /upgrade HTTP/1.1\r\nHost: localhost\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
            b"\x00" * 64
        )
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), 5)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert b"declined" in response, response
    # A 400 only follows if the parse error was reported instead of escaping,
    # and "declined" only arrives if it did not abort this response first.
    assert b" 400 " in response, response


async def test_pipelined_requests_after_deferred_upgrade_are_served(
    aiohttp_server: AiohttpServer,
) -> None:
    pipelined_requests = MAX_MSG_QUEUE_SIZE + 8
    body = b"b" * 8192
    handled: list[str] = []

    async def upgrade_handler(request: web.Request) -> web.Response:
        # Deliberately never reads request.content, so the upgrade stays pending.
        handled.append(request.path)
        return web.Response(text="declined")

    async def plain_handler(request: web.Request) -> web.Response:
        handled.append(request.path)
        return web.Response(text=f"ok:{request.path}")

    app = web.Application()
    app.router.add_post("/up", upgrade_handler)
    app.router.add_get("/{tail:.*}", plain_handler)
    # Small enough that the unread body pauses the parser mid-message.
    server = await aiohttp_server(app, read_bufsize=1024, lingering_time=10.0)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(
            b"POST /up HTTP/1.1\r\nHost: localhost\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Content-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
            + b"".join(
                f"GET /r{i} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
                for i in range(pipelined_requests)
            )
        )
        await writer.drain()

        # Only ever dispatched if the drained body's tail was replayed.
        first = await asyncio.wait_for(reader.readuntil(b"declined"), 5)
        last = f"ok:/r{pipelined_requests - 1}".encode()
        responses = first + await asyncio.wait_for(reader.readuntil(last), 10)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    expected = ["/up"] + [f"/r{i}" for i in range(pipelined_requests)]
    assert handled == expected
    # One response per request, so a duplicate dispatch cannot hide behind a
    # readuntil() that already found what it wanted.
    assert responses.count(b"HTTP/1.1 ") == len(expected), responses[:200]


async def test_websocket_prepared_with_unread_body_does_not_stall(
    aiohttp_server: AiohttpServer,
) -> None:
    """Upgrading with the request body unread must leave the socket readable.

    The body's stream pauses reading when nobody drains it, and with the parser
    stopped mid-message that hold is never lifted by the stream itself. Handing
    the connection to the websocket has to release it, or the transport stays
    paused and the websocket never receives a frame -- with keep-alive disabled
    for the upgrade, nothing would ever reap the connection either.
    """
    body = b"b" * 8192
    echoed: list[str] = []

    async def ws_handler(request: web.Request) -> web.WebSocketResponse:
        # Deliberately never reads request.content.
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:  # pragma: no branch
            assert isinstance(msg.data, str)
            echoed.append(msg.data)
            await ws.send_str(f"echo:{msg.data}")
            break
        return ws

    app = web.Application()
    app.router.add_post("/ws", ws_handler)
    server = await aiohttp_server(app, read_bufsize=1024)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(
            b"POST /ws HTTP/1.1\r\nHost: localhost\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        )
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)

        # Sent after the handshake, so it is only read if the hold was released.
        ws_writer = WebSocketWriter(
            mock.Mock(_paused=False),
            writer.transport,
            use_mask=True,
        )
        await ws_writer.send_frame(b"hi", WSMsgType.TEXT)
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b"echo:hi"), 5)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert echoed == ["hi"]


async def test_declined_websocket_upgrade_reads_body(
    aiohttp_server: AiohttpServer,
) -> None:
    body_read = b""

    async def ws_handler(request: web.Request) -> web.Response:
        nonlocal body_read
        # Decline the upgrade; read the body as a normal handler may.
        body_read = await request.read()
        return web.Response(text="declined")

    async def after_handler(request: web.Request) -> web.Response:
        return web.Response(text="after")

    app = web.Application()
    app.router.add_get("/ws", ws_handler)
    app.router.add_get("/after", after_handler)
    server = await aiohttp_server(app)

    body = b"FooBarBaz\r\n\r\n"
    # Use raw connection in order to pipeline requests.
    pipeline = (
        (
            b"GET /ws HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Connection: Upgrade\r\n"
            b"Upgrade: websocket\r\n"
            b"Content-Length: %d\r\n\r\n" % len(body)
        )
        + body
        + b"GET /after HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(pipeline)
        await writer.drain()
        # The trailing request sends Connection: close, so the server closes
        # once it has answered it -- reading to EOF gathers both responses.
        response = await asyncio.wait_for(reader.read(), 5)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert body_read == body
    # Both the upgrade request and the pipelined request were served.
    assert response.count(b"HTTP/1.") == 2, response
    assert response.count(b" 200 ") == 2, response


@pytest.mark.parametrize("decompressed_size", [4 * 1024 * 1024, 32 * 1024 * 1024])
async def test_unread_compressed_body_drain_is_bounded(
    aiohttp_server: AiohttpServer,
    monkeypatch: pytest.MonkeyPatch,
    decompressed_size: int,
) -> None:
    """Draining an unread compressed body stays bounded by the read buffer.

    A handler that rejects before reading still drains the payload during
    lingering close; a small compressed body must not force a large transient
    allocation (a deflate-bomb style DoS).
    """
    drain_reads: list[int] = []
    drained = asyncio.Event()
    readany = StreamReader.readany

    async def record_readany(self: StreamReader) -> bytes:
        data = await readany(self)
        assert data
        drain_reads.append(len(data))
        drained.set()
        return data

    monkeypatch.setattr(StreamReader, "readany", record_readany)

    async def handler(request: web.Request) -> web.Response:
        return web.Response(status=401)

    app = web.Application(client_max_size=1024)
    app.router.add_post("/", handler)
    server = await aiohttp_server(app)

    body = zlib.compress(b"a" * decompressed_size)
    assert len(body) < decompressed_size
    head = (
        b"POST / HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Encoding: deflate\r\n"
        b"Content-Length: %d\r\n"
        b"Connection: keep-alive\r\n\r\n"
    ) % len(body)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(head + body)
        await writer.drain()
        status_line = await asyncio.wait_for(reader.readline(), 5)
        assert status_line.startswith(b"HTTP/1.1 401 ")
        await asyncio.wait_for(drained.wait(), 5)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    # Bounded by the buffer, not the decompressed size.
    assert max(drain_reads) <= 3 * DEFAULT_CHUNK_SIZE
    assert max(drain_reads) < decompressed_size


async def test_absolute_form_target_does_not_spoof_scheme(
    aiohttp_server: AiohttpServer,
) -> None:
    """A plaintext absolute-form target with https must not look secure."""

    async def handler(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "scheme": request.scheme,
                "secure": request.secure,
                "url": str(request.url),
                "host": request.host,
            }
        )

    app = web.Application()
    app.router.add_get("/probe", handler)
    server = await aiohttp_server(app)

    reader, writer = await asyncio.open_connection(server.host, server.port)
    try:
        writer.write(
            b"GET https://trusted.example/probe HTTP/1.1\r\n"
            b"Host: trusted.example\r\n"
            b"Connection: close\r\n\r\n"
        )
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), 5)
    finally:
        writer.close()
        with suppress(ConnectionResetError, BrokenPipeError):
            await writer.wait_closed()

    assert raw.startswith(b"HTTP/1.1 200 ")
    assert json.loads(raw.split(b"\r\n\r\n", 1)[1]) == {
        "scheme": "http",
        "secure": False,
        "url": "http://trusted.example/probe",
        "host": "trusted.example",
    }


async def test_app_max_client_size(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        await request.post()
        assert False

    max_size = 1024**2
    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)
    data = {"long_string": max_size * "x" + "xxx"}
    with pytest.warns(ResourceWarning):
        resp = await client.post("/", data=data)
    assert 413 == resp.status
    resp_text = await resp.text()
    assert "Maximum request body size 1048576 exceeded" in resp_text

    resp.release()


async def test_app_max_client_size_form(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        await request.post()
        assert False

    app = web.Application()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    # Verify that entire multipart form can't exceed client size (not just each field).
    form = aiohttp.FormData()
    for i in range(3):
        form.add_field(f"f{i}", b"A" * 512000)

    async with client.post("/", data=form) as resp:
        assert resp.status == 413
        resp_text = await resp.text()
    assert "Maximum request body size 1048576 exceeded" in resp_text


def _multipart_form(count: int) -> aiohttp.FormData:
    form = aiohttp.FormData(default_to_multipart=True)
    for i in range(count):
        form.add_field(f"f{i}", "v")
    return form


@pytest.mark.parametrize(
    ("make_app", "make_data", "expected_status", "expected_text"),
    [
        (
            partial(web.Application, client_max_fields=2),
            partial(dict, a="1", b="2", c="3"),
            413,
            "2 exceeded",
        ),
        (
            partial(web.Application, client_max_fields=2),
            partial(_multipart_form, 3),
            413,
            "2 exceeded",
        ),
        (
            partial(web.Application, client_max_fields=0),
            partial(dict, {f"f{i}": "v" for i in range(5)}),
            200,
            "5",
        ),
        (
            web.Application,
            partial(dict, {f"f{i}": "v" for i in range(1001)}),
            413,
            "1000 exceeded",
        ),
    ],
)
async def test_app_max_client_fields(
    aiohttp_client: AiohttpClient,
    make_app: Callable[[], web.Application],
    make_data: Callable[[], object],
    expected_status: int,
    expected_text: str,
) -> None:
    async def handler(request: web.Request) -> web.Response:
        form = await request.post()
        return web.Response(text=str(len(form)))

    app = make_app()
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    async with client.post("/", data=make_data()) as resp:
        assert resp.status == expected_status
        assert expected_text in await resp.text()


async def test_app_max_client_size_adjusted(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        await request.post()
        return web.Response(body=b"ok")

    default_max_size = 1024**2
    custom_max_size = default_max_size * 2
    app = web.Application(client_max_size=custom_max_size)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)
    data = {"long_string": default_max_size * "x" + "xxx"}

    with pytest.warns(ResourceWarning):
        resp = await client.post("/", data=data)
    assert 200 == resp.status
    resp_text = await resp.text()
    assert "ok" == resp_text
    resp.release()

    too_large_data = {"log_string": custom_max_size * "x" + "xxx"}
    with pytest.warns(ResourceWarning):
        resp = await client.post("/", data=too_large_data)
    assert 413 == resp.status
    resp_text = await resp.text()
    assert "Maximum request body size 2097152 exceeded" in resp_text

    resp.release()


async def test_app_max_client_size_none(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        await request.post()
        return web.Response(body=b"ok")

    default_max_size = 1024**2
    app = web.Application(client_max_size=0)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    data = {"long_string": default_max_size * "x" + "xxx"}
    with pytest.warns(ResourceWarning):
        resp = await client.post("/", data=data)
    assert 200 == resp.status
    resp_text = await resp.text()
    assert "ok" == resp_text
    resp.release()

    too_large_data = {"log_string": default_max_size * 2 * "x"}
    with pytest.warns(ResourceWarning):
        resp = await client.post("/", data=too_large_data)
    assert 200 == resp.status
    resp_text = await resp.text()
    assert resp_text == "ok"
    resp.release()


async def test_post_max_client_size(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        await request.post()
        assert False

    app = web.Application(client_max_size=10)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    with io.BytesIO(b"test") as file_handle:
        data = {"long_string": 1024 * "x", "file": file_handle}
        resp = await client.post("/", data=data)

        assert 413 == resp.status
        resp_text = await resp.text()
        assert "Maximum request body size 10 exceeded" in resp_text
        data_file = data["file"]
        assert isinstance(data_file, io.BytesIO)
        data_file.close()

        resp.release()


async def test_post_max_client_size_for_file(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        await request.post()
        assert False

    app = web.Application(client_max_size=2)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    with io.BytesIO(b"test") as file_handle:
        data = {"file": file_handle}
        resp = await client.post("/", data=data)

    assert 413 == resp.status

    resp.release()


def _multipart_file_parts(count: int, body: bytes = b"") -> bytes:
    """Raw multipart/form-data body of ``count`` file parts, boundary ``b``."""
    return (
        b"".join(
            b'--b\r\nContent-Disposition: form-data; name="f%d"; '
            b'filename="x"\r\n\r\n' % index + body + b"\r\n"
            for index in range(count)
        )
        + b"--b--\r\n"
    )


async def test_post_max_client_size_counts_multipart_headers(
    aiohttp_client: AiohttpClient,
) -> None:
    async def handler(request: web.Request) -> NoReturn:
        await request.post()
        assert False

    app = web.Application(client_max_size=1)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    body = _multipart_file_parts(55)
    assert len(body) > 1
    async with client.post(
        "/", data=body, headers={CONTENT_TYPE: "multipart/form-data; boundary=b"}
    ) as resp:
        assert resp.status == 413


@pytest.mark.parametrize(
    "max_size",
    (_FILE_SPOOL_MAX_SIZE, 2 * _FILE_SPOOL_MAX_SIZE),
    ids=("spooled", "rolled-over"),
)
async def test_post_max_client_size_within_single_part(
    aiohttp_client: AiohttpClient, max_size: int
) -> None:
    async def handler(request: web.Request) -> NoReturn:
        await request.post()
        assert False

    app = web.Application(client_max_size=max_size)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    # A sole oversized part is never followed by a boundary, so only the
    # per-chunk check can reject it, and it must do so before buffering. The
    # larger limit lets the part reach the disk first, so the spool is then
    # closed off the event loop too.
    data = FormData()
    with io.BytesIO(b"x" * (3 * _FILE_SPOOL_MAX_SIZE)) as file_handle:
        data.add_field("file", file_handle, filename="x.bin")
        async with client.post("/", data=data) as resp:
            assert resp.status == 413


@pytest.mark.parametrize("filename", (b"", b'; filename="x"'), ids=("field", "file"))
async def test_post_max_client_size_counts_undecoded_bytes(
    aiohttp_client: AiohttpClient, filename: bytes
) -> None:
    async def handler(request: web.Request) -> NoReturn:
        await request.post()
        assert False

    limit = 64 * 1024
    app = web.Application(client_max_size=limit)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    # base64 decodes to exactly the limit but arrives 4/3 larger. The limit is
    # on the request body, so both kinds of part must reject it alike.
    encoded = base64.b64encode(b"A" * limit)
    assert len(encoded) > limit
    body = (
        b'--b\r\nContent-Disposition: form-data; name="f"' + filename + b"\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + encoded + b"\r\n--b--\r\n"
    )
    async with client.post(
        "/", data=body, headers={CONTENT_TYPE: "multipart/form-data; boundary=b"}
    ) as resp:
        assert resp.status == 413


@pytest.mark.skipif(
    not os.path.isdir("/proc/self/fd"), reason="needs /proc/self/fd to identify fds"
)
@pytest.mark.parametrize(
    ("parts", "part_body", "expected_fds"),
    (
        (55, b"payload", 0),
        (1, b"x" * (_FILE_SPOOL_MAX_SIZE + 1), 1),
    ),
    ids=("many-small-parts", "one-oversized-part"),
)
async def test_post_file_fields_descriptor_cost(
    aiohttp_client: AiohttpClient, parts: int, part_body: bytes, expected_fds: int
) -> None:
    """Only a part past the spool size may cost a descriptor."""

    def deleted_file_fds() -> set[tuple[str, str]]:
        """(fd, symlink target) pairs for open fds backed by deleted files."""
        fds = set()
        for name in os.listdir("/proc/self/fd"):
            try:
                target = os.readlink(f"/proc/self/fd/{name}")
            except OSError:
                continue  # closed between listdir and readlink
            if target.endswith("(deleted)"):
                fds.add((name, target))
        return fds

    async def handler(request: web.Request) -> web.Response:
        before = await asyncio.to_thread(deleted_file_fds)
        data = await request.post()
        after = await asyncio.to_thread(deleted_file_fds)
        assert len(data) == parts
        return web.Response(text=str(len(after - before)))

    app = web.Application(client_max_size=8 * 1024**2)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    with io.BytesIO(_multipart_file_parts(parts, part_body)) as body:
        async with client.post(
            "/",
            data=body,
            headers={CONTENT_TYPE: "multipart/form-data; boundary=b"},
        ) as resp:
            assert resp.status == 200
            assert await resp.text() == str(expected_fds)


@pytest.mark.parametrize(
    "size",
    (
        0,
        1,
        _FILE_SPOOL_MAX_SIZE - 1,
        _FILE_SPOOL_MAX_SIZE,
        _FILE_SPOOL_MAX_SIZE + 1,
    ),
)
async def test_post_file_field_spool_rollover(
    aiohttp_client: AiohttpClient, size: int
) -> None:
    """A part is byte-identical either side of the spool/temp-file boundary."""
    payload = (b"0123456789abcdef" * (size // 16 + 1))[:size]

    async def handler(request: web.Request) -> web.Response:
        field = (await request.post())["file"]
        assert isinstance(field, aiohttp.web_request.FileField)
        assert isinstance(field.file, io.IOBase)
        assert field.file.readable()
        assert field.file.writable()
        assert field.file.seekable()
        content = await asyncio.to_thread(field.file.read)
        assert len(content) == size
        assert content == payload
        return web.Response()

    app = web.Application(client_max_size=8 * 1024**2)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    data = FormData()
    with io.BytesIO(payload) as file_handle:
        data.add_field("file", file_handle, filename="x.bin")
        async with client.post("/", data=data) as resp:
            assert resp.status == 200


async def test_response_with_bodypart(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        reader = await request.multipart()
        part = await reader.next()
        return web.Response(body=part)

    app = web.Application(client_max_size=2)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    with io.BytesIO(b"test") as file_handle:
        data = {"file": file_handle}
        resp = await client.post("/", data=data)

        assert 200 == resp.status
        body = await resp.read()
        assert body == b"test"

        disp = multipart.parse_content_disposition(resp.headers["content-disposition"])
        assert disp == ("attachment", {"name": "file", "filename": "file"})

        resp.release()


async def test_response_with_bodypart_named(
    aiohttp_client: AiohttpClient, tmp_path: pathlib.Path
) -> None:
    async def handler(request: web.Request) -> web.Response:
        reader = await request.multipart()
        part = await reader.next()
        return web.Response(body=part)

    app = web.Application(client_max_size=2)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    f = tmp_path / "foobar.txt"
    f.write_text("test", encoding="utf8")
    with f.open("rb") as fd:
        data = {"file": fd}
        resp = await client.post("/", data=data)

        assert 200 == resp.status
        body = await resp.read()
    assert body == b"test"

    disp = multipart.parse_content_disposition(resp.headers["content-disposition"])
    assert disp == ("attachment", {"name": "file", "filename": "foobar.txt"})

    resp.release()


async def test_response_with_bodypart_invalid_name(
    aiohttp_client: AiohttpClient,
) -> None:
    async def handler(request: web.Request) -> web.Response:
        reader = await request.multipart()
        part = await reader.next()
        return web.Response(body=part)

    app = web.Application(client_max_size=2)
    app.router.add_post("/", handler)
    client = await aiohttp_client(app)

    with aiohttp.MultipartWriter() as mpwriter:
        mpwriter.append(b"test")
        resp = await client.post("/", data=mpwriter)

    assert 200 == resp.status
    body = await resp.read()
    assert body == b"test"

    assert "content-disposition" not in resp.headers

    resp.release()


async def test_request_clone(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        r2 = request.clone(method="POST")
        assert r2.method == "POST"
        assert r2.match_info is request.match_info
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert 200 == resp.status
    resp.release()


async def test_await(aiohttp_server: AiohttpServer) -> None:
    async def handler(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(headers={"content-length": str(4)})
        await resp.prepare(request)
        with pytest.deprecated_call(
            match=r"^drain method is deprecated, use await resp\.write\(\)$",
        ):
            await resp.drain()
        await asyncio.sleep(0.01)
        await resp.write(b"test")
        await asyncio.sleep(0.01)
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    server = await aiohttp_server(app)

    async with aiohttp.ClientSession() as session:
        resp = await session.get(server.make_url("/"))
        assert resp.status == 200
        assert resp.connection is not None
        await resp.read()
        resp.release()
        assert resp.connection is None


async def test_response_context_manager(aiohttp_server: AiohttpServer) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    server = await aiohttp_server(app)
    session = aiohttp.ClientSession()
    resp = await session.get(server.make_url("/"))
    async with resp:
        assert resp.status == 200
    assert resp.connection is None

    await session.close()


async def test_response_context_manager_error(aiohttp_server: AiohttpServer) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="some text")

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    server = await aiohttp_server(app)
    session = aiohttp.ClientSession()
    cm = session.get(server.make_url("/"))
    resp = await cm
    with pytest.raises(RuntimeError):
        async with resp:
            assert resp.status == 200
            resp.content.set_exception(RuntimeError())
            await resp.read()
    assert resp.closed

    # Wait for any pending operations to complete
    await resp.wait_for_close()

    assert session._connector is not None
    assert len(session._connector._conns) == 1

    await session.close()


async def test_client_api_context_manager(aiohttp_server: AiohttpServer) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    server = await aiohttp_server(app)

    async with aiohttp.ClientSession() as session:
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 200
            assert resp.connection is None
    assert resp.connection is None


async def test_context_manager_close_on_release(
    aiohttp_server: AiohttpServer, mocker: MockerFixture
) -> None:
    async def handler(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse()
        await resp.prepare(request)
        with pytest.deprecated_call(
            match=r"^drain method is deprecated, use await resp\.write\(\)$",
        ):
            await resp.drain()
        await asyncio.sleep(10)
        assert False

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    server = await aiohttp_server(app)

    async with aiohttp.ClientSession() as session:
        resp = await session.get(server.make_url("/"))
        assert resp.connection is not None
        proto = resp.connection._protocol
        mocker.spy(proto, "close")
        async with resp:
            assert resp.status == 200
            assert resp.connection is not None
        assert resp.connection is None
        assert proto.close.called  # type: ignore[unreachable]

        resp.release()  # Trigger handler completion


async def test_iter_any(aiohttp_server: AiohttpServer) -> None:
    data = b"0123456789" * 1024

    async def handler(request: web.Request) -> web.Response:
        buf = []
        async for raw in request.content.iter_any():
            buf.append(raw)
        assert b"".join(buf) == data
        return web.Response()

    app = web.Application()
    app.router.add_route("POST", "/", handler)
    server = await aiohttp_server(app)

    async with aiohttp.ClientSession() as session:
        async with session.post(server.make_url("/"), data=data) as resp:
            assert resp.status == 200


async def test_request_tracing(aiohttp_server: AiohttpServer) -> None:
    on_request_start = mock.AsyncMock()
    on_request_end = mock.AsyncMock()
    on_dns_resolvehost_start = mock.AsyncMock()
    on_dns_resolvehost_end = mock.AsyncMock()
    on_request_redirect = mock.AsyncMock()
    on_connection_create_start = mock.AsyncMock()
    on_connection_create_end = mock.AsyncMock()

    async def redirector(request: web.Request) -> NoReturn:
        raise web.HTTPFound(location=URL("/redirected"))

    async def redirected(request: web.Request) -> web.Response:
        return web.Response()

    trace_config = TraceConfig()

    trace_config.on_request_start.append(on_request_start)
    trace_config.on_request_end.append(on_request_end)
    trace_config.on_request_redirect.append(on_request_redirect)
    trace_config.on_connection_create_start.append(on_connection_create_start)
    trace_config.on_connection_create_end.append(on_connection_create_end)
    trace_config.on_dns_resolvehost_start.append(on_dns_resolvehost_start)
    trace_config.on_dns_resolvehost_end.append(on_dns_resolvehost_end)

    app = web.Application()
    app.router.add_get("/redirector", redirector)
    app.router.add_get("/redirected", redirected)
    server = await aiohttp_server(app)

    class FakeResolver(AbstractResolver):
        _LOCAL_HOST = {0: "127.0.0.1", socket.AF_INET: "127.0.0.1"}

        def __init__(self, fakes: dict[str, int]):
            # fakes -- dns -> port dict
            self._fakes = fakes
            self._resolver = aiohttp.DefaultResolver()

        async def close(self) -> None:
            assert False

        async def resolve(
            self,
            host: str,
            port: int = 0,
            family: socket.AddressFamily = socket.AF_INET,
        ) -> list[ResolveResult]:
            fake_port = self._fakes.get(host)
            assert fake_port is not None
            return [
                {
                    "hostname": host,
                    "host": self._LOCAL_HOST[family],
                    "port": fake_port,
                    "family": socket.AF_INET,
                    "proto": 0,
                    "flags": socket.AI_NUMERICHOST,
                }
            ]

    resolver = FakeResolver({"example.com": server.port})
    connector = aiohttp.TCPConnector(resolver=resolver)
    client = aiohttp.ClientSession(connector=connector, trace_configs=[trace_config])

    resp = await client.get("http://example.com/redirector", data="foo")

    assert on_request_start.called
    assert on_request_end.called
    assert on_dns_resolvehost_start.called
    assert on_dns_resolvehost_end.called
    assert on_request_redirect.called
    assert on_connection_create_start.called
    assert on_connection_create_end.called

    resp.release()
    await client.close()


async def test_raise_http_exception(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        raise web.HTTPForbidden()

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert resp.status == 403
    resp.release()


async def test_request_path(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert request.path_qs == "/path%20to?a=1"
        assert request.path == "/path to"
        assert request.raw_path == "/path%20to?a=1"
        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_get("/path to", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/path to", params={"a": "1"})
    assert 200 == resp.status
    txt = await resp.text()
    assert "OK" == txt
    resp.release()


async def test_app_add_routes(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.add_routes([web.get("/get", handler)])

    client = await aiohttp_client(app)
    resp = await client.get("/get")
    assert resp.status == 200
    resp.release()


async def test_request_headers_type(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert isinstance(request.headers, HeadersDictProxy)
        return web.Response()

    app = web.Application()
    app.add_routes([web.get("/get", handler)])

    client = await aiohttp_client(app)
    resp = await client.get("/get")
    assert resp.status == 200
    resp.release()


async def test_signal_on_error_handler(aiohttp_client: AiohttpClient) -> None:
    async def on_prepare(request: web.Request, response: web.StreamResponse) -> None:
        response.headers["X-Custom"] = "val"

    app = web.Application()
    app.on_response_prepare.append(on_prepare)

    client = await aiohttp_client(app)
    resp = await client.get("/")
    assert resp.status == 404
    assert resp.headers["X-Custom"] == "val"
    resp.release()


@pytest.mark.skipif(
    "HttpRequestParserC" not in dir(aiohttp.http_parser),
    reason="C based HTTP parser not available",
)
async def test_bad_method_for_c_http_parser_not_hangs(
    aiohttp_client: AiohttpClient,
) -> None:
    app = web.Application()
    timeout = aiohttp.ClientTimeout(sock_read=3)
    client = await aiohttp_client(app, timeout=timeout)
    resp = await client.request("GET1", "/")
    assert 400 == resp.status


async def test_read_bufsize(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        ret = request.content.get_read_buffer_limits()
        data = await request.text()  # read posted data
        return web.Response(text=f"{data} {ret!r}")

    app = web.Application(handler_args={"read_bufsize": 2})
    app.router.add_post("/", handler)

    client = await aiohttp_client(app)
    resp = await client.post("/", data=b"data")
    assert resp.status == 200
    assert await resp.text() == "data (2, 4)"
    resp.release()


@pytest.mark.parametrize(
    "auto_decompress,len_of", [(True, "uncompressed"), (False, "compressed")]
)
@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_auto_decompress(
    aiohttp_client: AiohttpClient,
    auto_decompress: bool,
    len_of: str,
) -> None:
    async def handler(request: web.Request) -> web.Response:
        data = await request.read()
        return web.Response(text=str(len(data)))

    app = web.Application(handler_args={"auto_decompress": auto_decompress})
    app.router.add_post("/", handler)

    client = await aiohttp_client(app)
    uncompressed = b"dataaaaaaaaaaaaaaaaaaaaaaaaa"
    compressor = ZLibBackend.compressobj(wbits=16 + ZLibBackend.MAX_WBITS)
    compressed = compressor.compress(uncompressed) + compressor.flush()
    assert len(compressed) != len(uncompressed)
    headers = {"content-encoding": "gzip"}
    resp = await client.post("/", data=compressed, headers=headers)
    assert resp.status == 200
    assert await resp.text() == str(len(locals()[len_of]))
    resp.release()


@pytest.mark.parametrize(
    "status",
    [101, 204],
)
async def test_response_101_204_no_content_length_http11(
    status: int, aiohttp_client: AiohttpClient
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(status=status)

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app, version=HttpVersion11)
    resp = await client.get("/")
    assert CONTENT_LENGTH not in resp.headers
    assert TRANSFER_ENCODING not in resp.headers
    resp.release()


async def test_stream_response_headers_204(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.StreamResponse:
        return web.StreamResponse(status=204)

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)
    resp = await client.get("/")
    assert CONTENT_TYPE not in resp.headers
    assert TRANSFER_ENCODING not in resp.headers
    resp.release()


async def test_httpfound_cookies_302(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> NoReturn:
        resp = web.HTTPFound("/")
        resp.set_cookie("my-cookie", "cookie-value")
        raise resp

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/", allow_redirects=False)
    assert "my-cookie" in resp.cookies
    resp.release()


@pytest.mark.parametrize("status", (101, 204, 304))
@pytest.mark.parametrize("version", (HttpVersion10, HttpVersion11))
async def test_no_body_for_1xx_204_304_responses(
    aiohttp_client: AiohttpClient, status: int, version: HttpVersion
) -> None:
    """Test no body is present for for 1xx, 204, and 304 responses."""

    async def handler(request: web.Request) -> web.Response:
        return web.Response(status=status, body=b"should not get to client")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app, version=version)
    resp = await client.get("/")
    assert CONTENT_TYPE not in resp.headers
    assert TRANSFER_ENCODING not in resp.headers
    assert await resp.read() == b""
    resp.release()


async def test_keepalive_race_condition(aiohttp_client: AiohttpClient) -> None:
    protocol: RequestHandler[web.Request] | None = None
    orig_data_received = RequestHandler.data_received

    def delay_received(self: RequestHandler[web.Request], data: bytes) -> None:
        """Emulate race condition.

        The keepalive callback needs to be called between data_received() and
        when start() resumes from the waiter set within data_received().
        """
        orig_data_received(self, data)
        if protocol is None:  # First request creating the keepalive connection.
            return

        assert self is protocol
        assert protocol._keepalive_handle is not None
        # Cancel existing callback that would run at some point in future.
        protocol._keepalive_handle.cancel()
        protocol._keepalive_handle = None

        # Set next run time into the past and run callback manually.
        protocol._next_keepalive_close_time = asyncio.get_running_loop().time() - 1
        protocol._process_keepalive()

    async def handler(request: web.Request) -> web.Response:
        nonlocal protocol
        protocol = request.protocol
        return web.Response()

    target = "aiohttp.web_protocol.RequestHandler.data_received"
    with mock.patch(target, delay_received):
        app = web.Application()
        app.router.add_get("/", handler)
        client = await aiohttp_client(app)

        # Open connection, so we have a keepalive connection and reference to protocol.
        async with client.get("/") as resp:
            assert resp.status == 200
        assert protocol is not None
        # Make 2nd request which will hit the race condition.
        async with client.get("/") as resp:
            assert resp.status == 200


async def test_keepalive_expires_on_time(aiohttp_client: AiohttpClient) -> None:
    """Test that the keepalive handle expires on time."""

    async def handler(request: web.Request) -> web.Response:
        body = await request.read()
        assert b"" == body
        return web.Response(body=b"OK")

    app = web.Application()
    app.router.add_route("GET", "/", handler)

    connector = aiohttp.TCPConnector(limit=1)
    client = await aiohttp_client(app, connector=connector)

    loop = asyncio.get_running_loop()
    now = loop.time()

    # Patch loop time so we can control when the keepalive timeout is processed
    with mock.patch.object(loop, "time") as loop_time_mock:
        loop_time_mock.return_value = now
        resp1 = await client.get("/")
        await resp1.read()
        request_handler = client.server.handler.connections[0]

        # Ensure the keep alive handle is set
        assert request_handler._keepalive_handle is not None

        # Set the loop time to exactly the keepalive timeout
        loop_time_mock.return_value = request_handler._next_keepalive_close_time

        # sleep twice to ensure the keep alive timeout is processed
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        # Ensure the keep alive handle expires
        assert request_handler._keepalive_handle is None
