import asyncio
import collections.abc
import datetime
import gzip
import io
import json
import sys
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import aiosignal
import pytest
from multidict import CIMultiDict, CIMultiDictProxy, MultiDict

from aiohttp import HttpVersion, HttpVersion10, HttpVersion11, hdrs, web
from aiohttp.abc import AbstractStreamWriter
from aiohttp.client_exceptions import ClientConnectionResetError
from aiohttp.helpers import ETag
from aiohttp.http_writer import StreamWriter, _serialize_headers
from aiohttp.multipart import BodyPartReader, MultipartWriter
from aiohttp.payload import BytesPayload, Payload, StringPayload
from aiohttp.test_utils import make_mocked_request
from aiohttp.web import (
    ContentCoding,
    Request,
    Response,
    ResponseKey,
    StreamResponse,
    json_response,
)


def make_request(
    method,
    path,
    headers=CIMultiDict(),
    version=HttpVersion11,
    on_response_prepare=None,
    **kwargs,
):
    app = kwargs.pop("app", None) or mock.Mock()
    app._debug = False
    if on_response_prepare is None:
        on_response_prepare = aiosignal.Signal(app)
    app.on_response_prepare = on_response_prepare
    app.on_response_prepare.freeze()
    protocol = kwargs.pop("protocol", None) or mock.Mock()
    return make_mocked_request(
        method, path, headers, version=version, protocol=protocol, app=app, **kwargs
    )


@pytest.fixture
def buf():
    return bytearray()


@pytest.fixture
def writer(buf):
    writer = mock.Mock()

    def acquire(cb):
        cb(writer.transport)

    def buffer_data(chunk):
        buf.extend(chunk)

    def write(chunk):
        buf.extend(chunk)

    async def write_headers(status_line, headers):
        headers = _serialize_headers(status_line, headers)
        buf.extend(headers)

    async def write_eof(chunk=b""):
        buf.extend(chunk)

    writer.acquire.side_effect = acquire
    writer.transport.write.side_effect = write
    writer.write.side_effect = write
    writer.write_eof.side_effect = write_eof
    writer.write_headers.side_effect = write_headers
    writer.buffer_data.side_effect = buffer_data
    writer.drain.return_value = ()

    return writer


def test_stream_response_ctor() -> None:
    resp = StreamResponse()
    assert 200 == resp.status
    assert resp.keep_alive is None

    assert resp.task is None

    req = mock.Mock()
    resp._req = req
    assert resp.task is req.task


def test_stream_response_hashable() -> None:
    # should not raise exception
    hash(StreamResponse())


def test_stream_response_eq() -> None:
    resp1 = StreamResponse()
    resp2 = StreamResponse()

    assert resp1 == resp1
    assert not resp1 == resp2


@pytest.mark.filterwarnings(r"ignore:.*web\.ResponseKey:UserWarning")
def test_stream_response_is_mutable_mapping() -> None:
    resp = StreamResponse()
    assert isinstance(resp, collections.abc.MutableMapping)
    assert resp  # even when the MutableMapping is empty, response should always be True
    resp["key"] = "value"
    assert "value" == resp["key"]


@pytest.mark.filterwarnings(r"ignore:.*web\.ResponseKey:UserWarning")
def test_stream_response_delitem() -> None:
    resp = StreamResponse()
    resp["key"] = "value"
    del resp["key"]
    assert "key" not in resp


@pytest.mark.filterwarnings(r"ignore:.*web\.ResponseKey:UserWarning")
def test_stream_response_len() -> None:
    resp = StreamResponse()
    assert len(resp) == 0
    resp["key"] = "value"
    assert len(resp) == 1


@pytest.mark.filterwarnings(r"ignore:.*web\.ResponseKey:UserWarning")
def test_response_iter() -> None:
    resp = StreamResponse()
    resp["key"] = "value"
    resp["key2"] = "value2"
    key3 = ResponseKey("key3", str)
    resp[key3] = "value3"
    assert set(resp) == {"key", "key2", key3}


def test_responsekey() -> None:
    resp = StreamResponse()
    key = ResponseKey("key", str)
    resp[key] = "value"
    assert resp[key] == "value"
    assert len(resp) == 1
    del resp[key]
    assert len(resp) == 0


def test_response_get_responsekey() -> None:
    resp = StreamResponse()
    key = ResponseKey("key", int)
    assert resp.get(key, "foo") == "foo"
    resp[key] = 5
    assert resp.get(key, "foo") == 5


def test_responsekey_repr_concrete() -> None:
    key = ResponseKey("key", int)
    assert repr(key) in (
        "<ResponseKey(__channelexec__.key, type=int)>",  # pytest-xdist
        "<ResponseKey(__main__.key, type=int)>",
    )
    key2 = ResponseKey("key", Request)
    assert repr(key2) in (
        # pytest-xdist:
        "<ResponseKey(__channelexec__.key, type=aiohttp.web_request.Request)>",
        "<ResponseKey(__main__.key, type=aiohttp.web_request.Request)>",
    )


def test_responsekey_repr_nonconcrete() -> None:
    key = ResponseKey("key", Iterator[int])
    assert repr(key) in (
        # pytest-xdist:
        "<ResponseKey(__channelexec__.key, type=collections.abc.Iterator[int])>",
        "<ResponseKey(__main__.key, type=collections.abc.Iterator[int])>",
    )


def test_responsekey_repr_annotated() -> None:
    key = ResponseKey[Iterator[int]]("key")
    assert repr(key) in (
        # pytest-xdist:
        "<ResponseKey(__channelexec__.key, type=collections.abc.Iterator[int])>",
        "<ResponseKey(__main__.key, type=collections.abc.Iterator[int])>",
    )


def test_str_key_warnings() -> None:
    # Check if warnings are raised once per str key
    resp = StreamResponse()

    with pytest.warns(UserWarning):
        resp["test_str_key_warnings_key_1"] = "value"

    with pytest.warns(UserWarning):
        resp["test_str_key_warnings_key_2"] = "value 2"

    resp["test_str_key_warnings_key_1"] = "value"


def test_content_length() -> None:
    resp = StreamResponse()
    assert resp.content_length is None


def test_content_length_setter() -> None:
    resp = StreamResponse()

    resp.content_length = 234
    assert 234 == resp.content_length


def test_content_length_setter_with_enable_chunked_encoding() -> None:
    resp = StreamResponse()

    resp.enable_chunked_encoding()
    with pytest.raises(RuntimeError):
        resp.content_length = 234


def test_drop_content_length_header_on_setting_len_to_None() -> None:
    resp = StreamResponse()

    resp.content_length = 1
    assert "1" == resp.headers["Content-Length"]
    resp.content_length = None
    assert "Content-Length" not in resp.headers


def test_set_content_length_to_None_on_non_set() -> None:
    resp = StreamResponse()

    resp.content_length = None
    assert "Content-Length" not in resp.headers
    resp.content_length = None
    assert "Content-Length" not in resp.headers


def test_setting_content_type() -> None:
    resp = StreamResponse()

    resp.content_type = "text/html"
    assert "text/html" == resp.headers["content-type"]


def test_setting_charset() -> None:
    resp = StreamResponse()

    resp.content_type = "text/html"
    resp.charset = "koi8-r"
    assert "text/html; charset=koi8-r" == resp.headers["content-type"]


def test_default_charset() -> None:
    resp = StreamResponse()

    assert resp.charset is None


def test_reset_charset() -> None:
    resp = StreamResponse()

    resp.content_type = "text/html"
    resp.charset = None
    assert resp.charset is None


def test_reset_charset_after_setting() -> None:
    resp = StreamResponse()

    resp.content_type = "text/html"
    resp.charset = "koi8-r"
    resp.charset = None
    assert resp.charset is None


def test_charset_without_content_type() -> None:
    resp = StreamResponse()

    with pytest.raises(RuntimeError):
        resp.charset = "koi8-r"


def test_last_modified_initial() -> None:
    resp = StreamResponse()
    assert resp.last_modified is None


def test_last_modified_string() -> None:
    resp = StreamResponse()

    dt = datetime.datetime(1990, 1, 2, 3, 4, 5, 0, datetime.UTC)
    resp.last_modified = "Mon, 2 Jan 1990 03:04:05 GMT"
    assert resp.last_modified == dt


def test_last_modified_timestamp() -> None:
    resp = StreamResponse()

    dt = datetime.datetime(1970, 1, 1, 0, 0, 0, 0, datetime.UTC)

    resp.last_modified = 0
    assert resp.last_modified == dt

    resp.last_modified = 0.0
    assert resp.last_modified == dt


def test_last_modified_datetime() -> None:
    resp = StreamResponse()

    dt = datetime.datetime(2001, 2, 3, 4, 5, 6, 0, datetime.UTC)
    resp.last_modified = dt
    assert resp.last_modified == dt
    assert resp.headers[hdrs.LAST_MODIFIED] == "Sat, 03 Feb 2001 04:05:06 GMT"


def test_last_modified_datetime_and_timestamp_round_consistently() -> None:
    dt = datetime.datetime(2020, 12, 2, 9, 51, 2, 500000, datetime.UTC)

    resp_dt = web.StreamResponse()
    resp_dt.last_modified = dt

    resp_ts = web.StreamResponse()
    resp_ts.last_modified = dt.timestamp()

    assert resp_dt.headers["Last-Modified"] == resp_ts.headers["Last-Modified"]
    # Both should round up to the next whole second, so that Last-Modified
    # is never earlier than the file's true st_mtime, invalidating the caching.
    assert resp_dt.last_modified == datetime.datetime(
        2020, 12, 2, 9, 51, 3, 0, datetime.UTC
    )


def test_last_modified_reset() -> None:
    resp = StreamResponse()

    resp.last_modified = 0
    resp.last_modified = None
    assert resp.last_modified is None


def test_last_modified_invalid_type() -> None:
    resp = StreamResponse()

    with pytest.raises(TypeError, match="Unsupported type for last_modified: object"):
        resp.last_modified = object()  # type: ignore[assignment]


@pytest.mark.parametrize(
    ["header_val", "expected"],
    [
        pytest.param("xxyyzz", None),
        pytest.param("Tue, 08 Oct 4446413 00:56:40 GMT", None),
        pytest.param("Tue, 08 Oct 2000 00:56:80 GMT", None),
    ],
)
def test_last_modified_string_invalid(header_val, expected) -> None:
    resp = StreamResponse(headers={"Last-Modified": header_val})
    assert resp.last_modified == expected


def test_etag_initial() -> None:
    resp = StreamResponse()
    assert resp.etag is None


def test_etag_string() -> None:
    resp = StreamResponse()
    value = "0123-kotik"
    resp.etag = value
    assert resp.etag == ETag(value=value)
    assert resp.headers[hdrs.ETAG] == f'"{value}"'


@pytest.mark.parametrize(
    ["etag", "expected_header"],
    (
        (ETag(value="0123-weak-kotik", is_weak=True), 'W/"0123-weak-kotik"'),
        (ETag(value="0123-strong-kotik", is_weak=False), '"0123-strong-kotik"'),
    ),
)
def test_etag_class(etag, expected_header) -> None:
    resp = StreamResponse()
    resp.etag = etag
    assert resp.etag == etag
    assert resp.headers[hdrs.ETAG] == expected_header


def test_etag_any() -> None:
    resp = StreamResponse()
    resp.etag = "*"
    assert resp.etag == ETag(value="*")
    assert resp.headers[hdrs.ETAG] == "*"


@pytest.mark.parametrize(
    "invalid_value",
    (
        '"invalid"',
        "повинен бути ascii",
        ETag(value='"invalid"', is_weak=True),
        ETag(value="bad ©®"),
    ),
)
def test_etag_invalid_value_set(invalid_value) -> None:
    resp = StreamResponse()
    with pytest.raises(ValueError, match="is not a valid etag"):
        resp.etag = invalid_value


@pytest.mark.parametrize(
    "header",
    (
        "forgotten quotes",
        '"∀ x ∉ ascii"',
    ),
)
def test_etag_invalid_value_get(header) -> None:
    resp = StreamResponse()
    resp.headers["ETag"] = header
    assert resp.etag is None


@pytest.mark.parametrize("invalid", (123, ETag(value=123, is_weak=True)))
def test_etag_invalid_value_class(invalid) -> None:
    resp = StreamResponse()
    with pytest.raises(ValueError, match="Unsupported etag type"):
        resp.etag = invalid


def test_etag_reset() -> None:
    resp = StreamResponse()
    resp.etag = "*"
    resp.etag = None
    assert resp.etag is None


class _NoOffsetTZ(datetime.tzinfo):
    utcoffset = dst = tzname = lambda self, dt=None: None  # type: ignore[misc]


@pytest.mark.parametrize(
    "value",
    (
        datetime.datetime(2020, 12, 6, 15, 38, 5),
        datetime.datetime(2020, 12, 6, 15, 38, 5, tzinfo=_NoOffsetTZ()),
    ),
    ids=("no-tzinfo", "tzinfo-without-offset"),
)
def test_last_modified_naive_datetime_deprecated(value: datetime.datetime) -> None:
    resp = web.StreamResponse()

    with pytest.warns(DeprecationWarning, match="offset-naive datetime"):
        resp.last_modified = value
    assert resp.headers[hdrs.LAST_MODIFIED] == "Sun, 06 Dec 2020 15:38:05 GMT"


async def test_start() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()
    assert resp.keep_alive is None

    msg = await resp.prepare(req)

    assert msg.write_headers.called
    msg2 = await resp.prepare(req)
    assert msg is msg2

    assert resp.keep_alive

    req2 = make_request("GET", "/")
    # with pytest.raises(RuntimeError):
    msg3 = await resp.prepare(req2)
    assert msg is msg3


async def test_chunked_encoding() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()
    assert not resp.chunked

    resp.enable_chunked_encoding()
    assert resp.chunked

    msg = await resp.prepare(req)
    assert msg.chunked


def test_enable_chunked_encoding_with_content_length() -> None:
    resp = StreamResponse()

    resp.content_length = 234
    with pytest.raises(RuntimeError):
        resp.enable_chunked_encoding()


async def test_chunk_size() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()
    assert not resp.chunked

    with pytest.warns(DeprecationWarning):
        resp.enable_chunked_encoding(chunk_size=8192)
    assert resp.chunked

    msg = await resp.prepare(req)
    assert msg.chunked
    assert msg.enable_chunking.called
    assert msg.filter is not None


async def test_chunked_encoding_forbidden_for_http_10() -> None:
    req = make_request("GET", "/", version=HttpVersion10)
    resp = StreamResponse()
    resp.enable_chunked_encoding()

    with pytest.raises(RuntimeError) as ctx:
        await resp.prepare(req)
    assert str(ctx.value) == "Using chunked encoding is forbidden for HTTP/1.0"


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_compression_no_accept() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()
    assert not resp.chunked

    assert not resp.compression
    resp.enable_compression()
    assert resp.compression

    msg = await resp.prepare(req)
    assert not msg.enable_compression.called


async def test_force_compression_no_accept_backwards_compat() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()
    assert not resp.chunked

    assert not resp.compression
    with pytest.warns(DeprecationWarning):
        resp.enable_compression(force=True)
    assert resp.compression

    msg = await resp.prepare(req)
    assert msg.enable_compression.called
    assert msg.filter is not None


async def test_force_compression_false_backwards_compat() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()

    assert not resp.compression
    with pytest.warns(DeprecationWarning):
        resp.enable_compression(force=False)
    assert resp.compression

    msg = await resp.prepare(req)
    assert not msg.enable_compression.called


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_compression_default_coding() -> None:
    req = make_request(
        "GET", "/", headers=CIMultiDict({hdrs.ACCEPT_ENCODING: "gzip, deflate"})
    )
    resp = StreamResponse()
    assert not resp.chunked

    assert not resp.compression
    resp.enable_compression()
    assert resp.compression

    msg = await resp.prepare(req)

    msg.enable_compression.assert_called_with("deflate", None)
    assert "deflate" == resp.headers.get(hdrs.CONTENT_ENCODING)
    assert msg.filter is not None


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_force_compression_deflate() -> None:
    req = make_request(
        "GET", "/", headers=CIMultiDict({hdrs.ACCEPT_ENCODING: "gzip, deflate"})
    )
    resp = StreamResponse()

    resp.enable_compression(ContentCoding.deflate)
    assert resp.compression

    msg = await resp.prepare(req)
    assert msg is not None
    msg.enable_compression.assert_called_with("deflate", None)
    assert "deflate" == resp.headers.get(hdrs.CONTENT_ENCODING)


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_force_compression_no_accept_deflate() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()

    resp.enable_compression(ContentCoding.deflate)
    assert resp.compression

    msg = await resp.prepare(req)
    assert msg is not None
    msg.enable_compression.assert_called_with("deflate", None)
    assert "deflate" == resp.headers.get(hdrs.CONTENT_ENCODING)


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_force_compression_gzip() -> None:
    req = make_request(
        "GET", "/", headers=CIMultiDict({hdrs.ACCEPT_ENCODING: "gzip, deflate"})
    )
    resp = StreamResponse()

    resp.enable_compression(ContentCoding.gzip)
    assert resp.compression

    msg = await resp.prepare(req)
    assert msg is not None
    msg.enable_compression.assert_called_with("gzip", None)
    assert "gzip" == resp.headers.get(hdrs.CONTENT_ENCODING)


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_force_compression_no_accept_gzip() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()

    resp.enable_compression(ContentCoding.gzip)
    assert resp.compression

    msg = await resp.prepare(req)
    assert msg is not None
    msg.enable_compression.assert_called_with("gzip", None)
    assert "gzip" == resp.headers.get(hdrs.CONTENT_ENCODING)


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_change_content_threaded_compression_enabled() -> None:
    req = make_request("GET", "/")
    body_thread_size = 1024
    body = b"answer" * body_thread_size
    resp = Response(body=body, zlib_executor_size=body_thread_size)
    resp.enable_compression(ContentCoding.gzip)

    await resp.prepare(req)
    assert gzip.decompress(resp._compressed_body) == body


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_change_content_threaded_compression_enabled_explicit() -> None:
    req = make_request("GET", "/")
    body_thread_size = 1024
    body = b"answer" * body_thread_size
    with ThreadPoolExecutor(1) as executor:
        resp = Response(
            body=body, zlib_executor_size=body_thread_size, zlib_executor=executor
        )
        resp.enable_compression(ContentCoding.gzip)

        await resp.prepare(req)
        assert gzip.decompress(resp._compressed_body) == body


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_change_content_length_if_compression_enabled() -> None:
    req = make_request("GET", "/")
    resp = Response(body=b"answer")
    resp.enable_compression(ContentCoding.gzip)

    await resp.prepare(req)
    assert resp.content_length is not None and resp.content_length != len(b"answer")


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_set_content_length_if_compression_enabled() -> None:
    writer = mock.Mock()

    async def write_headers(status_line, headers):
        assert hdrs.CONTENT_LENGTH in headers
        assert headers[hdrs.CONTENT_LENGTH] == "26"
        assert hdrs.TRANSFER_ENCODING not in headers

    writer.write_headers.side_effect = write_headers
    req = make_request("GET", "/", writer=writer)
    resp = Response(body=b"answer")
    resp.enable_compression(ContentCoding.gzip)

    await resp.prepare(req)
    assert resp.content_length == 26
    del resp.headers[hdrs.CONTENT_LENGTH]
    assert resp.content_length == 26


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_remove_content_length_if_compression_enabled_http11() -> None:
    writer = mock.Mock()

    async def write_headers(status_line, headers):
        assert hdrs.CONTENT_LENGTH not in headers
        assert headers.get(hdrs.TRANSFER_ENCODING, "") == "chunked"

    writer.write_headers.side_effect = write_headers
    req = make_request("GET", "/", writer=writer)
    resp = StreamResponse()
    resp.content_length = 123
    resp.enable_compression(ContentCoding.gzip)
    await resp.prepare(req)
    assert resp.content_length is None


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_remove_content_length_if_compression_enabled_http10() -> None:
    writer = mock.Mock()

    async def write_headers(status_line, headers):
        assert hdrs.CONTENT_LENGTH not in headers
        assert hdrs.TRANSFER_ENCODING not in headers

    writer.write_headers.side_effect = write_headers
    req = make_request("GET", "/", version=HttpVersion10, writer=writer)
    resp = StreamResponse()
    resp.content_length = 123
    resp.enable_compression(ContentCoding.gzip)
    await resp.prepare(req)
    assert resp.content_length is None


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_force_compression_identity() -> None:
    writer = mock.Mock()

    async def write_headers(status_line, headers):
        assert hdrs.CONTENT_LENGTH in headers
        assert hdrs.TRANSFER_ENCODING not in headers

    writer.write_headers.side_effect = write_headers
    req = make_request("GET", "/", writer=writer)
    resp = StreamResponse()
    resp.content_length = 123
    resp.enable_compression(ContentCoding.identity)
    await resp.prepare(req)
    assert resp.content_length == 123


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_force_compression_identity_response() -> None:
    writer = mock.Mock()

    async def write_headers(status_line, headers):
        assert headers[hdrs.CONTENT_LENGTH] == "6"
        assert hdrs.TRANSFER_ENCODING not in headers

    writer.write_headers.side_effect = write_headers
    req = make_request("GET", "/", writer=writer)
    resp = Response(body=b"answer")
    resp.enable_compression(ContentCoding.identity)
    await resp.prepare(req)
    assert resp.content_length == 6


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_rm_content_length_if_compression_http11() -> None:
    writer = mock.Mock()

    async def write_headers(status_line, headers):
        assert hdrs.CONTENT_LENGTH not in headers
        assert headers.get(hdrs.TRANSFER_ENCODING, "") == "chunked"

    writer.write_headers.side_effect = write_headers
    req = make_request("GET", "/", writer=writer)
    payload = BytesPayload(b"answer", headers={"X-Test-Header": "test"})
    resp = Response(body=payload)
    resp.body = payload
    resp.enable_compression(ContentCoding.gzip)
    await resp.prepare(req)
    assert resp.content_length is None


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_rm_content_length_if_compression_http10() -> None:
    writer = mock.Mock()

    async def write_headers(status_line, headers):
        assert hdrs.CONTENT_LENGTH not in headers
        assert hdrs.TRANSFER_ENCODING not in headers

    writer.write_headers.side_effect = write_headers
    req = make_request("GET", "/", version=HttpVersion10, writer=writer)
    resp = Response(body=BytesPayload(b"answer"))
    resp.enable_compression(ContentCoding.gzip)
    await resp.prepare(req)
    assert resp.content_length is None


async def test_rm_content_length_if_204() -> None:
    """Ensure content-length is removed for 204 responses."""
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)

    async def write_headers(status_line, headers):
        assert hdrs.CONTENT_LENGTH not in headers

    writer.write_headers.side_effect = write_headers
    req = make_request("GET", "/", writer=writer)
    payload = BytesPayload(b"answer", headers={"Content-Length": "6"})
    resp = Response(body=payload, status=204)
    resp.body = payload
    await resp.prepare(req)
    assert resp.content_length is None


@pytest.mark.parametrize("status", (100, 101, 204, 304))
async def test_rm_transfer_encoding_rfc_9112_6_3_http_11(status: int) -> None:
    """Remove transfer encoding for RFC 9112 sec 6.3 with HTTP/1.1."""
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    req = make_request("GET", "/", version=HttpVersion11, writer=writer)
    resp = Response(status=status, headers={hdrs.TRANSFER_ENCODING: "chunked"})
    await resp.prepare(req)
    assert resp.content_length == 0
    assert not resp.chunked
    assert hdrs.CONTENT_LENGTH not in resp.headers
    assert hdrs.TRANSFER_ENCODING not in resp.headers


@pytest.mark.parametrize("status", (100, 101, 102, 204, 304))
async def test_rm_content_length_1xx_204_304_responses(status: int) -> None:
    """Remove content length for 1xx, 204, and 304 responses.

    Content-Length is forbidden for 1xx and 204
    https://datatracker.ietf.org/doc/html/rfc7230#section-3.3.2

    Content-Length is discouraged for 304.
    https://datatracker.ietf.org/doc/html/rfc7232#section-4.1
    """
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    req = make_request("GET", "/", version=HttpVersion11, writer=writer)
    resp = Response(status=status, body="answer")
    await resp.prepare(req)
    assert not resp.chunked
    assert hdrs.CONTENT_LENGTH not in resp.headers
    assert hdrs.TRANSFER_ENCODING not in resp.headers


async def test_head_response_keeps_content_length_of_original_body() -> None:
    """Verify HEAD response keeps the content length of the original body HTTP/1.1."""
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    req = make_request("HEAD", "/", version=HttpVersion11, writer=writer)
    resp = Response(status=200, body=b"answer")
    await resp.prepare(req)
    assert resp.content_length == 6
    assert not resp.chunked
    assert resp.headers[hdrs.CONTENT_LENGTH] == "6"
    assert hdrs.TRANSFER_ENCODING not in resp.headers


async def test_head_response_omits_content_length_when_body_unset() -> None:
    """Verify HEAD response omits content-length body when its unset."""
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    req = make_request("HEAD", "/", version=HttpVersion11, writer=writer)
    resp = Response(status=200)
    await resp.prepare(req)
    assert resp.content_length == 0
    assert not resp.chunked
    assert hdrs.CONTENT_LENGTH not in resp.headers
    assert hdrs.TRANSFER_ENCODING not in resp.headers


async def test_304_response_omits_content_length_when_body_unset() -> None:
    """Verify 304 response omits content-length body when its unset."""
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    req = make_request("GET", "/", version=HttpVersion11, writer=writer)
    resp = Response(status=304)
    await resp.prepare(req)
    assert resp.content_length == 0
    assert not resp.chunked
    assert hdrs.CONTENT_LENGTH not in resp.headers
    assert hdrs.TRANSFER_ENCODING not in resp.headers


async def test_content_length_on_chunked() -> None:
    req = make_request("GET", "/")
    resp = Response(body=b"answer")
    assert resp.content_length == 6
    resp.enable_chunked_encoding()
    assert resp.content_length is None
    await resp.prepare(req)


async def test_write_non_byteish() -> None:
    resp = StreamResponse()
    await resp.prepare(make_request("GET", "/"))

    with pytest.raises(AssertionError):
        await resp.write(123)


async def test_write_before_start() -> None:
    resp = StreamResponse()

    with pytest.raises(RuntimeError):
        await resp.write(b"data")


async def test_cannot_write_after_eof() -> None:
    resp = StreamResponse()
    req = make_request("GET", "/")
    await resp.prepare(req)

    await resp.write(b"data")
    await resp.write_eof()
    req.writer.write.reset_mock()

    with pytest.raises(RuntimeError):
        await resp.write(b"next data")
    assert not req.writer.write.called


async def test___repr___after_eof() -> None:
    resp = StreamResponse()
    await resp.prepare(make_request("GET", "/"))

    await resp.write(b"data")
    await resp.write_eof()
    resp_repr = repr(resp)
    assert resp_repr == "<StreamResponse OK eof>"


async def test_cannot_write_eof_before_headers() -> None:
    resp = StreamResponse()

    with pytest.raises(AssertionError):
        await resp.write_eof()


async def test_cannot_write_eof_twice() -> None:
    resp = StreamResponse()
    writer = mock.Mock()
    resp_impl = await resp.prepare(make_request("GET", "/"))
    resp_impl.write = mock.AsyncMock(None)
    resp_impl.write_eof = mock.AsyncMock(None)

    await resp.write(b"data")
    assert resp_impl.write.called

    await resp.write_eof()

    resp_impl.write.reset_mock()
    await resp.write_eof()
    assert not writer.write.called


def test_force_close() -> None:
    resp = StreamResponse()

    assert resp.keep_alive is None
    resp.force_close()
    assert resp.keep_alive is False


async def test_response_output_length() -> None:
    resp = StreamResponse()
    await resp.prepare(make_request("GET", "/"))
    with pytest.warns(DeprecationWarning):
        assert resp.output_length


def test_response_cookies() -> None:
    resp = StreamResponse()

    assert resp.cookies == {}
    assert str(resp.cookies) == ""

    resp.set_cookie("name", "value")
    assert str(resp.cookies) == "Set-Cookie: name=value; Path=/"
    resp.set_cookie("name", "")
    assert str(resp.cookies) == 'Set-Cookie: name=""; Path=/'
    resp.set_cookie("name", "value")
    assert str(resp.cookies) == "Set-Cookie: name=value; Path=/"
    resp.set_cookie("name", "other_value")
    assert str(resp.cookies) == "Set-Cookie: name=other_value; Path=/"

    resp.cookies["name"] = "another_other_value"
    resp.cookies["name"]["max-age"] = 10
    assert (
        str(resp.cookies) == "Set-Cookie: name=another_other_value; Max-Age=10; Path=/"
    )

    resp.del_cookie("name")
    expected = (
        'Set-Cookie: name=""; '
        "expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path=/"
    )
    assert str(resp.cookies) == expected
    resp.del_cookie("name")
    assert str(resp.cookies) == expected

    resp.set_cookie("name", "value", domain="local.host")
    expected = "Set-Cookie: name=value; Domain=local.host; Path=/"
    assert str(resp.cookies) == expected


@pytest.mark.skipif(sys.version_info < (3, 14), reason="No partitioned support")
def test_response_cookie_partitioned() -> None:
    resp = StreamResponse()

    assert resp.cookies == {}

    resp.set_cookie("name", "value", partitioned=False)
    assert str(resp.cookies) == "Set-Cookie: name=value; Path=/"

    resp.set_cookie("name", "value", partitioned=True)
    assert str(resp.cookies) == "Set-Cookie: name=value; Partitioned; Path=/"


@pytest.mark.skipif(sys.version_info < (3, 14), reason="No partitioned support")
def test_response_del_cookie_partitioned() -> None:
    resp = StreamResponse()

    resp.set_cookie("name", "value", secure=True, samesite="None", partitioned=True)
    resp.del_cookie("name", secure=True, samesite="None", partitioned=True)
    assert str(resp.cookies) == (
        'Set-Cookie: name=""; expires=Thu, 01 Jan 1970 00:00:00 GMT; '
        "Max-Age=0; Partitioned; Path=/; SameSite=None; Secure"
    )


def test_response_cookie_path() -> None:
    resp = StreamResponse()

    assert resp.cookies == {}

    resp.set_cookie("name", "value", path="/some/path")
    assert str(resp.cookies) == "Set-Cookie: name=value; Path=/some/path"
    resp.set_cookie("name", "value", expires="123")
    assert str(resp.cookies) == "Set-Cookie: name=value; expires=123; Path=/"
    resp.set_cookie(
        "name",
        "value",
        domain="example.com",
        path="/home",
        expires="123",
        max_age="10",
        secure=True,
        httponly=True,
        version="2.0",
        samesite="lax",
    )
    assert (
        str(resp.cookies).lower() == "set-cookie: name=value; "
        "domain=example.com; "
        "expires=123; "
        "httponly; "
        "max-age=10; "
        "path=/home; "
        "samesite=lax; "
        "secure; "
        "version=2.0"
    )


def test_response_cookie__issue_del_cookie() -> None:
    resp = StreamResponse()

    assert resp.cookies == {}
    assert str(resp.cookies) == ""

    resp.del_cookie("name")
    expected = (
        'Set-Cookie: name=""; '
        "expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path=/"
    )
    assert str(resp.cookies) == expected


def test_cookie_set_after_del() -> None:
    resp = StreamResponse()

    resp.del_cookie("name")
    resp.set_cookie("name", "val")
    # check for Max-Age dropped
    expected = "Set-Cookie: name=val; Path=/"
    assert str(resp.cookies) == expected


def test_set_status_with_reason() -> None:
    resp = StreamResponse()

    resp.set_status(200, "Everything is fine!")
    assert 200 == resp.status
    assert "Everything is fine!" == resp.reason


def test_set_status_with_empty_reason() -> None:
    resp = StreamResponse()

    resp.set_status(200, "")
    assert resp.status == 200
    assert resp.reason == ""


def test_set_status_reason_with_cr() -> None:
    resp = web.StreamResponse()

    with pytest.raises(ValueError, match="Reason cannot contain"):
        resp.set_status(200, "OK\rSet-Cookie: evil=1")


def test_set_status_reason_with_lf() -> None:
    resp = web.StreamResponse()

    with pytest.raises(ValueError, match="Reason cannot contain"):
        resp.set_status(200, "OK\nSet-Cookie: evil=1")


def test_set_status_reason_with_crlf() -> None:
    resp = web.StreamResponse()

    with pytest.raises(ValueError, match="Reason cannot contain"):
        resp.set_status(200, "OK\r\nSet-Cookie: evil=1")


async def test_start_force_close() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()
    resp.force_close()
    assert not resp.keep_alive

    await resp.prepare(req)
    assert not resp.keep_alive


async def test___repr__() -> None:
    req = make_request("GET", "/path/to")
    resp = StreamResponse(reason="foo")
    await resp.prepare(req)
    assert "<StreamResponse foo GET /path/to >" == repr(resp)


def test___repr___not_prepared() -> None:
    resp = StreamResponse(reason="foo")
    assert "<StreamResponse foo not prepared>" == repr(resp)


async def test_keep_alive_http10_default() -> None:
    req = make_request("GET", "/", version=HttpVersion10)
    resp = StreamResponse()
    await resp.prepare(req)
    assert not resp.keep_alive


async def test_keep_alive_http10_switched_on() -> None:
    headers = CIMultiDict(Connection="keep-alive")
    req = make_request("GET", "/", version=HttpVersion10, headers=headers)
    req._message = req._message._replace(should_close=False)
    resp = StreamResponse()
    await resp.prepare(req)
    assert resp.keep_alive


async def test_keep_alive_http09() -> None:
    headers = CIMultiDict(Connection="keep-alive")
    req = make_request("GET", "/", version=HttpVersion(0, 9), headers=headers)
    resp = StreamResponse()
    await resp.prepare(req)
    assert not resp.keep_alive


async def test_prepare_twice() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()

    impl1 = await resp.prepare(req)
    impl2 = await resp.prepare(req)
    assert impl1 is impl2


async def test_prepare_calls_signal() -> None:
    app = mock.Mock()
    sig = mock.AsyncMock()
    on_response_prepare = aiosignal.Signal(app)
    on_response_prepare.append(sig)
    req = make_request("GET", "/", app=app, on_response_prepare=on_response_prepare)
    resp = StreamResponse()

    await resp.prepare(req)

    sig.assert_called_with(req, resp)


async def test_prepare_failure_leaves_response_unprepared(
    buf: bytearray, writer: AbstractStreamWriter
) -> None:
    app = mock.Mock()
    sig = mock.AsyncMock(side_effect=(RuntimeError("boom"), None))
    app.on_response_prepare = aiosignal.Signal(app)
    app.on_response_prepare.append(sig)
    req = make_request(
        "GET", "/", app=app, writer=writer, on_response_prepare=app.on_response_prepare
    )
    resp = web.StreamResponse()

    with pytest.raises(RuntimeError, match="boom"):
        await resp.prepare(req)

    assert not resp.prepared
    assert resp.task is None
    assert not buf
    with pytest.raises(RuntimeError, match=r"Cannot call write\(\) before prepare\(\)"):
        await resp.write(b"data")

    assert await resp.prepare(req) is writer
    assert buf.startswith(b"HTTP/1.1 200 OK\r\n")


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_prepare_cancelled_during_compression(
    buf: bytearray, writer: AbstractStreamWriter, slow_executor: ThreadPoolExecutor
) -> None:
    req = make_request("GET", "/", writer=writer)
    body_thread_size = 1024
    body = b"answer" * body_thread_size
    resp = web.Response(
        body=body, zlib_executor_size=body_thread_size, zlib_executor=slow_executor
    )
    resp.enable_compression(web.ContentCoding.gzip)

    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0):
            await resp.prepare(req)

    assert not resp.prepared
    assert not buf

    await resp.prepare(req)
    await resp.write_eof()

    headers, _, payload = bytes(buf).partition(b"\r\n\r\n")
    assert headers.startswith(b"HTTP/1.1 200 OK\r\n")
    assert b"Content-Encoding: gzip\r\n" in headers
    assert f"Content-Length: {len(payload)}\r\n".encode() in headers
    assert gzip.decompress(payload) == body


# Response class


def test_response_ctor() -> None:
    resp = Response()

    assert 200 == resp.status
    assert "OK" == resp.reason
    assert resp.body is None
    assert resp.content_length == 0
    assert "CONTENT-LENGTH" not in resp.headers


async def test_ctor_with_headers_and_status() -> None:
    resp = Response(body=b"body", status=201, headers={"Age": "12", "DATE": "date"})

    assert 201 == resp.status
    assert b"body" == resp.body
    assert resp.headers["AGE"] == "12"

    req = make_mocked_request("GET", "/")
    await resp._start(req)
    assert 4 == resp.content_length
    assert resp.headers["CONTENT-LENGTH"] == "4"


def test_ctor_content_type() -> None:
    resp = Response(content_type="application/json")

    assert 200 == resp.status
    assert "OK" == resp.reason
    assert 0 == resp.content_length
    assert CIMultiDict([("CONTENT-TYPE", "application/json")]) == resp.headers


def test_ctor_text_body_combined() -> None:
    with pytest.raises(ValueError):
        Response(body=b"123", text="test text")


async def test_ctor_text() -> None:
    resp = Response(text="test text")

    assert 200 == resp.status
    assert "OK" == resp.reason
    assert 9 == resp.content_length
    assert CIMultiDict([("CONTENT-TYPE", "text/plain; charset=utf-8")]) == resp.headers

    assert resp.body == b"test text"
    assert resp.text == "test text"

    resp.headers["DATE"] = "date"
    req = make_mocked_request("GET", "/", version=HttpVersion11)
    await resp._start(req)
    assert resp.headers["CONTENT-LENGTH"] == "9"


def test_ctor_charset() -> None:
    resp = Response(text="текст", charset="koi8-r")

    assert "текст".encode("koi8-r") == resp.body
    assert "koi8-r" == resp.charset


def test_ctor_charset_default_utf8() -> None:
    resp = Response(text="test test", charset=None)

    assert "utf-8" == resp.charset


def test_ctor_charset_in_content_type() -> None:
    with pytest.raises(ValueError):
        Response(text="test test", content_type="text/plain; charset=utf-8")


def test_ctor_charset_without_text() -> None:
    resp = Response(content_type="text/plain", charset="koi8-r")

    assert "koi8-r" == resp.charset


def test_ctor_content_type_with_extra() -> None:
    resp = Response(text="test test", content_type="text/plain; version=0.0.4")

    assert resp.content_type == "text/plain"
    assert resp.headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"


def test_invalid_content_type_parses_to_application_octect_stream() -> None:
    resp = Response(text="test test", content_type="jpeg")

    assert resp.content_type == "application/octet-stream"
    assert resp.headers["content-type"] == "jpeg; charset=utf-8"


def test_ctor_both_content_type_param_and_header_with_text() -> None:
    with pytest.raises(ValueError):
        Response(
            headers={"Content-Type": "application/json"},
            content_type="text/html",
            text="text",
        )


def test_ctor_both_charset_param_and_header_with_text() -> None:
    with pytest.raises(ValueError):
        Response(
            headers={"Content-Type": "application/json"}, charset="koi8-r", text="text"
        )


def test_ctor_both_content_type_param_and_header() -> None:
    with pytest.raises(ValueError):
        Response(headers={"Content-Type": "application/json"}, content_type="text/html")


def test_ctor_both_charset_param_and_header() -> None:
    with pytest.raises(ValueError):
        Response(headers={"Content-Type": "application/json"}, charset="koi8-r")


async def test_assign_nonbyteish_body() -> None:
    resp = Response(body=b"data")

    with pytest.raises(ValueError):
        resp.body = 123
    assert b"data" == resp.body
    assert 4 == resp.content_length

    resp.headers["DATE"] = "date"
    req = make_mocked_request("GET", "/", version=HttpVersion11)
    await resp._start(req)
    assert resp.headers["CONTENT-LENGTH"] == "4"
    assert 4 == resp.content_length


def test_assign_nonstr_text() -> None:
    resp = Response(text="test")

    with pytest.raises(AssertionError):
        resp.text = b"123"
    assert b"test" == resp.body
    assert 4 == resp.content_length


mpwriter = MultipartWriter(boundary="x")
mpwriter.append_payload(StringPayload("test"))


async def async_iter() -> AsyncIterator[str]:
    yield "foo"  # pragma: no cover


class CustomIO(io.IOBase):
    def __init__(self):
        self._lines = [b"", b"", b"test"]

    def read(self, size: int = -1) -> bytes:
        return self._lines.pop()


@pytest.mark.parametrize(
    "payload,expected",
    (
        ("test", "test"),
        (CustomIO(), "test"),
        (io.StringIO("test"), "test"),
        (io.TextIOWrapper(io.BytesIO(b"test")), "test"),
        (io.BytesIO(b"test"), "test"),
        (io.BufferedReader(io.BytesIO(b"test")), "test"),
        (async_iter(), None),
        (BodyPartReader("x", CIMultiDictProxy(CIMultiDict()), mock.Mock()), None),
        (
            mpwriter,
            "--x\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 4\r\n\r\ntest",
        ),
    ),
)
def test_payload_body_get_text(payload, expected: str | None) -> None:
    resp = Response(body=payload)
    if expected is None:
        with pytest.raises(TypeError):
            resp.text
    else:
        assert resp.text == expected


def test_response_set_content_length() -> None:
    resp = Response()
    with pytest.raises(RuntimeError):
        resp.content_length = 1


async def test_send_headers_for_empty_body(buf, writer) -> None:
    req = make_request("GET", "/", writer=writer)
    resp = Response()

    await resp.prepare(req)
    await resp.write_eof()
    txt = buf.decode("utf8")

    lines = txt.split("\r\n")
    assert len(lines) == 6
    assert lines[0] == "HTTP/1.1 200 OK"
    assert lines[1] == "Content-Length: 0"
    assert lines[2].startswith("Date: ")
    assert lines[3].startswith("Server: ")
    assert lines[4] == lines[5] == ""


async def test_render_with_body(buf, writer) -> None:
    req = make_request("GET", "/", writer=writer)
    resp = Response(body=b"data")

    await resp.prepare(req)
    await resp.write_eof()
    txt = buf.decode("utf8")

    lines = txt.split("\r\n")
    assert len(lines) == 7
    assert lines[0] == "HTTP/1.1 200 OK"
    assert lines[1] == "Content-Length: 4"
    assert lines[2] == "Content-Type: application/octet-stream"
    assert lines[3].startswith("Date: ")
    assert lines[4].startswith("Server: ")
    assert lines[5] == ""
    assert lines[6] == "data"


async def test_multiline_reason(buf: bytearray, writer: AbstractStreamWriter) -> None:
    with pytest.raises(ValueError, match=r"Reason cannot contain \\r or \\n"):
        web.Response(reason="Bad\r\nInjected-header: foo")


async def test_send_set_cookie_header(buf, writer) -> None:
    resp = Response()
    resp.cookies["name"] = "value"
    req = make_request("GET", "/", writer=writer)

    await resp.prepare(req)
    await resp.write_eof()
    txt = buf.decode("utf8")

    lines = txt.split("\r\n")
    assert len(lines) == 7
    assert lines[0] == "HTTP/1.1 200 OK"
    assert lines[1] == "Content-Length: 0"
    assert lines[2] == "Set-Cookie: name=value"
    assert lines[3].startswith("Date: ")
    assert lines[4].startswith("Server: ")
    assert lines[5] == lines[6] == ""


async def test_consecutive_write_eof() -> None:
    writer = mock.Mock()
    writer.write_eof = mock.AsyncMock()
    writer.write_headers = mock.AsyncMock()
    req = make_request("GET", "/", writer=writer)
    data = b"data"
    resp = Response(body=data)

    await resp.prepare(req)
    await resp.write_eof()
    await resp.write_eof()
    writer.write_eof.assert_called_once_with(data)


class _ClosingPayload(Payload):
    """Payload test double that records whether close() ran."""

    def __init__(self) -> None:
        super().__init__(None)
        self.close_called = False
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.fail = False

    async def write(self, writer: AbstractStreamWriter) -> None:
        self.started.set()
        if self.fail:
            raise ConnectionResetError("client gone")
        await self.release.wait()

    async def close(self) -> None:
        self.close_called = True
        await super().close()

    def decode(self, encoding: str = "utf-8", errors: str = "strict") -> str:
        assert False


async def test_write_eof_closes_payload_on_success() -> None:
    writer = mock.create_autospec(AbstractStreamWriter, spec_set=True, instance=True)
    req = make_request("GET", "/", writer=writer)
    payload = _ClosingPayload()
    payload.release.set()
    resp = web.Response(body=payload)

    await resp.prepare(req)
    await resp.write_eof()

    assert payload.close_called
    assert writer.write_eof.called


async def test_write_eof_closes_payload_on_write_error() -> None:
    writer = mock.create_autospec(AbstractStreamWriter, spec_set=True, instance=True)
    req = make_request("GET", "/", writer=writer)
    payload = _ClosingPayload()
    payload.fail = True
    resp = web.Response(body=payload)

    await resp.prepare(req)
    with pytest.raises(ConnectionResetError):
        await resp.write_eof()

    assert payload.close_called
    assert not writer.write_eof.called


async def test_write_eof_closes_payload_on_cancel() -> None:
    writer = mock.create_autospec(AbstractStreamWriter, spec_set=True, instance=True)
    req = make_request("GET", "/", writer=writer)
    payload = _ClosingPayload()
    resp = web.Response(body=payload)

    await resp.prepare(req)
    task = asyncio.ensure_future(resp.write_eof())
    await payload.started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert payload.close_called
    assert not writer.write_eof.called


async def test_write_eof_repeated_after_payload_written() -> None:
    writer = mock.create_autospec(AbstractStreamWriter, spec_set=True, instance=True)
    writer.write_eof.side_effect = (asyncio.CancelledError, None)
    req = make_request("GET", "/", writer=writer)
    resp = web.Response(body=BytesPayload(b"data"))

    await resp.prepare(req)
    with pytest.raises(asyncio.CancelledError):
        await resp.write_eof()
    await resp.write_eof()

    writer.write.assert_called_once_with(b"data")
    assert writer.write_eof.call_count == 2


@pytest.mark.parametrize("connection_lost", (False, True))
async def test_write_eof_repeated_after_payload_interrupted(
    connection_lost: bool,
) -> None:
    writer = mock.create_autospec(AbstractStreamWriter, spec_set=True, instance=True)
    writer.write.side_effect = asyncio.CancelledError
    req = make_request("GET", "/", writer=writer)
    transport = req.transport
    assert transport is not None
    resp = web.Response(body=BytesPayload(b"data"))

    await resp.prepare(req)
    with pytest.raises(asyncio.CancelledError):
        await resp.write_eof()
    if connection_lost:
        req.protocol.transport = None
    with pytest.raises(ConnectionResetError, match="payload write was interrupted"):
        await resp.write_eof()

    writer.write.assert_called_once_with(b"data")
    assert transport.close.called is not connection_lost  # type: ignore[attr-defined]
    assert not writer.write_eof.called


async def test_write_eof_repeated_after_multipart_interrupted() -> None:
    writer = mock.create_autospec(AbstractStreamWriter, spec_set=True, instance=True)
    writer.write.side_effect = (None, None, asyncio.CancelledError)
    req = make_request("GET", "/", writer=writer)
    transport = req.transport
    assert transport is not None

    async def gen() -> AsyncIterator[bytes]:
        yield b"data"

    body = MultipartWriter()
    body.append(gen())
    resp = web.Response(body=body)

    await resp.prepare(req)
    with pytest.raises(asyncio.CancelledError):
        await resp.write_eof()
    with pytest.raises(ConnectionResetError, match="payload write was interrupted"):
        await resp.write_eof()

    assert writer.write.call_count == 3
    transport.close.assert_called_once_with()  # type: ignore[attr-defined]
    assert not writer.write_eof.called


async def test_write_eof_repeated_after_payload_reached_length() -> None:
    writer = mock.create_autospec(AbstractStreamWriter, spec_set=True, instance=True)
    writer.write.side_effect = asyncio.CancelledError
    req = make_request("GET", "/", writer=writer)
    resp = web.Response(body=BytesPayload(b"data"))

    await resp.prepare(req)
    with pytest.raises(asyncio.CancelledError):
        await resp.write_eof()
    writer.length = 0
    await resp.write_eof()

    writer.write.assert_called_once_with(b"data")
    writer.write_eof.assert_called_once_with(b"")


async def test_write_eof_repeated_continues_consumed_payload() -> None:
    writer = mock.create_autospec(AbstractStreamWriter, spec_set=True, instance=True)
    writer.write.side_effect = (asyncio.CancelledError, None)
    req = make_request("GET", "/", writer=writer)

    async def gen() -> AsyncIterator[bytes]:
        yield b"a"
        yield b"b"

    resp = web.Response(body=gen())

    await resp.prepare(req)
    with pytest.raises(asyncio.CancelledError):
        await resp.write_eof()
    await resp.write_eof()

    assert writer.write.call_args_list == [mock.call(b"a"), mock.call(b"b")]
    writer.write_eof.assert_called_once_with(b"")


def test_set_text_with_content_type() -> None:
    resp = Response()
    resp.content_type = "text/html"
    resp.text = "text"

    assert "text" == resp.text
    assert b"text" == resp.body
    assert "text/html" == resp.content_type


def test_set_text_with_charset() -> None:
    resp = Response()
    resp.content_type = "text/plain"
    resp.charset = "KOI8-R"
    resp.text = "текст"

    assert "текст" == resp.text
    assert "текст".encode("koi8-r") == resp.body
    assert "koi8-r" == resp.charset


def test_default_content_type_in_stream_response() -> None:
    resp = StreamResponse()
    assert resp.content_type == "application/octet-stream"


def test_default_content_type_in_response() -> None:
    resp = Response()
    assert resp.content_type == "application/octet-stream"


def test_content_type_with_set_text() -> None:
    resp = Response(text="text")
    assert resp.content_type == "text/plain"


def test_content_type_with_set_body() -> None:
    resp = Response(body=b"body")
    assert resp.content_type == "application/octet-stream"


def test_prepared_when_not_started() -> None:
    resp = StreamResponse()
    assert not resp.prepared


async def test_prepared_when_started() -> None:
    resp = StreamResponse()
    await resp.prepare(make_request("GET", "/"))
    assert resp.prepared


async def test_prepared_after_eof() -> None:
    resp = StreamResponse()
    await resp.prepare(make_request("GET", "/"))
    await resp.write(b"data")
    await resp.write_eof()
    assert resp.prepared


async def test_drain_before_start() -> None:
    resp = StreamResponse()
    with pytest.raises(AssertionError):
        await resp.drain()


async def test_changing_status_after_prepare_raises() -> None:
    resp = StreamResponse()
    await resp.prepare(make_request("GET", "/"))
    with pytest.raises(AssertionError):
        resp.set_status(400)


def test_nonstr_text_in_ctor() -> None:
    with pytest.raises(TypeError):
        Response(text=b"data")


def test_text_in_ctor_with_content_type() -> None:
    resp = Response(text="data", content_type="text/html")
    assert "data" == resp.text
    assert "text/html" == resp.content_type


def test_text_in_ctor_with_content_type_header() -> None:
    resp = Response(text="текст", headers={"Content-Type": "text/html; charset=koi8-r"})
    assert "текст".encode("koi8-r") == resp.body
    assert "text/html" == resp.content_type
    assert "koi8-r" == resp.charset


def test_text_in_ctor_with_content_type_header_multidict() -> None:
    headers = CIMultiDict({"Content-Type": "text/html; charset=koi8-r"})
    resp = Response(text="текст", headers=headers)
    assert "текст".encode("koi8-r") == resp.body
    assert "text/html" == resp.content_type
    assert "koi8-r" == resp.charset


def test_body_in_ctor_with_content_type_header_multidict() -> None:
    headers = CIMultiDict({"Content-Type": "text/html; charset=koi8-r"})
    resp = Response(body="текст".encode("koi8-r"), headers=headers)
    assert "текст".encode("koi8-r") == resp.body
    assert "text/html" == resp.content_type
    assert "koi8-r" == resp.charset


def test_text_with_empty_payload() -> None:
    resp = Response(status=200)
    assert resp.body is None
    assert resp.text is None


def test_response_with_content_length_header_without_body() -> None:
    resp = Response(headers={"Content-Length": 123})
    assert resp.content_length == 123


def test_response_with_immutable_headers() -> None:
    resp = Response(
        text="text", headers=CIMultiDictProxy(CIMultiDict({"Header": "Value"}))
    )
    assert resp.headers == {
        "Header": "Value",
        "Content-Type": "text/plain; charset=utf-8",
    }


async def test_response_prepared_after_header_preparation() -> None:
    req = make_request("GET", "/")
    resp = StreamResponse()
    await resp.prepare(req)

    assert type(resp.headers["Server"]) is str

    async def _strip_server(req, res):
        assert "Server" in res.headers

        if "Server" in res.headers:
            del res.headers["Server"]

    app = mock.Mock()
    sig = aiosignal.Signal(app)
    sig.append(_strip_server)

    req = make_request("GET", "/", on_response_prepare=sig, app=app)
    resp = StreamResponse()
    await resp.prepare(req)

    assert "Server" not in resp.headers


class TestJSONResponse:
    def test_content_type_is_application_json_by_default(self) -> None:
        resp = json_response("")
        assert "application/json" == resp.content_type

    def test_passing_text_only(self) -> None:
        resp = json_response(text=json.dumps("jaysawn"))
        assert resp.text == json.dumps("jaysawn")

    def test_data_and_text_raises_value_error(self) -> None:
        with pytest.raises(ValueError) as excinfo:
            json_response(data="foo", text="bar")
        expected_message = "only one of data, text, or body should be specified"
        assert expected_message == excinfo.value.args[0]

    def test_data_and_body_raises_value_error(self) -> None:
        with pytest.raises(ValueError) as excinfo:
            json_response(data="foo", body=b"bar")
        expected_message = "only one of data, text, or body should be specified"
        assert expected_message == excinfo.value.args[0]

    def test_text_is_json_encoded(self) -> None:
        resp = json_response({"foo": 42})
        assert json.dumps({"foo": 42}) == resp.text

    def test_content_type_is_overrideable(self) -> None:
        resp = json_response({"foo": 42}, content_type="application/vnd.json+api")
        assert "application/vnd.json+api" == resp.content_type


class TestJSONBytesResponse:
    def test_content_type_is_application_json_by_default(self) -> None:
        resp = web.json_bytes_response(
            "", dumps=lambda x: json.dumps(x).encode("utf-8")
        )
        assert "application/json" == resp.content_type

    def test_passing_body_only(self) -> None:
        resp = web.json_bytes_response(
            dumps=lambda x: json.dumps(x).encode("utf-8"),
            body=b'"jaysawn"',
        )
        assert resp.body == b'"jaysawn"'

    def test_data_and_body_raises_value_error(self) -> None:
        with pytest.raises(ValueError) as excinfo:
            web.json_bytes_response(
                data="foo", dumps=lambda x: json.dumps(x).encode("utf-8"), body=b"bar"
            )
        expected_message = "only one of data or body should be specified"
        assert expected_message == excinfo.value.args[0]

    def test_body_is_json_encoded_bytes(self) -> None:
        resp = web.json_bytes_response(
            {"foo": 42}, dumps=lambda x: json.dumps(x).encode("utf-8")
        )
        assert json.dumps({"foo": 42}).encode("utf-8") == resp.body

    def test_content_type_is_overrideable(self) -> None:
        resp = web.json_bytes_response(
            {"foo": 42},
            dumps=lambda x: json.dumps(x).encode("utf-8"),
            content_type="application/vnd.json+api",
        )
        assert "application/vnd.json+api" == resp.content_type

    def test_custom_dumps(self) -> None:
        resp = web.json_bytes_response(
            {"foo": 42},
            dumps=lambda x: json.dumps(x, separators=(",", ":")).encode("utf-8"),
        )
        assert b'{"foo":42}' == resp.body


@pytest.mark.parametrize("loose_header_type", (MultiDict, CIMultiDict, dict))
async def test_passing_cimultidict_to_web_response_not_mutated(
    loose_header_type: type,
) -> None:
    req = make_request("GET", "/")
    headers = loose_header_type({})
    resp = Response(body=b"answer", headers=headers)
    await resp.prepare(req)
    assert resp.content_length == 6
    assert not headers


@pytest.mark.parametrize(
    ("method", "status", "discarded"),
    (
        ("HEAD", 200, True),
        ("GET", 103, True),
        ("GET", 204, True),
        ("GET", 304, True),
        ("GET", 101, False),
        ("CONNECT", 200, False),
        ("CONNECT", 204, False),
    ),
)
async def test_stream_response_write_discarded_for_empty_body(
    method: str, status: int, discarded: bool
) -> None:
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    req = make_request(method, "/", writer=writer)
    resp = web.StreamResponse(status=status)
    await resp.prepare(req)
    await resp.write(b"data")
    await resp.write_eof(b"tail")

    if discarded:
        writer.write.assert_not_called()
        writer.write_eof.assert_awaited_once_with(b"")
    else:
        writer.write.assert_awaited_once_with(b"data")
        writer.write_eof.assert_awaited_once_with(b"tail")


async def test_stream_response_discarded_write_after_connection_lost() -> None:
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    req = make_request("HEAD", "/", writer=writer)
    resp = web.StreamResponse()
    await resp.prepare(req)
    await resp.write(b"data")

    req._protocol.transport = None
    with pytest.raises(ClientConnectionResetError):
        await resp.write(b"data")
    writer.write.assert_not_called()


async def test_stream_response_sends_headers_immediately() -> None:
    """Test that StreamResponse sends headers immediately."""
    writer = mock.create_autospec(StreamWriter, spec_set=True)
    writer.write_headers = mock.AsyncMock()
    writer.send_headers = mock.Mock()
    writer.write_eof = mock.AsyncMock()

    req = make_request("GET", "/", writer=writer)
    resp = StreamResponse()

    # StreamResponse should have _send_headers_immediately = True
    assert resp._send_headers_immediately is True

    # Prepare the response
    await resp.prepare(req)

    # Headers should be sent immediately
    writer.send_headers.assert_called_once()


async def test_response_buffers_headers() -> None:
    """Test that Response buffers headers for packet coalescing."""
    writer = mock.create_autospec(StreamWriter, spec_set=True)
    writer.write_headers = mock.AsyncMock()
    writer.send_headers = mock.Mock()
    writer.write_eof = mock.AsyncMock()

    req = make_request("GET", "/", writer=writer)
    resp = Response(body=b"hello")

    # Response should have _send_headers_immediately = False
    assert resp._send_headers_immediately is False

    # Prepare the response
    await resp.prepare(req)

    # Headers should NOT be sent immediately
    writer.send_headers.assert_not_called()

    # But write_headers should have been called
    writer.write_headers.assert_called_once()
