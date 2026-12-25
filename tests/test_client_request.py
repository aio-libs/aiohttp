import asyncio
import hashlib
import io
import pathlib
from collections.abc import AsyncIterator, Callable, Iterable
from http.cookies import BaseCookie, SimpleCookie
from typing import Protocol, Unpack
from unittest import mock
from urllib.parse import parse_qsl, urlencode

import pytest
from multidict import CIMultiDict, CIMultiDictProxy, istr
from yarl import URL

import aiohttp
from aiohttp import BaseConnector, hdrs, payload
from aiohttp.abc import AbstractStreamWriter
from aiohttp.base_protocol import BaseProtocol
from aiohttp.client_exceptions import ClientConnectionError
from aiohttp.client_reqrep import (
    _MAX_UPLOAD_CHECKPOINTS,
    ClientRequest,
    ClientRequestArgs,
    ClientResponse,
    ClientTimeout,
    Fingerprint,
    UploadTracker,
    _gen_default_accept_encoding,
)
from aiohttp.compression_utils import ZLibBackend
from aiohttp.connector import Connection
from aiohttp.hdrs import METH_DELETE, METH_QUERY
from aiohttp.helpers import HeadersDictProxy, TimerNoop
from aiohttp.http import HttpVersion10, HttpVersion11, StreamWriter
from aiohttp.multipart import MultipartWriter


class _RequestMaker(Protocol):
    def __call__(
        self, method: str, url: URL, **kwargs: Unpack[ClientRequestArgs]
    ) -> ClientRequest: ...


class WriterMock(mock.AsyncMock):
    def add_done_callback(self, cb: Callable[[], None]) -> None:
        """Dummy method."""

    def remove_done_callback(self, cb: Callable[[], None]) -> None:
        """Dummy method."""


class _ProbeTransport:
    """Transport stub with a controllable unsent-buffer size."""

    def __init__(self) -> None:
        self.buffer = 0
        self.closing = False

    def is_closing(self) -> bool:
        return self.closing

    def get_write_buffer_size(self) -> int:
        return self.buffer


class _ProbeWriter(WriterMock):
    """Writer stub with a controllable transport flush state."""

    def __init__(self) -> None:
        super().__init__()
        self.output_size = 0
        self.transport = _ProbeTransport()


ALL_METHODS = frozenset(
    (*ClientRequest.GET_METHODS, *ClientRequest.POST_METHODS, METH_DELETE, METH_QUERY)
)


@pytest.fixture
def buf() -> bytearray:
    return bytearray()


@pytest.fixture
def protocol(
    event_loop: asyncio.AbstractEventLoop, transport: asyncio.Transport
) -> BaseProtocol:
    protocol = mock.Mock()
    protocol.transport = transport
    protocol._drain_helper.return_value = event_loop.create_future()
    protocol._drain_helper.return_value.set_result(None)
    return protocol


@pytest.fixture
def transport(buf: bytearray) -> mock.Mock:
    transport = mock.create_autospec(asyncio.Transport, spec_set=True, instance=True)

    def write(chunk: bytes) -> None:
        buf.extend(chunk)

    def writelines(chunks: Iterable[bytes]) -> None:
        for chunk in chunks:
            buf.extend(chunk)

    transport.write.side_effect = write
    transport.writelines.side_effect = writelines
    transport.is_closing.return_value = False

    return transport  # type: ignore[no-any-return]


@pytest.fixture
def conn(transport: asyncio.Transport, protocol: BaseProtocol) -> Connection:
    return mock.Mock(transport=transport, protocol=protocol)


async def test_method1(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org/"))
    assert req.method == "GET"


async def test_method2(make_client_request: _RequestMaker) -> None:
    req = make_client_request("head", URL("http://python.org/"))
    assert req.method == "HEAD"


async def test_method3(make_client_request: _RequestMaker) -> None:
    req = make_client_request("HEAD", URL("http://python.org/"))
    assert req.method == "HEAD"


async def test_method_invalid(make_client_request: _RequestMaker) -> None:
    with pytest.raises(ValueError, match="Method cannot contain non-token characters"):
        make_client_request("METHOD WITH\nWHITESPACES", URL("http://python.org/"))


async def test_version_1_0(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org/"), version=HttpVersion10)
    assert req.version == (1, 0)


async def test_version_default(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org/"))
    assert req.version == (1, 1)


async def test_timeout_property(make_client_request: _RequestMaker) -> None:
    timeout = ClientTimeout(total=42)
    req = make_client_request("get", URL("http://python.org/"), timeout=timeout)
    assert req.timeout is timeout


async def test_request_info(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org/"))
    url = URL("http://python.org/")
    h = CIMultiDictProxy(req.headers)
    # Create a response to test request_info
    resp = req.response_class(
        "GET",
        url,
        writer=None,
        continue100=None,
        timer=TimerNoop(),
        traces=[],
        loop=req.loop,
        session=None,
        request_headers=req.headers,
        original_url=url,
        stream_writer=mock.create_autospec(
            AbstractStreamWriter, spec_set=True, instance=True
        ),
    )
    assert resp.request_info == aiohttp.RequestInfo(url, "GET", h, url)


async def test_request_info_with_fragment(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org/#urlfragment"))
    h = CIMultiDictProxy(req.headers)
    # Create a response to test request_info
    resp = req.response_class(
        "GET",
        URL("http://python.org/"),
        writer=None,
        continue100=None,
        timer=TimerNoop(),
        traces=[],
        loop=req.loop,
        session=None,
        request_headers=req.headers,
        original_url=URL("http://python.org/#urlfragment"),
        stream_writer=mock.create_autospec(
            AbstractStreamWriter, spec_set=True, instance=True
        ),
    )
    assert resp.request_info == aiohttp.RequestInfo(
        URL("http://python.org/"),
        "GET",
        h,
        URL("http://python.org/#urlfragment"),
    )


async def test_host_port_default_http(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org/"))
    assert req.url.host == "python.org"
    assert req.url.port == 80
    assert not req.is_ssl()


async def test_host_port_default_https(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("https://python.org/"))
    assert req.url.host == "python.org"
    assert req.url.port == 443
    assert req.is_ssl()


async def test_host_port_nondefault_http(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org:960/"))
    assert req.url.host == "python.org"
    assert req.url.port == 960
    assert not req.is_ssl()


async def test_host_port_nondefault_https(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("https://python.org:960/"))
    assert req.url.host == "python.org"
    assert req.url.port == 960
    assert req.is_ssl()


async def test_host_port_default_ws(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("ws://python.org/"))
    assert req.url.host == "python.org"
    assert req.url.port == 80
    assert not req.is_ssl()


async def test_host_port_default_wss(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("wss://python.org/"))
    assert req.url.host == "python.org"
    assert req.url.port == 443
    assert req.is_ssl()


async def test_host_port_nondefault_ws(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("ws://python.org:960/"))
    assert req.url.host == "python.org"
    assert req.url.port == 960
    assert not req.is_ssl()


async def test_host_port_nondefault_wss(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("wss://python.org:960/"))
    assert req.url.host == "python.org"
    assert req.url.port == 960
    assert req.is_ssl()


async def test_host_port_none_port(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("unix://localhost/path"))
    assert req.headers[hdrs.HOST] == "localhost"


async def test_host_port_err(make_client_request: _RequestMaker) -> None:
    with pytest.raises(ValueError):
        make_client_request("get", URL("http://python.org:123e/"))


async def test_hostname_err(make_client_request: _RequestMaker) -> None:
    with pytest.raises(ValueError):
        make_client_request("get", URL("http://:8080/"))


@pytest.mark.parametrize("scheme", ("socks5", "socks5h"))
async def test_proxy_scheme_err(
    make_client_request: _RequestMaker, scheme: str
) -> None:
    with pytest.raises(ValueError, match=f"'{scheme}'"):
        make_client_request(
            "get", URL("http://py.org/"), proxy=URL(f"{scheme}://127.0.0.1:80")
        )


async def test_host_header_host_first(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org/"))
    assert list(req.headers)[0] == hdrs.HOST


async def test_host_header_host_without_port(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request("get", URL("http://python.org/"))
    assert req.headers[hdrs.HOST] == "python.org"


async def test_host_header_host_with_default_port(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request("get", URL("http://python.org:80/"))
    assert req.headers[hdrs.HOST] == "python.org"


async def test_host_header_host_with_nondefault_port(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request("get", URL("http://python.org:99/"))
    assert req.headers["HOST"] == "python.org:99"


async def test_host_header_host_idna_encode(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://xn--9caa.com"))
    assert req.headers["HOST"] == "xn--9caa.com"


async def test_host_header_host_unicode(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://éé.com"))
    assert req.headers["HOST"] == "xn--9caa.com"


async def test_host_header_explicit_host(make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "get", URL("http://python.org/"), headers=CIMultiDict({"host": "example.com"})
    )
    assert req.headers["HOST"] == "example.com"


async def test_host_header_explicit_host_with_port(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request(
        "get",
        URL("http://python.org/"),
        headers=CIMultiDict({"host": "example.com:99"}),
    )
    assert req.headers["HOST"] == "example.com:99"


async def test_host_header_duplicate_dropped(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request(
        "get",
        URL("http://python.org/"),
        headers=CIMultiDict([("host", "example.com"), ("host", "evil.example")]),
    )
    assert req.headers.getall("HOST") == ["example.com"]


async def test_host_header_ipv4(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://127.0.0.2"))
    assert req.headers["HOST"] == "127.0.0.2"


async def test_host_header_ipv6(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://[::2]"))
    assert req.headers["HOST"] == "[::2]"


async def test_host_header_ipv4_with_port(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://127.0.0.2:99"))
    assert req.headers["HOST"] == "127.0.0.2:99"


async def test_host_header_ipv6_with_port(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://[::2]:99"))
    assert req.headers["HOST"] == "[::2]:99"


@pytest.mark.parametrize(
    ("url", "headers", "expected"),
    (
        pytest.param(
            "http://localhost.", CIMultiDict(), "localhost", id="dot only at the end"
        ),
        pytest.param(
            "http://python.org.", CIMultiDict(), "python.org", id="single dot"
        ),
        pytest.param(
            "http://python.org.:99",
            CIMultiDict(),
            "python.org:99",
            id="single dot with port",
        ),
        pytest.param(
            "http://python.org...:99",
            CIMultiDict(),
            "python.org:99",
            id="multiple dots with port",
        ),
        pytest.param(
            "http://python.org.:99",
            CIMultiDict({"host": "example.com.:99"}),
            "example.com.:99",
            id="explicit host header",
        ),
        pytest.param("https://python.org.", CIMultiDict(), "python.org", id="https"),
        pytest.param("https://...", CIMultiDict(), "", id="only dots"),
        pytest.param(
            "http://príklad.example.org.:99",
            CIMultiDict(),
            "xn--prklad-4va.example.org:99",
            id="single dot with port idna",
        ),
    ),
)
async def test_host_header_fqdn(
    make_client_request: _RequestMaker,
    url: str,
    headers: CIMultiDict[str],
    expected: str,
) -> None:
    req = make_client_request("get", URL(url), headers=headers)
    assert req.headers["HOST"] == expected


async def test_default_headers_useragent(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org/"))

    assert "SERVER" not in req.headers
    assert "USER-AGENT" in req.headers


async def test_default_headers_useragent_custom(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request(
        "get",
        URL("http://python.org/"),
        headers=CIMultiDict({"user-agent": "my custom agent"}),
    )

    assert "USER-Agent" in req.headers
    assert "my custom agent" == req.headers["User-Agent"]


async def test_skip_default_useragent_header(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request(
        "get", URL("http://python.org/"), skip_auto_headers={istr("user-agent")}
    )

    assert "User-Agent" not in req.headers


async def test_headers(make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        headers=CIMultiDict({hdrs.CONTENT_TYPE: "text/plain"}),
    )

    assert hdrs.CONTENT_TYPE in req.headers
    assert req.headers[hdrs.CONTENT_TYPE] == "text/plain"
    assert "gzip" in req.headers[hdrs.ACCEPT_ENCODING]


async def test_headers_list(make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        headers=CIMultiDict((("Content-Type", "text/plain"),)),
    )
    assert "CONTENT-TYPE" in req.headers
    assert req.headers["CONTENT-TYPE"] == "text/plain"


async def test_headers_default(make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "get",
        URL("http://python.org/"),
        headers=CIMultiDict({"ACCEPT-ENCODING": "deflate"}),
    )
    assert req.headers["ACCEPT-ENCODING"] == "deflate"


async def test_invalid_url(make_client_request: _RequestMaker) -> None:
    with pytest.raises(aiohttp.InvalidURL):
        make_client_request("get", URL("hiwpefhipowhefopw"))


async def test_no_path(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org"))
    assert "/" == req.url.path


async def test_ipv6_default_http_port(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://[2001:db8::1]/"))
    assert req.url.host == "2001:db8::1"
    assert req.url.port == 80
    assert not req.is_ssl()


async def test_ipv6_default_https_port(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("https://[2001:db8::1]/"))
    assert req.url.host == "2001:db8::1"
    assert req.url.port == 443
    assert req.is_ssl()


async def test_ipv6_nondefault_http_port(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://[2001:db8::1]:960/"))
    assert req.url.host == "2001:db8::1"
    assert req.url.port == 960
    assert not req.is_ssl()


async def test_ipv6_nondefault_https_port(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("https://[2001:db8::1]:960/"))
    assert req.url.host == "2001:db8::1"
    assert req.url.port == 960
    assert req.is_ssl()


async def test_basic_auth_from_url(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://nkim:1234@python.org"))
    assert "AUTHORIZATION" in req.headers
    assert "Basic bmtpbToxMjM0" == req.headers["AUTHORIZATION"]
    assert "python.org" == req.url.host


async def test_basic_auth_no_user_from_url(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://:1234@python.org"))
    assert "AUTHORIZATION" in req.headers
    assert "Basic OjEyMzQ=" == req.headers["AUTHORIZATION"]
    assert "python.org" == req.url.host


async def test_basic_auth_from_url_overrides_authorization_header(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request(
        "get",
        URL("http://nkim:1234@python.org"),
        headers=CIMultiDict({"AUTHORIZATION": "Basic Z2FyYmFnZQ=="}),
    )
    assert req.headers["AUTHORIZATION"] == "Basic bmtpbToxMjM0"
    assert req.url.host == "python.org"


async def test_path_is_not_double_encoded1(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://0.0.0.0/get/test case"))
    assert req.url.raw_path == "/get/test%20case"


async def test_path_is_not_double_encoded2(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://0.0.0.0/get/test%2fcase"))
    assert req.url.raw_path == "/get/test%2Fcase"


async def test_path_is_not_double_encoded3(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://0.0.0.0/get/test%20case"))
    assert req.url.raw_path == "/get/test%20case"


async def test_path_safe_chars_preserved(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://0.0.0.0/get/:=+/%2B/"))
    assert req.url.path == "/get/:=+/+/"


async def test_params_are_added_before_fragment1(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request(
        "GET", URL("http://example.com/path#fragment"), params={"a": "b"}
    )
    assert str(req.url) == "http://example.com/path?a=b"


async def test_params_are_added_before_fragment2(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request(
        "GET", URL("http://example.com/path?key=value#fragment"), params={"a": "b"}
    )
    assert str(req.url) == "http://example.com/path?key=value&a=b"


async def test_path_not_contain_fragment1(make_client_request: _RequestMaker) -> None:
    req = make_client_request("GET", URL("http://example.com/path#fragment"))
    assert req.url.path == "/path"


async def test_path_not_contain_fragment2(make_client_request: _RequestMaker) -> None:
    req = make_client_request("GET", URL("http://example.com/path?key=value#fragment"))
    assert str(req.url) == "http://example.com/path?key=value"


async def test_cookies(make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "get", URL("http://test.com/path"), cookies=BaseCookie({"cookie1": "val1"})
    )

    assert "COOKIE" in req.headers
    assert "cookie1=val1" == req.headers["COOKIE"]


async def test_cookies_merge_with_headers(make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "get",
        URL("http://test.com/path"),
        headers=CIMultiDict({"cookie": "cookie1=val1"}),
        cookies=BaseCookie({"cookie2": "val2"}),
    )

    assert "cookie1=val1; cookie2=val2" == req.headers["COOKIE"]


async def test_query_multivalued_param(make_client_request: _RequestMaker) -> None:
    for meth in ALL_METHODS:
        req = make_client_request(
            meth, URL("http://python.org"), params=(("test", "foo"), ("test", "baz"))
        )

        assert str(req.url) == "http://python.org/?test=foo&test=baz"


async def test_query_str_param(make_client_request: _RequestMaker) -> None:
    for meth in ALL_METHODS:
        req = make_client_request(meth, URL("http://python.org"), params="test=foo")
        assert str(req.url) == "http://python.org/?test=foo"


async def test_query_bytes_param_raises(make_client_request: _RequestMaker) -> None:
    for meth in ALL_METHODS:
        with pytest.raises(TypeError):
            make_client_request(meth, URL("http://python.org"), params=b"test=foo")  # type: ignore[arg-type]


async def test_query_str_param_is_not_encoded(
    make_client_request: _RequestMaker,
) -> None:
    for meth in ALL_METHODS:
        req = make_client_request(meth, URL("http://python.org"), params="test=f+oo")
        assert str(req.url) == "http://python.org/?test=f+oo"


async def test_query_str_param_percent_escapes_are_not_double_encoded(
    make_client_request: _RequestMaker,
) -> None:
    for meth in ALL_METHODS:
        req = make_client_request(meth, URL("http://python.org"), params="q=a%20b")
        raw = req.url.raw_query_string
        assert parse_qsl(raw, keep_blank_values=True) == [("q", "a b")]
        assert raw != "q=a%2520b"


async def test_query_str_param_from_urlencode_is_not_double_encoded(
    make_client_request: _RequestMaker,
) -> None:
    encoded = urlencode({"q": "a&b"})
    for meth in ALL_METHODS:
        req = make_client_request(meth, URL("http://python.org"), params=encoded)
        raw = req.url.raw_query_string
        assert parse_qsl(raw, keep_blank_values=True) == [("q", "a&b")]
        assert raw != "q=a%2526b"


async def test_query_mapping_param_values_are_still_encoded(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request("GET", URL("http://python.org"), params={"q": "a%20b"})
    assert req.url.raw_query_string == "q=a%2520b"


@pytest.mark.parametrize("params", ["q=%FF", "q=%E9"])
async def test_query_str_param_non_utf8_escapes_are_preserved(
    make_client_request: _RequestMaker, params: str
) -> None:
    for meth in ALL_METHODS:
        req = make_client_request(meth, URL("http://python.org"), params=params)
        assert req.url.raw_query_string == params

        req = make_client_request(
            meth, URL("http://python.org/?a=1#frag"), params=params
        )
        # ClientRequest drops the fragment, as it does without params.
        assert str(req.url) == f"http://python.org/?a=1&{params}"


async def test_query_str_param_keeps_percent_encoded_space(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request("GET", URL("http://python.org"), params="q=a%20b")
    assert req.url.raw_query_string == "q=a%20b"


async def test_query_str_param_plain_space_is_sent_as_plus(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request("GET", URL("http://python.org"), params="q=a b")
    assert req.url.raw_query_string == "q=a+b"


async def test_query_str_param_does_not_double_ampersand(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request("GET", URL("http://python.org/?z=1&"), params="q=1")
    assert req.url.raw_query_string == "z=1&q=1"


async def test_params_update_path_and_url(make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "get", URL("http://python.org"), params=(("test", "foo"), ("test", "baz"))
    )
    assert str(req.url) == "http://python.org/?test=foo&test=baz"


async def test_params_empty_path_and_url(make_client_request: _RequestMaker) -> None:
    req_empty = make_client_request("get", URL("http://python.org"), params={})
    assert str(req_empty.url) == "http://python.org"
    req_none = make_client_request("get", URL("http://python.org"))
    assert str(req_none.url) == "http://python.org"


# A long host that is not all digits: WHATWG parses a host made only of
# numbers, like this one without ".test", as an IPv4 address.
LONG_HOST = "12345678901234567890123456789012345678901234567890.test"


async def test_gen_netloc_all(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL(f"https://aiohttp:pwpwpw@{LONG_HOST}:8080"))
    assert req.headers["HOST"] == f"{LONG_HOST}:8080"


async def test_gen_netloc_no_port(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL(f"https://aiohttp:pwpwpw@{LONG_HOST}/"))
    assert req.headers["HOST"] == LONG_HOST


async def test_cookie_coded_value_preserved(make_client_request: _RequestMaker) -> None:
    """Verify the coded value of a cookie is preserved."""
    # https://github.com/aio-libs/aiohttp/pull/1453
    loop = asyncio.get_running_loop()
    req = make_client_request("get", URL("http://python.org"), loop=loop)
    req._update_cookies(cookies=SimpleCookie('ip-cookie="second"; Domain=127.0.0.1;'))
    assert req.headers["COOKIE"] == 'ip-cookie="second"'


async def test_update_cookies_with_special_chars_in_existing_header(
    make_client_request: _RequestMaker,
) -> None:
    """Test that update_cookies handles existing cookies with special characters."""
    # Create request with a cookie that has special characters (real-world example)
    req = make_client_request(
        "get",
        URL("http://python.org"),
        headers=CIMultiDict(
            {"Cookie": "ISAWPLB{A7F52349-3531-4DA9-8776-F74BC6F4F1BB}=value1"}
        ),
        loop=asyncio.get_running_loop(),
    )

    # Update with another cookie
    req._update_cookies(cookies=BaseCookie({"normal_cookie": "value2"}))

    # Both cookies should be preserved in the exact order
    assert (
        req.headers["COOKIE"]
        == "ISAWPLB{A7F52349-3531-4DA9-8776-F74BC6F4F1BB}=value1; normal_cookie=value2"
    )


async def test_update_cookies_with_quoted_existing_header(
    make_client_request: _RequestMaker,
) -> None:
    """Test that update_cookies handles existing cookies with quoted values."""
    # Create request with cookies that have quoted values
    req = make_client_request(
        "get",
        URL("http://python.org"),
        headers=CIMultiDict({"Cookie": 'session="value;with;semicolon"; token=abc123'}),
        loop=asyncio.get_running_loop(),
    )

    # Update with another cookie
    req._update_cookies(cookies=BaseCookie({"new_cookie": "new_value"}))

    # All cookies should be preserved with their original coded values
    # The quoted value should be preserved as-is
    assert (
        req.headers["COOKIE"]
        == 'new_cookie=new_value; session="value;with;semicolon"; token=abc123'
    )


async def test_connection_header(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request("get", URL("http://python.org"), loop=loop)
    req.headers.clear()

    req.version = HttpVersion11
    req.headers.clear()
    with mock.patch.object(conn._connector, "force_close", False):
        await req._send(conn)
    assert req.headers.get("CONNECTION") is None

    req.version = HttpVersion10
    req.headers.clear()
    with mock.patch.object(conn._connector, "force_close", False):
        await req._send(conn)
    assert req.headers.get("CONNECTION") == "keep-alive"

    req.version = HttpVersion11
    req.headers.clear()
    with mock.patch.object(conn._connector, "force_close", True):
        await req._send(conn)
    assert req.headers.get("CONNECTION") == "close"

    req.version = HttpVersion10
    req.headers.clear()
    with mock.patch.object(conn._connector, "force_close", True):
        await req._send(conn)
    assert not req.headers.get("CONNECTION")


async def test_no_content_length(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request("get", URL("http://python.org"), loop=loop)
    resp = await req._send(conn)
    assert req.headers.get("CONTENT-LENGTH") is None
    await req._close()
    resp.close()


async def test_no_content_length_head(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request("head", URL("http://python.org"), loop=loop)
    resp = await req._send(conn)
    assert req.headers.get("CONTENT-LENGTH") is None
    await req._close()
    resp.close()


async def test_content_type_auto_header_get(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request("get", URL("http://python.org"), loop=loop)
    resp = await req._send(conn)
    assert "CONTENT-TYPE" not in req.headers
    resp.close()
    await req._close()


async def test_content_type_auto_header_form(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "post", URL("http://python.org"), data={"hey": "you"}, loop=loop
    )
    resp = await req._send(conn)
    assert "application/x-www-form-urlencoded" == req.headers.get("CONTENT-TYPE")
    resp.close()


async def test_content_type_auto_header_bytes(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "post", URL("http://python.org"), data=b"hey you", loop=loop
    )
    resp = await req._send(conn)
    assert "application/octet-stream" == req.headers.get("CONTENT-TYPE")
    resp.close()


async def test_content_type_skip_auto_header_bytes(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    req = make_client_request(
        "post",
        URL("http://python.org"),
        data=b"hey you",
        skip_auto_headers={"Content-Type"},
        loop=asyncio.get_running_loop(),
    )
    assert req.skip_auto_headers == CIMultiDict({"CONTENT-TYPE": None})
    resp = await req._send(conn)
    assert "CONTENT-TYPE" not in req.headers
    resp.close()


async def test_content_type_skip_auto_header_form(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    req = make_client_request(
        "post",
        URL("http://python.org"),
        data={"hey": "you"},
        loop=asyncio.get_running_loop(),
        skip_auto_headers={"Content-Type"},
    )
    resp = await req._send(conn)
    assert "CONTENT-TYPE" not in req.headers
    resp.close()


async def test_content_type_auto_header_content_length_no_skip(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    with io.BytesIO(b"hey") as file_handle:
        req = make_client_request(
            "post",
            URL("http://python.org"),
            data=file_handle,
            skip_auto_headers={"Content-Length"},
            loop=asyncio.get_running_loop(),
        )
        resp = await req._send(conn)
        assert req.headers.get("CONTENT-LENGTH") == "3"
        resp.close()


async def test_urlencoded_formdata_charset(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    req = make_client_request(
        "post",
        URL("http://python.org"),
        data=aiohttp.FormData({"hey": "you"}, charset="koi8-r"),
        loop=asyncio.get_running_loop(),
    )
    async with await req._send(conn):
        await asyncio.sleep(0)
    assert "application/x-www-form-urlencoded; charset=koi8-r" == req.headers.get(
        "CONTENT-TYPE"
    )


async def test_formdata_boundary_from_headers(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    boundary = "some_boundary"
    file_path = pathlib.Path(__file__).parent / "aiohttp.png"
    with file_path.open("rb") as f:
        req = make_client_request(
            "post",
            URL("http://python.org"),
            data={"aiohttp.png": f},
            headers=CIMultiDict(
                {"Content-Type": f"multipart/form-data; boundary={boundary}"}
            ),
            loop=asyncio.get_running_loop(),
        )
        async with await req._send(conn):
            await asyncio.sleep(0)
        assert isinstance(req.body, MultipartWriter)
        assert req.body._boundary == boundary.encode()


async def test_post_data(conn: mock.Mock, make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    for meth in ClientRequest.POST_METHODS:
        req = make_client_request(
            meth, URL("http://python.org/"), data={"life": "42"}, loop=loop
        )
        resp = await req._send(conn)
        assert "/" == req.url.path
        assert isinstance(req.body, payload.Payload)
        assert b"life=42" == req.body._value
        assert "application/x-www-form-urlencoded" == req.headers["CONTENT-TYPE"]
        await req._close()
        resp.close()


async def test_pass_falsy_data(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    with mock.patch("aiohttp.client_reqrep.ClientRequest._update_body_from_data") as m:
        req = make_client_request("post", URL("http://python.org/"), data={}, loop=loop)
        m.assert_called_once_with({})
    await req._close()


async def test_pass_falsy_data_file(
    tmp_path: pathlib.Path, make_client_request: _RequestMaker
) -> None:
    testfile = (tmp_path / "tmpfile").open("w+b")
    testfile.write(b"data")
    testfile.seek(0)
    skip = frozenset([hdrs.CONTENT_TYPE])
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        data=testfile,
        skip_auto_headers=skip,
        loop=asyncio.get_running_loop(),
    )
    assert req.headers.get("CONTENT-LENGTH", None) is not None
    await req._close()
    testfile.close()


# Elasticsearch API requires to send request body with GET-requests
async def test_get_with_data(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    for meth in ClientRequest.GET_METHODS:
        req = make_client_request(
            meth, URL("http://python.org/"), data={"life": "42"}, loop=loop
        )
        assert "/" == req.url.path
        assert isinstance(req.body, payload.Payload)
        assert b"life=42" == req.body._value
        await req._close()


async def test_query_with_data(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request(
        METH_QUERY, URL("http://python.org/"), data={"life": "42"}, loop=loop
    )
    assert "/" == req.url.path
    assert isinstance(req.body, payload.Payload)
    assert b"life=42" == req.body._value
    await req._close()


async def test_bytes_data(conn: mock.Mock, make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    for meth in ClientRequest.POST_METHODS:
        req = make_client_request(
            meth, URL("http://python.org/"), data=b"binary data", loop=loop
        )
        resp = await req._send(conn)
        assert "/" == req.url.path
        assert isinstance(req.body, payload.BytesPayload)
        assert b"binary data" == req.body._value
        assert "application/octet-stream" == req.headers["CONTENT-TYPE"]
        await req._close()
        resp.close()


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_content_encoding(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "post", URL("http://python.org/"), data="foo", compress="deflate", loop=loop
    )
    with mock.patch(
        "aiohttp.client_reqrep.StreamWriter", autospec=True, spec_set=True
    ) as m_writer:
        resp = await req._send(conn)
    assert req.headers["TRANSFER-ENCODING"] == "chunked"
    assert req.headers["CONTENT-ENCODING"] == "deflate"
    m_writer.return_value.enable_compression.assert_called_with("deflate")
    await req._close()
    resp.close()


async def test_content_encoding_dont_set_headers_if_no_body(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "post", URL("http://python.org/"), compress="deflate", loop=loop
    )
    resp = await req._send(conn)
    assert "TRANSFER-ENCODING" not in req.headers
    assert "CONTENT-ENCODING" not in req.headers
    await req._close()
    resp.close()


async def test_content_encoding_rejects_unknown_string(
    make_client_request: _RequestMaker,
) -> None:
    with pytest.raises(
        ValueError,
        match="compress must be one of True, False, 'deflate', or 'gzip'",
    ):
        make_client_request(
            "post",
            URL("http://python.org/"),
            data="foo",
            compress="br",  # type: ignore[arg-type]
            loop=asyncio.get_running_loop(),
        )


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_content_encoding_header(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        data="foo",
        headers=CIMultiDict({"Content-Encoding": "deflate"}),
        loop=asyncio.get_running_loop(),
    )
    with mock.patch(
        "aiohttp.client_reqrep.StreamWriter", autospec=True, spec_set=True
    ) as m_writer:
        resp = await req._send(conn)

    assert not m_writer.return_value.enable_compression.called
    assert not m_writer.return_value.enable_chunking.called
    await req._close()
    resp.close()


async def test_compress_and_content_encoding(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    with pytest.raises(ValueError):
        make_client_request(
            "post",
            URL("http://python.org/"),
            data="foo",
            headers=CIMultiDict({"content-encoding": "deflate"}),
            compress="deflate",
            loop=asyncio.get_running_loop(),
        )


async def test_chunked(conn: mock.Mock, make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        headers=CIMultiDict({"TRANSFER-ENCODING": "gzip"}),
        loop=asyncio.get_running_loop(),
    )
    resp = await req._send(conn)
    assert "gzip" == req.headers["TRANSFER-ENCODING"]
    await req._close()
    resp.close()


async def test_chunked2(conn: mock.Mock, make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        headers=CIMultiDict({"Transfer-encoding": "chunked"}),
        loop=asyncio.get_running_loop(),
    )
    resp = await req._send(conn)
    assert "chunked" == req.headers["TRANSFER-ENCODING"]
    await req._close()
    resp.close()


async def test_chunked_empty_body(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    """Ensure write_bytes is called even if the body is empty."""
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        chunked=True,
        loop=asyncio.get_running_loop(),
        data=b"",
    )
    with mock.patch.object(req, "_write_bytes") as write_bytes:
        resp = await req._send(conn)
    assert "chunked" == req.headers["TRANSFER-ENCODING"]
    assert write_bytes.called
    await req._close()
    resp.close()


async def test_chunked_explicit(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    req = make_client_request(
        "post", URL("http://python.org/"), chunked=True, loop=asyncio.get_running_loop()
    )
    with mock.patch(
        "aiohttp.client_reqrep.StreamWriter", autospec=True, spec_set=True
    ) as m_writer:
        resp = await req._send(conn)

    assert "chunked" == req.headers["TRANSFER-ENCODING"]
    m_writer.return_value.enable_chunking.assert_called_with()
    await req._close()
    resp.close()


async def test_chunked_length(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    with pytest.raises(ValueError):
        make_client_request(
            "post",
            URL("http://python.org/"),
            headers=CIMultiDict({"CONTENT-LENGTH": "1000"}),
            chunked=True,
            loop=asyncio.get_running_loop(),
        )


async def test_chunked_transfer_encoding(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    with pytest.raises(ValueError):
        make_client_request(
            "post",
            URL("http://python.org/"),
            headers=CIMultiDict({"TRANSFER-ENCODING": "chunked"}),
            chunked=True,
            loop=asyncio.get_running_loop(),
        )


async def test_file_upload_not_chunked(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    file_path = pathlib.Path(__file__).parent / "aiohttp.png"
    with file_path.open("rb") as f:
        req = make_client_request("post", URL("http://python.org/"), data=f, loop=loop)
        assert not req.chunked
        assert req.headers["CONTENT-LENGTH"] == str(file_path.stat().st_size)
        await req._close()


@pytest.mark.usefixtures("parametrize_zlib_backend")
async def test_precompressed_data_stays_intact(
    make_client_request: _RequestMaker,
) -> None:
    data = ZLibBackend.compress(b"foobar")
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        data=data,
        headers=CIMultiDict({"CONTENT-ENCODING": "deflate"}),
        compress=False,
        loop=asyncio.get_running_loop(),
    )
    assert not req.compress
    assert not req.chunked
    assert req.headers["CONTENT-ENCODING"] == "deflate"
    await req._close()


async def test_body_with_size_sets_content_length(
    make_client_request: _RequestMaker,
) -> None:
    """Test that when body has a size and no Content-Length header is set, it gets added."""
    # Create a BytesPayload which has a size property
    data = b"test data"

    # Create request with data that will create a BytesPayload
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        data=data,
        loop=asyncio.get_running_loop(),
    )

    # Verify Content-Length was set from body.size
    assert req.headers["CONTENT-LENGTH"] == str(len(data))
    assert req.body is not None
    assert req._body is not None  # When _body is set, body returns it
    assert req._body.size == len(data)
    await req._close()


async def test_body_payload_with_size_no_content_length(
    make_client_request: _RequestMaker,
) -> None:
    """Test that when a body payload is set via update_body, Content-Length is added."""
    # Create a payload with a known size
    data = b"payload data"
    bytes_payload = payload.BytesPayload(data)

    # Create request with no data initially
    req = make_client_request(
        "post",
        URL("http://python.org/"),
        loop=asyncio.get_running_loop(),
    )

    # POST method with None body should have Content-Length: 0
    assert req.headers[hdrs.CONTENT_LENGTH] == "0"

    # Update body using the public method
    await req.update_body(bytes_payload)

    # Verify Content-Length was set from body.size
    assert req.headers[hdrs.CONTENT_LENGTH] == str(len(data))
    assert req.body is bytes_payload
    assert req._body is bytes_payload  # Access _body which is the Payload
    assert req._body.size == len(data)

    # Set body back to None
    await req.update_body(None)

    # Verify Content-Length is back to 0 for POST with None body
    assert req.headers[hdrs.CONTENT_LENGTH] == "0"

    await req._close()


async def test_file_upload_not_chunked_seek(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    file_path = pathlib.Path(__file__).parent / "aiohttp.png"
    with file_path.open("rb") as f:
        f.seek(100)
        req = make_client_request("post", URL("http://python.org/"), data=f, loop=loop)
        assert req.headers["CONTENT-LENGTH"] == str(file_path.stat().st_size - 100)
        await req._close()


async def test_file_upload_force_chunked(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    file_path = pathlib.Path(__file__).parent / "aiohttp.png"
    with file_path.open("rb") as f:
        req = make_client_request(
            "post", URL("http://python.org/"), data=f, chunked=True, loop=loop
        )
        assert req.chunked
        assert "CONTENT-LENGTH" not in req.headers
        await req._close()


async def test_expect100(conn: mock.Mock, make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "get", URL("http://python.org/"), expect100=True, loop=loop
    )
    resp = await req._send(conn)
    assert "100-continue" == req.headers["EXPECT"]
    assert req._continue is not None
    req._terminate()
    resp.close()


async def test_expect_100_continue_header(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    req = make_client_request(
        "get",
        URL("http://python.org/"),
        headers=CIMultiDict({"expect": "100-continue"}),
        loop=asyncio.get_running_loop(),
    )
    resp = await req._send(conn)
    assert "100-continue" == req.headers["EXPECT"]
    assert req._continue is not None
    req._terminate()
    resp.close()


async def test_data_stream(
    buf: bytearray, conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()

    async def gen() -> AsyncIterator[bytes]:
        yield b"binary data"
        yield b" result"

    loop = asyncio.get_running_loop()
    req = make_client_request("POST", URL("http://python.org/"), data=gen(), loop=loop)
    assert req.chunked
    assert req.headers["TRANSFER-ENCODING"] == "chunked"
    original_write_bytes = req._write_bytes

    async def _mock_write_bytes(
        writer: AbstractStreamWriter, conn: mock.Mock, content_length: int | None
    ) -> None:
        # Ensure the task is scheduled
        await asyncio.sleep(0)
        await original_write_bytes(writer, conn, content_length)

    with mock.patch.object(req, "_write_bytes", _mock_write_bytes):
        resp = await req._send(conn)
    assert asyncio.isfuture(req._writer)
    await resp.wait_for_close()
    assert req._writer is None
    assert (  # type: ignore[unreachable]
        buf.split(b"\r\n\r\n", 1)[1] == b"b\r\nbinary data\r\n7\r\n result\r\n0\r\n\r\n"
    )
    await req._close()


async def test_data_file(
    buf: bytearray, conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    with io.BufferedReader(io.BytesIO(b"*" * 2)) as file_handle:
        req = make_client_request(
            "POST",
            URL("http://python.org/"),
            data=file_handle,
            loop=asyncio.get_running_loop(),
        )
        assert req.chunked
        assert isinstance(req.body, payload.BufferedReaderPayload)
        assert req.headers["TRANSFER-ENCODING"] == "chunked"

        original_write_bytes = req._write_bytes

        async def _mock_write_bytes(
            writer: AbstractStreamWriter, conn: mock.Mock, content_length: int | None
        ) -> None:
            # Ensure the task is scheduled so _writer isn't None
            await asyncio.sleep(0)
            await original_write_bytes(writer, conn, content_length)

        with mock.patch.object(req, "_write_bytes", _mock_write_bytes):
            resp = await req._send(conn)

        assert asyncio.isfuture(req._writer)
        await resp.wait_for_close()

        assert req._writer is None
        assert buf.split(b"\r\n\r\n", 1)[1] == b"2\r\n" + b"*" * 2 + b"\r\n0\r\n\r\n"  # type: ignore[unreachable]
        await req._close()


async def test_data_stream_exc(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    fut = loop.create_future()

    async def gen() -> AsyncIterator[bytes]:
        yield b"binary data"
        await fut

    req = make_client_request("POST", URL("http://python.org/"), data=gen(), loop=loop)
    assert req.chunked
    assert req.headers["TRANSFER-ENCODING"] == "chunked"

    async def throw_exc() -> None:
        await asyncio.sleep(0.01)
        fut.set_exception(ValueError)

    t = loop.create_task(throw_exc())

    async with await req._send(conn):
        assert req._writer is not None
        await req._writer
        await t
        # assert conn.close.called
        assert conn.protocol is not None
        assert conn.protocol.set_exception.called
    await req._close()


async def test_data_stream_exc_chain(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    fut = loop.create_future()

    async def gen() -> AsyncIterator[None]:
        await fut
        assert False
        yield  # type: ignore[unreachable]  # pragma: no cover

    req = make_client_request("POST", URL("http://python.org/"), data=gen(), loop=loop)

    inner_exc = ValueError()

    async def throw_exc() -> None:
        await asyncio.sleep(0.01)
        fut.set_exception(inner_exc)

    t = loop.create_task(throw_exc())

    async with await req._send(conn):
        assert req._writer is not None
        await req._writer
    await t
    # assert conn.close.called
    assert conn.protocol.set_exception.called
    outer_exc = conn.protocol.set_exception.call_args[0][0]
    assert isinstance(outer_exc, ClientConnectionError)
    assert outer_exc.__cause__ is inner_exc
    await req._close()


async def test_data_stream_continue(
    buf: bytearray, conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()

    async def gen() -> AsyncIterator[bytes]:
        yield b"binary data"
        yield b" result"

    loop = asyncio.get_running_loop()
    req = make_client_request(
        "POST", URL("http://python.org/"), data=gen(), expect100=True, loop=loop
    )
    assert req.chunked

    async def coro() -> None:
        await asyncio.sleep(0.0001)
        assert req._continue is not None
        req._continue.set_result(1)

    t = asyncio.get_running_loop().create_task(coro())

    resp = await req._send(conn)
    assert req._writer is not None
    await req._writer
    await t
    assert (
        buf.split(b"\r\n\r\n", 1)[1] == b"b\r\nbinary data\r\n7\r\n result\r\n0\r\n\r\n"
    )
    await req._close()
    resp.close()


async def test_data_continue(
    buf: bytearray, conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "POST", URL("http://python.org/"), data=b"data", expect100=True, loop=loop
    )

    async def coro() -> None:
        await asyncio.sleep(0.0001)
        assert req._continue is not None
        req._continue.set_result(1)

    t = loop.create_task(coro())

    resp = await req._send(conn)

    assert req._writer is not None
    await req._writer
    await t
    assert buf.split(b"\r\n\r\n", 1)[1] == b"data"
    await req._close()
    resp.close()


async def test_close(
    buf: bytearray, conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()

    async def gen() -> AsyncIterator[bytes]:
        await asyncio.sleep(0.00001)
        yield b"result"

    loop = asyncio.get_running_loop()
    req = make_client_request("POST", URL("http://python.org/"), data=gen(), loop=loop)
    resp = await req._send(conn)
    await req._close()
    assert buf.split(b"\r\n\r\n", 1)[1] == b"6\r\nresult\r\n0\r\n\r\n"
    await req._close()
    resp.close()


async def test_bad_version(conn: mock.Mock, make_client_request: _RequestMaker) -> None:
    req = make_client_request(
        "GET",
        URL("http://python.org"),
        loop=asyncio.get_running_loop(),
        headers=CIMultiDict({"Connection": "Close"}),
        version=("1", "1\r\nInjected-Header: not allowed"),  # type: ignore[arg-type]
    )

    with pytest.raises(AttributeError):
        await req._send(conn)


async def test_custom_response_class(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()

    class CustomResponse(ClientResponse):
        async def read(self) -> bytes:
            return b"customized!"

    loop = asyncio.get_running_loop()
    req = make_client_request(
        "GET", URL("http://python.org/"), response_class=CustomResponse, loop=loop
    )
    resp = await req._send(conn)
    assert await resp.read() == b"customized!"
    await req._close()
    resp.close()


async def test_oserror_on_write_bytes(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request("POST", URL("http://python.org/"), loop=loop)
    await req.update_body(b"test data")

    writer = WriterMock()
    writer.write.side_effect = OSError

    await req._write_bytes(writer, conn, None)

    assert conn.protocol.set_exception.called
    exc = conn.protocol.set_exception.call_args[0][0]
    assert isinstance(exc, aiohttp.ClientOSError)


async def test_cancel_close(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request("get", URL("http://python.org"), loop=loop)
    req._writer = asyncio.Future()  # type: ignore[assignment]

    t = asyncio.create_task(req._close())

    # Start waiting on _writer
    await asyncio.sleep(0)

    t.cancel()
    # Cancellation should not be suppressed.
    with pytest.raises(asyncio.CancelledError):
        await t


async def test_terminate(conn: mock.Mock, make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request("get", URL("http://python.org"), loop=loop)

    async def _mock_write_bytes(*args: object, **kwargs: object) -> None:
        # Ensure the task is scheduled
        await asyncio.sleep(0)

    with mock.patch.object(req, "_write_bytes", _mock_write_bytes):
        resp = await req._send(conn)

    assert req._writer is not None
    assert resp._writer is not None
    await resp._writer
    writer = WriterMock()
    writer.done = mock.Mock(return_value=False)
    writer.cancel = mock.Mock()
    req._writer = writer
    resp._writer = writer

    assert req._writer is not None
    assert resp._writer is not None
    req._terminate()
    writer.cancel.assert_called_with()
    writer.done.assert_called_with()
    resp.close()


def test_terminate_with_closed_loop(
    event_loop: asyncio.AbstractEventLoop,
    conn: mock.Mock,
) -> None:
    req = resp = writer = None

    async def go() -> None:
        nonlocal req, resp, writer
        # Can't use make_client_request here, due to closing the loop mid-test.
        timer = TimerNoop()
        timeout = ClientTimeout()
        req = ClientRequest(
            "get",
            URL("http://python.org"),
            loop=event_loop,
            params={},
            headers=CIMultiDict[str](),
            skip_auto_headers=None,
            data=None,
            cookies=BaseCookie[str](),
            version=HttpVersion11,
            compress=False,
            chunked=None,
            expect100=False,
            response_class=ClientResponse,
            proxy=None,
            response_params={
                "timer": timer,
                "skip_payload": True,
                "read_until_eof": True,
                "auto_decompress": True,
                "read_timeout": timeout.sock_read,
                "read_bufsize": 2**16,
                "timeout_ceil_threshold": 5,
                "max_line_size": 8190,
                "max_field_size": 8190,
                "max_headers": 128,
            },
            timer=timer,
            timeout=timeout,
            session=None,  # type: ignore[arg-type]
            ssl=True,
            proxy_headers=None,
            traces=[],
            trust_env=False,
            server_hostname=None,
        )

        async def _mock_write_bytes(*args: object, **kwargs: object) -> None:
            # Ensure the task is scheduled
            await asyncio.sleep(0)

        with mock.patch.object(req, "_write_bytes", _mock_write_bytes):
            resp = await req._send(conn)

        assert req._writer is not None
        writer = WriterMock()
        writer.done = mock.Mock(return_value=False)
        req._writer = writer
        resp._writer = writer

        await asyncio.sleep(0.05)

    event_loop.run_until_complete(go())

    event_loop.close()
    assert req is not None
    req._terminate()
    assert req._writer is None
    assert writer is not None
    assert not writer.cancel.called
    assert resp is not None
    resp.close()


async def test_terminate_without_writer(make_client_request: _RequestMaker) -> None:
    req = make_client_request("get", URL("http://python.org"))
    assert req._writer is None

    req._terminate()
    assert req._writer is None


async def test_custom_req_rep(create_mocked_conn: mock.Mock) -> None:
    conn = None

    class CustomResponse(ClientResponse):
        async def start(self, connection: Connection) -> ClientResponse:
            nonlocal conn
            conn = connection
            self.status = 123
            self.reason = "Test OK"
            self._headers = HeadersDictProxy(CIMultiDict())
            self.cookies = SimpleCookie()
            return self

    called = False

    class CustomRequest(ClientRequest):
        async def _send(self, conn: Connection) -> ClientResponse:
            resp = self.response_class(
                self.method,
                self.url,
                writer=self._writer,
                continue100=self._continue,
                timer=self._timer,
                traces=self._traces,
                loop=self.loop,
                session=self._session,
                request_headers=self.headers,
                original_url=self.original_url,
                stream_writer=mock.create_autospec(
                    AbstractStreamWriter, spec_set=True, instance=True
                ),
            )
            self.response = resp
            nonlocal called
            called = True
            return resp

    async def create_connection(
        req: ClientRequest, traces: object, timeout: object
    ) -> Connection:
        assert isinstance(req, CustomRequest)
        return create_mocked_conn()  # type: ignore[no-any-return]

    connector = BaseConnector()
    with mock.patch.object(connector, "_create_connection", create_connection):
        session = aiohttp.ClientSession(
            request_class=CustomRequest,
            response_class=CustomResponse,
            connector=connector,
        )

        resp = await session.request("get", URL("http://example.com/path/to"))
        assert isinstance(resp, CustomResponse)
        assert called
        resp.close()
        await session.close()
        assert conn is not None
        conn.close()


def test_bad_fingerprint() -> None:
    with pytest.raises(ValueError):
        Fingerprint(b"invalid")


def test_insecure_fingerprint_md5() -> None:
    with pytest.raises(ValueError):
        Fingerprint(hashlib.md5(b"foo").digest())


def test_insecure_fingerprint_sha1() -> None:
    with pytest.raises(ValueError):
        Fingerprint(hashlib.sha1(b"foo").digest())


@pytest.mark.parametrize(
    "has_brotli,has_zstd,expected",
    [
        (False, False, "gzip, deflate"),
        (True, False, "gzip, deflate, br"),
        (False, True, "gzip, deflate, zstd"),
        (True, True, "gzip, deflate, br, zstd"),
    ],
)
def test_gen_default_accept_encoding(
    has_brotli: bool, has_zstd: bool, expected: str
) -> None:
    with mock.patch("aiohttp.client_reqrep.HAS_BROTLI", has_brotli):
        with mock.patch("aiohttp.client_reqrep.HAS_ZSTD", has_zstd):
            assert _gen_default_accept_encoding() == expected


@pytest.mark.parametrize(
    "netrc_contents",
    ("machine example.com login username password pass\n",),
    indirect=("netrc_contents",),
)
@pytest.mark.usefixtures("netrc_contents")
async def test_basicauth_from_netrc_present_untrusted_env(
    make_client_request: _RequestMaker,
) -> None:
    """Test no authorization header is sent via netrc if trust_env is False"""
    req = make_client_request("get", URL("http://example.com"), trust_env=False)
    assert hdrs.AUTHORIZATION not in req.headers


@pytest.mark.parametrize(
    "netrc_contents",
    ("",),
    indirect=("netrc_contents",),
)
@pytest.mark.usefixtures("netrc_contents")
async def test_basicauth_from_empty_netrc(
    make_client_request: _RequestMaker,
) -> None:
    """Test that no Authorization header is sent when netrc is empty"""
    req = make_client_request("get", URL("http://example.com"), trust_env=True)
    assert hdrs.AUTHORIZATION not in req.headers


async def test_connection_key_with_proxy(
    make_client_request: _RequestMaker,
) -> None:
    """Verify the proxy headers are included in the ConnectionKey when a proxy is used."""
    proxy = URL("http://proxy.example.com")
    req = make_client_request(
        "GET",
        URL("http://example.com"),
        proxy=proxy,
        proxy_headers=CIMultiDict({"X-Proxy": "true"}),
        loop=asyncio.get_running_loop(),
    )
    assert req.connection_key.proxy_headers_hash is not None
    await req._close()


async def test_connection_key_without_proxy(
    make_client_request: _RequestMaker,
) -> None:
    """Verify the proxy headers are not included in the ConnectionKey when a proxy is used."""
    # If proxy is unspecified, proxy_headers should be ignored
    req = make_client_request(
        "GET",
        URL("http://example.com"),
        proxy_headers=CIMultiDict({"X-Proxy": "true"}),
        loop=asyncio.get_running_loop(),
    )
    assert req.connection_key.proxy_headers_hash is None
    await req._close()


async def test_connection_key_includes_server_hostname(
    make_client_request: _RequestMaker,
) -> None:
    """A server_hostname override must be part of the connection reuse key."""
    url = URL("https://127.0.0.1:8443/")
    none_req = make_client_request("GET", url)
    first = make_client_request("GET", url, server_hostname="first.example")
    first_again = make_client_request("GET", url, server_hostname="first.example")
    second = make_client_request("GET", url, server_hostname="second.example")

    assert first.connection_key.server_hostname == "first.example"
    assert first.connection_key != none_req.connection_key
    assert first.connection_key != second.connection_key
    assert first.connection_key == first_again.connection_key


def test_request_info_back_compat() -> None:
    """Test RequestInfo can be created without real_url."""
    url = URL("http://example.com")
    other_url = URL("http://example.org")
    assert (
        aiohttp.RequestInfo(
            url=url, method="GET", headers=CIMultiDictProxy(CIMultiDict())
        ).real_url
        is url
    )
    assert (
        aiohttp.RequestInfo(url, "GET", CIMultiDictProxy(CIMultiDict())).real_url is url
    )
    assert (
        aiohttp.RequestInfo(
            url, "GET", CIMultiDictProxy(CIMultiDict()), real_url=url
        ).real_url
        is url
    )
    assert (
        aiohttp.RequestInfo(
            url, "GET", CIMultiDictProxy(CIMultiDict()), real_url=other_url
        ).real_url
        is other_url
    )


def test_request_info_tuple_new() -> None:
    """Test RequestInfo must be created with real_url using tuple.__new__."""
    url = URL("http://example.com")
    with pytest.raises(IndexError):
        tuple.__new__(
            aiohttp.RequestInfo, (url, "GET", CIMultiDictProxy(CIMultiDict()))
        ).real_url

    assert (
        tuple.__new__(
            aiohttp.RequestInfo, (url, "GET", CIMultiDictProxy(CIMultiDict()), url)
        ).real_url
        is url
    )


async def test_get_content_length(make_client_request: _RequestMaker) -> None:
    """Test _get_content_length method extracts Content-Length correctly."""
    req = make_client_request("get", URL("http://python.org/"))

    # No Content-Length header
    assert req._get_content_length() is None

    # Valid Content-Length header
    req.headers["Content-Length"] = "42"
    assert req._get_content_length() == 42

    # Invalid Content-Length header
    req.headers["Content-Length"] = "invalid"
    with pytest.raises(ValueError, match="Invalid Content-Length header"):
        req._get_content_length()


async def test_get_content_length_invalid_formats(
    make_client_request: _RequestMaker,
) -> None:
    req = make_client_request("get", URL("http://python.org/"))

    req.headers["Content-Length"] = "100"
    assert req._get_content_length() == 100

    req.headers["Content-Length"] = "-100"
    with pytest.raises(ValueError, match="Invalid Content-Length header"):
        req._get_content_length()

    req.headers["Content-Length"] = "५"  # Devengali number 5
    with pytest.raises(ValueError, match="Invalid Content-Length header"):
        req._get_content_length()


async def test_write_bytes_with_content_length_limit(
    buf: bytearray, conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    """Test that write_bytes respects content_length limit for different body types."""
    # Test with bytes data
    loop = asyncio.get_running_loop()
    data = b"Hello World"
    loop = asyncio.get_running_loop()
    req = make_client_request("post", URL("http://python.org/"), loop=loop)

    await req.update_body(data)

    writer = StreamWriter(protocol=conn.protocol, loop=loop)
    # Use content_length=5 to truncate data
    await req._write_bytes(writer, conn, 5)

    # Verify only the first 5 bytes were written
    assert buf == b"Hello"
    await req._close()


@pytest.mark.parametrize(
    "data",
    [
        [b"Part1", b"Part2", b"Part3"],
        b"Part1Part2Part3",
    ],
)
async def test_write_bytes_with_iterable_content_length_limit(
    buf: bytearray,
    conn: mock.Mock,
    data: list[bytes] | bytes,
    make_client_request: _RequestMaker,
) -> None:
    """Test that write_bytes respects content_length limit for iterable data."""
    # Test with iterable data
    loop = asyncio.get_running_loop()
    req = make_client_request("post", URL("http://python.org/"), loop=loop)

    # Convert list to async generator if needed
    if isinstance(data, list):

        async def gen() -> AsyncIterator[bytes]:
            for chunk in data:
                yield chunk

        await req.update_body(gen())
    else:
        await req.update_body(data)

    writer = StreamWriter(protocol=conn.protocol, loop=loop)
    # Use content_length=7 to truncate at the middle of Part2
    await req._write_bytes(writer, conn, 7)
    assert len(buf) == 7
    assert buf == b"Part1Pa"
    await req._close()


async def test_write_bytes_empty_iterable_with_content_length(
    buf: bytearray, conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    """Test that write_bytes handles empty iterable body with content_length."""
    loop = asyncio.get_running_loop()
    req = make_client_request("post", URL("http://python.org/"), loop=loop)

    # Create an empty async generator
    async def gen() -> AsyncIterator[bytes]:
        return
        yield  # pragma: no cover  # This makes it a generator but never executes

    await req.update_body(gen())

    writer = StreamWriter(protocol=conn.protocol, loop=loop)
    # Use content_length=10 with empty body
    await req._write_bytes(writer, conn, 10)

    # Verify nothing was written
    assert len(buf) == 0
    await req._close()


async def test_update_body_closes_previous_payload(
    make_client_request: _RequestMaker,
) -> None:
    """Test that update_body properly closes the previous payload."""
    req = make_client_request("POST", URL("http://python.org/"))

    # Create a mock payload that tracks if it was closed
    mock_payload = mock.create_autospec(payload.Payload, spec_set=True, instance=True)

    # Set initial payload
    req._body = mock_payload

    # Update body with new data
    await req.update_body(b"new body data")

    # Verify the previous payload was closed
    mock_payload.close.assert_called_once()

    # Verify new body is set (it's a BytesPayload now)
    assert isinstance(req.body, payload.BytesPayload)

    await req._close()


async def test_update_body_with_different_types(
    make_client_request: _RequestMaker,
) -> None:
    """Test update_body with various data types."""
    req = make_client_request("POST", URL("http://python.org/"))

    # Test with bytes
    await req.update_body(b"bytes data")
    assert isinstance(req.body, payload.BytesPayload)

    # Test with string
    await req.update_body("string data")
    assert isinstance(req.body, payload.BytesPayload)

    # Test with None (clears body)
    await req.update_body(None)
    assert req.body._value == b""

    await req._close()


async def test_update_body_with_chunked_encoding(
    make_client_request: _RequestMaker,
) -> None:
    """Test that update_body properly handles chunked transfer encoding."""
    # Create request with chunked=True
    req = make_client_request("POST", URL("http://python.org/"), chunked=True)

    # Verify Transfer-Encoding header is set
    assert req.headers["Transfer-Encoding"] == "chunked"
    assert "Content-Length" not in req.headers

    # Update body - should maintain chunked encoding
    await req.update_body(b"chunked data")
    assert req.headers["Transfer-Encoding"] == "chunked"
    assert "Content-Length" not in req.headers
    assert isinstance(req.body, payload.BytesPayload)

    # Update with different body - chunked should remain
    await req.update_body(b"different chunked data")
    assert req.headers["Transfer-Encoding"] == "chunked"
    assert "Content-Length" not in req.headers

    # Clear body - chunked header should remain
    await req.update_body(None)
    assert req.headers["Transfer-Encoding"] == "chunked"
    assert "Content-Length" not in req.headers

    await req._close()


async def test_update_body_get_method_with_none_body(
    make_client_request: _RequestMaker,
) -> None:
    """Test that update_body with GET method and None body doesn't call update_transfer_encoding."""
    # Create GET request
    req = make_client_request("GET", URL("http://python.org/"))

    # GET requests shouldn't have Transfer-Encoding or Content-Length initially
    assert "Transfer-Encoding" not in req.headers
    assert "Content-Length" not in req.headers

    # Update body to None - should not trigger update_transfer_encoding
    # This covers the branch where body is None AND method is in GET_METHODS
    await req.update_body(None)

    # Headers should remain unchanged
    assert "Transfer-Encoding" not in req.headers
    assert "Content-Length" not in req.headers

    await req._close()


async def test_update_body_updates_content_length(
    make_client_request: _RequestMaker,
) -> None:
    """Test that update_body properly updates Content-Length header when body size changes."""
    req = make_client_request("POST", URL("http://python.org/"))

    # Set initial body with known size
    await req.update_body(b"initial data")
    initial_content_length = req.headers.get("Content-Length")
    assert initial_content_length == "12"  # len(b"initial data") = 12

    # Update body with different size
    await req.update_body(b"much longer data than before")
    new_content_length = req.headers.get("Content-Length")
    assert new_content_length == "28"  # len(b"much longer data than before") = 28

    # Update body with shorter data
    await req.update_body(b"short")
    assert req.headers.get("Content-Length") == "5"  # len(b"short") = 5

    # Clear body
    await req.update_body(None)
    # For None body with POST method, Content-Length should be set to 0
    assert req.headers[hdrs.CONTENT_LENGTH] == "0"

    await req._close()


async def test_expect100_with_body_becomes_empty(
    make_client_request: _RequestMaker,
) -> None:
    """Test that write_bytes handles body becoming empty after expect100 handling."""
    # Create a mock writer and connection
    mock_writer = mock.create_autospec(StreamWriter, instance=True, spec_set=True)
    mock_conn = mock.Mock()

    # Create a request
    req = make_client_request(
        "POST", URL("http://test.example.com/"), loop=asyncio.get_running_loop()
    )
    req._body = mock.Mock()  # Start with a body

    # Now set body to empty payload to simulate a race condition
    # where req._body is set to None after expect100 handling
    req._body = payload.PAYLOAD_REGISTRY.get(b"", disposition=None)

    await req._write_bytes(mock_writer, mock_conn, None)


@pytest.mark.parametrize(
    ("method", "data", "expected_content_length"),
    [
        # GET methods should not have Content-Length with None body
        ("GET", None, None),
        ("HEAD", None, None),
        ("OPTIONS", None, None),
        ("TRACE", None, None),
        # POST methods should have Content-Length: 0 with None body
        ("POST", None, "0"),
        ("PUT", None, "0"),
        ("PATCH", None, "0"),
        ("DELETE", None, "0"),
        # Empty bytes should always set Content-Length: 0
        ("GET", b"", "0"),
        ("HEAD", b"", "0"),
        ("POST", b"", "0"),
        ("PUT", b"", "0"),
        # Non-empty bytes should set appropriate Content-Length
        ("GET", b"test", "4"),
        ("POST", b"test", "4"),
        ("PUT", b"hello world", "11"),
        ("PATCH", b"data", "4"),
        ("DELETE", b"x", "1"),
    ],
)
async def test_content_length_for_methods(
    method: str,
    data: bytes | None,
    expected_content_length: str | None,
    make_client_request: _RequestMaker,
) -> None:
    """Test that Content-Length header is set correctly for all HTTP methods."""
    loop = asyncio.get_running_loop()
    req = make_client_request(method, URL("http://python.org/"), data=data, loop=loop)

    actual_content_length = req.headers.get(hdrs.CONTENT_LENGTH)
    assert actual_content_length == expected_content_length


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "TRACE"])
def test_get_methods_classification(method: str) -> None:
    """Test that GET-like methods are correctly classified."""
    assert method in ClientRequest.GET_METHODS


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_non_get_methods_classification(method: str) -> None:
    """Test that POST-like methods are not in GET_METHODS."""
    assert method not in ClientRequest.GET_METHODS


async def test_content_length_with_string_data(
    make_client_request: _RequestMaker,
) -> None:
    """Test Content-Length when data is a string."""
    loop = asyncio.get_running_loop()
    data = "Hello, World!"
    loop = asyncio.get_running_loop()
    req = make_client_request("POST", URL("http://python.org/"), data=data, loop=loop)
    # String should be encoded to bytes, default encoding is utf-8
    assert req.headers[hdrs.CONTENT_LENGTH] == str(len(data.encode("utf-8")))
    await req._close()


async def test_content_length_with_async_iterable(
    make_client_request: _RequestMaker,
) -> None:
    """Test that async iterables use chunked encoding, not Content-Length."""
    loop = asyncio.get_running_loop()

    async def data_gen() -> AsyncIterator[bytes]:
        yield b"chunk1"  # pragma: no cover

    loop = asyncio.get_running_loop()
    req = make_client_request(
        "POST", URL("http://python.org/"), data=data_gen(), loop=loop
    )
    assert hdrs.CONTENT_LENGTH not in req.headers
    assert req.chunked
    assert req.headers[hdrs.TRANSFER_ENCODING] == "chunked"
    await req._close()


async def test_content_length_not_overridden(
    make_client_request: _RequestMaker,
) -> None:
    """Test that explicitly set Content-Length is not overridden."""
    req = make_client_request(
        "POST",
        URL("http://python.org/"),
        data=b"test",
        headers=CIMultiDict({hdrs.CONTENT_LENGTH: "100"}),
        loop=asyncio.get_running_loop(),
    )
    # Should keep the explicitly set value
    assert req.headers[hdrs.CONTENT_LENGTH] == "100"
    await req._close()


async def test_content_length_with_formdata(make_client_request: _RequestMaker) -> None:
    """Test Content-Length with FormData."""
    loop = asyncio.get_running_loop()
    form = aiohttp.FormData()
    form.add_field("field", "value")

    loop = asyncio.get_running_loop()
    req = make_client_request("POST", URL("http://python.org/"), data=form, loop=loop)
    # FormData with known size should set Content-Length
    assert hdrs.CONTENT_LENGTH in req.headers
    await req._close()


async def test_no_content_length_with_chunked(
    make_client_request: _RequestMaker,
) -> None:
    """Test that chunked encoding prevents Content-Length header."""
    req = make_client_request(
        "POST",
        URL("http://python.org/"),
        data=b"test",
        chunked=True,
        loop=asyncio.get_running_loop(),
    )
    assert hdrs.CONTENT_LENGTH not in req.headers
    assert req.headers[hdrs.TRANSFER_ENCODING] == "chunked"
    await req._close()


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_update_body_none_sets_content_length_zero(
    method: str, make_client_request: _RequestMaker
) -> None:
    """Test that updating body to None sets Content-Length: 0 for POST-like methods."""
    # Create request with initial body
    loop = asyncio.get_running_loop()
    req = make_client_request(
        method, URL("http://python.org/"), data=b"initial", loop=loop
    )
    assert req.headers[hdrs.CONTENT_LENGTH] == "7"

    # Update body to None
    await req.update_body(None)
    assert req.headers[hdrs.CONTENT_LENGTH] == "0"
    await req._close()


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "TRACE"])
async def test_update_body_none_no_content_length_for_get_methods(
    method: str, make_client_request: _RequestMaker
) -> None:
    """Test that updating body to None doesn't set Content-Length for GET-like methods."""
    # Create request with initial body
    loop = asyncio.get_running_loop()
    req = make_client_request(
        method, URL("http://python.org/"), data=b"initial", loop=loop
    )
    assert req.headers[hdrs.CONTENT_LENGTH] == "7"

    # Update body to None
    await req.update_body(None)
    assert hdrs.CONTENT_LENGTH not in req.headers
    await req._close()


async def test_multiple_requests_share_empty_body_safely(
    make_client_request: _RequestMaker,
) -> None:
    """Test that multiple ClientRequest objects safely share the empty body payload."""
    requests: list[ClientRequest] = []
    for i in range(5):
        req = make_client_request("GET", URL(f"http://example.com/path{i}"))
        requests.append(req)

    empty_body = ClientRequest._EMPTY_BODY
    for i, req in enumerate(requests):
        assert req.body is empty_body, f"Request {i} has different empty body"
        assert req.body.size == 0
        assert req.body.consumed is False

    assert empty_body.consumed is False
    assert empty_body.size == 0


async def test_empty_body_isolation_after_update(
    make_client_request: _RequestMaker,
) -> None:
    """Test that updating one request's body doesn't affect other requests."""
    req1 = make_client_request("POST", URL("http://example.com/1"))
    req2 = make_client_request("POST", URL("http://example.com/2"))

    assert req1.body is ClientRequest._EMPTY_BODY
    assert req2.body is ClientRequest._EMPTY_BODY

    await req1.update_body(b"new data")

    assert req1.body is not ClientRequest._EMPTY_BODY
    assert req1.body.size == 8

    assert req2.body is ClientRequest._EMPTY_BODY
    assert req2.body.size == 0
    assert req2.body.consumed is False

    assert ClientRequest._EMPTY_BODY.consumed is False
    assert ClientRequest._EMPTY_BODY.size == 0


async def test_upload_tracker_stale_attempt_events_ignored() -> None:
    """Events from a superseded attempt must not affect the current one."""
    tracker = UploadTracker()
    stale = tracker._attempt_started()
    gen = tracker._attempt_started()
    writer = _ProbeWriter()
    tracker._attempt_writing(gen, writer)

    writer.output_size = 10
    tracker._add_bytes(gen, 10, 10)
    tracker._add_bytes(stale, 100, 100)
    assert tracker.bytes_written == 10

    tracker._attempt_failed(stale, RuntimeError("stale"))
    tracker._attempt_failed(stale, None)
    tracker._attempt_finished(stale)
    assert not tracker.upload_complete.done()

    tracker._finalize()
    # The final attempt is still writing; its own completion settles.
    assert not tracker.upload_complete.done()
    tracker._attempt_finished(gen)
    assert tracker.upload_complete.result() is None
    assert tracker.attempts == 2


async def test_upload_tracker_failed_attempt_superseded_by_resend() -> None:
    """Only the final attempt's outcome is reported after a resend."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    tracker._attempt_failed(gen, RuntimeError("first try"))
    assert not tracker.upload_complete.done()

    gen = tracker._attempt_started()
    tracker._attempt_finished(gen)
    tracker._finalize()
    assert tracker.upload_complete.result() is None


async def test_upload_tracker_cancelled_attempt_superseded_by_resend() -> None:
    """A cancelled non-final attempt leaves the future pending for a resend."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    tracker._attempt_failed(gen, None)
    assert not tracker.upload_complete.done()

    gen = tracker._attempt_started()
    tracker._attempt_finished(gen)
    tracker._finalize()
    assert tracker.upload_complete.result() is None


async def test_upload_tracker_externally_cancelled_future() -> None:
    """User code cancelling upload_complete must not break settling."""
    tracker = UploadTracker()
    tracker.upload_complete.cancel()
    gen = tracker._attempt_started()
    tracker._attempt_finished(gen)
    tracker._finalize()
    assert tracker.upload_complete.cancelled()


async def test_oserror_on_write_bytes_with_upload_tracker(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    """A write failure is recorded on the request's UploadTracker."""
    loop = asyncio.get_running_loop()
    req = make_client_request("POST", URL("http://python.org/"), loop=loop)
    await req.update_body(b"test data")
    tracker = UploadTracker()
    req._upload_tracker = tracker
    req._upload_gen = tracker._attempt_started()

    writer = _ProbeWriter()
    writer.write.side_effect = OSError

    await req._write_bytes(writer, conn, None)

    tracker._finalize()
    assert tracker.attempts == 1
    assert isinstance(tracker.upload_complete.exception(), aiohttp.ClientOSError)


@pytest.mark.parametrize("with_tracker", (True, False))
async def test_preamble_failure_reported_to_upload_tracker(
    conn: mock.Mock, make_client_request: _RequestMaker, with_tracker: bool
) -> None:
    """A failure before the body write (100-continue preamble) is recorded."""
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "POST", URL("http://python.org/"), data=b"test data", expect100=True, loop=loop
    )
    tracker = UploadTracker() if with_tracker else None
    req._upload_tracker = tracker
    if tracker is not None:
        req._upload_gen = tracker._attempt_started()

    writer = _ProbeWriter()
    writer.send_headers = mock.Mock()
    writer.drain.side_effect = RuntimeError("preamble boom")

    with pytest.raises(RuntimeError, match="preamble boom"):
        await req._write_bytes(writer, conn, None)

    # The body was never sent on a connection with headers on the wire.
    assert conn.close.called
    if tracker is not None:
        tracker._finalize()
        assert tracker.attempts == 1
        assert isinstance(tracker.upload_complete.exception(), RuntimeError)


async def test_timeout_on_write_bytes_not_wrapped(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    """An asyncio.TimeoutError from the write is not wrapped in ClientOSError."""
    loop = asyncio.get_running_loop()
    req = make_client_request("POST", URL("http://python.org/"), loop=loop)
    await req.update_body(b"test data")

    writer = WriterMock()
    writer.write.side_effect = asyncio.TimeoutError

    await req._write_bytes(writer, conn, None)

    assert conn.protocol.set_exception.called
    exc = conn.protocol.set_exception.call_args[0][0]
    assert type(exc) is asyncio.TimeoutError


async def test_upload_tracker_unretrieved_error_not_logged() -> None:
    """A settled upload error must not log 'Future exception was never retrieved'."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    tracker._attempt_failed(gen, RuntimeError("boom"))
    tracker._finalize()

    # The documented pattern only polls done(), so the settle itself must
    # have consumed the log; the error stays retrievable.
    assert tracker.upload_complete._log_traceback is False
    assert isinstance(tracker.upload_complete.exception(), RuntimeError)


async def test_cancel_during_expect100_preamble_closes_connection(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    """A writer cancelled while waiting for 100-continue closes the connection.

    The request headers are already on the wire at that point, so releasing
    the connection for reuse would corrupt the next request on it.
    """
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "POST", URL("http://python.org/"), data=b"test data", expect100=True, loop=loop
    )

    writer = WriterMock()
    writer.send_headers = mock.Mock()

    task = asyncio.create_task(req._write_bytes(writer, conn, None))
    # Let the writer park on the 100-continue waiter.
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert conn.close.called


async def test_conn_close_failure_still_settles_upload_tracker(
    conn: mock.Mock, make_client_request: _RequestMaker
) -> None:
    """The attempt is recorded before conn.close(), which conceivably raises."""
    loop = asyncio.get_running_loop()
    req = make_client_request(
        "POST", URL("http://python.org/"), data=b"test data", expect100=True, loop=loop
    )
    tracker = UploadTracker()
    req._upload_tracker = tracker
    req._upload_gen = tracker._attempt_started()
    conn.close.side_effect = RuntimeError("close boom")

    writer = _ProbeWriter()
    writer.send_headers = mock.Mock()

    task = asyncio.create_task(req._write_bytes(writer, conn, None))
    # Let the writer park on the 100-continue waiter.
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(RuntimeError, match="close boom"):
        await task

    tracker._finalize()
    assert tracker.upload_complete.done()
    assert isinstance(tracker.upload_complete.exception(), aiohttp.UploadAbortedError)


async def test_upload_tracker_dispatched_resend_never_writing() -> None:
    """A dispatched resend that never starts writing settles as aborted."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    writer = _ProbeWriter()
    tracker._attempt_writing(gen, writer)
    writer.output_size = 2048
    tracker._add_bytes(gen, 2048, 2048)
    tracker._attempt_finished(gen)

    tracker._attempt_started()  # Resend dispatched; never writes.
    assert tracker.bytes_written == 0
    # Events from the superseded attempt are ignored; a stale writing
    # transition must not make _finalize() defer to a dead writer.
    tracker._attempt_writing(gen, writer)
    tracker._attempt_finished(gen)
    tracker._add_bytes(gen, 100, 2148)
    assert tracker.bytes_written == 0

    tracker._finalize()
    assert tracker.attempts == 2
    assert isinstance(tracker.upload_complete.exception(), aiohttp.UploadAbortedError)


async def test_upload_tracker_bytes_written_kernel_gated() -> None:
    """bytes_written excludes bytes still queued in the transport."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    writer = _ProbeWriter()
    tracker._attempt_writing(gen, writer)

    writer.output_size = 100_000
    tracker._add_bytes(gen, 100_000, 100_000)
    writer.transport.buffer = 60_000
    # 40_000 wire bytes flushed; linear estimate inside the chunk.
    assert tracker.bytes_written == 40_000
    writer.transport.buffer = 10_000
    assert tracker.bytes_written == 90_000
    writer.transport.buffer = 0
    assert tracker.bytes_written == 100_000

    tracker._attempt_finished(gen)
    tracker._finalize()
    assert tracker.bytes_written == 100_000
    assert tracker.upload_complete.result() is None


async def test_upload_tracker_bytes_written_compressed_estimate() -> None:
    """The in-chunk estimate scales payload bytes over smaller wire bytes."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    writer = _ProbeWriter()
    writer.output_size = 100  # Headers already on the wire.
    tracker._attempt_writing(gen, writer)

    writer.output_size = 110  # 1000 payload bytes compressed to 10.
    tracker._add_bytes(gen, 1000, 110)
    writer.transport.buffer = 5
    assert tracker.bytes_written == 500
    writer.transport.buffer = 0
    assert tracker.bytes_written == 1000


async def test_upload_tracker_bytes_written_frozen_on_teardown() -> None:
    """A closing transport keeps the last kernel-confirmed value."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    writer = _ProbeWriter()
    tracker._attempt_writing(gen, writer)

    writer.output_size = 4096
    tracker._add_bytes(gen, 4096, 4096)
    writer.transport.buffer = 1024
    assert tracker.bytes_written == 3072
    # Teardown drops the queued tail; it was never sent.
    writer.transport.closing = True
    assert tracker.bytes_written == 3072
    tracker._attempt_failed(gen, RuntimeError("boom"))
    assert tracker.bytes_written == 3072


async def test_upload_tracker_compressor_buffered_chunk_not_reported() -> None:
    """A chunk swallowed by the compressor is not reported as sent."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    writer = _ProbeWriter()
    tracker._attempt_writing(gen, writer)

    # The compressor buffers the whole chunk: no wire output yet.
    tracker._add_bytes(gen, 1000, 0)
    assert tracker.bytes_written == 0

    # The next chunk makes the compressor emit; both ride the emission.
    writer.output_size = 40
    tracker._add_bytes(gen, 1000, 40)
    writer.transport.buffer = 40
    assert tracker.bytes_written == 0
    writer.transport.buffer = 20
    assert tracker.bytes_written == 1000
    writer.transport.buffer = 0
    assert tracker.bytes_written == 2000


async def test_upload_tracker_writer_without_transport() -> None:
    """A writer without a transport reports progress only on completion."""

    class MinimalWriter(AbstractStreamWriter):
        """Concrete writer relying on the ABC's transport default."""

        async def write(
            self, chunk: "bytes | bytearray | memoryview[int] | memoryview[bytes]"
        ) -> None:
            """Accept and drop."""

        async def write_eof(self, chunk: bytes = b"") -> None:
            """Accept and drop."""

        async def drain(self) -> None:
            """No buffering."""

        def enable_compression(
            self, encoding: str = "deflate", strategy: int | None = None
        ) -> None:
            """Unused."""

        def enable_chunking(self) -> None:
            """Unused."""

        async def write_headers(
            self, status_line: str, headers: CIMultiDict[str]
        ) -> None:
            """Unused."""

    tracker = UploadTracker()
    gen = tracker._attempt_started()
    writer = MinimalWriter()
    assert writer.transport is None
    tracker._attempt_writing(gen, writer)

    tracker._add_bytes(gen, 1000, 1000)
    assert tracker.bytes_written == 0

    tracker._attempt_finished(gen)
    assert tracker.bytes_written == 1000


async def test_upload_tracker_checkpoint_queue_bounded() -> None:
    """Flushed checkpoints are pruned even when nobody polls bytes_written."""
    tracker = UploadTracker()
    gen = tracker._attempt_started()
    writer = _ProbeWriter()
    tracker._attempt_writing(gen, writer)

    # Everything flushes as soon as it is written (empty buffer), so the
    # forced refresh prunes the whole backlog once the bound is crossed.
    for i in range(1, _MAX_UPLOAD_CHECKPOINTS + 2):
        writer.output_size = i
        tracker._add_bytes(gen, 1, i)

    # The refresh fired at the bound and pruned the flushed backlog down
    # to the sentinel; only the post-refresh chunk sits behind it (an
    # unbounded queue would hold _MAX_UPLOAD_CHECKPOINTS + 2 entries).
    assert len(tracker._checkpoints) == 2
    assert tracker.bytes_written == _MAX_UPLOAD_CHECKPOINTS + 1
