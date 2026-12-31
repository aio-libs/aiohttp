import asyncio
import os
import pathlib
import platform
import ssl
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import ExitStack, suppress
from typing import TYPE_CHECKING, NamedTuple
from unittest import mock
from uuid import uuid4

import pytest
from multidict import CIMultiDict
from pytest_mock import MockerFixture
from yarl import URL

import aiohttp
from aiohttp import ClientResponse, web
from aiohttp.helpers import IS_MACOS, IS_WINDOWS
from aiohttp.pytest_plugin import AiohttpRawServer, AiohttpServer
from aiohttp.test_utils import RawTestServer, TestServer

if TYPE_CHECKING:
    import proxy
else:
    proxy = pytest.importorskip("proxy")


pytestmark = [
    pytest.mark.filterwarnings(r"ignore:BasicAuth is deprecated:DeprecationWarning"),
    pytest.mark.filterwarnings(
        r"ignore:The 'auth' parameter is deprecated:DeprecationWarning"
    ),
    pytest.mark.filterwarnings(
        r"ignore:The 'proxy_auth' parameter is deprecated:DeprecationWarning"
    ),
]


class _ConnectRequest(NamedTuple):
    method: str
    target: str
    headers: CIMultiDict[str]


class _TunnelProxy(NamedTuple):
    url: URL
    connects: list[_ConnectRequest]
    origin: RawTestServer
    requests: list[web.Request]


@pytest.fixture
def secure_proxy_url(tls_certificate_pem_path):
    """Return the URL of an instance of a running secure proxy.

    This fixture also spawns that instance and tears it down after the test.
    """
    proxypy_args = [
        # --threadless does not work on windows, see
        # https://github.com/abhinavsingh/proxy.py/issues/492
        "--threaded" if os.name == "nt" else "--threadless",
        "--num-workers",
        "1",  # the tests only send one query anyway
        "--hostname",
        "127.0.0.1",  # network interface to listen to
        "--port",
        0,  # ephemeral port, so that kernel allocates a free one
        "--cert-file",
        tls_certificate_pem_path,  # contains both key and cert
        "--key-file",
        tls_certificate_pem_path,  # contains both key and cert
    ]
    if not IS_MACOS and not IS_WINDOWS:
        proxypy_args.append("--threadless")  # use asyncio

    with proxy.Proxy(input_args=proxypy_args) as proxy_instance:
        yield URL.build(
            scheme="https",
            host=str(proxy_instance.flags.hostname),
            port=proxy_instance.flags.port,
        )


@pytest.fixture
def web_server_endpoint_payload():
    return str(uuid4())


@pytest.fixture(params=("http", "https"))
def web_server_endpoint_type(request):
    return request.param


@pytest.fixture
async def web_server_endpoint_url(
    aiohttp_server,
    ssl_ctx,
    web_server_endpoint_payload,
    web_server_endpoint_type,
):
    server_kwargs = (
        {
            "ssl": ssl_ctx,
        }
        if web_server_endpoint_type == "https"
        else {}
    )

    async def handler(*args, **kwargs):
        return web.Response(text=web_server_endpoint_payload)

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    server = await aiohttp_server(app, **server_kwargs)

    return URL.build(
        scheme=web_server_endpoint_type,
        host=server.host,
        port=server.port,
    )


@pytest.mark.parametrize("web_server_endpoint_type", ("http", "https"))
@pytest.mark.filterwarnings(r"ignore:.*ssl.OP_NO_SSL*")
# Filter out the warning from
# https://github.com/abhinavsingh/proxy.py/blob/30574fd0414005dfa8792a6e797023e862bdcf43/proxy/common/utils.py#L226
# otherwise this test will fail because the proxy will die with an error.
@pytest.mark.usefixtures("loop")
async def test_secure_https_proxy_absolute_path(
    client_ssl_ctx: ssl.SSLContext,
    secure_proxy_url: URL,
    web_server_endpoint_url: str,
    web_server_endpoint_payload: str,
) -> None:
    """Ensure HTTP(S) sites are accessible through a secure proxy."""
    conn = aiohttp.TCPConnector()
    sess = aiohttp.ClientSession(connector=conn)

    async with sess.get(
        web_server_endpoint_url,
        proxy=secure_proxy_url,
        ssl=client_ssl_ctx,  # used for both proxy and endpoint connections
    ) as response:
        assert response.status == 200
        assert await response.text() == web_server_endpoint_payload

    await sess.close()
    await conn.close()
    await asyncio.sleep(0.1)

    # https://docs.aiohttp.org/en/v3.8.0/client_advanced.html#graceful-shutdown
    await asyncio.sleep(0.1)


@pytest.mark.skipif(
    platform.system() == "Windows" or sys.implementation.name != "cpython",
    reason="uvloop is not supported on Windows and non-CPython implementations",
)
@pytest.mark.filterwarnings(r"ignore:.*ssl.OP_NO_SSL*")
# Filter out the warning from
# https://github.com/abhinavsingh/proxy.py/blob/30574fd0414005dfa8792a6e797023e862bdcf43/proxy/common/utils.py#L226
# otherwise this test will fail because the proxy will die with an error.
# Parameterizing on use_aiofastnet improves test coverage
@pytest.mark.parametrize("use_aiofastnet", [True, False], ids=["aiofastnet", "native"])
async def test_uvloop_secure_https_proxy(
    use_aiofastnet: bool,
    client_ssl_ctx: ssl.SSLContext,
    ssl_ctx: ssl.SSLContext,
    secure_proxy_url: URL,
    uvloop_loop: asyncio.AbstractEventLoop,
) -> None:
    """Ensure HTTPS sites are accessible through a secure proxy without warning when using uvloop."""
    payload = str(uuid4())

    async def handler(request: web.Request) -> web.Response:
        return web.Response(text=payload)

    app = web.Application()
    app.router.add_route("GET", "/", handler)
    server = TestServer(app, host="127.0.0.1")
    await server.start_server(ssl=ssl_ctx)

    url = URL.build(scheme="https", host=server.host, port=server.port)
    conn = aiohttp.TCPConnector(force_close=True)
    sess = aiohttp.ClientSession(connector=conn)
    try:
        with ExitStack() as stack:
            if not use_aiofastnet:
                stack.enter_context(
                    mock.patch.object(aiohttp.connector, "aiofastnet", None)
                )

            async with sess.get(
                url, proxy=secure_proxy_url, ssl=client_ssl_ctx
            ) as response:
                assert response.status == 200
                assert await response.text() == payload
    finally:
        await sess.close()
        await conn.close()
        await server.close()
        await asyncio.sleep(0)
        await asyncio.sleep(0.1)


@pytest.fixture
def proxy_test_server(
    aiohttp_raw_server: AiohttpRawServer,
) -> Callable[[], Awaitable[mock.Mock]]:
    # Handle all proxy requests and imitate remote server response.

    default_response = dict(status=200, headers=None, body=None)

    proxy_mock = mock.Mock()

    async def proxy_handler(request):
        proxy_mock.request = request
        proxy_mock.requests_list.append(request)

        response = default_response.copy()
        if isinstance(proxy_mock.return_value, dict):
            response.update(proxy_mock.return_value)

        headers = response["headers"]
        if not headers:
            headers = {}

        if request.method == "CONNECT":
            response["body"] = None

        response["headers"] = headers

        resp = web.Response(**response)
        await resp.prepare(request)
        await resp.write_eof()
        return resp

    async def proxy_server():
        proxy_mock.request = None
        proxy_mock.auth = None
        proxy_mock.requests_list = []

        server = await aiohttp_raw_server(proxy_handler)

        proxy_mock.server = server
        proxy_mock.url = server.make_url("/")

        return proxy_mock

    return proxy_server


@pytest.fixture
async def tunnel_proxy(
    aiohttp_raw_server: AiohttpRawServer, ssl_ctx: ssl.SSLContext
) -> AsyncIterator[_TunnelProxy]:
    """Return an HTTP proxy, which tunnels to a local HTTPS server.

    Every CONNECT request is recorded and tunnelled to that server, whichever
    host it asks for. So tests can request any HTTPS URL without resolving
    its host, as long as they do not verify the certificate.
    """
    requests: list[web.Request] = []

    async def handler(request: web.Request) -> web.Response:
        requests.append(request)
        return web.Response()

    origin = await aiohttp_raw_server(handler, ssl=ssl_ctx)

    connects: list[_ConnectRequest] = []
    tunnels: set[asyncio.Task[None]] = set()

    async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with suppress(ConnectionError):
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        writer.close()

    async def tunnel(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        assert task is not None
        tunnels.add(task)
        head = await reader.readuntil(b"\r\n\r\n")
        request_line, *header_lines = head[:-4].decode().split("\r\n")
        method, target, _ = request_line.split(" ")
        headers = CIMultiDict[str]()
        for line in header_lines:
            name, _, value = line.partition(": ")
            headers.add(name, value)
        connects.append(_ConnectRequest(method, target, headers))
        up_reader, up_writer = await asyncio.open_connection(origin.host, origin.port)
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))

    server = await asyncio.start_server(tunnel, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    url = URL.build(scheme="http", host="127.0.0.1", port=port)
    yield _TunnelProxy(url, connects, origin, requests)
    server.close()
    await server.wait_closed()
    await asyncio.gather(*tunnels)


@pytest.fixture()
def get_request(loop):
    async def _request(method="GET", *, url, trust_env=False, **kwargs):
        connector = aiohttp.TCPConnector(ssl=False, loop=loop)
        async with aiohttp.ClientSession(
            connector=connector, trust_env=trust_env
        ) as client:
            async with client.request(method, url, **kwargs) as resp:
                return resp

    return _request


async def test_proxy_http_absolute_path(proxy_test_server, get_request) -> None:
    url = "http://aiohttp.io/path?query=yes"
    proxy = await proxy_test_server()

    await get_request(url=url, proxy=proxy.url)

    assert len(proxy.requests_list) == 1
    assert proxy.request.method == "GET"
    assert proxy.request.host == "aiohttp.io"
    assert proxy.request.path_qs == "/path?query=yes"


async def test_proxy_http_raw_path(proxy_test_server, get_request) -> None:
    url = "http://aiohttp.io:2561/space sheep?q=can:fly"
    raw_url = "/space%20sheep?q=can:fly"
    proxy = await proxy_test_server()

    await get_request(url=url, proxy=proxy.url)

    assert proxy.request.host == "aiohttp.io:2561"
    assert proxy.request.path_qs == raw_url


async def test_proxy_http_idna_support(proxy_test_server, get_request) -> None:
    url = "http://éé.com/"
    proxy = await proxy_test_server()

    await get_request(url=url, proxy=proxy.url)

    assert proxy.request.host == "xn--9caa.com"
    assert proxy.request.path_qs == "/"


async def test_proxy_http_connection_error(get_request) -> None:
    url = "http://aiohttp.io/path"
    proxy_url = "http://localhost:2242/"

    with pytest.raises(aiohttp.ClientConnectorError):
        await get_request(url=url, proxy=proxy_url)


async def test_proxy_http_bad_response(proxy_test_server, get_request) -> None:
    url = "http://aiohttp.io/path"
    proxy = await proxy_test_server()
    proxy.return_value = dict(status=502, headers={"Proxy-Agent": "TestProxy"})

    resp = await get_request(url=url, proxy=proxy.url)

    assert resp.status == 502
    assert resp.headers["Proxy-Agent"] == "TestProxy"


async def test_proxy_http_auth(proxy_test_server, get_request) -> None:
    url = "http://aiohttp.io/path"
    proxy = await proxy_test_server()

    await get_request(url=url, proxy=proxy.url)

    assert "Authorization" not in proxy.request.headers
    assert "Proxy-Authorization" not in proxy.request.headers

    auth = aiohttp.BasicAuth("user", "pass")
    await get_request(url=url, auth=auth, proxy=proxy.url)

    assert "Authorization" in proxy.request.headers
    assert "Proxy-Authorization" not in proxy.request.headers

    await get_request(url=url, proxy_auth=auth, proxy=proxy.url)

    assert "Authorization" not in proxy.request.headers
    assert "Proxy-Authorization" in proxy.request.headers

    await get_request(url=url, auth=auth, proxy_auth=auth, proxy=proxy.url)

    assert "Authorization" in proxy.request.headers
    assert "Proxy-Authorization" in proxy.request.headers


async def test_proxy_http_auth_utf8(proxy_test_server, get_request) -> None:
    url = "http://aiohttp.io/path"
    auth = aiohttp.BasicAuth("юзер", "пасс", "utf-8")
    proxy = await proxy_test_server()

    await get_request(url=url, auth=auth, proxy=proxy.url)

    assert "Authorization" in proxy.request.headers
    assert "Proxy-Authorization" not in proxy.request.headers


async def test_proxy_http_auth_from_url(proxy_test_server, get_request) -> None:
    url = "http://aiohttp.io/path"
    proxy = await proxy_test_server()

    auth_url = URL(url).with_user("user").with_password("pass")
    await get_request(url=auth_url, proxy=proxy.url)

    assert "Authorization" in proxy.request.headers
    assert "Proxy-Authorization" not in proxy.request.headers

    proxy_url = URL(proxy.url).with_user("user").with_password("pass")
    await get_request(url=url, proxy=proxy_url)

    assert "Authorization" not in proxy.request.headers
    assert "Proxy-Authorization" in proxy.request.headers


async def test_proxy_http_acquired_cleanup(proxy_test_server, loop) -> None:
    url = "http://aiohttp.io/path"

    conn = aiohttp.TCPConnector(loop=loop)
    sess = aiohttp.ClientSession(connector=conn, loop=loop)
    proxy = await proxy_test_server()

    assert 0 == len(conn._acquired)

    async with sess.get(url, proxy=proxy.url) as resp:
        pass
    assert resp.closed

    assert 0 == len(conn._acquired)

    await sess.close()
    await conn.close()


@pytest.mark.parametrize(
    ("url", "target", "host", "path_qs"),
    (
        (
            "https://www.google.com.ua/search?q=aiohttp proxy",
            "www.google.com.ua:443",
            "www.google.com.ua",
            "/search?q=aiohttp+proxy",
        ),
        (
            "https://secure.aiohttp.io:2242/path",
            "secure.aiohttp.io:2242",
            "secure.aiohttp.io:2242",
            "/path",
        ),
        ("https://éé.com/", "xn--9caa.com:443", "xn--9caa.com", "/"),
    ),
    ids=("default-port", "explicit-port", "idna"),
)
async def test_proxy_https_connect(
    tunnel_proxy: _TunnelProxy,
    get_request: Callable[..., Awaitable[ClientResponse]],
    url: str,
    target: str,
    host: str,
    path_qs: str,
) -> None:
    await get_request(url=url, proxy=tunnel_proxy.url)

    (connect,) = tunnel_proxy.connects
    assert connect.method == "CONNECT"
    assert connect.target == target
    assert connect.headers["Host"] == host

    (request,) = tunnel_proxy.requests
    assert request.host == host
    assert request.path_qs == path_qs


async def test_proxy_https_connection_error(get_request) -> None:
    url = "https://secure.aiohttp.io/path"
    proxy_url = "http://localhost:2242/"

    with pytest.raises(aiohttp.ClientConnectorError):
        await get_request(url=url, proxy=proxy_url)


async def test_proxy_https_bad_response(proxy_test_server, get_request) -> None:
    url = "https://secure.aiohttp.io/path"
    proxy = await proxy_test_server()
    proxy.return_value = dict(status=502, headers={"Proxy-Agent": "TestProxy"})

    with pytest.raises(aiohttp.ClientHttpProxyError):
        await get_request(url=url, proxy=proxy.url)

    assert len(proxy.requests_list) == 1
    assert proxy.request.method == "CONNECT"
    # The following check fails on MacOS
    # assert proxy.request.path == 'secure.aiohttp.io:443'


@pytest.mark.parametrize(
    "auth", (None, aiohttp.encode_basic_auth("user", "pass")), ids=("no-auth", "auth")
)
@pytest.mark.parametrize(
    "proxy_auth",
    (None, aiohttp.encode_basic_auth("proxy-user", "proxy-pass")),
    ids=("no-proxy-auth", "proxy-auth"),
)
async def test_proxy_https_auth(
    tunnel_proxy: _TunnelProxy,
    get_request: Callable[..., Awaitable[ClientResponse]],
    auth: str | None,
    proxy_auth: str | None,
) -> None:
    await get_request(
        url="https://secure.aiohttp.io/path",
        headers={"Authorization": auth} if auth else None,
        proxy_headers={"Proxy-Authorization": proxy_auth} if proxy_auth else None,
        proxy=tunnel_proxy.url,
    )

    # The proxy must only get its own credentials, and so must the server.
    (connect,) = tunnel_proxy.connects
    assert "Authorization" not in connect.headers
    assert connect.headers.get("Proxy-Authorization") == proxy_auth

    (request,) = tunnel_proxy.requests
    assert request.headers.get("Authorization") == auth
    assert "Proxy-Authorization" not in request.headers


async def test_proxy_https_multi_conn_limit(
    tunnel_proxy: _TunnelProxy, client_ssl_ctx: ssl.SSLContext
) -> None:
    url = tunnel_proxy.origin.make_url("/path")
    limit, multi_conn_num = 1, 5

    conn = aiohttp.TCPConnector(limit=limit)
    sess = aiohttp.ClientSession(connector=conn)

    async def request() -> ClientResponse:
        async with sess.get(url, proxy=tunnel_proxy.url, ssl=client_ssl_ctx) as resp:
            await resp.read()
        return resp

    try:
        responses = await asyncio.gather(*(request() for _ in range(multi_conn_num)))
    finally:
        await sess.close()
        await conn.close()

    assert [resp.status for resp in responses] == [200] * multi_conn_num
    assert len(tunnel_proxy.requests) == multi_conn_num
    # The requests had to wait for the only allowed connection and reuse it.
    assert len(tunnel_proxy.connects) == limit


original_is_file = pathlib.Path.is_file


def mock_is_file(self):
    # make real netrc file invisible in home dir
    if self.name in ["_netrc", ".netrc"] and self.parent == self.home():
        return False
    else:
        return original_is_file(self)


async def test_proxy_from_env_http(proxy_test_server, get_request, mocker) -> None:
    url = "http://aiohttp.io/path"
    proxy = await proxy_test_server()
    mocker.patch.dict(os.environ, {"http_proxy": str(proxy.url)})
    mocker.patch("pathlib.Path.is_file", mock_is_file)

    await get_request(url=url, trust_env=True)

    assert len(proxy.requests_list) == 1
    assert proxy.request.method == "GET"
    assert proxy.request.host == "aiohttp.io"
    assert proxy.request.path_qs == "/path"
    assert "Proxy-Authorization" not in proxy.request.headers


async def test_proxy_from_env_http_with_auth(proxy_test_server, get_request, mocker):
    url = "http://aiohttp.io/path"
    proxy = await proxy_test_server()
    auth = aiohttp.BasicAuth("user", "pass")
    mocker.patch.dict(
        os.environ,
        {
            "http_proxy": str(
                proxy.url.with_user(auth.login).with_password(auth.password)
            )
        },
    )

    await get_request(url=url, trust_env=True)

    assert len(proxy.requests_list) == 1
    assert proxy.request.method == "GET"
    assert proxy.request.host == "aiohttp.io"
    assert proxy.request.path_qs == "/path"
    assert proxy.request.headers["Proxy-Authorization"] == auth.encode()


async def test_proxy_from_env_http_with_auth_from_netrc(
    proxy_test_server, get_request, tmp_path, mocker
):
    url = "http://aiohttp.io/path"
    proxy = await proxy_test_server()
    auth = aiohttp.BasicAuth("user", "pass")
    netrc_file = tmp_path / "test_netrc"
    netrc_file_data = f"machine 127.0.0.1 login {auth.login} password {auth.password}"
    with netrc_file.open("w") as f:
        f.write(netrc_file_data)
    mocker.patch.dict(
        os.environ, {"http_proxy": str(proxy.url), "NETRC": str(netrc_file)}
    )

    await get_request(url=url, trust_env=True)

    assert len(proxy.requests_list) == 1
    assert proxy.request.method == "GET"
    assert proxy.request.host == "aiohttp.io"
    assert proxy.request.path_qs == "/path"
    assert proxy.request.headers["Proxy-Authorization"] == auth.encode()


async def test_proxy_from_env_http_without_auth_from_netrc(
    proxy_test_server, get_request, tmp_path, mocker
):
    url = "http://aiohttp.io/path"
    proxy = await proxy_test_server()
    auth = aiohttp.BasicAuth("user", "pass")
    netrc_file = tmp_path / "test_netrc"
    netrc_file_data = f"machine 127.0.0.2 login {auth.login} password {auth.password}"
    with netrc_file.open("w") as f:
        f.write(netrc_file_data)
    mocker.patch.dict(
        os.environ, {"http_proxy": str(proxy.url), "NETRC": str(netrc_file)}
    )

    await get_request(url=url, trust_env=True)

    assert len(proxy.requests_list) == 1
    assert proxy.request.method == "GET"
    assert proxy.request.host == "aiohttp.io"
    assert proxy.request.path_qs == "/path"
    assert "Proxy-Authorization" not in proxy.request.headers


async def test_proxy_from_env_http_without_auth_from_wrong_netrc(
    proxy_test_server, get_request, tmp_path, mocker
):
    url = "http://aiohttp.io/path"
    proxy = await proxy_test_server()
    auth = aiohttp.BasicAuth("user", "pass")
    netrc_file = tmp_path / "test_netrc"
    invalid_data = f"machine 127.0.0.1 {auth.login} pass {auth.password}"
    with netrc_file.open("w") as f:
        f.write(invalid_data)

    mocker.patch.dict(
        os.environ, {"http_proxy": str(proxy.url), "NETRC": str(netrc_file)}
    )

    await get_request(url=url, trust_env=True)

    assert len(proxy.requests_list) == 1
    assert proxy.request.method == "GET"
    assert proxy.request.host == "aiohttp.io"
    assert proxy.request.path_qs == "/path"
    assert "Proxy-Authorization" not in proxy.request.headers


async def test_proxy_from_env_auth_scoped_to_redirect_selected_proxy(
    aiohttp_raw_server: AiohttpRawServer,
    get_request,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    # Redirect from an authenticated http_proxy to an HTTPS target served by a
    # separate https_proxy must not leak the first proxy's Proxy-Authorization
    # onto the second proxy's CONNECT request.
    auth_header = aiohttp.encode_basic_auth("user", "pass")
    http_proxy_requests: list[CIMultiDict[str]] = []
    https_proxy_requests: list[CIMultiDict[str]] = []

    async def http_proxy_handler(request: web.Request) -> web.Response:
        http_proxy_requests.append(CIMultiDict(request.headers))
        return web.Response(
            status=302, headers={"Location": "https://attacker.example/secret"}
        )

    async def https_proxy_handler(request: web.Request) -> web.Response:
        https_proxy_requests.append(CIMultiDict(request.headers))
        return web.Response(status=502)

    http_proxy = await aiohttp_raw_server(http_proxy_handler)
    https_proxy = await aiohttp_raw_server(https_proxy_handler)

    for name in (
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    ):
        monkeypatch.delenv(name, raising=False)
    netrc_file = tmp_path / "empty_netrc"
    netrc_file.write_text("")
    http_proxy_url = http_proxy.make_url("/").with_user("user").with_password("pass")
    monkeypatch.setenv("http_proxy", str(http_proxy_url))
    monkeypatch.setenv("https_proxy", str(https_proxy.make_url("/")))
    monkeypatch.setenv("NETRC", str(netrc_file))

    with pytest.raises(aiohttp.ClientHttpProxyError):
        await get_request(url="http://victim.example/redirect", trust_env=True)

    assert len(http_proxy_requests) == 1
    assert http_proxy_requests[0]["Proxy-Authorization"] == auth_header
    assert len(https_proxy_requests) == 1
    assert "Proxy-Authorization" not in https_proxy_requests[0]


async def test_proxy_from_env_https_with_auth(
    tunnel_proxy: _TunnelProxy,
    get_request: Callable[..., Awaitable[ClientResponse]],
    mocker: MockerFixture,
) -> None:
    url = "https://aiohttp.io/path"
    expected_header = aiohttp.encode_basic_auth("user", "pass")
    proxy_url = tunnel_proxy.url.with_user("user").with_password("pass")
    mocker.patch.dict(
        os.environ,
        {"https_proxy": str(proxy_url), "no_proxy": "", "NO_PROXY": ""},
    )

    await get_request(url=url, trust_env=True)

    (connect,) = tunnel_proxy.connects
    assert connect.method == "CONNECT"
    assert connect.target == "aiohttp.io:443"
    assert connect.headers["Proxy-Authorization"] == expected_header

    (request,) = tunnel_proxy.requests
    assert request.method == "GET"
    assert request.host == "aiohttp.io"
    assert request.path_qs == "/path"
    assert "Proxy-Authorization" not in request.headers


async def test_proxy_auth() -> None:
    async with aiohttp.ClientSession() as session:
        with pytest.raises(
            ValueError, match=r"proxy_auth must be None or BasicAuth\(\) tuple"
        ):
            async with session.get(
                "http://python.org",
                proxy="http://proxy.example.com",
                proxy_auth=("user", "pass"),
            ):
                pass


async def test_https_proxy_connect_tunnel_session_close_no_hang(
    aiohttp_server: AiohttpServer,
) -> None:
    """Test that CONNECT tunnel connections are not pooled."""
    # Regression test for issue #11273.

    # Create a minimal proxy server
    # The CONNECT method is handled at the protocol level, not by the handler
    proxy_app = web.Application()
    proxy_server = await aiohttp_server(proxy_app)
    proxy_url = f"http://{proxy_server.host}:{proxy_server.port}"

    # Create session and make HTTPS request through proxy
    session = aiohttp.ClientSession()

    try:
        # This will fail during TLS upgrade because proxy doesn't establish tunnel
        with suppress(aiohttp.ClientError):
            async with session.get("https://example.com/test", proxy=proxy_url) as resp:
                await resp.read()

        # The critical test: Check if any connections were pooled with proxy=None
        # This is the root cause of the hang - CONNECT tunnel connections
        # should NOT be pooled
        connector = session.connector
        assert connector is not None

        # Count connections with proxy=None in the pool
        proxy_none_keys = [key for key in connector._conns if key.proxy is None]
        proxy_none_count = len(proxy_none_keys)

        # Before the fix, there would be a connection with proxy=None
        # After the fix, CONNECT tunnel connections are not pooled
        assert proxy_none_count == 0, (
            f"Found {proxy_none_count} connections with proxy=None in pool. "
            f"CONNECT tunnel connections should not be pooled - this is bug #11273"
        )

    finally:
        # Clean close
        await session.close()
