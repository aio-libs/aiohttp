# Tests of http client with custom Connector
import asyncio
import contextlib
import gc
import hashlib
import platform
import socket
import ssl
import sys
import uuid
import warnings
import weakref
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from concurrent import futures
from contextlib import closing, suppress
from typing import Any, Literal, NoReturn, Protocol, Unpack
from unittest import mock

import pytest
from multidict import CIMultiDict
from pytest_aiohttp import AiohttpClient, AiohttpServer
from pytest_mock import MockerFixture
from yarl import URL

import aiohttp
from aiohttp import (
    ClientRequest,
    ClientSession,
    ClientTimeout,
    connector as connector_module,
    hdrs,
    web,
)
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.client_exceptions import InvalidUrlClientError
from aiohttp.client_proto import ResponseHandler
from aiohttp.client_reqrep import ClientRequestArgs, ConnectionKey
from aiohttp.connector import (
    _SSL_CONTEXT_UNVERIFIED,
    _SSL_CONTEXT_VERIFIED,
    AddrInfoType,
    Connection,
    TCPConnector,
    _ConnectTunnelConnection,
    _DNSCacheTable,
)
from aiohttp.resolver import AsyncResolver
from aiohttp.tracing import Trace


class _RequestMaker(Protocol):
    def __call__(
        self, method: str, url: URL, **kwargs: Unpack[ClientRequestArgs]
    ) -> ClientRequest: ...


HAS_IPV6: bool = socket.has_ipv6
if HAS_IPV6:  # pragma: no branch
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM):
            pass
    except OSError:  # pragma: no cover
        HAS_IPV6 = False


@pytest.fixture
def key() -> ConnectionKey:
    # Connection key
    return ConnectionKey("localhost", 80, False, True, None, None)


@pytest.fixture
def key2() -> ConnectionKey:
    # Connection key
    return ConnectionKey("localhost", 80, False, True, None, None)


@pytest.fixture
def other_host_key2() -> ConnectionKey:
    # Connection key
    return ConnectionKey("otherhost", 80, False, True, None, None)


@pytest.fixture
def ssl_key() -> ConnectionKey:
    # Connection key
    return ConnectionKey("localhost", 80, True, True, None, None)


@pytest.fixture
def unix_server(
    event_loop: asyncio.AbstractEventLoop, unix_sockname: str
) -> Iterator[Callable[[web.Application], Awaitable[None]]]:
    runners = []

    async def go(app: web.Application) -> None:
        runner = web.AppRunner(app)
        runners.append(runner)
        await runner.setup()
        site = web.UnixSite(runner, unix_sockname)
        await site.start()

    yield go

    for runner in runners:
        event_loop.run_until_complete(runner.cleanup())


@pytest.fixture
async def named_pipe_server(
    pipe_name: str,
) -> AsyncIterator[Callable[[web.Application], Awaitable[None]]]:
    runners = []

    async def go(app: web.Application) -> None:
        runner = web.AppRunner(app)
        runners.append(runner)
        await runner.setup()
        site = web.NamedPipeSite(runner, pipe_name)
        await site.start()

    yield go

    for runner in runners:
        await runner.cleanup()


def create_mocked_conn(
    conn_closing_result: asyncio.AbstractEventLoop | None = None,
    should_close: bool = True,
    **kwargs: object,
) -> mock.Mock:
    assert "loop" not in kwargs
    if conn_closing_result:
        loop = conn_closing_result
    else:
        loop = asyncio.get_running_loop()

    f = loop.create_future()
    proto: mock.Mock = mock.create_autospec(
        ResponseHandler, instance=True, should_close=should_close, closed=f
    )
    f.set_result(conn_closing_result)
    return proto


async def test_connection_del() -> None:
    loop = asyncio.get_running_loop()
    connector = mock.Mock()
    key = mock.Mock()
    protocol = mock.Mock()
    loop.set_debug(False)
    conn = Connection(connector, key, protocol, loop=loop)
    exc_handler = mock.Mock()
    loop.set_exception_handler(exc_handler)

    with pytest.warns(ResourceWarning):
        del conn
        gc.collect()

    await asyncio.sleep(0)
    connector._release.assert_called_with(key, protocol, should_close=True)
    msg = {
        "message": mock.ANY,
        "client_connection": mock.ANY,
    }
    exc_handler.assert_called_with(loop, msg)


async def test_connection_del_loop_debug() -> None:
    loop = asyncio.get_running_loop()
    connector = mock.Mock()
    key = mock.Mock()
    protocol = mock.Mock()
    loop.set_debug(True)
    conn = Connection(connector, key, protocol, loop=loop)
    exc_handler = mock.Mock()
    loop.set_exception_handler(exc_handler)

    with pytest.warns(ResourceWarning):
        del conn
        gc.collect()

    msg = {
        "message": mock.ANY,
        "client_connection": mock.ANY,
        "source_traceback": mock.ANY,
    }
    exc_handler.assert_called_with(loop, msg)


def test_connection_del_loop_closed(
    event_loop: asyncio.AbstractEventLoop,
) -> None:
    connector = mock.Mock()
    key = mock.Mock()
    protocol = mock.Mock()
    event_loop.set_debug(True)
    conn = Connection(connector, key, protocol, loop=event_loop)
    exc_handler = mock.Mock()
    event_loop.set_exception_handler(exc_handler)
    event_loop.close()

    with pytest.warns(ResourceWarning):
        del conn
        gc.collect()

    assert not connector._release.called
    assert not exc_handler.called


async def test_del(key: ConnectionKey) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector()
    proto = create_mocked_conn(loop, should_close=False)
    conn._release(key, proto)
    conns_impl = conn._conns

    exc_handler = mock.Mock()
    loop.set_exception_handler(exc_handler)

    with pytest.warns(ResourceWarning):
        del conn
        gc.collect()

    assert not conns_impl
    proto.close.assert_called_with()
    msg = {
        "connector": mock.ANY,  # conn was deleted
        "connections": mock.ANY,
        "message": "Unclosed connector",
    }
    exc_handler.assert_called_with(loop, msg)


@pytest.mark.xfail
async def test_del_with_scheduled_cleanup(key: ConnectionKey) -> None:
    loop = asyncio.get_running_loop()
    loop.set_debug(True)
    conn = aiohttp.BaseConnector(keepalive_timeout=0.01)
    transp = create_mocked_conn(loop)
    conn._conns[key] = deque([(transp, 123)])

    conns_impl = conn._conns
    exc_handler = mock.Mock()
    loop.set_exception_handler(exc_handler)

    with pytest.warns(ResourceWarning):
        # obviously doesn't deletion because loop has a strong
        # reference to connector's instance method, isn't it?
        del conn
        await asyncio.sleep(0.01)
        gc.collect()

    assert not conns_impl
    transp.close.assert_called_with()
    msg = {"connector": mock.ANY, "message": "Unclosed connector"}  # conn was deleted
    if loop.get_debug():
        msg["source_traceback"] = mock.ANY
    exc_handler.assert_called_with(loop, msg)


@pytest.mark.skipif(
    sys.implementation.name != "cpython", reason="CPython GC is required for the test"
)
def test_del_with_closed_loop(
    event_loop: asyncio.AbstractEventLoop,
    key: ConnectionKey,
) -> None:
    async def make_conn() -> aiohttp.BaseConnector:
        return aiohttp.BaseConnector()

    conn = event_loop.run_until_complete(make_conn())
    transp = create_mocked_conn(event_loop)
    conn._conns[key] = deque([(transp, 123)])

    conns_impl = conn._conns
    exc_handler = mock.Mock()
    event_loop.set_exception_handler(exc_handler)
    event_loop.close()

    with pytest.warns(ResourceWarning):
        del conn
        gc.collect()

    assert not conns_impl
    assert not transp.close.called
    assert exc_handler.called


async def test_del_empty_connector() -> None:
    conn = aiohttp.BaseConnector()

    exc_handler = mock.Mock()
    asyncio.get_running_loop().set_exception_handler(exc_handler)

    del conn

    assert not exc_handler.called


async def test_create_conn() -> None:
    conn = aiohttp.BaseConnector()
    with pytest.raises(NotImplementedError):
        await conn._create_connection(object(), [], object())  # type: ignore[arg-type]
    await conn.close()


async def test_async_context_manager() -> None:
    conn = aiohttp.BaseConnector()

    async with conn as c:
        assert conn is c

    assert conn.closed


async def test_close(key: ConnectionKey) -> None:
    proto = create_mocked_conn()

    conn = aiohttp.BaseConnector()
    assert not conn.closed
    conn._conns[key] = deque([(proto, 0)])
    await conn.close()

    assert not conn._conns
    assert proto.close.called
    assert conn.closed


async def test_close_with_proto_closed_none(key: ConnectionKey) -> None:
    """Test close when protocol.closed is None."""
    # Create protocols where closed property returns None
    proto1 = mock.create_autospec(ResponseHandler, instance=True)
    proto1.closed = None
    proto1.close = mock.Mock()

    proto2 = mock.create_autospec(ResponseHandler, instance=True)
    proto2.closed = None
    proto2.close = mock.Mock()

    conn = aiohttp.BaseConnector()
    conn._conns[key] = deque([(proto1, 0)])
    conn._acquired.add(proto2)

    # Close the connector - this should handle the case where proto.closed is None
    await conn.close()

    # Verify close was called on both protocols
    assert proto1.close.called
    assert proto2.close.called
    assert conn.closed


async def test_close_logs_closed_waiter_exception(key: ConnectionKey) -> None:
    exc = RuntimeError("close failed")

    proto = mock.create_autospec(ResponseHandler, instance=True)
    proto.closed = asyncio.get_running_loop().create_future()
    proto.closed.set_exception(exc)

    conn = aiohttp.BaseConnector()
    conn._conns[key] = deque([(proto, 0)])

    with mock.patch.object(connector_module.client_logger, "debug") as debug:  # type: ignore[attr-defined]
        await conn.close()

    proto.close.assert_called_once()
    debug.assert_called_once_with("Error while closing connector: " + repr(exc))
    assert conn.closed


async def test_get(key: ConnectionKey) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector()
    try:
        assert await conn._get(key, []) is None

        proto = create_mocked_conn(loop)
        conn._conns[key] = deque([(proto, loop.time())])
        connection = await conn._get(key, [])
        assert connection is not None
        assert connection.protocol == proto
        connection.close()
    finally:
        await conn.close()


async def test_get_unconnected_proto() -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector()
    key = ConnectionKey("localhost", 80, False, False, None, None)
    try:
        assert await conn._get(key, []) is None

        proto = create_mocked_conn(loop)
        conn._conns[key] = deque([(proto, loop.time())])
        connection = await conn._get(key, [])
        assert connection is not None
        assert connection.protocol == proto
        connection.close()

        assert await conn._get(key, []) is None
        conn._conns[key] = deque([(proto, loop.time())])
        proto.is_connected = lambda *args: False
        assert await conn._get(key, []) is None
    finally:
        await conn.close()


async def test_get_unconnected_proto_ssl() -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector()
    key = ConnectionKey("localhost", 80, True, False, None, None)
    try:
        assert await conn._get(key, []) is None

        proto = create_mocked_conn(loop)
        conn._conns[key] = deque([(proto, loop.time())])
        connection = await conn._get(key, [])
        assert connection is not None
        assert connection.protocol == proto
        connection.close()

        assert await conn._get(key, []) is None
        conn._conns[key] = deque([(proto, loop.time())])
        proto.is_connected = lambda *args: False
        assert await conn._get(key, []) is None
    finally:
        await conn.close()


async def test_get_expired() -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector()
    key = ConnectionKey("localhost", 80, False, False, None, None)
    try:
        assert await conn._get(key, []) is None

        proto = create_mocked_conn(loop)
        conn._conns[key] = deque([(proto, loop.time() - 1000)])
        assert await conn._get(key, []) is None
        assert not conn._conns
    finally:
        await conn.close()


@pytest.mark.usefixtures("enable_cleanup_closed")
async def test_get_expired_ssl() -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector(enable_cleanup_closed=True)
    key = ConnectionKey("localhost", 80, True, False, None, None)
    try:
        assert await conn._get(key, []) is None

        proto = create_mocked_conn(loop)
        transport = proto.transport
        conn._conns[key] = deque([(proto, loop.time() - 1000)])
        assert await conn._get(key, []) is None
        assert not conn._conns
        assert conn._cleanup_closed_transports == [transport]
    finally:
        await conn.close()


async def test_get_never_expires_with_keepalive_timeout_none() -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector(keepalive_timeout=None)
    key = ConnectionKey("localhost", 80, False, False, None, None)
    try:
        proto = create_mocked_conn(loop)
        conn._conns[key] = deque([(proto, loop.time() - 1000)])
        connection = await conn._get(key, [])
        assert connection is not None
        assert connection.protocol == proto
        connection.close()
    finally:
        await conn.close()


async def test_release_with_keepalive_timeout_none_schedules_no_cleanup(
    key: ConnectionKey,
) -> None:
    """_cleanup() asserts a non-None timeout, so nothing may schedule it for None."""
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector(keepalive_timeout=None)
    with mock.patch.object(conn, "_release_waiter", autospec=True, spec_set=True):
        proto = create_mocked_conn(loop, should_close=False)

        conn._acquired.add(proto)
        conn._acquired_per_host[key].add(proto)

        conn._release(key, proto)
        assert conn._cleanup_handle is None
        assert conn._conns[key][0][0] == proto
        await conn.close()


async def test_release_acquired(key: ConnectionKey) -> None:
    proto = create_mocked_conn()
    conn = aiohttp.BaseConnector(limit=5, limit_per_host=10)
    with mock.patch.object(conn, "_release_waiter", autospec=True, spec_set=True) as m:
        conn._acquired.add(proto)
        conn._acquired_per_host[key].add(proto)
        conn._release_acquired(key, proto)
        assert 0 == len(conn._acquired)
        assert 0 == len(conn._acquired_per_host)
        assert m.called

        conn._release_acquired(key, proto)
        assert 0 == len(conn._acquired)
        assert 0 == len(conn._acquired_per_host)

        await conn.close()


async def test_release_acquired_closed(key: ConnectionKey) -> None:
    proto = create_mocked_conn()
    conn = aiohttp.BaseConnector(limit=5)
    with mock.patch.object(conn, "_release_waiter", autospec=True, spec_set=True) as m:
        conn._acquired.add(proto)
        conn._acquired_per_host[key].add(proto)
        conn._closed = True
        conn._release_acquired(key, proto)
        assert 1 == len(conn._acquired)
        assert 1 == len(conn._acquired_per_host[key])
        assert not m.called
        await conn.close()


async def test_release(key: ConnectionKey) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector()
    with mock.patch.object(conn, "_release_waiter", autospec=True, spec_set=True) as m:
        proto = create_mocked_conn(loop, should_close=False)

        conn._acquired.add(proto)
        conn._acquired_per_host[key].add(proto)

        conn._release(key, proto)
        assert m.called
        assert conn._cleanup_handle is not None
        assert conn._conns[key][0][0] == proto
        assert conn._conns[key][0][1] == pytest.approx(loop.time(), abs=0.1)
        assert not conn._cleanup_closed_transports
        await conn.close()


@pytest.mark.usefixtures("enable_cleanup_closed")
async def test_release_ssl_transport(ssl_key: ConnectionKey) -> None:
    conn = aiohttp.BaseConnector(enable_cleanup_closed=True)
    with mock.patch.object(conn, "_release_waiter", autospec=True, spec_set=True):
        proto = create_mocked_conn(asyncio.get_running_loop())
        transport = proto.transport
        conn._acquired.add(proto)
        conn._acquired_per_host[ssl_key].add(proto)

        conn._release(ssl_key, proto, should_close=True)
        assert conn._cleanup_closed_transports == [transport]
        await conn.close()


async def test_release_already_closed(key: ConnectionKey) -> None:
    conn = aiohttp.BaseConnector()

    proto = create_mocked_conn()
    conn._acquired.add(proto)
    await conn.close()

    with mock.patch.object(
        conn, "_release_acquired", autospec=True, spec_set=True
    ) as m1:
        with mock.patch.object(
            conn, "_release_waiter", autospec=True, spec_set=True
        ) as m2:
            conn._release(key, proto)
            assert not m1.called
            assert not m2.called


async def test_release_waiter_no_limit(key: ConnectionKey, key2: ConnectionKey) -> None:
    # limit is 0
    conn = aiohttp.BaseConnector(limit=0)
    w = mock.Mock()
    w.done.return_value = False
    conn._waiters[key][w] = None
    conn._release_waiter()
    assert len(conn._waiters[key]) == 0
    assert w.done.called
    await conn.close()


async def test_release_waiter_first_available(
    key: ConnectionKey, key2: ConnectionKey
) -> None:
    conn = aiohttp.BaseConnector()
    w1, w2 = mock.Mock(), mock.Mock()
    w1.done.return_value = False
    w2.done.return_value = False
    conn._waiters[key][w2] = None
    conn._waiters[key2][w1] = None
    conn._release_waiter()
    assert (
        w1.set_result.called
        and not w2.set_result.called
        or not w1.set_result.called
        and w2.set_result.called
    )
    await conn.close()


async def test_release_waiter_release_first(
    key: ConnectionKey, key2: ConnectionKey
) -> None:
    conn = aiohttp.BaseConnector(limit=1)
    w1, w2 = mock.Mock(), mock.Mock()
    w1.done.return_value = False
    w2.done.return_value = False
    conn._waiters[key][w1] = None
    conn._waiters[key][w2] = None
    conn._release_waiter()
    assert w1.set_result.called
    assert not w2.set_result.called
    await conn.close()


async def test_release_waiter_skip_done_waiter(
    key: ConnectionKey, key2: ConnectionKey
) -> None:
    conn = aiohttp.BaseConnector(limit=1)
    w1, w2 = mock.Mock(), mock.Mock()
    w1.done.return_value = True
    w2.done.return_value = False
    conn._waiters[key][w1] = None
    conn._waiters[key][w2] = None
    conn._release_waiter()
    assert not w1.set_result.called
    assert w2.set_result.called
    await conn.close()


async def test_release_waiter_per_host(key: ConnectionKey, key2: ConnectionKey) -> None:
    # no limit
    conn = aiohttp.BaseConnector(limit=0, limit_per_host=2)
    w1, w2 = mock.Mock(), mock.Mock()
    w1.done.return_value = False
    w2.done.return_value = False
    conn._waiters[key][w1] = None
    conn._waiters[key2][w2] = None
    conn._release_waiter()
    assert (w1.set_result.called and not w2.set_result.called) or (
        not w1.set_result.called and w2.set_result.called
    )
    await conn.close()


async def test_release_waiter_no_available(
    key: ConnectionKey, key2: ConnectionKey
) -> None:
    # limit is 0
    conn = aiohttp.BaseConnector(limit=0)
    w = mock.Mock()
    w.done.return_value = False
    conn._waiters[key][w] = None
    with mock.patch.object(
        conn, "_available_connections", autospec=True, spec_set=True, return_value=0
    ):
        conn._release_waiter()
        assert len(conn._waiters) == 1
        assert not w.done.called
        await conn.close()


async def test_release_close(key: ConnectionKey) -> None:
    conn = aiohttp.BaseConnector()
    proto = create_mocked_conn(should_close=True)

    conn._acquired.add(proto)
    conn._release(key, proto)
    assert not conn._conns
    assert proto.close.called

    await conn.close()


async def test__release_acquired_per_host1(key: ConnectionKey) -> None:
    conn = aiohttp.BaseConnector(limit_per_host=10)
    conn._release_acquired(key, create_mocked_conn(asyncio.get_running_loop()))
    assert len(conn._acquired_per_host) == 0

    await conn.close()


async def test__release_acquired_per_host2(key: ConnectionKey) -> None:
    conn = aiohttp.BaseConnector(limit_per_host=10)
    handler = create_mocked_conn(asyncio.get_running_loop())
    conn._acquired_per_host[key].add(handler)
    conn._release_acquired(key, handler)
    assert len(conn._acquired_per_host) == 0

    await conn.close()


async def test__release_acquired_per_host3(key: ConnectionKey) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector(limit_per_host=10)
    handler = create_mocked_conn(loop)
    handler2 = create_mocked_conn(loop)
    conn._acquired_per_host[key].add(handler)
    conn._acquired_per_host[key].add(handler2)
    conn._release_acquired(key, handler)
    assert len(conn._acquired_per_host) == 1
    assert conn._acquired_per_host[key] == {handler2}

    await conn.close()


async def test_tcp_connector_certificate_error(
    start_connection: mock.AsyncMock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    req = make_client_request("GET", URL("https://127.0.0.1:443"), loop=loop)

    conn = aiohttp.TCPConnector()
    with mock.patch.object(
        connector_module,
        "create_connection",
        autospec=True,
        spec_set=True,
        side_effect=ssl.CertificateError,
    ):
        with pytest.raises(aiohttp.ClientConnectorCertificateError) as ctx:
            await conn.connect(req, [], ClientTimeout())

        assert isinstance(ctx.value, ssl.CertificateError)
        assert isinstance(ctx.value.certificate_error, ssl.CertificateError)
        assert isinstance(ctx.value, aiohttp.ClientSSLError)

    await conn.close()


async def test_tcp_connector_server_hostname_default(
    start_connection: mock.AsyncMock, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector()

    with mock.patch.object(
        connector_module, "create_connection", autospec=True, spec_set=True
    ) as create_connection:
        create_connection.return_value = mock.Mock(), mock.Mock()

        req = make_client_request("GET", URL("https://127.0.0.1:443"), loop=loop)

        with closing(await conn.connect(req, [], ClientTimeout())):
            assert create_connection.call_args.kwargs["server_hostname"] == "127.0.0.1"

    await conn.close()


async def test_tcp_connector_server_hostname_override(
    start_connection: mock.AsyncMock, make_client_request: _RequestMaker
) -> None:
    conn = aiohttp.TCPConnector()

    with mock.patch.object(
        connector_module, "create_connection", autospec=True, spec_set=True
    ) as create_connection:
        create_connection.return_value = mock.Mock(), mock.Mock()

        req = make_client_request(
            "GET",
            URL("https://127.0.0.1:443"),
            loop=asyncio.get_running_loop(),
            server_hostname="localhost",
        )

        with closing(await conn.connect(req, [], ClientTimeout())):
            assert create_connection.call_args.kwargs["server_hostname"] == "localhost"

    await conn.close()


async def test_tcp_connector_multiple_hosts_errors(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector()

    ip1 = "192.168.1.1"
    ip2 = "192.168.1.2"
    ip3 = "192.168.1.3"
    ip4 = "192.168.1.4"
    ip5 = "192.168.1.5"
    ips = [ip1, ip2, ip3, ip4, ip5]
    addrs_tried = []
    ips_tried = []

    fingerprint = hashlib.sha256(b"foo").digest()

    req = make_client_request(
        "GET",
        URL("https://mocked.host"),
        ssl=aiohttp.Fingerprint(fingerprint),
        loop=loop,
    )

    async def _resolve_host(
        host: str, port: int, traces: object = None
    ) -> list[ResolveResult]:
        return [
            {
                "hostname": host,
                "host": ip,
                "port": port,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
            for ip in ips
        ]

    os_error = certificate_error = ssl_error = fingerprint_error = False
    connected = False

    async def start_connection(
        addr_infos: Sequence[AddrInfoType], **kwargs: object
    ) -> socket.socket:
        first_addr_info = addr_infos[0]
        first_addr_info_addr = first_addr_info[-1]
        addrs_tried.append(first_addr_info_addr)

        mock_socket = mock.create_autospec(socket.socket, spec_set=True, instance=True)
        mock_socket.getpeername.return_value = first_addr_info_addr
        return mock_socket  # type: ignore[no-any-return]

    async def create_connection(
        *args: object, sock: socket.socket | None = None, **kwargs: object
    ) -> tuple[ResponseHandler, ResponseHandler]:
        nonlocal os_error, certificate_error, ssl_error, fingerprint_error
        nonlocal connected

        assert isinstance(sock, socket.socket)
        addr_info = sock.getpeername()
        ip = addr_info[0]

        ips_tried.append(ip)

        if ip == ip1:
            os_error = True
            raise OSError

        if ip == ip2:
            certificate_error = True
            raise ssl.CertificateError

        if ip == ip3:
            ssl_error = True
            raise ssl.SSLError

        if ip == ip4:
            # Close the socket since we are not actually connecting
            # and we don't want to leak it.
            sock.close()

            fingerprint_error = True
            tr = create_mocked_conn(loop)
            pr = create_mocked_conn(loop)

            def get_extra_info(param: str) -> object:
                if param == "sslcontext":
                    return True

                if param == "ssl_object":
                    s = mock.Mock()
                    s.getpeercert.return_value = b"not foo"
                    return s

                if param == "peername":
                    return ("192.168.1.5", 12345)

                if param == "socket":
                    return sock

                assert False, param

            tr.get_extra_info = get_extra_info
            return tr, pr

        if ip == ip5:
            # Close the socket since we are not actually connecting
            # and we don't want to leak it.
            sock.close()

            connected = True
            tr = create_mocked_conn(loop)
            pr = create_mocked_conn(loop)

            def get_extra_info(param: str) -> object:
                if param == "sslcontext":
                    return True

                if param == "ssl_object":
                    s = mock.Mock()
                    s.getpeercert.return_value = b"foo"
                    return s

                assert False

            tr.get_extra_info = get_extra_info
            return tr, pr

        assert False

    with (
        mock.patch.object(
            conn,
            "_resolve_host",
            autospec=True,
            spec_set=True,
            side_effect=_resolve_host,
        ),
        mock.patch.object(
            connector_module,
            "create_connection",
            autospec=True,
            spec_set=True,
            side_effect=create_connection,
        ),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection", start_connection
        ),
    ):
        established_connection = await conn.connect(req, [], ClientTimeout())

    assert ips_tried == ips
    assert addrs_tried == [(ip, 443) for ip in ips]

    assert os_error
    assert certificate_error
    assert ssl_error
    assert fingerprint_error
    assert connected

    established_connection.close()

    await conn.close()


@pytest.mark.usefixtures("enable_cleanup_closed")
@pytest.mark.parametrize("cleanup", (True, False))
async def test_tcp_connector_fingerprint_mismatch_cleanup_closed(
    make_client_request: _RequestMaker, cleanup: bool
) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector(enable_cleanup_closed=cleanup)
    req = make_client_request(
        "GET",
        URL("https://mocked.host"),
        ssl=aiohttp.Fingerprint(hashlib.sha256(b"foo").digest()),
        loop=loop,
    )
    peer = ("192.168.1.1", 443)
    host: ResolveResult = {
        "hostname": "mocked.host",
        "host": peer[0],
        "port": peer[1],
        "family": socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }
    sock = mock.create_autospec(socket.socket, spec_set=True, instance=True)
    sock.getpeername.return_value = peer
    ssl_object = mock.create_autospec(ssl.SSLObject, spec_set=True, instance=True)
    ssl_object.getpeercert.return_value = b"not foo"
    extra_info = {
        "sslcontext": True,
        "ssl_object": ssl_object,
        "peername": peer,
        "socket": sock,
    }
    tr = mock.create_autospec(asyncio.Transport, spec_set=True, instance=True)
    tr.get_extra_info.side_effect = extra_info.__getitem__

    with (
        mock.patch.object(
            conn, "_resolve_host", autospec=True, spec_set=True, return_value=[host]
        ),
        mock.patch.object(
            connector_module,
            "create_connection",
            autospec=True,
            spec_set=True,
            return_value=(tr, create_mocked_conn(loop)),
        ),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection",
            autospec=True,
            spec_set=True,
            return_value=sock,
        ),
    ):
        with pytest.raises(aiohttp.ServerFingerprintMismatch):
            await conn.connect(req, [], ClientTimeout())

    tr.close.assert_called_once_with()
    assert conn._cleanup_closed_transports == ([tr] if cleanup else [])

    await conn.close()


@pytest.mark.skipif(
    platform.python_implementation() == "PyPy",
    reason="PyPy does not use reference counting",
)
@pytest.mark.parametrize(
    ("retry", "raised"),
    (
        pytest.param("fails", aiohttp.ClientConnectorError, id="fails"),
        pytest.param("is cancelled", asyncio.CancelledError, id="is cancelled"),
        pytest.param("succeeds", None, id="succeeds"),
    ),
)
async def test_tcp_connector_failed_attempt_error_freed_without_gc(
    make_client_request: _RequestMaker,
    retry: str,
    raised: type[BaseException] | None,
) -> None:
    """Check the error of a failed attempt is not left in a reference cycle."""
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector()
    req = make_client_request("GET", URL("http://mocked.host"), loop=loop)
    attempts = 0
    errors: list[weakref.ref[OSError]] = []

    class ConnectError(OSError):
        def __init__(self) -> None:
            super().__init__()
            errors.append(weakref.ref(self))

    hosts: list[ResolveResult] = [
        {
            "hostname": "mocked.host",
            "host": ip,
            "port": 80,
            "family": socket.AF_INET,
            "proto": 0,
            "flags": socket.AI_NUMERICHOST,
        }
        for ip in ("192.168.1.1", "192.168.1.2")
    ]

    async def start_connection(
        addr_infos: Sequence[AddrInfoType], **kwargs: object
    ) -> socket.socket:
        nonlocal attempts
        attempts += 1
        if attempts == 1 or retry == "fails":
            raise ConnectError
        if retry == "is cancelled":
            raise asyncio.CancelledError
        sock = mock.create_autospec(socket.socket, spec_set=True, instance=True)
        return sock  # type: ignore[no-any-return]

    with (
        mock.patch.object(
            conn, "_resolve_host", autospec=True, spec_set=True, return_value=hosts
        ),
        mock.patch.object(
            connector_module,
            "create_connection",
            autospec=True,
            spec_set=True,
            return_value=(create_mocked_conn(loop), create_mocked_conn(loop)),
        ),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection", start_connection
        ),
    ):
        # Only reference counting may free the errors.
        gc.disable()
        try:
            if raised is None:
                (await conn.connect(req, [], ClientTimeout())).close()
            else:
                with pytest.raises(raised):
                    await conn.connect(req, [], ClientTimeout())
            freed = [ref() is None for ref in errors]
        finally:
            gc.enable()

    assert attempts == 2
    assert freed and all(freed)

    await conn.close()


@pytest.mark.skipif(not HAS_IPV6, reason="IPv6 is not available")
@pytest.mark.parametrize(
    ("happy_eyeballs_delay"),
    [0.1, 0.25, None],
)
async def test_tcp_connector_happy_eyeballs(
    happy_eyeballs_delay: float | None, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector(happy_eyeballs_delay=happy_eyeballs_delay)

    ip1 = "dead::beef::"
    ip2 = "192.168.1.1"
    ips = [ip1, ip2]
    addrs_tried = []

    req = make_client_request(
        "GET",
        URL("https://mocked.host"),
        loop=loop,
    )

    async def _resolve_host(
        host: str, port: int, traces: object = None
    ) -> list[ResolveResult]:
        return [
            {
                "hostname": host,
                "host": ip,
                "port": port,
                "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
            for ip in ips
        ]

    os_error = False
    connected = False

    async def sock_connect(*args: tuple[str, int], **kwargs: object) -> None:
        addr = args[1]
        nonlocal os_error

        addrs_tried.append(addr)

        if addr[0] == ip1:
            os_error = True
            raise OSError

    async def create_connection(
        *args: object, sock: socket.socket | None = None, **kwargs: object
    ) -> tuple[ResponseHandler, ResponseHandler]:
        assert isinstance(sock, socket.socket)
        # Close the socket since we are not actually connecting
        # and we don't want to leak it.
        sock.close()

        nonlocal connected
        connected = True
        tr = create_mocked_conn(loop)
        pr = create_mocked_conn(loop)
        return tr, pr

    with mock.patch.object(
        conn, "_resolve_host", autospec=True, spec_set=True, side_effect=_resolve_host
    ):
        with mock.patch.object(
            conn._loop,
            "sock_connect",
            autospec=True,
            spec_set=True,
            side_effect=sock_connect,
        ):
            with mock.patch.object(
                connector_module,
                "create_connection",
                autospec=True,
                spec_set=True,
                side_effect=create_connection,
            ):
                established_connection = await conn.connect(req, [], ClientTimeout())

                assert addrs_tried == [(ip1, 443, 0, 0), (ip2, 443)]

                assert os_error
                assert connected

                established_connection.close()

    await conn.close()


@pytest.mark.skipif(not HAS_IPV6, reason="IPv6 is not available")
async def test_tcp_connector_interleave(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector(interleave=2)

    ip1 = "192.168.1.1"
    ip2 = "192.168.1.2"
    ip3 = "dead::beef::"
    ip4 = "aaaa::beef::"
    ip5 = "192.168.1.5"
    ips = [ip1, ip2, ip3, ip4, ip5]
    success_ips = []
    interleave_val = None

    req = make_client_request(
        "GET",
        URL("https://mocked.host"),
        loop=loop,
    )

    async def _resolve_host(
        host: str, port: int, traces: object = None
    ) -> list[ResolveResult]:
        return [
            {
                "hostname": host,
                "host": ip,
                "port": port,
                "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
            for ip in ips
        ]

    async def start_connection(
        addr_infos: Sequence[AddrInfoType],
        *,
        interleave: int | None = None,
        **kwargs: object,
    ) -> socket.socket:
        nonlocal interleave_val
        interleave_val = interleave
        # Mock the 4th host connecting successfully
        fourth_addr_info = addr_infos[3]
        fourth_addr_info_addr = fourth_addr_info[-1]
        mock_socket = mock.create_autospec(socket.socket, spec_set=True, instance=True)
        mock_socket.getpeername.return_value = fourth_addr_info_addr
        return mock_socket  # type: ignore[no-any-return]

    async def create_connection(
        *args: object, sock: socket.socket | None = None, **kwargs: object
    ) -> tuple[ResponseHandler, ResponseHandler]:
        assert isinstance(sock, socket.socket)
        addr_info = sock.getpeername()
        ip = addr_info[0]

        success_ips.append(ip)

        # Close the socket since we are not actually connecting
        # and we don't want to leak it.
        sock.close()
        tr = create_mocked_conn(loop)
        pr = create_mocked_conn(loop)
        return tr, pr

    with (
        mock.patch.object(
            conn,
            "_resolve_host",
            autospec=True,
            spec_set=True,
            side_effect=_resolve_host,
        ),
        mock.patch.object(
            connector_module,
            "create_connection",
            autospec=True,
            spec_set=True,
            side_effect=create_connection,
        ),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection", start_connection
        ),
    ):
        established_connection = await conn.connect(req, [], ClientTimeout())

    assert success_ips == [ip4]
    assert interleave_val == 2
    established_connection.close()

    await conn.close()


async def test_tcp_connector_family_is_respected(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector(family=socket.AF_INET)

    ip1 = "dead::beef::"
    ip2 = "192.168.1.1"
    ips = [ip1, ip2]
    addrs_tried = []

    req = make_client_request(
        "GET",
        URL("https://mocked.host"),
        loop=loop,
    )

    async def _resolve_host(
        host: str, port: int, traces: object = None
    ) -> list[ResolveResult]:
        return [
            {
                "hostname": host,
                "host": ip,
                "port": port,
                "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
            for ip in ips
        ]

    connected = False

    async def sock_connect(*args: tuple[str, int], **kwargs: object) -> None:
        addr = args[1]
        addrs_tried.append(addr)

    async def create_connection(
        *args: object, sock: socket.socket | None = None, **kwargs: object
    ) -> tuple[ResponseHandler, ResponseHandler]:
        assert isinstance(sock, socket.socket)
        # Close the socket since we are not actually connecting
        # and we don't want to leak it.
        sock.close()

        nonlocal connected
        connected = True
        tr = create_mocked_conn(loop)
        pr = create_mocked_conn(loop)
        return tr, pr

    with mock.patch.object(
        conn, "_resolve_host", autospec=True, spec_set=True, side_effect=_resolve_host
    ):
        with mock.patch.object(
            conn._loop,
            "sock_connect",
            autospec=True,
            spec_set=True,
            side_effect=sock_connect,
        ):
            with mock.patch.object(
                connector_module,
                "create_connection",
                autospec=True,
                spec_set=True,
                side_effect=create_connection,
            ):
                established_connection = await conn.connect(req, [], ClientTimeout())

                # We should only try the IPv4 address since we specified
                # the family to be AF_INET
                assert addrs_tried == [(ip2, 443)]

                assert connected

                established_connection.close()


@pytest.mark.parametrize(
    ("request_url"),
    [
        ("http://mocked.host"),
        ("https://mocked.host"),
    ],
)
async def test_tcp_connector_multiple_hosts_one_timeout(
    request_url: str, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector()

    ip1 = "192.168.1.1"
    ip2 = "192.168.1.2"
    ips = [ip1, ip2]
    ips_tried = []
    ips_success = []
    timeout_error = False
    connected = False

    req = make_client_request(
        "GET",
        URL(request_url),
        loop=loop,
    )

    async def _resolve_host(
        host: str, port: int, traces: object = None
    ) -> list[ResolveResult]:
        return [
            {
                "hostname": host,
                "host": ip,
                "port": port,
                "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
            for ip in ips
        ]

    async def start_connection(
        addr_infos: Sequence[AddrInfoType],
        *,
        interleave: int | None = None,
        **kwargs: object,
    ) -> socket.socket:
        nonlocal timeout_error

        addr_info = addr_infos[0]
        addr_info_addr = addr_info[-1]

        ip = addr_info_addr[0]
        ips_tried.append(ip)

        if ip == ip1:
            timeout_error = True
            raise TimeoutError

        if ip == ip2:
            mock_socket = mock.create_autospec(
                socket.socket, spec_set=True, instance=True
            )
            mock_socket.getpeername.return_value = addr_info_addr
            return mock_socket  # type: ignore[no-any-return]

        assert False

    async def create_connection(
        *args: object, sock: socket.socket | None = None, **kwargs: object
    ) -> tuple[ResponseHandler, ResponseHandler]:
        nonlocal connected

        assert isinstance(sock, socket.socket)
        addr_info = sock.getpeername()
        ip = addr_info[0]
        ips_success.append(ip)
        connected = True

        # Close the socket since we are not actually connecting
        # and we don't want to leak it.
        sock.close()
        tr = create_mocked_conn(loop)
        pr = create_mocked_conn(loop)
        return tr, pr

    with (
        mock.patch.object(
            conn,
            "_resolve_host",
            autospec=True,
            spec_set=True,
            side_effect=_resolve_host,
        ),
        mock.patch.object(
            connector_module,
            "create_connection",
            autospec=True,
            spec_set=True,
            side_effect=create_connection,
        ),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection", start_connection
        ),
    ):
        established_connection = await conn.connect(req, [], ClientTimeout())

    assert ips_tried == ips
    assert ips_success == [ip2]

    assert timeout_error
    assert connected

    established_connection.close()

    await conn.close()


async def test_tcp_connector_resolve_host() -> None:
    conn = aiohttp.TCPConnector(use_dns_cache=True)

    res = await conn._resolve_host("localhost", 8080)
    assert res
    for rec in res:
        if rec["family"] == socket.AF_INET:
            assert rec["host"] == "127.0.0.1"
            assert rec["hostname"] == "localhost"
            assert rec["port"] == 8080
        else:
            assert rec["family"] == socket.AF_INET6
            assert rec["hostname"] == "localhost"
            assert rec["port"] == 8080
            if platform.system() == "Darwin":
                assert rec["host"] in ("::1", "fe80::1", "fe80::1%lo0")
            else:
                assert rec["host"] == "::1"

    await conn.close()


async def test_tcp_connector_rejects_non_canonical_ipv4_alias() -> None:
    """Legacy numeric IPv4 aliases must not bypass the configured resolver."""
    calls: list[str] = []

    class _RecordingResolver(AbstractResolver):
        async def resolve(
            self,
            host: str,
            port: int = 0,
            family: socket.AddressFamily = socket.AF_INET,
        ) -> list[ResolveResult]:
            assert False

        async def close(self) -> None:
            """Close the resolver."""

    conn = aiohttp.TCPConnector(resolver=_RecordingResolver())
    for alias in ("2130706433", "017700000001", "127.1"):
        with pytest.raises(InvalidUrlClientError, match="canonical IPv4"):
            await conn._resolve_host(alias, 8080)

    # Resolver is never consulted, and a canonical IP still short-circuits it.
    assert calls == []
    res = await conn._resolve_host("127.0.0.1", 8080)
    assert res[0]["host"] == "127.0.0.1"
    assert calls == []
    await conn.close()


@pytest.fixture
def dns_response() -> Callable[[], Awaitable[list[str]]]:
    async def coro() -> list[str]:
        # simulates a network operation
        await asyncio.sleep(0)
        return ["127.0.0.1"]

    return coro


async def test_tcp_connector_dns_cache_not_expired(
    dns_response: Callable[[], Awaitable[list[str]]],
) -> None:
    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:

        mock_default_resolver = mock.create_autospec(
            AsyncResolver, instance=True, spec_set=True
        )
        mock_default_resolver.resolve.return_value = await dns_response()
        m_resolver.return_value = mock_default_resolver

        conn = aiohttp.TCPConnector(use_dns_cache=True, ttl_dns_cache=10)
        await conn._resolve_host("localhost", 8080)
        await conn._resolve_host("localhost", 8080)
        m_resolver().resolve.assert_called_once_with("localhost", 8080, family=0)

        await conn.close()


async def test_tcp_connector_dns_cache_forever(
    dns_response: Callable[[], Awaitable[list[str]]],
) -> None:
    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:
        mock_default_resolver = mock.create_autospec(
            AsyncResolver, instance=True, spec_set=True
        )
        mock_default_resolver.resolve.return_value = await dns_response()
        m_resolver.return_value = mock_default_resolver

        conn = aiohttp.TCPConnector(use_dns_cache=True, ttl_dns_cache=10)
        await conn._resolve_host("localhost", 8080)
        await conn._resolve_host("localhost", 8080)
        mock_default_resolver.resolve.assert_called_once_with(
            "localhost", 8080, family=0
        )

        await conn.close()


async def test_tcp_connector_use_dns_cache_disabled(
    dns_response: Callable[[], Awaitable[list[str]]],
) -> None:
    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:

        mock_default_resolver = mock.create_autospec(
            AsyncResolver, instance=True, spec_set=True
        )
        mock_default_resolver.resolve.side_effect = [
            await dns_response(),
            await dns_response(),
        ]
        m_resolver.return_value = mock_default_resolver

        conn = aiohttp.TCPConnector(use_dns_cache=False)

        await conn._resolve_host("localhost", 8080)
        await conn._resolve_host("localhost", 8080)
        mock_default_resolver.resolve.assert_has_calls(
            [
                mock.call("localhost", 8080, family=0),
                mock.call("localhost", 8080, family=0),
            ]
        )

        await conn.close()


async def test_tcp_connector_dns_throttle_requests(
    dns_response: Callable[[], Awaitable[list[str]]],
) -> None:
    loop = asyncio.get_running_loop()
    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:
        mock_default_resolver = mock.create_autospec(
            AbstractResolver, instance=True, spec_set=True
        )

        async def mock_resolve(*_args: object, **_kwargs: object) -> list[str]:
            return await dns_response()

        mock_default_resolver.resolve.side_effect = mock_resolve
        m_resolver.return_value = mock_default_resolver

        conn = aiohttp.TCPConnector(use_dns_cache=True, ttl_dns_cache=10)

        t = loop.create_task(conn._resolve_host("localhost", 8080))
        t2 = loop.create_task(conn._resolve_host("localhost", 8080))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        mock_default_resolver.resolve.assert_called_once_with(
            "localhost", 8080, family=0
        )
        t.cancel()
        t2.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.gather(t, t2)

        await conn.close()


async def test_tcp_connector_dns_throttle_requests_exception_spread() -> None:
    loop = asyncio.get_running_loop()
    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:
        e = Exception()

        mock_resolver_instance = mock.create_autospec(
            AbstractResolver, instance=True, spec_set=True
        )
        mock_resolver_instance.resolve.side_effect = e
        m_resolver.return_value = mock_resolver_instance

        conn = aiohttp.TCPConnector(use_dns_cache=True, ttl_dns_cache=10)

        r1 = loop.create_task(conn._resolve_host("localhost", 8080))
        r2 = loop.create_task(conn._resolve_host("localhost", 8080))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert r1.exception() == e
        assert r2.exception() == e

        await conn.close()


async def test_tcp_connector_dns_throttle_requests_cancelled_when_close(
    dns_response: Callable[[], Awaitable[list[str]]],
) -> None:
    loop = asyncio.get_running_loop()
    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:

        async def mock_resolve(*_args: object, **_kwargs: object) -> list[str]:
            return await dns_response()

        mock_default_resolver = mock.create_autospec(
            AbstractResolver, instance=True, spec_set=True
        )
        mock_default_resolver.resolve.side_effect = mock_resolve
        m_resolver.return_value = mock_default_resolver
        conn = aiohttp.TCPConnector(use_dns_cache=True, ttl_dns_cache=10)
        t = loop.create_task(conn._resolve_host("localhost", 8080))
        f = loop.create_task(conn._resolve_host("localhost", 8080))

        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await conn.close()

        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.gather(t, f)

        await conn.close()


@pytest.fixture
def dns_response_error() -> Callable[[], Awaitable[NoReturn]]:
    async def coro() -> NoReturn:
        # simulates a network operation
        await asyncio.sleep(0)
        raise socket.gaierror(-3, "Temporary failure in name resolution")

    return coro


async def test_tcp_connector_cancel_dns_error_captured(
    dns_response_error: Callable[[], Awaitable[NoReturn]],
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    exception_handler_called = False

    def exception_handler(loop: asyncio.AbstractEventLoop, context: object) -> None:
        nonlocal exception_handler_called
        exception_handler_called = True

    loop.set_exception_handler(mock.Mock(side_effect=exception_handler))

    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:
        req = make_client_request("GET", URL("http://temporary-failure:80"), loop=loop)
        conn = aiohttp.TCPConnector(
            use_dns_cache=False,
        )
        m_resolver().resolve.return_value = dns_response_error()
        m_resolver().close = mock.AsyncMock()
        f = loop.create_task(conn._create_direct_connection(req, [], ClientTimeout()))

        await asyncio.sleep(0)
        f.cancel()
        with pytest.raises(asyncio.CancelledError):
            await f

        gc.collect()
        assert exception_handler_called is False

        await conn.close()


async def test_tcp_connector_dns_tracing(
    dns_response: Callable[[], Awaitable[list[str]]],
) -> None:
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_dns_resolvehost_start = mock.AsyncMock()
    on_dns_resolvehost_end = mock.AsyncMock()
    on_dns_cache_hit = mock.AsyncMock()
    on_dns_cache_miss = mock.AsyncMock()

    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_dns_resolvehost_start.append(on_dns_resolvehost_start)
    trace_config.on_dns_resolvehost_end.append(on_dns_resolvehost_end)
    trace_config.on_dns_cache_hit.append(on_dns_cache_hit)
    trace_config.on_dns_cache_miss.append(on_dns_cache_miss)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:
        conn = aiohttp.TCPConnector(use_dns_cache=True, ttl_dns_cache=10)

        m_resolver().resolve.return_value = dns_response()
        m_resolver().close = mock.AsyncMock()

        await conn._resolve_host("localhost", 8080, traces=traces)
        on_dns_resolvehost_start.assert_called_once_with(
            session,
            trace_config_ctx,
            aiohttp.TraceDnsResolveHostStartParams("localhost"),
        )
        on_dns_resolvehost_end.assert_called_once_with(
            session, trace_config_ctx, aiohttp.TraceDnsResolveHostEndParams("localhost")
        )
        on_dns_cache_miss.assert_called_once_with(
            session, trace_config_ctx, aiohttp.TraceDnsCacheMissParams("localhost")
        )
        assert not on_dns_cache_hit.called

        await conn._resolve_host("localhost", 8080, traces=traces)
        on_dns_cache_hit.assert_called_once_with(
            session, trace_config_ctx, aiohttp.TraceDnsCacheHitParams("localhost")
        )

        await conn.close()


async def test_tcp_connector_dns_tracing_cache_disabled(
    dns_response: Callable[[], Awaitable[list[str]]],
) -> None:
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_dns_resolvehost_start = mock.AsyncMock()
    on_dns_resolvehost_end = mock.AsyncMock()

    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_dns_resolvehost_start.append(on_dns_resolvehost_start)
    trace_config.on_dns_resolvehost_end.append(on_dns_resolvehost_end)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:
        conn = aiohttp.TCPConnector(use_dns_cache=False)

        m_resolver().resolve.side_effect = [dns_response(), dns_response()]
        m_resolver().close = mock.AsyncMock()

        await conn._resolve_host("localhost", 8080, traces=traces)

        await conn._resolve_host("localhost", 8080, traces=traces)

        on_dns_resolvehost_start.assert_has_calls(
            [
                mock.call(
                    session,
                    trace_config_ctx,
                    aiohttp.TraceDnsResolveHostStartParams("localhost"),
                ),
                mock.call(
                    session,
                    trace_config_ctx,
                    aiohttp.TraceDnsResolveHostStartParams("localhost"),
                ),
            ]
        )
        on_dns_resolvehost_end.assert_has_calls(
            [
                mock.call(
                    session,
                    trace_config_ctx,
                    aiohttp.TraceDnsResolveHostEndParams("localhost"),
                ),
                mock.call(
                    session,
                    trace_config_ctx,
                    aiohttp.TraceDnsResolveHostEndParams("localhost"),
                ),
            ]
        )

        await conn.close()


async def test_tcp_connector_dns_tracing_throttle_requests(
    dns_response: Callable[[], Awaitable[list[str]]],
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_dns_cache_hit = mock.AsyncMock()
    on_dns_cache_miss = mock.AsyncMock()

    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_dns_cache_hit.append(on_dns_cache_hit)
    trace_config.on_dns_cache_miss.append(on_dns_cache_miss)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:
        conn = aiohttp.TCPConnector(use_dns_cache=True, ttl_dns_cache=10)
        m_resolver().resolve.return_value = dns_response()
        m_resolver().close = mock.AsyncMock()
        t = loop.create_task(conn._resolve_host("localhost", 8080, traces=traces))
        t1 = loop.create_task(conn._resolve_host("localhost", 8080, traces=traces))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        on_dns_cache_hit.assert_called_once_with(
            session, trace_config_ctx, aiohttp.TraceDnsCacheHitParams("localhost")
        )
        on_dns_cache_miss.assert_called_once_with(
            session, trace_config_ctx, aiohttp.TraceDnsCacheMissParams("localhost")
        )
        t.cancel()
        t1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.gather(t, t1)

        await conn.close()


async def test_tcp_connector_close_resolver() -> None:
    m_resolver = mock.create_autospec(AbstractResolver, instance=True, spec_set=True)
    with mock.patch("aiohttp.connector.DefaultResolver", return_value=m_resolver):
        conn = aiohttp.TCPConnector(use_dns_cache=True, ttl_dns_cache=10)
        await conn.close()
        m_resolver.close.assert_awaited_once()


async def test_dns_error(make_client_request: _RequestMaker) -> None:
    connector = aiohttp.TCPConnector()
    with mock.patch.object(
        connector,
        "_resolve_host",
        autospec=True,
        spec_set=True,
        side_effect=OSError("dont take it serious"),
    ):
        req = make_client_request(
            "GET", URL("http://www.python.org"), loop=asyncio.get_running_loop()
        )

        with pytest.raises(aiohttp.ClientConnectorError):
            await connector.connect(req, [], ClientTimeout())

    await connector.close()


async def test_get_pop_empty_conns(key: ConnectionKey) -> None:
    # see issue #473
    conn = aiohttp.BaseConnector()
    assert await conn._get(key, []) is None
    assert not conn._conns

    await conn.close()


async def test_release_close_do_not_add_to_pool(key: ConnectionKey) -> None:
    # see issue #473
    conn = aiohttp.BaseConnector()

    proto = create_mocked_conn(asyncio.get_running_loop(), should_close=True)

    conn._acquired.add(proto)
    conn._release(key, proto)
    assert not conn._conns

    await conn.close()


async def test_release_close_do_not_delete_existing_connections(
    key: ConnectionKey,
) -> None:
    loop = asyncio.get_running_loop()
    proto1 = create_mocked_conn(loop)

    conn = aiohttp.BaseConnector()
    conn._conns[key] = deque([(proto1, 1)])

    proto = create_mocked_conn(loop, should_close=True)
    conn._acquired.add(proto)
    conn._release(key, proto)
    assert conn._conns[key] == deque([(proto1, 1)])
    assert proto.close.called
    await conn.close()


async def test_release_not_started(key: ConnectionKey) -> None:
    conn = aiohttp.BaseConnector()
    proto = create_mocked_conn(should_close=False)
    conn._acquired.add(proto)
    conn._release(key, proto)
    # assert conn._conns == {key: [(proto, 10)]}
    rec = conn._conns[key]
    assert rec[0][0] == proto
    assert rec[0][1] == pytest.approx(asyncio.get_running_loop().time(), abs=0.05)
    assert not proto.close.called
    await conn.close()


async def test_release_not_opened(key: ConnectionKey) -> None:
    conn = aiohttp.BaseConnector()

    proto = create_mocked_conn(asyncio.get_running_loop())
    conn._acquired.add(proto)
    conn._release(key, proto)
    assert proto.close.called

    await conn.close()


async def test_connect(key: ConnectionKey, make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://localhost:80"), loop=loop)

    conn = aiohttp.BaseConnector()
    conn._conns[key] = deque([(proto, loop.time())])
    with mock.patch.object(conn, "_create_connection", create_mocked_conn(loop)) as m:
        m.return_value = loop.create_future()
        m.return_value.set_result(proto)

        connection = await conn.connect(req, [], ClientTimeout())
        assert not m.called
        assert connection._protocol is proto
        assert connection.transport is proto.transport
        assert isinstance(connection, Connection)
        connection.close()

    await conn.close()


async def test_connect_tracing(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_connection_create_start = mock.AsyncMock()
    on_connection_create_end = mock.AsyncMock()

    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_create_start.append(on_connection_create_start)
    trace_config.on_connection_create_end.append(on_connection_create_end)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://host:80"), loop=loop)

    conn = aiohttp.BaseConnector()
    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        conn2 = await conn.connect(req, traces, ClientTimeout())
        conn2.release()

        on_connection_create_start.assert_called_with(
            session, trace_config_ctx, aiohttp.TraceConnectionCreateStartParams()
        )
        on_connection_create_end.assert_called_with(
            session, trace_config_ctx, aiohttp.TraceConnectionCreateEndParams()
        )


@pytest.mark.parametrize(
    "signal",
    [
        "on_connection_create_start",
        "on_connection_create_end",
    ],
)
@pytest.mark.parametrize(
    ("scheme", "is_ssl"),
    [("http", False), ("https", True)],
)
async def test_exception_during_connetion_create_tracing(
    signal: str, scheme: str, is_ssl: bool, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_signal = mock.AsyncMock(side_effect=asyncio.CancelledError)
    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    getattr(trace_config, signal).append(on_signal)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True
    proto.transport.get_extra_info.return_value = object() if is_ssl else None

    req = make_client_request("GET", URL(f"{scheme}://host:80"), loop=loop)
    key = req.connection_key
    with mock.patch.object(aiohttp.connector, "NEEDS_CLEANUP_CLOSED", True):
        conn = aiohttp.BaseConnector(enable_cleanup_closed=is_ssl)
    assert not conn._acquired
    assert key not in conn._acquired_per_host

    with (
        pytest.raises(asyncio.CancelledError),
        mock.patch.object(
            conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
        ),
    ):
        await conn.connect(req, traces, ClientTimeout())

    assert not conn._acquired
    assert key not in conn._acquired_per_host
    if signal == "on_connection_create_end":
        # The connection was created before the trace failed, it must be closed.
        proto.close.assert_called_once_with()
        if is_ssl:
            assert conn._cleanup_closed_transports == [proto.transport]
        else:
            assert not conn._cleanup_closed_transports
    else:
        proto.close.assert_not_called()
        assert not conn._cleanup_closed_transports


async def test_exception_during_connection_create_tracing_after_close(
    make_client_request: _RequestMaker,
) -> None:
    # A connector closed while the create-end trace is still running cannot
    # abort queued SSL transports anymore, so the handler must abort directly.
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_signal = mock.AsyncMock(side_effect=asyncio.CancelledError)
    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_create_end.append(on_signal)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True
    proto.transport.get_extra_info.return_value = object()

    req = make_client_request("GET", URL("https://host:80"), loop=loop)
    with mock.patch.object(aiohttp.connector, "NEEDS_CLEANUP_CLOSED", True):
        conn = aiohttp.BaseConnector(enable_cleanup_closed=True)
    conn._closed = True

    with (
        pytest.raises(asyncio.CancelledError),
        mock.patch.object(
            conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
        ),
    ):
        await conn.connect(req, traces, ClientTimeout())

    # with the connector closed, _release_acquired intentionally leaves the
    # bookkeeping to close(); only the transport state matters here
    proto.close.assert_called_once_with()
    proto.transport.abort.assert_called_once_with()
    assert not conn._cleanup_closed_transports


async def test_exception_during_connection_create_tracing_cleanup_disabled(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_signal = mock.AsyncMock(side_effect=asyncio.CancelledError)
    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_create_end.append(on_signal)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True
    proto.transport.get_extra_info.return_value = object()

    req = make_client_request("GET", URL("https://host:80"), loop=loop)
    with mock.patch.object(aiohttp.connector, "NEEDS_CLEANUP_CLOSED", True):
        conn = aiohttp.BaseConnector(enable_cleanup_closed=False)

    with (
        pytest.raises(asyncio.CancelledError),
        mock.patch.object(
            conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
        ),
    ):
        await conn.connect(req, traces, ClientTimeout())

    proto.close.assert_called_once_with()
    assert not conn._cleanup_closed_transports


async def test_exception_during_connection_create_tracing_extra_info_error(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_signal = mock.AsyncMock(side_effect=asyncio.CancelledError)
    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_create_end.append(on_signal)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True
    proto.transport.get_extra_info.side_effect = AttributeError("disconnected")

    req = make_client_request("GET", URL("https://host:80"), loop=loop)
    with mock.patch.object(aiohttp.connector, "NEEDS_CLEANUP_CLOSED", True):
        conn = aiohttp.BaseConnector(enable_cleanup_closed=True)

    try:
        with (
            pytest.raises(asyncio.CancelledError),
            mock.patch.object(
                conn,
                "_create_connection",
                autospec=True,
                spec_set=True,
                return_value=proto,
            ),
        ):
            await conn.connect(req, traces, ClientTimeout())

        proto.close.assert_called_once_with()
        assert not conn._cleanup_closed_transports
    finally:
        await conn.close()


async def test_exception_during_connection_queued_tracing(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_signal = mock.AsyncMock(side_effect=asyncio.CancelledError)
    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_queued_start.append(on_signal)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://host:80"), loop=loop)
    key = req.connection_key
    conn = aiohttp.BaseConnector(limit=1)
    assert not conn._acquired
    assert key not in conn._acquired_per_host

    with (
        pytest.raises(asyncio.CancelledError),
        mock.patch.object(
            conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
        ),
    ):
        resp1 = await conn.connect(req, traces, ClientTimeout())
        assert resp1
        # 2nd connect request will be queued
        await conn.connect(req, traces, ClientTimeout())

    resp1.close()
    assert not conn._waiters
    assert not conn._acquired
    assert key not in conn._acquired_per_host

    await conn.close()


@pytest.mark.parametrize(
    ("scheme", "is_ssl"),
    [("http", False), ("https", True)],
)
async def test_exception_during_connection_reuse_tracing(
    scheme: str, is_ssl: bool, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_signal = mock.AsyncMock(side_effect=asyncio.CancelledError)
    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_reuseconn.append(on_signal)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True
    proto.transport.get_extra_info.return_value = object() if is_ssl else None

    req = make_client_request("GET", URL(f"{scheme}://host:80"), loop=loop)
    key = req.connection_key
    with mock.patch.object(aiohttp.connector, "NEEDS_CLEANUP_CLOSED", True):
        conn = aiohttp.BaseConnector(enable_cleanup_closed=is_ssl)
    assert not conn._acquired
    assert key not in conn._acquired_per_host

    with (
        pytest.raises(asyncio.CancelledError),
        mock.patch.object(
            conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
        ),
    ):
        resp = await conn.connect(req, traces, ClientTimeout())
        with mock.patch.object(resp.protocol, "should_close", False):
            resp.release()
        assert not conn._acquired
        assert key not in conn._acquired_per_host
        assert key in conn._conns

        await conn.connect(req, traces, ClientTimeout())

    assert not conn._acquired
    assert key not in conn._acquired_per_host
    # The pooled connection that failed to be reused must be closed.
    proto.close.assert_called_once_with()
    if is_ssl:
        assert conn._cleanup_closed_transports == [proto.transport]
    else:
        assert not conn._cleanup_closed_transports


async def test_exception_during_connection_reuse_tracing_after_close(
    make_client_request: _RequestMaker,
) -> None:
    # BaseConnector.close() clears proto.transport while cancelling the callback;
    # cleanup must not replace CancelledError with AttributeError.
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()

    async def cancel_after_close(*_args: object) -> NoReturn:
        await conn.close()
        raise asyncio.CancelledError

    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_reuseconn.append(cancel_after_close)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    transport = proto.transport
    proto.is_connected.return_value = True
    proto.close.side_effect = lambda: setattr(proto, "transport", None)

    req = make_client_request("GET", URL("https://host:80"), loop=loop)
    with mock.patch.object(aiohttp.connector, "NEEDS_CLEANUP_CLOSED", True):
        conn = aiohttp.BaseConnector(enable_cleanup_closed=True)

    with (
        pytest.raises(asyncio.CancelledError),
        mock.patch.object(
            conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
        ),
    ):
        resp = await conn.connect(req, traces, ClientTimeout())
        with mock.patch.object(resp.protocol, "should_close", False):
            resp.release()
        await conn.connect(req, traces, ClientTimeout())

    assert proto.close.call_count >= 1
    transport.abort.assert_not_called()
    assert not conn._cleanup_closed_transports


async def test_cancellation_during_waiting_for_free_connection(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    waiter_wait_stated_future = loop.create_future()

    async def on_connection_queued_start(*args: object, **kwargs: object) -> None:
        waiter_wait_stated_future.set_result(None)

    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_queued_start.append(on_connection_queued_start)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://host:80"), loop=loop)
    key = req.connection_key
    conn = aiohttp.BaseConnector(limit=1)
    assert not conn._acquired
    assert key not in conn._acquired_per_host

    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        resp1 = await conn.connect(req, traces, ClientTimeout())
        assert resp1
        # 2nd connect request will be queued
        task = asyncio.create_task(conn.connect(req, traces, ClientTimeout()))
        await waiter_wait_stated_future
        list(conn._waiters[key])[0].cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    resp1.close()
    assert not conn._waiters
    assert not conn._acquired
    assert key not in conn._acquired_per_host


async def test_close_during_connect(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    fut = loop.create_future()
    req = make_client_request("GET", URL("http://host:80"), loop=loop)

    conn = aiohttp.BaseConnector()
    with mock.patch.object(conn, "_create_connection", lambda *args: fut):
        task = loop.create_task(conn.connect(req, [], ClientTimeout()))
        await asyncio.sleep(0)
        await conn.close()

        fut.set_result(proto)
        with pytest.raises(aiohttp.ClientConnectionError):
            await task

        assert proto.close.called


@pytest.mark.usefixtures("enable_cleanup_closed")
async def test_ctor_cleanup() -> None:
    loop = mock.Mock()
    loop.time.return_value = 1.5
    conn = aiohttp.BaseConnector(keepalive_timeout=10, enable_cleanup_closed=True)
    assert conn._cleanup_handle is None
    assert conn._cleanup_closed_handle is not None

    await conn.close()


async def test_cleanup(key: ConnectionKey) -> None:
    # The test sets the clock to 300s. It starts with 2 connections in the
    # pool. The first connection has use time of 10s. When cleanup reaches it,
    # it computes the deadline = 300 - 15.0 = 285.0 (15s being the default
    # keep-alive timeout value), then checks that it's overdue because
    # 10 - 285.0 < 0, and releases it since it's in connected state. The second
    # connection, though, is in disconnected state so it doesn't bother to
    # check if it's past due and closes the underlying transport.

    m1 = mock.Mock()
    m2 = mock.Mock()
    m1.is_connected.return_value = True
    m2.is_connected.return_value = False
    testset: defaultdict[ConnectionKey, deque[tuple[ResponseHandler, float]]] = (
        defaultdict(deque)
    )
    testset[key] = deque([(m1, 10), (m2, 300)])

    loop = mock.Mock()
    loop.time.return_value = 300
    async with aiohttp.BaseConnector() as conn:
        conn._loop = loop
        conn._conns = testset
        existing_handle = conn._cleanup_handle = mock.Mock()

        with mock.patch("aiohttp.connector.monotonic", return_value=300):
            conn._cleanup()
        assert existing_handle.cancel.called
        assert conn._conns == {}
        assert conn._cleanup_handle is None


@pytest.mark.usefixtures("enable_cleanup_closed")
async def test_cleanup_close_ssl_transport(
    ssl_key: ConnectionKey,
) -> None:
    proto = create_mocked_conn(asyncio.get_running_loop())
    transport = proto.transport
    testset: defaultdict[ConnectionKey, deque[tuple[ResponseHandler, float]]] = (
        defaultdict(deque)
    )
    testset[ssl_key] = deque([(proto, 10)])

    loop = mock.Mock()
    new_time = asyncio.get_running_loop().time() + 300
    loop.time.return_value = new_time
    conn = aiohttp.BaseConnector(enable_cleanup_closed=True)
    conn._loop = loop
    conn._conns = testset
    existing_handle = conn._cleanup_handle = mock.Mock()

    with mock.patch("aiohttp.connector.monotonic", return_value=new_time):
        conn._cleanup()
    assert existing_handle.cancel.called
    assert conn._conns == {}
    assert conn._cleanup_closed_transports == [transport]

    await conn.close()
    await asyncio.sleep(0)  # Give cleanup a chance to close transports


async def test_cleanup2(key: ConnectionKey) -> None:
    m = create_mocked_conn()
    m.is_connected.return_value = True
    testset: defaultdict[ConnectionKey, deque[tuple[ResponseHandler, float]]] = (
        defaultdict(deque)
    )
    testset[key] = deque([(m, 300)])

    conn = aiohttp.BaseConnector(keepalive_timeout=10)
    conn._loop = mock.Mock()
    conn._loop.time.return_value = 300
    with mock.patch("aiohttp.connector.monotonic", return_value=300):
        conn._conns = testset
        conn._cleanup()
    assert conn._conns == testset

    assert conn._cleanup_handle is not None
    conn._loop.call_at.assert_called_with(310, mock.ANY, mock.ANY)
    await conn.close()


async def test_cleanup3(key: ConnectionKey) -> None:
    loop = asyncio.get_running_loop()
    m = create_mocked_conn(loop)
    m.is_connected.return_value = True
    testset: defaultdict[ConnectionKey, deque[tuple[ResponseHandler, float]]] = (
        defaultdict(deque)
    )
    testset[key] = deque([(m, 290.1), (create_mocked_conn(loop), 305.1)])

    conn = aiohttp.BaseConnector(keepalive_timeout=10)
    conn._loop = mock.Mock()
    conn._loop.time.return_value = 308.5
    conn._conns = testset

    with mock.patch("aiohttp.connector.monotonic", return_value=308.5):
        conn._cleanup()

    assert conn._conns == {key: deque([testset[key][1]])}

    assert conn._cleanup_handle is not None
    conn._loop.call_at.assert_called_with(319, mock.ANY, mock.ANY)
    await conn.close()


@pytest.mark.usefixtures("enable_cleanup_closed")
async def test_cleanup_closed(mocker: MockerFixture) -> None:
    m = mocker.spy(asyncio.get_running_loop(), "call_at")
    conn = aiohttp.BaseConnector(enable_cleanup_closed=True)

    tr = mock.Mock()
    conn._cleanup_closed_handle = cleanup_closed_handle = mock.Mock()
    conn._cleanup_closed_transports = [tr]
    conn._cleanup_closed()
    assert tr.abort.called
    assert not conn._cleanup_closed_transports
    assert m.called
    assert cleanup_closed_handle.cancel.called

    await conn.close()


async def test_cleanup_closed_is_noop_on_fixed_cpython() -> None:
    """Ensure that enable_cleanup_closed is a noop on fixed Python versions."""
    with (
        mock.patch("aiohttp.connector.NEEDS_CLEANUP_CLOSED", False),
        pytest.warns(DeprecationWarning, match="cleanup_closed ignored"),
    ):
        conn = aiohttp.BaseConnector(enable_cleanup_closed=True)
        assert conn._cleanup_closed_disabled is True


async def test_cleanup_closed_disabled(mocker: MockerFixture) -> None:
    conn = aiohttp.BaseConnector(enable_cleanup_closed=False)

    tr = mock.Mock()
    conn._cleanup_closed_transports = [tr]
    conn._cleanup_closed()
    assert tr.abort.called
    assert not conn._cleanup_closed_transports

    await conn.close()


async def test_tcp_connector_ctor() -> None:
    conn = aiohttp.TCPConnector()
    assert conn._ssl is True

    assert conn.use_dns_cache
    assert conn.family == 0

    await conn.close()


async def test_tcp_connector_ssl_shutdown_timeout() -> None:
    # Test default value (no warning expected)
    conn = aiohttp.TCPConnector()
    assert conn._ssl_shutdown_timeout == 0
    await conn.close()

    # Test custom value - expect deprecation warning
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=1.0)
    assert conn._ssl_shutdown_timeout == 1.0
    await conn.close()

    # Test None value - expect deprecation warning
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=None)
    assert conn._ssl_shutdown_timeout is None
    await conn.close()


async def test_tcp_connector_ssl_shutdown_timeout_passed_to_create_connection(
    start_connection: mock.AsyncMock, make_client_request: _RequestMaker
) -> None:
    # Test that ssl_shutdown_timeout is passed to create_connection for SSL connections
    loop = asyncio.get_running_loop()
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=2.5)

    with mock.patch.object(
        connector_module, "create_connection", autospec=True, spec_set=True
    ) as create_connection:
        create_connection.return_value = mock.Mock(), mock.Mock()

        req = make_client_request("GET", URL("https://127.0.0.1"), loop=loop)

        with closing(await conn.connect(req, [], ClientTimeout())):
            assert create_connection.call_args.kwargs["ssl_shutdown_timeout"] == 2.5

    await conn.close()

    # Test with None value
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=None)

    with mock.patch.object(
        connector_module, "create_connection", autospec=True, spec_set=True
    ) as create_connection:
        create_connection.return_value = mock.Mock(), mock.Mock()

        req = make_client_request("GET", URL("https://127.0.0.1"), loop=loop)

        with closing(await conn.connect(req, [], ClientTimeout())):
            # When ssl_shutdown_timeout is None, it should not be in kwargs
            assert "ssl_shutdown_timeout" not in create_connection.call_args.kwargs

    await conn.close()

    # Test that ssl_shutdown_timeout is NOT passed for non-SSL connections
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=2.5)

    with mock.patch.object(
        connector_module, "create_connection", autospec=True, spec_set=True
    ) as create_connection:
        create_connection.return_value = mock.Mock(), mock.Mock()

        req = make_client_request("GET", URL("http://127.0.0.1"), loop=loop)

        with closing(await conn.connect(req, [], ClientTimeout())):
            # For non-SSL connections, ssl_shutdown_timeout should not be passed
            assert "ssl_shutdown_timeout" not in create_connection.call_args.kwargs

    await conn.close()


async def test_tcp_connector_close_abort_ssl_when_shutdown_timeout_zero() -> None:
    """Test that close() uses abort() for SSL connections when ssl_shutdown_timeout=0."""
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=0)

    # Create a mock SSL protocol
    proto = mock.create_autospec(ResponseHandler, instance=True)
    proto.closed = None

    # Create mock SSL transport
    transport = mock.Mock()
    transport.get_extra_info.return_value = mock.Mock()  # Returns SSL context
    transport.is_closing.return_value = False
    proto.transport = transport

    # Add the protocol to acquired connections
    conn._acquired.add(proto)

    # Close the connector
    await conn.close()

    # Verify abort was called instead of close for SSL connection
    proto.abort.assert_called_once()
    proto.close.assert_not_called()


async def test_tcp_connector_close_doesnt_abort_non_ssl_when_shutdown_timeout_zero() -> (
    None
):
    """Test that close() still uses close() for non-SSL connections even when ssl_shutdown_timeout=0."""
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=0)

    # Create a mock non-SSL protocol
    proto = mock.create_autospec(ResponseHandler, instance=True)
    proto.closed = None

    # Create mock non-SSL transport
    transport = mock.Mock()
    transport.get_extra_info.return_value = None  # No SSL context
    transport.is_closing.return_value = False
    proto.transport = transport

    # Add the protocol to acquired connections
    conn._acquired.add(proto)

    # Close the connector
    await conn.close()

    # Verify close was called for non-SSL connection
    proto.close.assert_called_once()
    proto.abort.assert_not_called()


async def test_tcp_connector_ssl_shutdown_timeout_zero_not_passed(
    start_connection: mock.AsyncMock, make_client_request: _RequestMaker
) -> None:
    """Test that ssl_shutdown_timeout=0 is NOT passed to create_connection."""
    loop = asyncio.get_running_loop()
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=0)

    with mock.patch.object(
        connector_module, "create_connection", autospec=True, spec_set=True
    ) as create_connection:
        create_connection.return_value = mock.Mock(), mock.Mock()

        # Test with HTTPS
        req = make_client_request("GET", URL("https://127.0.0.1"), loop=loop)
        with closing(await conn.connect(req, [], ClientTimeout())):
            # Verify ssl_shutdown_timeout was NOT passed
            assert "ssl_shutdown_timeout" not in create_connection.call_args.kwargs

        # Test with HTTP (should not have ssl_shutdown_timeout anyway)
        req = make_client_request("GET", URL("http://127.0.0.1"), loop=loop)
        with closing(await conn.connect(req, [], ClientTimeout())):
            assert "ssl_shutdown_timeout" not in create_connection.call_args.kwargs

    await conn.close()


async def test_tcp_connector_ssl_shutdown_timeout_nonzero_passed(
    start_connection: mock.AsyncMock, make_client_request: _RequestMaker
) -> None:
    """Test that non-zero ssl_shutdown_timeout IS passed to create_connection on Python 3.11+."""
    loop = asyncio.get_running_loop()
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=5.0)

    with mock.patch.object(
        connector_module, "create_connection", autospec=True, spec_set=True
    ) as create_connection:
        create_connection.return_value = mock.Mock(), mock.Mock()

        # Test with HTTPS
        req = make_client_request("GET", URL("https://127.0.0.1"), loop=loop)
        with closing(await conn.connect(req, [], ClientTimeout())):
            # Verify ssl_shutdown_timeout WAS passed
            assert create_connection.call_args.kwargs["ssl_shutdown_timeout"] == 5.0

        # Test with HTTP (should not have ssl_shutdown_timeout)
        req = make_client_request("GET", URL("http://127.0.0.1"), loop=loop)
        with closing(await conn.connect(req, [], ClientTimeout())):
            assert "ssl_shutdown_timeout" not in create_connection.call_args.kwargs

    await conn.close()


async def test_tcp_connector_close_abort_ssl_connections_in_conns() -> None:
    """Test that SSL connections in _conns are aborted when ssl_shutdown_timeout=0."""
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=0)

    # Create mock SSL protocol
    proto = mock.create_autospec(ResponseHandler, instance=True)
    proto.closed = None

    # Create mock SSL transport
    transport = mock.Mock()
    transport.get_extra_info.return_value = mock.Mock()  # Returns SSL context
    proto.transport = transport

    # Add the protocol to _conns
    key = ConnectionKey("host", 443, True, True, None, None)
    conn._conns[key] = deque([(proto, asyncio.get_running_loop().time())])

    # Close the connector
    await conn.close()

    # Verify abort was called for SSL connection
    proto.abort.assert_called_once()
    proto.close.assert_not_called()


async def test_tcp_connector_allowed_protocols() -> None:
    conn = aiohttp.TCPConnector()
    assert conn.allowed_protocol_schema_set == {"", "tcp", "http", "https", "ws", "wss"}


async def test_start_tls_exception_with_ssl_shutdown_timeout_zero() -> None:
    """Test _start_tls_connection exception handling with ssl_shutdown_timeout=0."""
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=0)

    underlying_transport = mock.Mock()
    req = mock.Mock()
    req.server_hostname = None
    req.host = "example.com"
    req.is_ssl = mock.Mock(return_value=True)

    # Patch _get_ssl_context to return a valid context and make start_tls fail
    with (
        mock.patch.object(
            conn, "_get_ssl_context", return_value=ssl.create_default_context()
        ),
        mock.patch.object(
            connector_module, "start_tls", side_effect=OSError("TLS failed")
        ),
    ):
        with pytest.raises(OSError):
            await conn._start_tls_connection(underlying_transport, req, ClientTimeout())

    # Should abort, not close
    underlying_transport.abort.assert_called_once()
    underlying_transport.close.assert_not_called()


async def test_start_tls_exception_with_ssl_shutdown_timeout_nonzero() -> None:
    """Test _start_tls_connection exception handling with ssl_shutdown_timeout>0."""
    with pytest.warns(
        DeprecationWarning, match="ssl_shutdown_timeout parameter is deprecated"
    ):
        conn = aiohttp.TCPConnector(ssl_shutdown_timeout=1.0)

    underlying_transport = mock.Mock()
    req = mock.Mock()
    req.server_hostname = None
    req.host = "example.com"
    req.is_ssl = mock.Mock(return_value=True)

    # Patch _get_ssl_context to return a valid context and make start_tls fail
    with (
        mock.patch.object(
            conn, "_get_ssl_context", return_value=ssl.create_default_context()
        ),
        mock.patch.object(
            connector_module, "start_tls", side_effect=OSError("TLS failed")
        ),
    ):
        with pytest.raises(OSError):
            await conn._start_tls_connection(underlying_transport, req, ClientTimeout())

    # Should close, not abort
    underlying_transport.close.assert_called_once()
    underlying_transport.abort.assert_not_called()


async def test_start_tls_connection_returns_none(
    make_client_request: _RequestMaker,
) -> None:
    """A transport closed before the upgrade makes start_tls() return None."""
    loop = asyncio.get_running_loop()
    conn = aiohttp.TCPConnector()
    req = make_client_request("GET", URL("https://example.com"), loop=loop)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        transport, _ = await loop.create_connection(
            asyncio.Protocol, *listener.getsockname()
        )
    transport.close()

    # start_tls() returns None on asyncio, but not on aiofastnet.
    with mock.patch.object(connector_module, "aiofastnet", None):
        with pytest.raises(aiohttp.ClientConnectorError) as exc_info:
            await conn._start_tls_connection(transport, req, ClientTimeout())

    assert "Failed to start TLS" in exc_info.value.os_error.args[0]

    await conn.close()


def test_client_timeout_total_zero_raises() -> None:
    """Test that ClientTimeout(total=0) raises ValueError.

    Related to https://github.com/aio-libs/aiohttp/issues/11859
    Using total=0 to disable timeouts is no longer supported in v4,
    use None instead.
    """
    with pytest.raises(ValueError, match="total timeout must be a positive number"):
        ClientTimeout(total=0)


def test_client_timeout_total_none_is_valid() -> None:
    """Test that ClientTimeout(total=None) is still valid for disabling timeouts."""
    timeout = ClientTimeout(total=None)
    assert timeout.total is None


async def test_invalid_ssl_param() -> None:
    with pytest.raises(TypeError):
        aiohttp.TCPConnector(ssl=object())  # type: ignore[arg-type]


async def test_tcp_connector_ctor_fingerprint_valid() -> None:
    valid = aiohttp.Fingerprint(hashlib.sha256(b"foo").digest())
    with pytest.warns(DeprecationWarning, match="ssl parameter is deprecated"):
        conn = aiohttp.TCPConnector(ssl=valid)
    assert conn._ssl is valid

    await conn.close()


async def test_tcp_connector_ssl_deprecated() -> None:
    with pytest.warns(
        DeprecationWarning,
        match="ssl parameter is deprecated since 4.0 and scheduled for removal in 5.0",
    ):
        conn = aiohttp.TCPConnector(ssl=False)
    assert conn._ssl is False

    await conn.close()


async def test_tcp_connector_ssl_default_not_deprecated() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        conn = aiohttp.TCPConnector()
    assert conn._ssl is True

    await conn.close()


async def test_tcp_connector_fingerprint_from_deprecated_ssl_param() -> None:
    """The deprecated connector-level ssl is still used when the request has none."""
    fingerprint = aiohttp.Fingerprint(hashlib.sha256(b"foo").digest())
    with pytest.warns(DeprecationWarning, match="ssl parameter is deprecated"):
        conn = aiohttp.TCPConnector(ssl=fingerprint)
    req = mock.Mock()
    req.ssl = True
    assert conn._get_fingerprint(req) is fingerprint

    await conn.close()


async def test_insecure_fingerprint_md5() -> None:
    with pytest.raises(ValueError):
        aiohttp.TCPConnector(ssl=aiohttp.Fingerprint(hashlib.md5(b"foo").digest()))


async def test_insecure_fingerprint_sha1() -> None:
    with pytest.raises(ValueError):
        aiohttp.TCPConnector(ssl=aiohttp.Fingerprint(hashlib.sha1(b"foo").digest()))


async def test_tcp_connector_clear_dns_cache() -> None:
    conn = aiohttp.TCPConnector()
    h1: ResolveResult = {
        "hostname": "a",
        "host": "127.0.0.1",
        "port": 80,
        "family": socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }
    h2: ResolveResult = {
        "hostname": "a",
        "host": "127.0.0.1",
        "port": 80,
        "family": socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }
    hosts = [h1, h2]
    conn._cached_hosts.add(("localhost", 123), hosts)
    conn._cached_hosts.add(("localhost", 124), hosts)
    conn.clear_dns_cache("localhost", 123)
    with pytest.raises(KeyError):
        conn._cached_hosts.next_addrs(("localhost", 123))

    assert conn._cached_hosts.next_addrs(("localhost", 124)) == hosts

    # Remove removed element is OK
    conn.clear_dns_cache("localhost", 123)
    with pytest.raises(KeyError):
        conn._cached_hosts.next_addrs(("localhost", 123))

    conn.clear_dns_cache()
    with pytest.raises(KeyError):
        conn._cached_hosts.next_addrs(("localhost", 124))

    await conn.close()


async def test_tcp_connector_clear_dns_cache_bad_args() -> None:
    conn = aiohttp.TCPConnector()
    with pytest.raises(ValueError):
        conn.clear_dns_cache("localhost")

    await conn.close()


async def test___get_ssl_context1() -> None:
    conn = aiohttp.TCPConnector()
    req = mock.Mock()
    req.is_ssl.return_value = False
    assert conn._get_ssl_context(req) is None

    await conn.close()


async def test___get_ssl_context2() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    conn = aiohttp.TCPConnector()
    req = mock.Mock()
    req.is_ssl.return_value = True
    req.ssl = ctx
    assert conn._get_ssl_context(req) is ctx

    await conn.close()


async def test___get_ssl_context3() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with pytest.warns(DeprecationWarning, match="ssl parameter is deprecated"):
        conn = aiohttp.TCPConnector(ssl=ctx)
    req = mock.Mock()
    req.is_ssl.return_value = True
    req.ssl = True
    assert conn._get_ssl_context(req) is ctx

    await conn.close()


async def test___get_ssl_context4() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with pytest.warns(DeprecationWarning, match="ssl parameter is deprecated"):
        conn = aiohttp.TCPConnector(ssl=ctx)
    req = mock.Mock()
    req.is_ssl.return_value = True
    req.ssl = False
    assert conn._get_ssl_context(req) is _SSL_CONTEXT_UNVERIFIED

    await conn.close()


async def test___get_ssl_context5() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with pytest.warns(DeprecationWarning, match="ssl parameter is deprecated"):
        conn = aiohttp.TCPConnector(ssl=ctx)
    req = mock.Mock()
    req.is_ssl.return_value = True
    req.ssl = aiohttp.Fingerprint(hashlib.sha256(b"1").digest())
    assert conn._get_ssl_context(req) is _SSL_CONTEXT_UNVERIFIED

    await conn.close()


async def test___get_ssl_context6() -> None:
    conn = aiohttp.TCPConnector()
    req = mock.Mock()
    req.is_ssl.return_value = True
    req.ssl = True
    assert conn._get_ssl_context(req) is _SSL_CONTEXT_VERIFIED

    await conn.close()


async def test_ssl_context_once() -> None:
    """Test the ssl context is created only once and shared between connectors."""
    conn1 = aiohttp.TCPConnector()
    conn2 = aiohttp.TCPConnector()
    conn3 = aiohttp.TCPConnector()

    req = mock.Mock()
    req.is_ssl.return_value = True
    req.ssl = True
    assert conn1._get_ssl_context(req) is _SSL_CONTEXT_VERIFIED
    assert conn2._get_ssl_context(req) is _SSL_CONTEXT_VERIFIED
    assert conn3._get_ssl_context(req) is _SSL_CONTEXT_VERIFIED


async def test_close_twice(key: ConnectionKey) -> None:
    proto: ResponseHandler = create_mocked_conn(asyncio.get_running_loop())

    conn = aiohttp.BaseConnector()
    conn._conns[key] = deque([(proto, 0)])
    await conn.close()

    assert not conn._conns
    assert proto.close.called  # type: ignore[attr-defined]
    assert conn.closed

    conn._conns = "Invalid"  # type: ignore[assignment]  # fill with garbage
    await conn.close()
    assert conn.closed


async def test_close_cancels_cleanup_handle(key: ConnectionKey) -> None:
    conn = aiohttp.BaseConnector()
    conn._release(key, create_mocked_conn(should_close=False))
    assert conn._cleanup_handle is not None
    await conn.close()
    assert conn._cleanup_handle is None


async def test_close_cancels_resolve_host(make_client_request: _RequestMaker) -> None:
    cancelled = False

    async def delay_resolve(*args: object, **kwargs: object) -> None:
        """Delay resolve() task in order to test cancellation."""
        nonlocal cancelled
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled = True
            raise

    conn = aiohttp.TCPConnector()
    req = make_client_request(
        "GET",
        URL("http://localhost:80"),
        loop=asyncio.get_running_loop(),
        response_class=mock.Mock(),
    )
    with mock.patch.object(conn._resolver, "resolve", delay_resolve):
        t = asyncio.create_task(conn.connect(req, [], ClientTimeout()))
        # Let it create the internal task
        await asyncio.sleep(0)
        # Let that task start running
        await asyncio.sleep(0)

        # We now have a task being tracked and can ensure that .close() cancels it.
        assert len(conn._resolve_host_tasks) == 1
        await conn.close()
        assert cancelled
        assert len(conn._resolve_host_tasks) == 0

        with suppress(asyncio.CancelledError):
            await t


async def test_multiple_dns_resolution_requests_success(
    make_client_request: _RequestMaker,
) -> None:
    """Verify that multiple DNS resolution requests are handled correctly."""

    async def delay_resolve(*args: object, **kwargs: object) -> list[ResolveResult]:
        """Delayed resolve() task."""
        for _ in range(3):
            await asyncio.sleep(0)
        return [
            {
                "hostname": "localhost",
                "host": "127.0.0.1",
                "port": 80,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            },
        ]

    conn = aiohttp.TCPConnector(force_close=True)
    req = make_client_request(
        "GET",
        URL("http://localhost:80"),
        loop=asyncio.get_running_loop(),
        response_class=mock.Mock(),
    )
    with (
        mock.patch.object(conn._resolver, "resolve", delay_resolve),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection",
            side_effect=OSError(1, "Forced connection to fail"),
        ),
    ):
        task1 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        # Let it create the internal task
        await asyncio.sleep(0)
        # Let that task start running
        await asyncio.sleep(0)

        # Ensure the task is running
        assert len(conn._resolve_host_tasks) == 1

        task2 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))
        task3 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        with pytest.raises(
            aiohttp.ClientConnectorError, match="Forced connection to fail"
        ):
            await task1

        # Verify the the task is finished
        assert len(conn._resolve_host_tasks) == 0

        with pytest.raises(
            aiohttp.ClientConnectorError, match="Forced connection to fail"
        ):
            await task2
        with pytest.raises(
            aiohttp.ClientConnectorError, match="Forced connection to fail"
        ):
            await task3


async def test_multiple_dns_resolution_requests_failure(
    make_client_request: _RequestMaker,
) -> None:
    """Verify that DNS resolution failure for multiple requests is handled correctly."""

    async def delay_resolve(*args: object, **kwargs: object) -> list[ResolveResult]:
        """Delayed resolve() task."""
        for _ in range(3):
            await asyncio.sleep(0)
        raise OSError(None, "DNS Resolution mock failure")

    conn = aiohttp.TCPConnector(force_close=True)
    req = make_client_request(
        "GET",
        URL("http://localhost:80"),
        loop=asyncio.get_running_loop(),
        response_class=mock.Mock(),
    )
    with (
        mock.patch.object(conn._resolver, "resolve", delay_resolve),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection",
            side_effect=OSError(1, "Forced connection to fail"),
        ),
    ):
        task1 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        # Let it create the internal task
        await asyncio.sleep(0)
        # Let that task start running
        await asyncio.sleep(0)

        # Ensure the task is running
        assert len(conn._resolve_host_tasks) == 1

        task2 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))
        task3 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        with pytest.raises(
            aiohttp.ClientConnectorError, match="DNS Resolution mock failure"
        ):
            await task1

        # Verify the the task is finished
        assert len(conn._resolve_host_tasks) == 0

        with pytest.raises(
            aiohttp.ClientConnectorError, match="DNS Resolution mock failure"
        ):
            await task2
        with pytest.raises(
            aiohttp.ClientConnectorError, match="DNS Resolution mock failure"
        ):
            await task3


async def test_multiple_dns_resolution_requests_cancelled(
    make_client_request: _RequestMaker,
) -> None:
    """Verify that DNS resolution cancellation does not affect other tasks."""

    async def delay_resolve(*args: object, **kwargs: object) -> list[ResolveResult]:
        """Delayed resolve() task."""
        for _ in range(3):
            await asyncio.sleep(0)
        raise OSError(None, "DNS Resolution mock failure")

    conn = aiohttp.TCPConnector(force_close=True)
    req = make_client_request(
        "GET",
        URL("http://localhost:80"),
        loop=asyncio.get_running_loop(),
        response_class=mock.Mock(),
    )
    with (
        mock.patch.object(conn._resolver, "resolve", delay_resolve),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection",
            side_effect=OSError(1, "Forced connection to fail"),
        ),
    ):
        task1 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        # Let it create the internal task
        await asyncio.sleep(0)
        # Let that task start running
        await asyncio.sleep(0)

        # Ensure the task is running
        assert len(conn._resolve_host_tasks) == 1

        task2 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))
        task3 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        task1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task1

        with pytest.raises(
            aiohttp.ClientConnectorError, match="DNS Resolution mock failure"
        ):
            await task2
        with pytest.raises(
            aiohttp.ClientConnectorError, match="DNS Resolution mock failure"
        ):
            await task3

        # Verify the the task is finished
        assert len(conn._resolve_host_tasks) == 0


async def test_multiple_dns_resolution_requests_first_cancelled(
    make_client_request: _RequestMaker,
) -> None:
    """Verify that first DNS resolution cancellation does not make other resolutions fail."""

    async def delay_resolve(*args: object, **kwargs: object) -> list[ResolveResult]:
        """Delayed resolve() task."""
        for _ in range(3):
            await asyncio.sleep(0)
        return [
            {
                "hostname": "localhost",
                "host": "127.0.0.1",
                "port": 80,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            },
        ]

    conn = aiohttp.TCPConnector(force_close=True)
    req = make_client_request(
        "GET",
        URL("http://localhost:80"),
        loop=asyncio.get_running_loop(),
        response_class=mock.Mock(),
    )
    with (
        mock.patch.object(conn._resolver, "resolve", delay_resolve),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection",
            side_effect=OSError(1, "Forced connection to fail"),
        ),
    ):
        task1 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        # Let it create the internal task
        await asyncio.sleep(0)
        # Let that task start running
        await asyncio.sleep(0)

        # Ensure the task is running
        assert len(conn._resolve_host_tasks) == 1

        task2 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))
        task3 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        task1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task1

        # The second and third tasks should still make the connection
        # even if the first one is cancelled
        with pytest.raises(
            aiohttp.ClientConnectorError, match="Forced connection to fail"
        ):
            await task2
        with pytest.raises(
            aiohttp.ClientConnectorError, match="Forced connection to fail"
        ):
            await task3

        # Verify the the task is finished
        assert len(conn._resolve_host_tasks) == 0


async def test_multiple_dns_resolution_requests_first_fails_second_successful(
    make_client_request: _RequestMaker,
) -> None:
    """Verify that first DNS resolution fails the first time and is successful the second time."""
    attempt = 0

    async def delay_resolve(*args: object, **kwargs: object) -> list[ResolveResult]:
        """Delayed resolve() task."""
        nonlocal attempt
        for _ in range(3):
            await asyncio.sleep(0)
        attempt += 1
        if attempt == 1:
            raise OSError(None, "DNS Resolution mock failure")
        return [
            {
                "hostname": "localhost",
                "host": "127.0.0.1",
                "port": 80,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            },
        ]

    conn = aiohttp.TCPConnector(force_close=True)
    req = make_client_request(
        "GET",
        URL("http://localhost:80"),
        loop=asyncio.get_running_loop(),
        response_class=mock.Mock(),
    )
    with (
        mock.patch.object(conn._resolver, "resolve", delay_resolve),
        mock.patch(
            "aiohttp.connector.aiohappyeyeballs.start_connection",
            side_effect=OSError(1, "Forced connection to fail"),
        ),
    ):
        task1 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        # Let it create the internal task
        await asyncio.sleep(0)
        # Let that task start running
        await asyncio.sleep(0)

        # Ensure the task is running
        assert len(conn._resolve_host_tasks) == 1

        task2 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))

        with pytest.raises(
            aiohttp.ClientConnectorError, match="DNS Resolution mock failure"
        ):
            await task1

        assert len(conn._resolve_host_tasks) == 0
        # The second task should also get the dns resolution failure
        with pytest.raises(
            aiohttp.ClientConnectorError, match="DNS Resolution mock failure"
        ):
            await task2

        # The third task is created after the resolution finished so
        # it should try again and succeed
        task3 = asyncio.create_task(conn.connect(req, [], ClientTimeout()))
        # Let it create the internal task
        await asyncio.sleep(0)
        # Let that task start running
        await asyncio.sleep(0)

        # Ensure the task is running
        assert len(conn._resolve_host_tasks) == 1

        with pytest.raises(
            aiohttp.ClientConnectorError, match="Forced connection to fail"
        ):
            await task3

        # Verify the the task is finished
        assert len(conn._resolve_host_tasks) == 0


async def test_close_abort_closed_transports() -> None:
    tr = mock.Mock()

    conn = aiohttp.BaseConnector()
    conn._cleanup_closed_transports.append(tr)
    await conn.close()

    assert not conn._cleanup_closed_transports
    assert tr.abort.called
    assert conn.closed


@pytest.mark.usefixtures("enable_cleanup_closed")
async def test_close_cancels_cleanup_closed_handle() -> None:
    conn = aiohttp.BaseConnector(enable_cleanup_closed=True)
    assert conn._cleanup_closed_handle is not None
    await conn.close()
    assert conn._cleanup_closed_handle is None


async def test_ctor_with_default_loop() -> None:
    conn = aiohttp.BaseConnector()
    assert asyncio.get_running_loop() is conn._loop

    await conn.close()


async def test_base_connector_allows_high_level_protocols() -> None:
    conn = aiohttp.BaseConnector()
    assert conn.allowed_protocol_schema_set == {
        "",
        "http",
        "https",
        "ws",
        "wss",
    }


async def test_connect_with_limit(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request(
        "GET", URL("http://localhost:80"), loop=loop, response_class=mock.Mock()
    )

    conn = aiohttp.BaseConnector(limit=1, limit_per_host=10)
    conn._conns[key] = deque([(proto, loop.time())])
    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        connection1 = await conn.connect(req, [], ClientTimeout())
        assert connection1._protocol == proto

        assert 1 == len(conn._acquired)
        assert proto in conn._acquired
        assert key in conn._acquired_per_host
        assert proto in conn._acquired_per_host[key]

        acquired = False

        async def f() -> None:
            nonlocal acquired
            connection2 = await conn.connect(req, [], ClientTimeout())
            acquired = True
            assert 1 == len(conn._acquired)
            assert 1 == len(conn._acquired_per_host[key])
            connection2.release()

        task = loop.create_task(f())

        await asyncio.sleep(0.01)
        assert not acquired
        connection1.release()
        await asyncio.sleep(0)
        assert acquired
        await task  # type: ignore[unreachable]
        await conn.close()


async def test_connect_queued_operation_tracing(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_connection_queued_start = mock.AsyncMock()
    on_connection_queued_end = mock.AsyncMock()

    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_queued_start.append(on_connection_queued_start)
    trace_config.on_connection_queued_end.append(on_connection_queued_end)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request(
        "GET", URL("http://localhost1:80"), loop=loop, response_class=mock.Mock()
    )

    conn = aiohttp.BaseConnector(limit=1)
    conn._conns[key] = deque([(proto, loop.time())])
    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        connection1 = await conn.connect(req, traces, ClientTimeout())

        async def f() -> None:
            connection2 = await conn.connect(req, traces, ClientTimeout())
            on_connection_queued_start.assert_called_with(
                session, trace_config_ctx, aiohttp.TraceConnectionQueuedStartParams()
            )
            on_connection_queued_end.assert_called_with(
                session, trace_config_ctx, aiohttp.TraceConnectionQueuedEndParams()
            )
            connection2.release()

        task = asyncio.ensure_future(f())
        await asyncio.sleep(0.01)
        connection1.release()
        await task
        await conn.close()


async def test_connect_reuseconn_tracing(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    session = mock.Mock()
    trace_config_ctx = mock.Mock()
    on_connection_reuseconn = mock.AsyncMock()

    trace_config = aiohttp.TraceConfig(
        trace_config_ctx_factory=mock.Mock(return_value=trace_config_ctx)
    )
    trace_config.on_connection_reuseconn.append(on_connection_reuseconn)
    trace_config.freeze()
    traces = [Trace(session, trace_config, trace_config.trace_config_ctx())]

    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request(
        "GET", URL("http://localhost:80"), loop=loop, response_class=mock.Mock()
    )

    conn = aiohttp.BaseConnector(limit=1)
    conn._conns[key] = deque([(proto, loop.time())])
    conn2 = await conn.connect(req, traces, ClientTimeout())
    conn2.release()

    on_connection_reuseconn.assert_called_with(
        session, trace_config_ctx, aiohttp.TraceConnectionReuseconnParams()
    )
    await conn.close()


@pytest.mark.parametrize(
    "test_case,wait_for_con,expect_proxy_auth_header",
    [
        ("use_proxy_with_embedded_auth", False, True),
        ("use_proxy_with_auth_headers", True, True),
        ("use_proxy_no_auth", False, False),
        ("dont_use_proxy", False, False),
    ],
)
async def test_connect_reuse_proxy_headers(
    make_client_request: _RequestMaker,
    test_case: str,
    wait_for_con: bool,
    expect_proxy_auth_header: bool,
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    if test_case == "dont_use_proxy":
        proxy = None
        proxy_headers = None
    elif test_case == "use_proxy_with_embedded_auth":
        proxy = URL("http://user:password@example.com")
        proxy_headers = None
    elif test_case == "use_proxy_with_auth_headers":
        proxy = URL("http://example.com")
        proxy_headers = CIMultiDict(
            {hdrs.PROXY_AUTHORIZATION: "Basic dXNlcjpwYXNzd29yZA=="}
        )
    else:
        proxy = URL("http://example.com")
        proxy_headers = None
    req = make_client_request(
        "GET",
        URL("http://localhost:80"),
        loop=loop,
        response_class=mock.Mock(),
        proxy=proxy,
        proxy_headers=proxy_headers,
    )
    # The request normalises proxy URL/credentials, so reuse its actual
    # connection key for the pre-populated pool entry.
    key = req.connection_key

    conn = aiohttp.BaseConnector(limit=1)

    async def _create_con(*args: Any, **kwargs: Any) -> None:
        conn._conns[key] = deque([(proto, loop.time())])

    with contextlib.ExitStack() as stack:
        if wait_for_con:
            # Simulate no available connections
            stack.enter_context(
                mock.patch.object(
                    conn, "_available_connections", autospec=True, return_value=0
                )
            )
            # Upon waiting for a connection, populate _conns with our proto,
            # mocking a connection becoming immediately available
            stack.enter_context(
                mock.patch.object(
                    conn,
                    "_wait_for_available_connection",
                    autospec=True,
                    side_effect=_create_con,
                )
            )
        else:
            await _create_con()
        # Call function to test
        conn2 = await conn.connect(req, [], ClientTimeout())
    conn2.release()
    await conn.close()

    if expect_proxy_auth_header:
        assert req.headers[hdrs.PROXY_AUTHORIZATION] == "Basic dXNlcjpwYXNzd29yZA=="
    else:
        assert hdrs.PROXY_AUTHORIZATION not in req.headers


async def test_connect_with_limit_and_limit_per_host(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://localhost:80"), loop=loop)

    conn = aiohttp.BaseConnector(limit=1000, limit_per_host=1)
    conn._conns[key] = deque([(proto, loop.time())])
    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        acquired = False
        connection1 = await conn.connect(req, [], ClientTimeout())

        async def f() -> None:
            nonlocal acquired
            connection2 = await conn.connect(req, [], ClientTimeout())
            acquired = True
            assert 1 == len(conn._acquired)
            assert 1 == len(conn._acquired_per_host[key])
            connection2.release()

        task = loop.create_task(f())

        await asyncio.sleep(0.01)
        assert not acquired
        connection1.release()
        await asyncio.sleep(0)
        assert acquired
        await task  # type: ignore[unreachable]
        await conn.close()


async def test_connect_with_no_limit_and_limit_per_host(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://localhost1:80"), loop=loop)

    conn = aiohttp.BaseConnector(limit=0, limit_per_host=1)
    conn._conns[key] = deque([(proto, loop.time())])
    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        acquired = False
        connection1 = await conn.connect(req, [], ClientTimeout())

        async def f() -> None:
            nonlocal acquired
            connection2 = await conn.connect(req, [], ClientTimeout())
            acquired = True
            connection2.release()

        task = loop.create_task(f())

        await asyncio.sleep(0.01)
        assert not acquired
        connection1.release()
        await asyncio.sleep(0)
        assert acquired
        await task  # type: ignore[unreachable]
        await conn.close()


async def test_connect_with_no_limits(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://localhost:80"), loop=loop)

    conn = aiohttp.BaseConnector(limit=0, limit_per_host=0)
    conn._conns[key] = deque([(proto, loop.time())])
    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        acquired = False
        connection1 = await conn.connect(req, [], ClientTimeout())

        async def f() -> None:
            nonlocal acquired
            connection2 = await conn.connect(req, [], ClientTimeout())
            acquired = True
            assert 1 == len(conn._acquired)
            assert not conn._acquired_per_host
            connection2.release()

        task = loop.create_task(f())

        await asyncio.sleep(0.01)
        assert acquired
        connection1.release()
        await task
        await conn.close()


async def test_connect_with_limit_cancelled(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://host:80"), loop=loop)

    conn = aiohttp.BaseConnector(limit=1)
    conn._conns[key] = deque([(proto, loop.time())])
    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        connection = await conn.connect(req, [], ClientTimeout())
        assert connection._protocol == proto
        assert connection.transport == proto.transport

        assert 1 == len(conn._acquired)

        with pytest.raises(asyncio.TimeoutError):
            # limit exhausted
            await asyncio.wait_for(conn.connect(req, [], ClientTimeout()), 0.01)
        connection.close()

        await conn.close()


async def test_connect_with_capacity_release_waiters() -> None:
    async def check_with_exc(err: Exception) -> None:
        conn = aiohttp.BaseConnector(limit=1)
        with mock.patch.object(
            conn, "_create_connection", autospec=True, spec_set=True, side_effect=err
        ):
            with pytest.raises(Exception):
                req = mock.Mock()
                await conn.connect(req, [], ClientTimeout())

            assert not conn._waiters

        await conn.close()

    await check_with_exc(OSError(1, "permission error"))
    await check_with_exc(RuntimeError())
    await check_with_exc(asyncio.TimeoutError())


async def test_connect_with_limit_concurrent(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.should_close = False
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://host:80"), loop=loop)

    max_connections = 2
    num_connections = 0

    conn = aiohttp.BaseConnector(limit=max_connections)

    # Use a real coroutine for _create_connection; a mock would mask
    # problems that only happen when the method yields.

    async def create_connection(
        req: object, traces: object, timeout: object
    ) -> ResponseHandler:
        nonlocal num_connections
        num_connections += 1
        await asyncio.sleep(0)

        # Make a new transport mock each time because acquired
        # transports are stored in a set. Reusing the same object
        # messes with the count.
        proto = create_mocked_conn(loop, should_close=False)
        proto.is_connected.return_value = True

        return proto

    # Simulate something like a crawler. It opens a connection, does
    # something with it, closes it, then creates tasks that make more
    # connections and waits for them to finish. The crawler is started
    # with multiple concurrent requests and stops when it hits a
    # predefined maximum number of requests.

    max_requests = 50
    num_requests = 0
    start_requests = max_connections + 1

    async def f(start: bool = True) -> None:
        nonlocal num_requests
        if num_requests == max_requests:
            return
        num_requests += 1
        if not start:
            connection = await conn.connect(req, [], ClientTimeout())
            await asyncio.sleep(0)
            connection.release()
            await asyncio.sleep(0)
        tasks = [loop.create_task(f(start=False)) for i in range(start_requests)]
        await asyncio.wait(tasks)

    with mock.patch.object(conn, "_create_connection", create_connection):
        await f()
        await conn.close()

        assert max_connections == num_connections


async def test_connect_waiters_cleanup(make_client_request: _RequestMaker) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://host:80"), loop=loop)

    conn = aiohttp.BaseConnector(limit=1)
    with mock.patch.object(conn, "_available_connections", return_value=0):
        t = loop.create_task(conn.connect(req, [], ClientTimeout()))

        await asyncio.sleep(0)
        assert conn._waiters.keys()

        t.cancel()
        await asyncio.sleep(0)
        assert not conn._waiters.keys()

    await conn.close()


async def test_connect_waiters_cleanup_key_error(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://host:80"), loop=loop)

    conn = aiohttp.BaseConnector(limit=1, limit_per_host=10)
    with mock.patch.object(
        conn, "_available_connections", autospec=True, spec_set=True, return_value=0
    ):
        t = loop.create_task(conn.connect(req, [], ClientTimeout()))

        await asyncio.sleep(0)
        assert conn._waiters.keys()

        # we delete the entry explicitly before the
        # canceled connection grabs the loop again, we
        # must expect a none failure termination
        conn._waiters.clear()
        t.cancel()
        await asyncio.sleep(0)
        assert not conn._waiters.keys() == []

    await conn.close()


async def test_close_with_acquired_connection(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("http://host:80"), loop=loop)

    conn = aiohttp.BaseConnector(limit=1)
    conn._conns[key] = deque([(proto, loop.time())])
    with mock.patch.object(
        conn, "_create_connection", autospec=True, spec_set=True, return_value=proto
    ):
        connection = await conn.connect(req, [], ClientTimeout())

        assert 1 == len(conn._acquired)
        await conn.close()
        assert 0 == len(conn._acquired)
        assert conn.closed
        proto.close.assert_called_with()

        assert not connection.closed
        connection.close()
        assert connection.closed


async def test_default_force_close() -> None:
    connector = aiohttp.BaseConnector()
    assert not connector.force_close

    await connector.close()


async def test_limit_property() -> None:
    conn = aiohttp.BaseConnector(limit=15)
    assert 15 == conn.limit

    await conn.close()


async def test_limit_per_host_property() -> None:
    conn = aiohttp.BaseConnector(limit_per_host=15)
    assert 15 == conn.limit_per_host

    await conn.close()


async def test_limit_property_default() -> None:
    conn = aiohttp.BaseConnector()
    assert conn.limit == 100
    await conn.close()


async def test_limit_per_host_property_default() -> None:
    conn = aiohttp.BaseConnector()
    assert conn.limit_per_host == 0
    await conn.close()


async def test_force_close_and_explicit_keep_alive() -> None:
    aiohttp.BaseConnector(force_close=True)
    aiohttp.BaseConnector(force_close=True, keepalive_timeout=None)
    with pytest.raises(ValueError):
        aiohttp.BaseConnector(keepalive_timeout=30, force_close=True)


async def test_error_on_connection(key: ConnectionKey) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector(limit=1, limit_per_host=10)

    req = mock.Mock()
    req.connection_key = key
    proto = create_mocked_conn(loop)
    i = 0

    fut = loop.create_future()
    exc = OSError()

    async def create_connection(
        req: object, traces: object, timeout: object
    ) -> ResponseHandler:
        nonlocal i
        i += 1
        if i == 1:
            await fut
            raise exc
        elif i == 2:
            return proto
        assert False

    with mock.patch.object(conn, "_create_connection", create_connection):
        t1 = loop.create_task(conn.connect(req, [], ClientTimeout()))
        t2 = loop.create_task(conn.connect(req, [], ClientTimeout()))
        await asyncio.sleep(0)
        assert not t1.done()
        assert not t2.done()
        assert len(conn._acquired_per_host[key]) == 1

        fut.set_result(None)
        with pytest.raises(OSError):
            await t1

        ret = await t2
        assert len(conn._acquired_per_host[key]) == 1

        assert ret._key == key
        assert ret.protocol == proto
        assert proto in conn._acquired
        ret.release()

    await conn.close()


async def test_cancelled_waiter() -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector(limit=1)
    req = mock.Mock()
    req.connection_key = "key"
    proto = create_mocked_conn(loop)

    async def create_connection(req: object, traces: object = None) -> ResponseHandler:
        await asyncio.sleep(1)
        return proto

    with mock.patch.object(conn, "_create_connection", create_connection):
        conn._acquired.add(proto)

        conn2 = loop.create_task(conn.connect(req, [], ClientTimeout()))
        await asyncio.sleep(0)
        conn2.cancel()

        with pytest.raises(asyncio.CancelledError):
            await conn2

    await conn.close()


async def test_error_on_connection_with_cancelled_waiter(key: ConnectionKey) -> None:
    loop = asyncio.get_running_loop()
    conn = aiohttp.BaseConnector(limit=1, limit_per_host=10)

    req = mock.Mock()
    req.connection_key = key
    proto = create_mocked_conn()
    i = 0

    fut1 = loop.create_future()
    fut2 = loop.create_future()
    exc = OSError()

    async def create_connection(
        req: object, traces: object, timeout: object
    ) -> ResponseHandler:
        nonlocal i
        i += 1
        if i == 1:
            await fut1
            raise exc
        if i == 2:
            await fut2
        elif i == 3:
            return proto
        assert False

    with mock.patch.object(conn, "_create_connection", create_connection):
        t1 = loop.create_task(conn.connect(req, [], ClientTimeout()))
        t2 = loop.create_task(conn.connect(req, [], ClientTimeout()))
        t3 = loop.create_task(conn.connect(req, [], ClientTimeout()))
        await asyncio.sleep(0)
        assert not t1.done()
        assert not t2.done()
        assert len(conn._acquired_per_host[key]) == 1

        fut1.set_result(None)
        fut2.cancel()
        with pytest.raises(OSError):
            await t1

        with pytest.raises(asyncio.CancelledError):
            await t2

        ret = await t3
        assert len(conn._acquired_per_host[key]) == 1

        assert ret._key == key
        assert ret.protocol == proto
        assert proto in conn._acquired
        ret.release()

    await conn.close()


async def test_tcp_connector(aiohttp_client: AiohttpClient) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    r = await client.get("/")
    assert r.status == 200


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="requires UNIX sockets")
async def test_unix_connector_not_found(
    make_client_request: _RequestMaker,
) -> None:
    connector = aiohttp.UnixConnector("/" + uuid.uuid4().hex)

    req = make_client_request(
        "GET", URL("http://www.python.org"), loop=asyncio.get_running_loop()
    )
    with pytest.raises(aiohttp.ClientConnectorError):
        await connector.connect(req, [], ClientTimeout())


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="requires UNIX sockets")
async def test_unix_connector_permission(
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    m = mock.AsyncMock(side_effect=PermissionError())
    with mock.patch.object(loop, "create_unix_connection", m):
        connector = aiohttp.UnixConnector("/" + uuid.uuid4().hex)

        req = make_client_request("GET", URL("http://www.python.org"), loop=loop)
        with pytest.raises(aiohttp.ClientConnectorError):
            await connector.connect(req, [], ClientTimeout())


@pytest.mark.skipif(
    platform.system() != "Windows", reason="Proactor Event loop present only in Windows"
)
@pytest.mark.asyncio(loop_factories=("selector",))
async def test_named_pipe_connector_wrong_loop(pipe_name: str) -> None:
    with pytest.raises(RuntimeError):
        aiohttp.NamedPipeConnector(pipe_name)


@pytest.mark.skipif(
    platform.system() != "Windows", reason="Proactor Event loop present only in Windows"
)
@pytest.mark.asyncio(loop_factories=("proactor",))
async def test_named_pipe_connector_not_found(
    pipe_name: str,
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    connector = aiohttp.NamedPipeConnector(pipe_name)

    req = make_client_request("GET", URL("http://www.python.org"), loop=loop)
    with pytest.raises(aiohttp.ClientConnectorError):
        await connector.connect(req, [], ClientTimeout())


@pytest.mark.skipif(
    platform.system() != "Windows", reason="Proactor Event loop present only in Windows"
)
@pytest.mark.asyncio(loop_factories=("proactor",))
async def test_named_pipe_connector_permission(
    pipe_name: str,
    make_client_request: _RequestMaker,
) -> None:
    loop = asyncio.get_running_loop()
    m = mock.AsyncMock(side_effect=PermissionError())
    with mock.patch.object(loop, "create_pipe_connection", m):
        connector = aiohttp.NamedPipeConnector(pipe_name)

        req = make_client_request("GET", URL("http://www.python.org"), loop=loop)
        with pytest.raises(aiohttp.ClientConnectorError):
            await connector.connect(req, [], ClientTimeout())


async def test_default_use_dns_cache() -> None:
    conn = aiohttp.TCPConnector()
    assert conn.use_dns_cache

    await conn.close()


async def test_resolver_not_called_with_address_is_ip(
    make_client_request: _RequestMaker,
) -> None:
    resolver = mock.MagicMock()
    connector = aiohttp.TCPConnector(resolver=resolver)

    # A held, bound, non-listening socket refuses connections deterministically
    # and keeps the port from being taken by a listener in the meantime.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

        req = make_client_request(
            "GET",
            URL(f"http://127.0.0.1:{port}"),
            loop=asyncio.get_running_loop(),
            response_class=mock.Mock(),
        )

        with pytest.raises(OSError):
            await connector.connect(req, [], ClientTimeout())

    resolver.resolve.assert_not_called()

    await connector.close()


async def test_tcp_connector_raise_connector_ssl_error(
    aiohttp_server: AiohttpServer, ssl_ctx: ssl.SSLContext
) -> None:
    async def handler(request: web.Request) -> NoReturn:
        assert False

    app = web.Application()
    app.router.add_get("/", handler)

    srv = await aiohttp_server(app, ssl=ssl_ctx)

    conn = aiohttp.TCPConnector()

    session = aiohttp.ClientSession(connector=conn)
    url = srv.make_url("/")

    err = aiohttp.ClientConnectorCertificateError
    with pytest.raises(err) as ctx:
        await session.get(url)

    assert isinstance(ctx.value, aiohttp.ClientConnectorCertificateError)
    assert isinstance(ctx.value.certificate_error, ssl.SSLError)

    await session.close()

    await conn.close()


@pytest.mark.parametrize(
    "host",
    (
        pytest.param("127.0.0.1", id="ip address"),
        pytest.param("localhost", id="domain name"),
        pytest.param("localhost.", id="fully-qualified domain name"),
        pytest.param(
            "localhost...", id="fully-qualified domain name with multiple trailing dots"
        ),
        pytest.param("príklad.localhost.", id="idna fully-qualified domain name"),
    ),
)
async def test_tcp_connector_do_not_raise_connector_ssl_error(
    aiohttp_server: AiohttpServer,
    ssl_ctx: ssl.SSLContext,
    client_ssl_ctx: ssl.SSLContext,
    host: str,
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)

    srv = await aiohttp_server(app, ssl=ssl_ctx)
    conn = aiohttp.TCPConnector()

    # resolving something.localhost with the real DNS resolver does not work on macOS, so we have a stub.
    async def _resolve_host(
        host: str, port: int, traces: object = None
    ) -> list[ResolveResult]:
        return [
            {
                "hostname": host,
                "host": "127.0.0.1",
                "port": port,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            },
            {
                "hostname": host,
                "host": "::1",
                "port": port,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            },
        ]

    with mock.patch.object(
        conn, "_resolve_host", autospec=True, spec_set=True, side_effect=_resolve_host
    ):
        session = aiohttp.ClientSession(connector=conn)
        url = srv.make_url("/")

        r = await session.get(url.with_host(host), ssl=client_ssl_ctx)

        r.release()
        first_conn = next(iter(conn._conns.values()))[0][0]

        assert first_conn.transport is not None
        _sslcontext = first_conn.transport.get_extra_info("sslcontext")

        assert _sslcontext is client_ssl_ctx
        r.close()

        await session.close()
        await conn.close()


async def test_tcp_connector_uses_provided_local_addr(
    aiohttp_server: AiohttpServer,
    unused_tcp_port_factory: Callable[[], int],
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    srv = await aiohttp_server(app)
    url = srv.make_url("/")

    port = unused_tcp_port_factory()
    conn = aiohttp.TCPConnector(local_addr=("127.0.0.1", port))

    session = aiohttp.ClientSession(connector=conn)
    r = await session.get(url)
    r.release()

    first_conn = next(iter(conn._conns.values()))[0][0]
    assert first_conn.transport is not None
    sockname = first_conn.transport.get_extra_info("sockname")
    assert sockname == ("127.0.0.1", port)
    r.close()
    await session.close()
    await conn.close()


async def test_unix_connector(
    unix_server: Callable[[web.Application], Awaitable[None]], unix_sockname: str
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    await unix_server(app)

    url = "http://127.0.0.1/"

    connector = aiohttp.UnixConnector(unix_sockname)
    assert unix_sockname == connector.path
    assert connector.allowed_protocol_schema_set == {
        "",
        "http",
        "https",
        "ws",
        "wss",
        "unix",
    }

    session = ClientSession(connector=connector)
    r = await session.get(url)
    assert r.status == 200
    r.close()
    await session.close()


@pytest.mark.skipif(
    platform.system() != "Windows", reason="Proactor Event loop present only in Windows"
)
@pytest.mark.asyncio(loop_factories=("proactor",))
async def test_named_pipe_connector(
    named_pipe_server: Callable[[web.Application], Awaitable[None]],
    pipe_name: str,
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    await named_pipe_server(app)

    url = "http://this-does-not-matter.com"

    connector = aiohttp.NamedPipeConnector(pipe_name)
    assert pipe_name == connector.path
    assert connector.allowed_protocol_schema_set == {
        "",
        "http",
        "https",
        "ws",
        "wss",
        "npipe",
    }

    session = ClientSession(connector=connector)
    r = await session.get(url)
    assert r.status == 200
    r.close()
    await session.close()


class TestDNSCacheTable:
    host1 = ("localhost", 80)
    host2 = ("foo", 80)
    result1: ResolveResult = {
        "hostname": "localhost",
        "host": "127.0.0.1",
        "port": 80,
        "family": socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }
    result2: ResolveResult = {
        "hostname": "foo",
        "host": "127.0.0.2",
        "port": 80,
        "family": socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }

    @pytest.fixture
    def dns_cache_table(self) -> _DNSCacheTable:
        return _DNSCacheTable()

    def test_next_addrs_basic(self, dns_cache_table: _DNSCacheTable) -> None:
        dns_cache_table.add(self.host1, [self.result1])
        dns_cache_table.add(self.host2, [self.result2])

        addrs = dns_cache_table.next_addrs(self.host1)
        assert addrs == [self.result1]
        addrs = dns_cache_table.next_addrs(self.host2)
        assert addrs == [self.result2]
        with pytest.raises(KeyError):
            dns_cache_table.next_addrs(("no-such-host", 80))

    def test_remove(self, dns_cache_table: _DNSCacheTable) -> None:
        dns_cache_table.add(self.host1, [self.result1])
        dns_cache_table.remove(self.host1)
        with pytest.raises(KeyError):
            dns_cache_table.next_addrs(self.host1)

    def test_clear(self, dns_cache_table: _DNSCacheTable) -> None:
        dns_cache_table.add(self.host1, [self.result1])
        dns_cache_table.clear()
        with pytest.raises(KeyError):
            dns_cache_table.next_addrs(self.host1)

    def test_not_expired_ttl_None(self, dns_cache_table: _DNSCacheTable) -> None:
        dns_cache_table.add(self.host1, [self.result1])
        assert not dns_cache_table.expired(self.host1)

    def test_not_expired_ttl(self) -> None:
        dns_cache_table = _DNSCacheTable(ttl=0.1)
        dns_cache_table.add(self.host1, [self.result1])
        assert not dns_cache_table.expired(self.host1)

    def test_expired_ttl(self, monkeypatch: pytest.MonkeyPatch) -> None:
        dns_cache_table = _DNSCacheTable(ttl=1)
        monkeypatch.setattr("aiohttp.connector.monotonic", lambda: 1)
        dns_cache_table.add(self.host1, [self.result1])
        monkeypatch.setattr("aiohttp.connector.monotonic", lambda: 2)
        assert not dns_cache_table.expired(self.host1)
        monkeypatch.setattr("aiohttp.connector.monotonic", lambda: 3)
        assert dns_cache_table.expired(self.host1)

    def test_never_expire(self, monkeypatch: pytest.MonkeyPatch) -> None:
        dns_cache_table = _DNSCacheTable(ttl=None)
        monkeypatch.setattr("aiohttp.connector.monotonic", lambda: 1)
        dns_cache_table.add(self.host1, [self.result1])
        monkeypatch.setattr("aiohttp.connector.monotonic", lambda: 10000000)
        assert not dns_cache_table.expired(self.host1)

    def test_always_expire(self, monkeypatch: pytest.MonkeyPatch) -> None:
        dns_cache_table = _DNSCacheTable(ttl=0)
        monkeypatch.setattr("aiohttp.connector.monotonic", lambda: 1)
        dns_cache_table.add(self.host1, [self.result1])
        monkeypatch.setattr("aiohttp.connector.monotonic", lambda: 1.00001)
        assert dns_cache_table.expired(self.host1)

    def test_next_addrs(self, dns_cache_table: _DNSCacheTable) -> None:
        result3: ResolveResult = {
            "hostname": "foo",
            "host": "127.0.0.3",
            "port": 80,
            "family": socket.AF_INET,
            "proto": 0,
            "flags": socket.AI_NUMERICHOST,
        }
        dns_cache_table.add(self.host2, [self.result1, self.result2, result3])

        # Each calls to next_addrs return the hosts using
        # a round robin strategy.
        addrs = dns_cache_table.next_addrs(self.host2)
        assert addrs == [self.result1, self.result2, result3]

        addrs = dns_cache_table.next_addrs(self.host2)
        assert addrs == [self.result2, result3, self.result1]

        addrs = dns_cache_table.next_addrs(self.host2)
        assert addrs == [result3, self.result1, self.result2]

        addrs = dns_cache_table.next_addrs(self.host2)
        assert addrs == [self.result1, self.result2, result3]

    def test_next_addrs_single(self, dns_cache_table: _DNSCacheTable) -> None:
        dns_cache_table.add(self.host2, [self.result1])

        addrs = dns_cache_table.next_addrs(self.host2)
        assert addrs == [self.result1]

        addrs = dns_cache_table.next_addrs(self.host2)
        assert addrs == [self.result1]

    def test_max_size_eviction(self) -> None:
        table = _DNSCacheTable(max_size=2)

        table.add(self.host1, [self.result1])
        table.add(self.host2, [self.result2])

        host3 = ("example.com", 80)
        result3: ResolveResult = {
            **self.result1,
            "hostname": "example.com",
            "host": "1.2.3.4",
        }
        table.add(host3, [result3])

        assert len(table._addrs_rr) == 2
        assert self.host1 not in table._addrs_rr
        assert host3 in table._addrs_rr

    def test_lru_eviction(self) -> None:
        table = _DNSCacheTable(max_size=2)

        table.add(self.host1, [self.result1])
        table.add(self.host2, [self.result2])

        table.next_addrs(self.host1)

        host3 = ("example.com", 80)
        result3: ResolveResult = {
            **self.result1,
            "hostname": "example.com",
            "host": "1.2.3.4",
        }
        table.add(host3, [result3])

        assert self.host1 in table._addrs_rr
        assert self.host2 not in table._addrs_rr

    def test_lru_eviction_add(self) -> None:
        table = _DNSCacheTable(max_size=2)

        table.add(self.host1, [self.result1])
        table.add(self.host2, [self.result2])

        # Re-add, thus making host1 the most recently used.
        table.add(self.host1, [self.result1])

        host3 = ("example.com", 80)
        result3: ResolveResult = {
            **self.result1,
            "hostname": "example.com",
            "host": "1.2.3.4",
        }
        table.add(host3, [result3])

        assert self.host1 in table._addrs_rr
        assert self.host2 not in table._addrs_rr


async def test_connector_cache_trace_race() -> None:
    class DummyTracer(Trace):
        def __init__(self) -> None:
            """Dummy"""

        async def send_dns_cache_hit(self, *args: object, **kwargs: object) -> None:
            connector._cached_hosts.remove(("", 0))

    token: ResolveResult = {
        "hostname": "localhost",
        "host": "127.0.0.1",
        "port": 80,
        "family": socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }
    connector = TCPConnector()
    connector._cached_hosts.add(("", 0), [token])

    traces = [DummyTracer()]
    assert await connector._resolve_host("", 0, traces) == [token]

    await connector.close()


async def test_connector_throttle_trace_race() -> None:
    key = ("", 0)
    token: ResolveResult = {
        "hostname": "localhost",
        "host": "127.0.0.1",
        "port": 80,
        "family": socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }

    class DummyTracer(Trace):
        def __init__(self) -> None:
            """Dummy"""

        async def send_dns_cache_hit(self, *args: object, **kwargs: object) -> None:
            futures = connector._throttle_dns_futures.pop(key)
            for fut in futures:
                fut.set_result(None)
            connector._cached_hosts.add(key, [token])

    connector = TCPConnector()
    connector._throttle_dns_futures[key] = set()
    traces = [DummyTracer()]
    assert await connector._resolve_host("", 0, traces) == [token]

    await connector.close()


async def test_connector_resolve_in_case_of_trace_cache_miss_exception() -> None:
    token: ResolveResult = {
        "hostname": "localhost",
        "host": "127.0.0.1",
        "port": 80,
        "family": socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }

    request_count = 0

    class DummyTracer(Trace):
        def __init__(self) -> None:
            """Dummy"""

        async def send_dns_cache_hit(self, *args: object, **kwargs: object) -> None:
            """Dummy send_dns_cache_hit"""

        async def send_dns_resolvehost_start(
            self, *args: object, **kwargs: object
        ) -> None:
            """Dummy send_dns_resolvehost_start"""

        async def send_dns_resolvehost_end(
            self, *args: object, **kwargs: object
        ) -> None:
            """Dummy send_dns_resolvehost_end"""

        async def send_dns_cache_miss(self, *args: object, **kwargs: object) -> None:
            nonlocal request_count
            request_count += 1
            if request_count <= 1:
                raise Exception("first attempt")

    async def resolve_response(
        *_args: object, **_kwargs: object
    ) -> list[ResolveResult]:
        await asyncio.sleep(0)
        return [token]

    with mock.patch("aiohttp.connector.DefaultResolver") as m_resolver:
        mock_default_resolver = mock.create_autospec(
            AsyncResolver, instance=True, spec_set=True
        )
        mock_default_resolver.resolve.side_effect = resolve_response
        m_resolver.return_value = mock_default_resolver

        connector = TCPConnector()
        traces = [DummyTracer()]

        with pytest.raises(Exception):
            await connector._resolve_host("", 0, traces)

        assert await connector._resolve_host("", 0, traces) == [token]

    await connector.close()


async def test_connector_does_not_remove_needed_waiters(
    key: ConnectionKey, make_client_request: _RequestMaker
) -> None:
    loop = asyncio.get_running_loop()
    proto = create_mocked_conn(loop)
    proto.is_connected.return_value = True

    req = make_client_request("GET", URL("https://localhost:80"), loop=loop)
    connection_key = req.connection_key

    async def await_connection_and_check_waiters() -> None:
        connection = await connector.connect(req, [], ClientTimeout())
        try:
            assert connection_key in connector._waiters
            assert dummy_waiter in connector._waiters[connection_key]
        finally:
            connection.close()

    async def allow_connection_and_add_dummy_waiter() -> None:
        list(connector._waiters[connection_key])[0].set_result(None)
        del connector._waiters[connection_key]
        connector._waiters[connection_key][dummy_waiter] = None

    connector = aiohttp.BaseConnector()
    with mock.patch.object(
        connector,
        "_available_connections",
        autospec=True,
        spec_set=True,
        side_effect=[0, 1, 1, 1],
    ):
        connector._conns[key] = deque([(proto, loop.time())])
        with mock.patch.object(
            connector,
            "_create_connection",
            autospec=True,
            spec_set=True,
            return_value=proto,
        ):
            dummy_waiter = loop.create_future()

            await asyncio.gather(
                await_connection_and_check_waiters(),
                allow_connection_and_add_dummy_waiter(),
            )

            await connector.close()


def test_connector_multiple_event_loop(make_client_request: _RequestMaker) -> None:
    """Test the connector with multiple event loops."""

    async def async_connect() -> Literal[True]:
        conn = aiohttp.TCPConnector()
        loop = asyncio.get_running_loop()
        req = make_client_request("GET", URL("https://127.0.0.1"), loop=loop)
        with suppress(aiohttp.ClientConnectorError):
            with mock.patch.object(
                conn._loop,
                "create_connection",
                autospec=True,
                spec_set=True,
                side_effect=ssl.CertificateError,
            ):
                await conn.connect(req, [], ClientTimeout())
        return True

    def test_connect() -> Literal[True]:
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(async_connect())
        finally:
            loop.close()

    with futures.ThreadPoolExecutor() as executor:
        res_list = [executor.submit(test_connect) for _ in range(2)]
        raw_response_list = [res.result() for res in futures.as_completed(res_list)]

    assert raw_response_list == [True, True]


async def test_tcp_connector_socket_factory(
    start_connection: mock.AsyncMock, make_client_request: _RequestMaker
) -> None:
    """Check that socket factory is called"""
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        start_connection.return_value = s

        local_addr = None
        socket_factory: Callable[[AddrInfoType], socket.socket] = lambda _: s
        happy_eyeballs_delay = 0.123
        interleave = 3
        conn = aiohttp.TCPConnector(
            interleave=interleave,
            local_addr=local_addr,
            happy_eyeballs_delay=happy_eyeballs_delay,
            socket_factory=socket_factory,
        )

        with mock.patch.object(
            connector_module,
            "create_connection",
            autospec=True,
            spec_set=True,
            return_value=(mock.Mock(), mock.Mock()),
        ):
            host = "127.0.0.1"
            port = 443
            req = make_client_request("GET", URL(f"https://{host}:{port}"), loop=loop)
            with closing(await conn.connect(req, [], ClientTimeout())):
                pass
            await conn.close()

    start_connection.assert_called_with(
        addr_infos=[
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (host, port))
        ],
        local_addr_infos=local_addr,
        happy_eyeballs_delay=happy_eyeballs_delay,
        interleave=interleave,
        loop=loop,
        socket_factory=socket_factory,
    )


def test_default_ssl_context_creation_without_ssl() -> None:
    """Verify _make_ssl_context does not raise when ssl is not available."""
    with mock.patch.object(connector_module, "ssl", None):
        assert connector_module._make_ssl_context(False) is None
        assert connector_module._make_ssl_context(True) is None


def _acquired_connection(
    conn: aiohttp.BaseConnector, proto: ResponseHandler, key: ConnectionKey
) -> Connection:
    conn._acquired.add(proto)
    conn._acquired_per_host[key].add(proto)
    return Connection(conn, key, proto, conn._loop)


async def test_available_connections_with_limit_per_host(
    key: ConnectionKey, other_host_key2: ConnectionKey
) -> None:
    """Verify expected values based on active connections with host limit."""
    conn = aiohttp.BaseConnector(limit=3, limit_per_host=2)
    assert conn._available_connections(key) == 2
    assert conn._available_connections(other_host_key2) == 2
    proto1 = create_mocked_conn()
    connection1 = _acquired_connection(conn, proto1, key)
    assert conn._available_connections(key) == 1
    assert conn._available_connections(other_host_key2) == 2
    proto2 = create_mocked_conn()
    connection2 = _acquired_connection(conn, proto2, key)
    assert conn._available_connections(key) == 0
    assert conn._available_connections(other_host_key2) == 1
    connection1.close()
    assert conn._available_connections(key) == 1
    assert conn._available_connections(other_host_key2) == 2
    connection2.close()
    other_proto1 = create_mocked_conn()
    other_connection1 = _acquired_connection(conn, other_proto1, other_host_key2)
    assert conn._available_connections(key) == 2
    assert conn._available_connections(other_host_key2) == 1
    other_connection1.close()
    assert conn._available_connections(key) == 2
    assert conn._available_connections(other_host_key2) == 2


@pytest.mark.parametrize("limit_per_host", [0, 10])
async def test_available_connections_without_limit_per_host(
    key: ConnectionKey, other_host_key2: ConnectionKey, limit_per_host: int
) -> None:
    """Verify expected values based on active connections with higher host limit."""
    conn = aiohttp.BaseConnector(limit=3, limit_per_host=limit_per_host)
    assert conn._available_connections(key) == 3
    assert conn._available_connections(other_host_key2) == 3
    proto1 = create_mocked_conn()
    connection1 = _acquired_connection(conn, proto1, key)
    assert conn._available_connections(key) == 2
    assert conn._available_connections(other_host_key2) == 2
    proto2 = create_mocked_conn()
    connection2 = _acquired_connection(conn, proto2, key)
    assert conn._available_connections(key) == 1
    assert conn._available_connections(other_host_key2) == 1
    connection1.close()
    assert conn._available_connections(key) == 2
    assert conn._available_connections(other_host_key2) == 2
    connection2.close()
    other_proto1 = create_mocked_conn()
    other_connection1 = _acquired_connection(conn, other_proto1, other_host_key2)
    assert conn._available_connections(key) == 2
    assert conn._available_connections(other_host_key2) == 2
    other_connection1.close()
    assert conn._available_connections(key) == 3
    assert conn._available_connections(other_host_key2) == 3


async def test_available_connections_no_limits(
    key: ConnectionKey, other_host_key2: ConnectionKey
) -> None:
    """Verify expected values based on active connections with no limits."""
    # No limits is a special case where available connections should always be 1.
    conn = aiohttp.BaseConnector(limit=0, limit_per_host=0)
    assert conn._available_connections(key) == 1
    assert conn._available_connections(other_host_key2) == 1
    proto1 = create_mocked_conn()
    connection1 = _acquired_connection(conn, proto1, key)
    assert conn._available_connections(key) == 1
    assert conn._available_connections(other_host_key2) == 1
    connection1.close()
    assert conn._available_connections(key) == 1
    assert conn._available_connections(other_host_key2) == 1


async def test_connect_tunnel_connection_release() -> None:
    """Test _ConnectTunnelConnection.release() does not pool the connection."""
    loop = asyncio.get_running_loop()
    connector = mock.create_autospec(
        aiohttp.BaseConnector, spec_set=True, instance=True
    )
    key = mock.create_autospec(ConnectionKey, spec_set=True, instance=True)
    protocol = mock.create_autospec(ResponseHandler, spec_set=True, instance=True)

    # Create a connect tunnel connection
    conn = _ConnectTunnelConnection(connector, key, protocol, loop)

    # Verify protocol is set
    assert conn._protocol is protocol

    # Release should do nothing (not pool the connection)
    conn.release()

    # Protocol should still be there (not released to pool)
    assert conn._protocol is protocol
    # Connector._release should NOT have been called
    connector._release.assert_not_called()

    # Clean up to avoid resource warning
    conn.close()


async def test_tcp_connector_close_race_condition() -> None:
    """Test closing TCPConnector while DNS resolution is in-flight."""
    loop = asyncio.get_running_loop()
    resolve_started = loop.create_future()
    close_started = loop.create_future()

    class FakeResolver(AbstractResolver):
        async def resolve(
            self, host: str, port: int = 0, family: int = socket.AF_INET
        ) -> list[ResolveResult]:
            resolve_started.set_result(None)
            await close_started
            return [
                {
                    "hostname": host,
                    "host": host,
                    "port": port,
                    "family": family,
                    "proto": 0,
                    "flags": socket.AI_NUMERICHOST,
                }
            ]

        async def close(self) -> None:
            assert False

    connector = TCPConnector(use_dns_cache=False, resolver=FakeResolver())

    async def resolve_host() -> None:
        # The in-flight resolve should complete normally since close()
        # happens after the resolver returns
        result = await connector._resolve_host("localhost", 80)
        assert len(result) == 1

    async def close_connector() -> None:
        await resolve_started
        close_started.set_result(None)
        await connector.close()

    await asyncio.gather(resolve_host(), close_connector())

    # After close, new resolves should raise ClientConnectionError
    with pytest.raises(aiohttp.ClientConnectionError, match="Connector is closed"):
        await connector._resolve_host("localhost", 80)


async def test_create_connection_uses_loop_when_aiofastnet_missing() -> None:
    loop = mock.Mock()
    loop.create_connection = mock.AsyncMock(return_value=(mock.Mock(), mock.Mock()))
    protocol_factory = mock.Mock()
    sock = mock.Mock()

    with mock.patch.object(connector_module, "aiofastnet", None):
        result = await connector_module.create_connection(
            loop,
            protocol_factory,
            ssl=None,
            sock=sock,
            server_hostname="example.com",
            ssl_shutdown_timeout=1.0,
        )

    assert result is loop.create_connection.return_value
    expected_kwargs: dict[str, Any] = {
        "ssl": None,
        "sock": sock,
        "server_hostname": "example.com",
    }
    expected_kwargs["ssl_shutdown_timeout"] = 1.0
    loop.create_connection.assert_awaited_once_with(
        protocol_factory,
        **expected_kwargs,
    )


async def test_start_tls_uses_loop_when_aiofastnet_missing() -> None:
    loop = mock.Mock()
    loop.start_tls = mock.AsyncMock(return_value=mock.Mock())
    transport = mock.Mock()
    protocol = mock.Mock()
    sslcontext = ssl.create_default_context()

    with mock.patch.object(connector_module, "aiofastnet", None):
        result = await connector_module.start_tls(
            loop,
            transport,
            protocol,
            sslcontext,
            server_hostname="example.com",
            ssl_handshake_timeout=1.0,
            ssl_shutdown_timeout=2.0,
        )

    assert result is loop.start_tls.return_value
    expected_kwargs: dict[str, Any] = {
        "server_hostname": "example.com",
        "ssl_handshake_timeout": 1.0,
    }
    expected_kwargs["ssl_shutdown_timeout"] = 2.0
    loop.start_tls.assert_awaited_once_with(
        transport,
        protocol,
        sslcontext,
        **expected_kwargs,
    )
