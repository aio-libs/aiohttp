import asyncio
import copy
import errno
import pickle
import ssl
import subprocess
import sys
from typing import NoReturn, assert_type

import pytest
from multidict import CIMultiDict, CIMultiDictProxy
from pytest_aiohttp import AiohttpClient
from yarl import URL

from aiohttp import client, client_reqrep, web
from aiohttp.helpers import HeadersDictProxy
from aiohttp.http_parser import RawResponseMessage
from aiohttp.typedefs import StrOrURL


class TestClientResponseError:
    request_info = client.RequestInfo(
        url=URL("http://example.com"),
        method="GET",
        headers=CIMultiDictProxy(CIMultiDict()),
        real_url=URL("http://example.com"),
    )

    def test_default_status(self) -> None:
        err = client.ClientResponseError(history=(), request_info=self.request_info)
        assert err.status == 0
        assert_type(
            err.args, tuple[client.RequestInfo, tuple[client.ClientResponse, ...]]
        )

    def test_status(self) -> None:
        err = client.ClientResponseError(
            status=400, history=(), request_info=self.request_info
        )
        assert err.status == 400

    def test_pickle(self) -> None:
        err = client.ClientResponseError(request_info=self.request_info, history=())
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            pickled = pickle.dumps(err, proto)
            err2 = pickle.loads(pickled)
            assert err2.request_info == self.request_info
            assert err2.history == ()
            assert err2.status == 0
            assert err2.message == ""
            assert err2.headers is None

        err = client.ClientResponseError(
            request_info=self.request_info,
            history=(),
            status=400,
            message="Something wrong",
            headers=HeadersDictProxy(CIMultiDict(foo="bar")),
        )
        err.foo = "bar"  # type: ignore[attr-defined]
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            pickled = pickle.dumps(err, proto)
            err2 = pickle.loads(pickled)
            assert err2.request_info == self.request_info
            assert err2.history == ()
            assert err2.status == 400
            assert err2.message == "Something wrong"
            # Use headers.get() to verify static type is correct.
            assert err2.headers.get("foo") == "bar"
            assert err2.foo == "bar"

    def test_repr(self) -> None:
        err = client.ClientResponseError(request_info=self.request_info, history=())
        assert repr(err) == (f"ClientResponseError({self.request_info!r}, ())")

        err = client.ClientResponseError(
            request_info=self.request_info,
            history=(),
            status=400,
            message="Something wrong",
            headers=HeadersDictProxy(CIMultiDict()),
        )
        assert repr(err) == (
            "ClientResponseError(%r, (), status=400, "
            "message='Something wrong', headers=<HeadersDictProxy()>)"
            % (self.request_info,)
        )

    def test_str(self) -> None:
        err = client.ClientResponseError(
            request_info=self.request_info,
            history=(),
            status=400,
            message="Something wrong",
            headers=HeadersDictProxy(CIMultiDict()),
        )
        assert str(err) == ("400, message='Something wrong', url='http://example.com'")


class TestClientConnectorError:
    connection_key = client_reqrep.ConnectionKey(
        host="example.com",
        port=8080,
        is_ssl=False,
        ssl=True,
        proxy=None,
        proxy_headers_hash=None,
    )

    def test_ctor(self) -> None:
        err = client.ClientConnectorError(
            connection_key=self.connection_key,
            os_error=OSError(errno.ENOENT, "No such file"),
        )
        assert err.errno == errno.ENOENT
        assert err.strerror == "No such file"
        assert err.os_error.errno == errno.ENOENT
        assert err.os_error.strerror == "No such file"
        assert err.host == "example.com"
        assert err.port == 8080
        assert err.ssl is True
        assert_type(err.args, tuple[client_reqrep.ConnectionKey, OSError])

    def test_pickle(self) -> None:
        err = client.ClientConnectorError(
            connection_key=self.connection_key,
            os_error=OSError(errno.ENOENT, "No such file"),
        )
        err.foo = "bar"  # type: ignore[attr-defined]
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            pickled = pickle.dumps(err, proto)
            err2 = pickle.loads(pickled)
            assert err2.errno == errno.ENOENT
            assert err2.strerror == "No such file"
            assert err2.os_error.errno == errno.ENOENT
            assert err2.os_error.strerror == "No such file"
            assert err2.host == "example.com"
            assert err2.port == 8080
            assert err2.ssl is True
            assert err2.foo == "bar"

    def test_repr(self) -> None:
        os_error = OSError(errno.ENOENT, "No such file")
        err = client.ClientConnectorError(
            connection_key=self.connection_key, os_error=os_error
        )
        assert repr(err) == (
            f"ClientConnectorError({self.connection_key!r}, {os_error!r})"
        )

    def test_str(self) -> None:
        err = client.ClientConnectorError(
            connection_key=self.connection_key,
            os_error=OSError(errno.ENOENT, "No such file"),
        )
        assert str(err) == (
            "Cannot connect to host example.com:8080 ssl:default [No such file]"
        )


class TestClientConnectorCertificateError:
    connection_key = client_reqrep.ConnectionKey(
        host="example.com",
        port=8080,
        is_ssl=False,
        ssl=True,
        proxy=None,
        proxy_headers_hash=None,
    )

    def test_ctor(self) -> None:
        certificate_error = Exception("Bad certificate")
        err = client.ClientConnectorCertificateError(
            connection_key=self.connection_key, certificate_error=certificate_error
        )
        assert err.certificate_error == certificate_error
        assert err.host == "example.com"
        assert err.port == 8080
        assert err.ssl is True
        assert_type(err.args, tuple[client_reqrep.ConnectionKey, Exception])

    def test_pickle(self) -> None:
        certificate_error = Exception("Bad certificate")
        err = client.ClientConnectorCertificateError(
            connection_key=self.connection_key, certificate_error=certificate_error
        )
        err.foo = "bar"
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            pickled = pickle.dumps(err, proto)
            err2 = pickle.loads(pickled)
            assert err2.certificate_error.args == ("Bad certificate",)
            assert err2.host == "example.com"
            assert err2.port == 8080
            assert err2.ssl is True
            assert err2.foo == "bar"

    def test_repr(self) -> None:
        certificate_error = Exception("Bad certificate")
        err = client.ClientConnectorCertificateError(
            connection_key=self.connection_key, certificate_error=certificate_error
        )
        assert repr(err) == (
            "ClientConnectorCertificateError(%r, %r)"
            % (self.connection_key, certificate_error)
        )

    def test_str(self) -> None:
        certificate_error = Exception("Bad certificate")
        err = client.ClientConnectorCertificateError(
            connection_key=self.connection_key, certificate_error=certificate_error
        )
        assert str(err) == (
            "Cannot connect to host example.com:8080 ssl:default"
            " [Exception: ('Bad certificate',)]"
        )

    def test_oserror(self) -> None:
        certificate_error = OSError(1, "Bad certificate")
        err = client.ClientConnectorCertificateError(
            connection_key=self.connection_key, certificate_error=certificate_error
        )
        assert err.os_error == certificate_error
        assert err.errno == 1
        assert err.strerror == "Bad certificate"

    def test_ssl_is_the_same_as_on_the_base_class(self) -> None:
        context = ssl.create_default_context()
        connection_key = self.connection_key._replace(is_ssl=True, ssl=context)
        certificate_error = Exception("Bad certificate")

        err = client.ClientConnectorCertificateError(
            connection_key=connection_key, certificate_error=certificate_error
        )
        base_err = client.ClientConnectorError(
            connection_key=connection_key, os_error=OSError(1, "Bad certificate")
        )

        assert err.ssl is context
        assert err.ssl is base_err.ssl


class TestServerDisconnectedError:
    def test_ctor(self) -> None:
        err = client.ServerDisconnectedError()
        assert err.message == "Server disconnected"

        err = client.ServerDisconnectedError(message="No connection")
        assert err.message == "No connection"
        assert_type(err.args, tuple[RawResponseMessage | str])

    def test_pickle(self) -> None:
        err = client.ServerDisconnectedError(message="No connection")
        err.foo = "bar"  # type: ignore[attr-defined]
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            pickled = pickle.dumps(err, proto)
            err2 = pickle.loads(pickled)
            assert err2.message == "No connection"
            assert err2.foo == "bar"

    def test_repr(self) -> None:
        err = client.ServerDisconnectedError()
        assert repr(err) == ("ServerDisconnectedError('Server disconnected')")

        err = client.ServerDisconnectedError(message="No connection")
        assert repr(err) == "ServerDisconnectedError('No connection')"

    def test_str(self) -> None:
        err = client.ServerDisconnectedError()
        assert str(err) == "Server disconnected"

        err = client.ServerDisconnectedError(message="No connection")
        assert str(err) == "No connection"


class TestServerFingerprintMismatch:
    def test_ctor(self) -> None:
        err = client.ServerFingerprintMismatch(
            expected=b"exp", got=b"got", host="example.com", port=8080
        )
        assert err.expected == b"exp"
        assert err.got == b"got"
        assert err.host == "example.com"
        assert err.port == 8080
        assert_type(err.args, tuple[bytes, bytes, str, int])

    def test_pickle(self) -> None:
        err = client.ServerFingerprintMismatch(
            expected=b"exp", got=b"got", host="example.com", port=8080
        )
        err.foo = "bar"  # type: ignore[attr-defined]
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            pickled = pickle.dumps(err, proto)
            err2 = pickle.loads(pickled)
            assert err2.expected == b"exp"
            assert err2.got == b"got"
            assert err2.host == "example.com"
            assert err2.port == 8080
            assert err2.foo == "bar"

    def test_repr(self) -> None:
        err = client.ServerFingerprintMismatch(b"exp", b"got", "example.com", 8080)
        assert repr(err) == (
            "<ServerFingerprintMismatch expected=b'exp' "
            "got=b'got' host='example.com' port=8080>"
        )


class TestInvalidURL:
    def test_ctor(self) -> None:
        err = client.InvalidURL(url=":wrong:url:", description=":description:")
        assert err.url == ":wrong:url:"
        assert err.description == ":description:"
        assert_type(err.args, tuple[StrOrURL] | tuple[StrOrURL, str])

    def test_pickle(self) -> None:
        err = client.InvalidURL(url=":wrong:url:")
        err.foo = "bar"  # type: ignore[attr-defined]
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            pickled = pickle.dumps(err, proto)
            err2 = pickle.loads(pickled)
            assert err2.url == ":wrong:url:"
            assert err2.foo == "bar"

    def test_repr_no_description(self) -> None:
        err = client.InvalidURL(url=":wrong:url:")
        assert err.args == (":wrong:url:",)
        assert repr(err) == "<InvalidURL :wrong:url:>"

    def test_repr_yarl_URL(self) -> None:
        err = client.InvalidURL(url=URL(":wrong:url:"))
        assert repr(err) == "<InvalidURL :wrong:url:>"

    def test_repr_with_description(self) -> None:
        err = client.InvalidURL(url=":wrong:url:", description=":description:")
        assert repr(err) == "<InvalidURL :wrong:url: - :description:>"

    def test_str_no_description(self) -> None:
        err = client.InvalidURL(url=":wrong:url:")
        assert str(err) == ":wrong:url:"

    def test_none_description(self) -> None:
        err = client.InvalidURL(":wrong:url:")
        assert err.description is None

    def test_str_with_description(self) -> None:
        err = client.InvalidURL(url=":wrong:url:", description=":description:")
        assert str(err) == ":wrong:url: - :description:"


_RESPONSE_ERRORS: tuple[type[client.ClientResponseError], ...] = (
    client.ClientResponseError,
    client.ContentTypeError,
    client.WSServerHandshakeError,
    client.ClientHttpProxyError,
    client.TooManyRedirects,
)

_SUMMARY = """[
    (type(e).__name__, str(e), e.request_info.method, str(e.request_info.url),
     str(e.request_info.real_url), list(e.request_info.headers.items()),
     [(r.status, str(r.url), str(r.real_url), list(r.headers._md.items()))
      for r in e.history])
    for e in errors
]"""


@pytest.fixture
async def redirected(aiohttp_client: AiohttpClient) -> client.ClientResponse:
    async def redirect(request: web.Request) -> NoReturn:
        cookies = CIMultiDict([("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])
        raise web.HTTPFound("/target", headers=cookies)

    async def target(request: web.Request) -> web.Response:
        return web.Response(text="body")

    app = web.Application()
    app.router.add_get("/redirect", redirect)
    app.router.add_get("/target", target)
    test_client = await aiohttp_client(app)
    headers = CIMultiDict([("Authorization", "secret"), ("X-A", "1"), ("X-A", "2")])
    return await test_client.get("/redirect#fragment", headers=headers)


def _with_context(
    error: type[client.ClientResponseError], response: client.ClientResponse
) -> client.ClientResponseError:
    return error(
        response.request_info,
        response.history,
        status=400,
        message="bad",
        headers=response.headers,
    )


@pytest.mark.parametrize("error_class", _RESPONSE_ERRORS)
async def test_pickle_keeps_request_context(
    redirected: client.ClientResponse,
    error_class: type[client.ClientResponseError],
) -> None:
    error = _with_context(error_class, redirected)
    error.foo = "bar"  # type: ignore[attr-defined]
    expected = eval(_SUMMARY, {"errors": [error]})

    for proto in range(pickle.HIGHEST_PROTOCOL + 1):
        restored = pickle.loads(pickle.dumps(error, proto))
        assert eval(_SUMMARY, {"errors": [restored]}) == expected
        assert restored.request_info == error.request_info
        assert isinstance(restored.request_info.headers, CIMultiDictProxy)
        assert restored.request_info.headers.getall("x-a") == ["1", "2"]
        assert restored.history[0].headers._md.getall("set-cookie") == ["a=1", "b=2"]
        assert restored.history[0].closed
        assert restored.foo == "bar"

    copied = copy.copy(error)
    assert copied.request_info is error.request_info
    assert copied.history[0] is error.history[0]
    assert eval(_SUMMARY, {"errors": [copy.deepcopy(error)]}) == expected


@pytest.mark.skipif(
    sys.platform in ("android", "ios"), reason="subprocess not supported"
)
async def test_pickle_request_context_in_fresh_interpreter(
    redirected: client.ClientResponse,
) -> None:
    errors = [_with_context(error, redirected) for error in _RESPONSE_ERRORS]
    script = (
        "import pickle, sys\n"
        "errors = pickle.loads(sys.stdin.buffer.read())\n"
        "print(repr(eval(sys.argv[1])))\n"
    )

    result = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-W", "error::ResourceWarning", "-c", script, _SUMMARY],
        input=pickle.dumps(errors),
        capture_output=True,
    )

    assert result.stderr == b""
    assert result.stdout.decode().strip() == repr(eval(_SUMMARY, {"errors": errors}))
