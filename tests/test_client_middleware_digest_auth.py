"""Test digest authentication middleware for aiohttp client."""

import asyncio
import contextlib
import gzip
import io
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Generator
from hashlib import md5, sha1
from typing import Literal
from unittest import mock

import pytest
from multidict import CIMultiDict, CIMultiDictProxy
from pytest_aiohttp import AiohttpServer
from yarl import URL

from aiohttp import ClientRequest, ClientSession, ClientTimeout, TCPConnector, hdrs
from aiohttp.abc import AbstractStreamWriter
from aiohttp.client_exceptions import ClientError, ClientPayloadError
from aiohttp.client_middleware_digest_auth import (
    _HEADER_PAIRS_PATTERN,
    _MAX_NONCE_COUNTS,
    DigestAuthChallenge,
    DigestAuthMiddleware,
    DigestFunctions,
    escape_quotes,
    parse_header_pairs,
    unescape_quotes,
)
from aiohttp.client_middlewares import ClientHandlerType
from aiohttp.client_reqrep import ClientResponse
from aiohttp.payload import BytesIOPayload, BytesPayload, get_payload
from aiohttp.web import Application, Request, Response, StreamResponse


@pytest.fixture
def digest_auth_mw() -> DigestAuthMiddleware:
    return DigestAuthMiddleware("user", "pass")


@pytest.fixture
def basic_challenge() -> DigestAuthChallenge:
    """Return a basic digest auth challenge with required fields only."""
    return DigestAuthChallenge(realm="test", nonce="abc")


@pytest.fixture
def complete_challenge() -> DigestAuthChallenge:
    """Return a complete digest auth challenge with all fields."""
    return DigestAuthChallenge(
        realm="test", nonce="abc", qop="auth", algorithm="MD5", opaque="xyz"
    )


@pytest.fixture
def qop_challenge() -> DigestAuthChallenge:
    """Return a digest auth challenge with qop field."""
    return DigestAuthChallenge(realm="test", nonce="abc", qop="auth")


@pytest.fixture
def no_qop_challenge() -> DigestAuthChallenge:
    """Return a digest auth challenge without qop."""
    return DigestAuthChallenge(realm="test-realm", nonce="testnonce", algorithm="MD5")


@pytest.fixture
def auth_mw_with_challenge(
    digest_auth_mw: DigestAuthMiddleware, complete_challenge: DigestAuthChallenge
) -> DigestAuthMiddleware:
    """Return a digest auth middleware with pre-set challenge."""
    digest_auth_mw._challenge = complete_challenge
    digest_auth_mw._last_nonce_bytes = complete_challenge["nonce"].encode("utf-8")
    digest_auth_mw._nonce_count = 0
    return digest_auth_mw


@pytest.fixture
def mock_sha1_digest() -> Generator[mock.MagicMock, None, None]:
    """Mock SHA1 to return a predictable value for testing."""
    mock_digest = mock.MagicMock(spec=sha1())
    mock_digest.hexdigest.return_value = "deadbeefcafebabe"
    with mock.patch("hashlib.sha1", return_value=mock_digest) as patched:
        yield patched


@pytest.fixture
def mock_md5_digest() -> Generator[mock.MagicMock, None, None]:
    """Mock MD5 to return a predictable value for testing."""
    mock_digest = mock.MagicMock(spec=md5())
    mock_digest.hexdigest.return_value = "abcdef0123456789"
    with mock.patch("hashlib.md5", return_value=mock_digest) as patched:
        yield patched


@pytest.mark.parametrize(
    ("response_status", "headers", "expected_result", "expected_challenge"),
    [
        # Valid digest with all fields
        (
            401,
            {
                "www-authenticate": 'Digest realm="test", nonce="abc", '
                'qop="auth", opaque="xyz", algorithm=MD5'
            },
            True,
            {
                "realm": "test",
                "nonce": "abc",
                "qop": "auth",
                "algorithm": "MD5",
                "opaque": "xyz",
            },
        ),
        # Valid digest without opaque
        (
            401,
            {"www-authenticate": 'Digest realm="test", nonce="abc", qop="auth"'},
            True,
            {"realm": "test", "nonce": "abc", "qop": "auth"},
        ),
        # Valid digest with empty realm (RFC 7616 Section 3.3 allows this)
        (
            401,
            {"www-authenticate": 'Digest realm="", nonce="abc", qop="auth"'},
            True,
            {"realm": "", "nonce": "abc", "qop": "auth"},
        ),
        # Multi-scheme header: a second challenge (Basic) in the same
        # WWW-Authenticate value must not overwrite the Digest realm/nonce.
        # https://www.rfc-editor.org/rfc/rfc7235#section-4.1
        (
            401,
            {
                "www-authenticate": 'Digest realm="protected", nonce="n1", '
                'qop="auth", Basic realm="other"'
            },
            True,
            {"realm": "protected", "nonce": "n1", "qop": "auth"},
        ),
        # Non-401 status
        (200, {}, False, {}),  # No challenge should be set
    ],
)
async def test_authenticate_scenarios(
    digest_auth_mw: DigestAuthMiddleware,
    response_status: int,
    headers: dict[str, str],
    expected_result: bool,
    expected_challenge: dict[str, str],
) -> None:
    """Test different authentication scenarios."""
    response = mock.MagicMock(spec=ClientResponse)
    response.status = response_status
    response.headers = headers

    result = digest_auth_mw._authenticate(response)
    assert result == expected_result

    if expected_result:
        challenge_dict = dict(digest_auth_mw._challenge)
        for key, value in expected_challenge.items():
            assert challenge_dict[key] == value


@pytest.mark.parametrize(
    ("challenge", "expected_error"),
    [
        (
            DigestAuthChallenge(),
            "Malformed Digest auth challenge: Missing 'realm' parameter",
        ),
        (
            DigestAuthChallenge(nonce="abc"),
            "Malformed Digest auth challenge: Missing 'realm' parameter",
        ),
        (
            DigestAuthChallenge(realm="test"),
            "Malformed Digest auth challenge: Missing 'nonce' parameter",
        ),
        (
            DigestAuthChallenge(realm="test", nonce=""),
            "Security issue: Digest auth challenge contains empty 'nonce' value",
        ),
    ],
)
async def test_encode_validation_errors(
    digest_auth_mw: DigestAuthMiddleware,
    challenge: DigestAuthChallenge,
    expected_error: str,
) -> None:
    """Test validation errors when encoding digest auth headers."""
    digest_auth_mw._challenge = challenge
    with pytest.raises(ClientError, match=expected_error):
        await digest_auth_mw._encode("GET", URL("http://example.com/resource"), b"")


async def test_encode_digest_with_md5(
    auth_mw_with_challenge: DigestAuthMiddleware,
) -> None:
    header = await auth_mw_with_challenge._encode(
        "GET", URL("http://example.com/resource"), b""
    )
    assert header.startswith("Digest ")
    assert 'username="user"' in header
    assert "algorithm=MD5" in header


@pytest.mark.parametrize(
    ("url", "expected_uri"),
    [
        (
            # Written encoded: yarl keeps a literal backslash in a query as
            # written since 1.26, as the WHATWG URL Standard does.
            URL("http://example.com/axis-cgi/io/port.cgi?action=9:%5C"),
            "/axis-cgi/io/port.cgi?action=9:%5C",
        ),
        (
            URL("http://example.com/path with space/file"),
            "/path%20with%20space/file",
        ),
        (
            URL("http://example.com/p?q=a&b=1+2"),
            "/p?q=a&b=1+2",
        ),
        (
            # Written encoded: yarl keeps literal brackets in a query as
            # written in WHATWG mode, as the WHATWG URL Standard does.
            URL("http://example.com/p?x=%5B%5D"),
            "/p?x=%5B%5D",
        ),
    ],
    ids=["backslash-and-colon", "space-in-path", "ampersand-and-plus", "brackets"],
)
async def test_encode_uri_uses_wire_encoded_request_target(
    auth_mw_with_challenge: DigestAuthMiddleware,
    url: URL,
    expected_uri: str,
) -> None:
    """The digest uri/A2 must use the encoded request-target sent on the wire.

    Servers compute the digest signature against the encoded request-target
    they actually receive, so the client must sign the same encoded form.
    """
    header = await auth_mw_with_challenge._encode("GET", url, b"")
    assert f'uri="{expected_uri}"' in header


@pytest.mark.parametrize(
    "algorithm", ["MD5-SESS", "SHA-SESS", "SHA-256-SESS", "SHA-512-SESS"]
)
async def test_encode_digest_with_sess_algorithms(
    digest_auth_mw: DigestAuthMiddleware,
    qop_challenge: DigestAuthChallenge,
    algorithm: str,
) -> None:
    """Test that all session-based digest algorithms work correctly."""
    # Create a modified challenge with the test algorithm
    challenge = qop_challenge.copy()
    challenge["algorithm"] = algorithm
    digest_auth_mw._challenge = challenge

    header = await digest_auth_mw._encode(
        "GET", URL("http://example.com/resource"), b""
    )
    assert f"algorithm={algorithm}" in header


async def test_encode_unsupported_algorithm(
    digest_auth_mw: DigestAuthMiddleware, basic_challenge: DigestAuthChallenge
) -> None:
    """Test that unsupported algorithm raises ClientError."""
    # Create a modified challenge with an unsupported algorithm
    challenge = basic_challenge.copy()
    challenge["algorithm"] = "UNSUPPORTED"
    digest_auth_mw._challenge = challenge

    with pytest.raises(ClientError, match="Unsupported hash algorithm"):
        await digest_auth_mw._encode("GET", URL("http://example.com/resource"), b"")


@pytest.mark.parametrize("algorithm", ["MD5", "MD5-SESS", "SHA-256"])
async def test_encode_algorithm_case_preservation_uppercase(
    digest_auth_mw: DigestAuthMiddleware,
    qop_challenge: DigestAuthChallenge,
    algorithm: str,
) -> None:
    """Test that uppercase algorithm case is preserved in the response header."""
    # Create a challenge with the specific algorithm case
    challenge = qop_challenge.copy()
    challenge["algorithm"] = algorithm
    digest_auth_mw._challenge = challenge

    header = await digest_auth_mw._encode(
        "GET", URL("http://example.com/resource"), b""
    )

    # The algorithm in the response should match the exact case from the challenge
    assert f"algorithm={algorithm}" in header


@pytest.mark.parametrize("algorithm", ["md5", "MD5-sess", "sha-256"])
async def test_encode_algorithm_case_preservation_lowercase(
    digest_auth_mw: DigestAuthMiddleware,
    qop_challenge: DigestAuthChallenge,
    algorithm: str,
) -> None:
    """Test that lowercase/mixed-case algorithm is preserved in the response header."""
    # Create a challenge with the specific algorithm case
    challenge = qop_challenge.copy()
    challenge["algorithm"] = algorithm
    digest_auth_mw._challenge = challenge

    header = await digest_auth_mw._encode(
        "GET", URL("http://example.com/resource"), b""
    )

    # The algorithm in the response should match the exact case from the challenge
    assert f"algorithm={algorithm}" in header
    # Also verify it's not the uppercase version
    assert f"algorithm={algorithm.upper()}" not in header


async def test_invalid_qop_rejected(
    digest_auth_mw: DigestAuthMiddleware, basic_challenge: DigestAuthChallenge
) -> None:
    """Test that invalid Quality of Protection values are rejected."""
    # Use bad QoP value to trigger error
    challenge = basic_challenge.copy()
    challenge["qop"] = "badvalue"
    challenge["algorithm"] = "MD5"
    digest_auth_mw._challenge = challenge

    # This should raise an error about unsupported QoP
    with pytest.raises(ClientError, match="Unsupported Quality of Protection"):
        await digest_auth_mw._encode("GET", URL("http://example.com"), b"")


def compute_expected_digest(
    algorithm: str,
    username: str,
    password: str,
    realm: str,
    nonce: str,
    uri: str,
    method: str,
    qop: str,
    nc: str,
    cnonce: str,
    body: str = "",
) -> str:
    hash_fn = DigestFunctions[algorithm]

    def H(x: str) -> str:
        return hash_fn(x.encode()).hexdigest()

    def KD(secret: str, data: str) -> str:
        return H(f"{secret}:{data}")

    A1 = f"{username}:{realm}:{password}"
    HA1 = H(A1)

    if algorithm.upper().endswith("-SESS"):
        HA1 = H(f"{HA1}:{nonce}:{cnonce}")

    A2 = f"{method}:{uri}"
    if "auth-int" in qop:
        entity_hash = H(body)
        A2 = f"{A2}:{entity_hash}"
    HA2 = H(A2)

    if qop:
        return KD(HA1, f"{nonce}:{nc}:{cnonce}:{qop}:{HA2}")
    else:
        return KD(HA1, f"{nonce}:{HA2}")


@pytest.mark.parametrize("qop", ["auth", "auth-int", "auth,auth-int", ""])
@pytest.mark.parametrize("algorithm", sorted(DigestFunctions.keys()))
@pytest.mark.parametrize(
    ("body", "body_str"),
    [
        (b"", ""),  # Bytes case
        (
            BytesIOPayload(io.BytesIO(b"this is a body")),
            "this is a body",
        ),  # BytesIOPayload case
    ],
)
async def test_digest_response_exact_match(
    qop: str,
    algorithm: str,
    body: Literal[b""] | BytesIOPayload,
    body_str: str,
    mock_sha1_digest: mock.MagicMock,
) -> None:
    # Fixed input values
    login = "user"
    password = "pass"
    realm = "example.com"
    nonce = "abc123nonce"
    cnonce = "deadbeefcafebabe"
    nc = 1
    ncvalue = f"{nc+1:08x}"
    method = "GET"
    uri = "/secret"
    qop = "auth-int" if "auth-int" in qop else "auth"

    # Create the auth object
    auth = DigestAuthMiddleware(login, password)
    auth._challenge = DigestAuthChallenge(
        realm=realm, nonce=nonce, qop=qop, algorithm=algorithm
    )
    auth._last_nonce_bytes = nonce.encode("utf-8")
    auth._nonce_count = nc

    header = await auth._encode(method, URL(f"http://host{uri}"), body)

    # Get expected digest
    expected = compute_expected_digest(
        algorithm=algorithm,
        username=login,
        password=password,
        realm=realm,
        nonce=nonce,
        uri=uri,
        method=method,
        qop=qop,
        nc=ncvalue,
        cnonce=cnonce,
        body=body_str,
    )

    # Check that the response digest is exactly correct
    assert f'response="{expected}"' in header


@pytest.mark.parametrize(
    ("header", "expected_result"),
    [
        # Normal quoted values
        (
            'realm="example.com", nonce="12345", qop="auth"',
            {"realm": "example.com", "nonce": "12345", "qop": "auth"},
        ),
        # Unquoted values
        (
            "realm=example.com, nonce=12345, qop=auth",
            {"realm": "example.com", "nonce": "12345", "qop": "auth"},
        ),
        # Mixed quoted/unquoted with commas in quoted values
        (
            'realm="ex,ample", nonce=12345, qop="auth", domain="/test"',
            {
                "realm": "ex,ample",
                "nonce": "12345",
                "qop": "auth",
                "domain": "/test",
            },
        ),
        # Header with scheme
        (
            'Digest realm="example.com", nonce="12345", qop="auth"',
            {"realm": "example.com", "nonce": "12345", "qop": "auth"},
        ),
        # No spaces after commas
        (
            'realm="test",nonce="123",qop="auth"',
            {"realm": "test", "nonce": "123", "qop": "auth"},
        ),
        # Extra whitespace
        (
            'realm  =  "test"  ,  nonce  =  "123"',
            {"realm": "test", "nonce": "123"},
        ),
        # Escaped quotes
        (
            'realm="test\\"realm", nonce="123"',
            {"realm": 'test"realm', "nonce": "123"},
        ),
        # Single quotes (treated as regular chars)
        (
            "realm='test', nonce=123",
            {"realm": "'test'", "nonce": "123"},
        ),
        # Empty header
        ("", {}),
        # Multi-scheme header: parsing stops at the next auth-scheme so a later
        # challenge cannot overwrite the first's values.
        # https://www.rfc-editor.org/rfc/rfc7235#section-4.1
        (
            'realm="protected", nonce="n1", qop="auth", Basic realm="other"',
            {"realm": "protected", "nonce": "n1", "qop": "auth"},
        ),
        # Multi-scheme header including the leading scheme token
        (
            'Digest realm="protected", nonce="n1", Basic realm="other"',
            {"realm": "protected", "nonce": "n1"},
        ),
    ],
    ids=[
        "fully_quoted_header",
        "unquoted_header",
        "mixed_quoted_unquoted_with_commas",
        "header_with_scheme",
        "no_spaces_after_commas",
        "extra_whitespace",
        "escaped_quotes",
        "single_quotes_as_regular_chars",
        "empty_header",
        "multi_scheme_second_challenge_ignored",
        "multi_scheme_with_leading_scheme",
    ],
)
def test_parse_header_pairs(header: str, expected_result: dict[str, str]) -> None:
    """Test parsing HTTP header pairs with various formats."""
    result = parse_header_pairs(header)
    assert result == expected_result


def test_digest_auth_middleware_callable(digest_auth_mw: DigestAuthMiddleware) -> None:
    """Test that DigestAuthMiddleware is callable."""
    assert callable(digest_auth_mw)


def test_middleware_invalid_login() -> None:
    """Test that invalid login values raise errors."""
    with pytest.raises(ValueError, match="None is not allowed as login value"):
        DigestAuthMiddleware(None, "pass")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="None is not allowed as password value"):
        DigestAuthMiddleware("user", None)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match=r"A \":\" is not allowed in username"):
        DigestAuthMiddleware("user:name", "pass")


async def test_escaping_quotes_in_auth_header() -> None:
    """Test that double quotes are properly escaped in auth header."""
    auth = DigestAuthMiddleware('user"with"quotes', "pass")
    auth._challenge = DigestAuthChallenge(
        realm='realm"with"quotes',
        nonce='nonce"with"quotes',
        qop="auth",
        algorithm="MD5",
        opaque='opaque"with"quotes',
    )

    header = await auth._encode("GET", URL("http://example.com/path"), b"")

    # Check that quotes are escaped in the header
    assert 'username="user\\"with\\"quotes"' in header
    assert 'realm="realm\\"with\\"quotes"' in header
    assert 'nonce="nonce\\"with\\"quotes"' in header
    assert 'opaque="opaque\\"with\\"quotes"' in header


async def test_backslash_in_challenge_cannot_break_quoting() -> None:
    """A backslash in a server-supplied value must not escape the closing quote."""
    auth = DigestAuthMiddleware("bob", "secret")
    # A malicious/compromised server could return directives ending in a
    # backslash; without escaping it the trailing quote of the field would be
    # turned into an escaped quote, letting the value run into later directives.
    auth._challenge = DigestAuthChallenge(
        realm="realm\\",
        nonce="n0",
        qop="auth",
        algorithm="MD5",
        opaque="op\\",
    )

    header = await auth._encode("GET", URL("http://example.com/path"), b"")

    assert 'realm="realm\\\\"' in header
    assert 'opaque="op\\\\"' in header
    # Re-parsing the header must recover the exact realm value, i.e. the
    # backslash did not consume the closing quote and swallow ``nonce``.
    params = parse_header_pairs(header[len("Digest ") :])
    assert params["realm"] == "realm\\"
    assert params["nonce"] == "n0"
    assert params["opaque"] == "op\\"


async def test_template_based_header_construction(
    auth_mw_with_challenge: DigestAuthMiddleware,
    mock_sha1_digest: mock.MagicMock,
    mock_md5_digest: mock.MagicMock,
) -> None:
    """Test that the template-based header construction works correctly."""
    header = await auth_mw_with_challenge._encode(
        "GET", URL("http://example.com/test"), b""
    )

    # Split the header into scheme and parameters
    scheme, params_str = header.split(" ", 1)
    assert scheme == "Digest"

    # Parse the parameters into a dictionary
    params = {
        key: value[1:-1] if value.startswith('"') and value.endswith('"') else value
        for key, value in (param.split("=", 1) for param in params_str.split(", "))
    }

    # Check all required fields are present
    assert "username" in params
    assert "realm" in params
    assert "nonce" in params
    assert "uri" in params
    assert "response" in params
    assert "algorithm" in params
    assert "qop" in params
    assert "nc" in params
    assert "cnonce" in params
    assert "opaque" in params

    # Check that fields are quoted correctly
    quoted_fields = [
        "username",
        "realm",
        "nonce",
        "uri",
        "response",
        "opaque",
        "cnonce",
    ]
    unquoted_fields = ["algorithm", "qop", "nc"]

    # Re-check the original header for proper quoting
    for field in quoted_fields:
        assert f'{field}="{params[field]}"' in header

    for field in unquoted_fields:
        assert f"{field}={params[field]}" in header

    # Check specific values
    assert params["username"] == "user"
    assert params["realm"] == "test"
    assert params["algorithm"] == "MD5"
    assert params["nc"] == "00000001"  # nonce_count = 1 (incremented from 0)
    assert params["uri"] == "/test"  # path component of URL


@pytest.mark.parametrize(
    ("test_string", "expected_escaped", "description"),
    [
        ('value"with"quotes', 'value\\"with\\"quotes', "Basic string with quotes"),
        ("", "", "Empty string"),
        ("no quotes", "no quotes", "String without quotes"),
        ('with"one"quote', 'with\\"one\\"quote', "String with one quoted segment"),
        (
            'many"quotes"in"string',
            'many\\"quotes\\"in\\"string',
            "String with multiple quoted segments",
        ),
        ('""', '\\"\\"', "Just double quotes"),
        ('"', '\\"', "Single double quote"),
        ('already\\"escaped', 'already\\\\\\"escaped', "Already escaped quotes"),
        ("back\\slash", "back\\\\slash", "Embedded backslash"),
        ("trailing\\", "trailing\\\\", "Trailing backslash"),
    ],
)
def test_quote_escaping_functions(
    test_string: str, expected_escaped: str, description: str
) -> None:
    """Test that escape_quotes and unescape_quotes work correctly."""
    # Test escaping
    escaped = escape_quotes(test_string)
    assert escaped == expected_escaped

    # Test unescaping (should return to original)
    unescaped = unescape_quotes(escaped)
    assert unescaped == test_string

    # Test that they're inverse operations
    assert unescape_quotes(escape_quotes(test_string)) == test_string


async def test_middleware_retry_on_401(
    aiohttp_server: AiohttpServer, digest_auth_mw: DigestAuthMiddleware
) -> None:
    """Reuse the connection after the complete 401 response reaches EOF."""
    transports: list[asyncio.Transport] = []

    async def handler(request: Request) -> Response:
        assert request.transport is not None
        transports.append(request.transport)

        if len(transports) == 1:
            # First request returns 401 with digest challenge
            challenge = 'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        # Second request should have Authorization header
        auth_header = request.headers.get(hdrs.AUTHORIZATION)
        if auth_header and auth_header.startswith("Digest "):
            # Return success response
            return Response(text="OK")

        # This branch should not be reached in the tests
        assert False, "This branch should not be reached"

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 200
            text_content = await resp.text()
            assert text_content == "OK"

    assert len(transports) == 2
    assert transports[0] is transports[1]


async def test_digest_auth_no_qop(
    aiohttp_server: AiohttpServer,
    digest_auth_mw: DigestAuthMiddleware,
    no_qop_challenge: DigestAuthChallenge,
    mock_sha1_digest: mock.MagicMock,
) -> None:
    """Test digest auth with a server that doesn't provide a QoP parameter."""
    request_count = 0
    realm = no_qop_challenge["realm"]
    nonce = no_qop_challenge["nonce"]
    algorithm = no_qop_challenge["algorithm"]
    username = "user"
    password = "pass"
    uri = "/"

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1

        if request_count == 1:
            # First request returns 401 with digest challenge without qop
            challenge = (
                f'Digest realm="{realm}", nonce="{nonce}", algorithm={algorithm}'
            )
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        # Second request should have Authorization header
        auth_header = request.headers.get(hdrs.AUTHORIZATION)
        assert auth_header and auth_header.startswith("Digest ")

        # Successful auth should have no qop param
        assert "qop=" not in auth_header
        assert "nc=" not in auth_header
        assert "cnonce=" not in auth_header

        expected_digest = compute_expected_digest(
            algorithm=algorithm,
            username=username,
            password=password,
            realm=realm,
            nonce=nonce,
            uri=uri,
            method="GET",
            qop="",  # This is the key part - explicitly setting qop=""
            nc="",  # Not needed for non-qop digest
            cnonce="",  # Not needed for non-qop digest
        )
        # We mock the cnonce, so we can check the expected digest
        assert expected_digest in auth_header

        return Response(text="OK")

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 200
            text_content = await resp.text()
            assert text_content == "OK"

    assert request_count == 2  # Initial request + retry with auth


async def test_digest_auth_without_opaque(
    aiohttp_server: AiohttpServer, digest_auth_mw: DigestAuthMiddleware
) -> None:
    """Test digest auth with a server that doesn't provide an opaque parameter."""
    request_count = 0

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1

        if request_count == 1:
            # First request returns 401 with digest challenge without opaque
            challenge = (
                'Digest realm="test-realm", nonce="testnonce", '
                'qop="auth", algorithm=MD5'
            )
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        # Second request should have Authorization header
        auth_header = request.headers.get(hdrs.AUTHORIZATION)
        assert auth_header and auth_header.startswith("Digest ")
        # Successful auth should have no opaque param
        assert "opaque=" not in auth_header

        return Response(text="OK")

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 200
            text_content = await resp.text()
            assert text_content == "OK"

    assert request_count == 2  # Initial request + retry with auth


@pytest.mark.parametrize(
    "www_authenticate",
    [
        None,
        "DigestWithoutSpace",
        'Basic realm="test"',
        "Digest ",
        "Digest =invalid, format",
    ],
)
async def test_auth_header_no_retry(
    aiohttp_server: AiohttpServer,
    www_authenticate: str,
    digest_auth_mw: DigestAuthMiddleware,
) -> None:
    """Test that middleware doesn't retry with invalid WWW-Authenticate headers."""
    request_count = 0

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1

        # First (and only) request returns 401
        headers = {}
        if www_authenticate is not None:
            headers["WWW-Authenticate"] = www_authenticate

        # Use a custom HTTPUnauthorized instead of the helper since
        # we're specifically testing malformed headers
        return Response(status=401, headers=headers, text="Unauthorized")

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 401

    # No retry should happen
    assert request_count == 1


async def test_direct_success_no_auth_needed(
    aiohttp_server: AiohttpServer, digest_auth_mw: DigestAuthMiddleware
) -> None:
    """Test middleware with a direct 200 response with no auth challenge."""
    request_count = 0

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1

        # Return success without auth challenge
        return Response(text="OK")

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        async with session.get(server.make_url("/")) as resp:
            text = await resp.text()
            assert resp.status == 200
            assert text == "OK"

    # Verify only one request was made
    assert request_count == 1


async def test_no_retry_on_second_401(
    aiohttp_server: AiohttpServer, digest_auth_mw: DigestAuthMiddleware
) -> None:
    """Test digest auth does not retry on second 401."""
    request_count = 0

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1

        # Always return 401 challenge
        challenge = 'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5'
        return Response(
            status=401,
            headers={"WWW-Authenticate": challenge},
            text="Unauthorized",
        )

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    # Create a session that uses the digest auth middleware
    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        async with session.get(server.make_url("/")) as resp:
            await resp.text()
            assert resp.status == 401

    # Verify we made exactly 2 requests (initial + 1 retry)
    assert request_count == 2


async def test_preemptive_auth_disabled(
    aiohttp_server: AiohttpServer,
) -> None:
    """Test that preemptive authentication can be disabled."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=False)
    request_count = 0
    auth_headers = []

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1
        auth_headers.append(request.headers.get(hdrs.AUTHORIZATION))

        if not request.headers.get(hdrs.AUTHORIZATION):
            # Return 401 with digest challenge
            challenge = 'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        return Response(text="OK")

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        # First request will get 401 and store challenge
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 200
            text = await resp.text()
            assert text == "OK"

        # Second request should NOT send auth preemptively (preemptive=False)
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 200
            text = await resp.text()
            assert text == "OK"

    # With preemptive disabled, each request needs 401 challenge first
    assert request_count == 4  # 2 requests * 2 (401 + retry)
    assert auth_headers[0] is None  # First request has no auth
    assert auth_headers[1] is not None  # Second request has auth after 401
    assert auth_headers[2] is None  # Third request has no auth (preemptive disabled)
    assert auth_headers[3] is not None  # Fourth request has auth after 401


async def test_preemptive_auth_with_stale_nonce(
    aiohttp_server: AiohttpServer,
) -> None:
    """Test preemptive auth handles stale nonce responses correctly."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    request_count = 0
    current_nonce = 0

    async def handler(request: Request) -> Response:
        nonlocal request_count, current_nonce
        request_count += 1

        auth_header = request.headers.get(hdrs.AUTHORIZATION)

        if not auth_header:
            # First request without auth
            current_nonce = 1
            challenge = f'Digest realm="test", nonce="nonce{current_nonce}", qop="auth", algorithm=MD5'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        # For the second set of requests, always consider the first nonce stale
        if request_count == 3 and current_nonce == 1:
            # Stale nonce - request new auth with stale=true
            current_nonce = 2
            challenge = f'Digest realm="test", nonce="nonce{current_nonce}", qop="auth", algorithm=MD5, stale=true'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized - Stale nonce",
            )

        return Response(text="OK")

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        # First request - will get 401, then retry with auth
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 200
            text = await resp.text()
            assert text == "OK"

        # Second request - will use preemptive auth with nonce1, get 401 stale, retry with nonce2
        async with session.get(server.make_url("/")) as resp:
            assert resp.status == 200
            text = await resp.text()
            assert text == "OK"

    # Verify the expected flow:
    # Request 1: no auth -> 401
    # Request 2: retry with auth -> 200
    # Request 3: preemptive auth with old nonce -> 401 stale
    # Request 4: retry with new nonce -> 200
    assert request_count == 4


async def test_preemptive_auth_updates_nonce_count(
    aiohttp_server: AiohttpServer,
) -> None:
    """Test that preemptive auth properly increments nonce count."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    request_count = 0
    nonce_counts = []

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1

        auth_header = request.headers.get(hdrs.AUTHORIZATION)

        if not auth_header:
            # First request without auth
            challenge = 'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        # Extract nc (nonce count) from auth header
        nc_match = auth_header.split("nc=")[1].split(",")[0].strip()
        nonce_counts.append(nc_match)

        return Response(text="OK")

    app = Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        # Make multiple requests to see nonce count increment
        for _ in range(3):
            async with session.get(server.make_url("/")) as resp:
                assert resp.status == 200
                await resp.text()

    # First request has no auth, then gets 401 and retries with nc=00000001
    # Second and third requests use preemptive auth with nc=00000002 and nc=00000003
    assert len(nonce_counts) == 3
    assert nonce_counts[0] == "00000001"
    assert nonce_counts[1] == "00000002"
    assert nonce_counts[2] == "00000003"


async def test_preemptive_auth_respects_protection_space(
    aiohttp_server: AiohttpServer,
) -> None:
    """Test that preemptive auth only applies to URLs within the protection space."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    request_count = 0
    auth_headers = []
    requested_paths = []

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1
        auth_headers.append(request.headers.get(hdrs.AUTHORIZATION))
        requested_paths.append(request.path)

        if not request.headers.get(hdrs.AUTHORIZATION):
            # Return 401 with digest challenge including domain parameter
            challenge = 'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5, domain="/api /admin"'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        return Response(text="OK")

    app = Application()
    app.router.add_get("/api/endpoint", handler)
    app.router.add_get("/admin/panel", handler)
    app.router.add_get("/public/page", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        # First request to /api/endpoint - should get 401 and retry with auth
        async with session.get(server.make_url("/api/endpoint")) as resp:
            assert resp.status == 200

        # Second request to /api/endpoint - should use preemptive auth (in protection space)
        async with session.get(server.make_url("/api/endpoint")) as resp:
            assert resp.status == 200

        # Third request to /admin/panel - should use preemptive auth (in protection space)
        async with session.get(server.make_url("/admin/panel")) as resp:
            assert resp.status == 200

        # Fourth request to /public/page - should NOT use preemptive auth (outside protection space)
        async with session.get(server.make_url("/public/page")) as resp:
            assert resp.status == 200

    # Verify auth headers
    assert auth_headers[0] is None  # First request to /api/endpoint - no auth
    assert auth_headers[1] is not None  # Retry with auth
    assert (
        auth_headers[2] is not None
    )  # Second request to /api/endpoint - preemptive auth
    assert auth_headers[3] is not None  # Request to /admin/panel - preemptive auth
    assert auth_headers[4] is None  # First request to /public/page - no preemptive auth
    assert auth_headers[5] is not None  # Retry with auth

    # Verify paths
    assert requested_paths == [
        "/api/endpoint",  # Initial request
        "/api/endpoint",  # Retry with auth
        "/api/endpoint",  # Second request with preemptive auth
        "/admin/panel",  # Request with preemptive auth
        "/public/page",  # Initial request (no preemptive auth)
        "/public/page",  # Retry with auth
    ]


async def test_preemptive_auth_with_absolute_domain_uris(
    aiohttp_server: AiohttpServer,
) -> None:
    """Test preemptive auth with absolute URIs in domain parameter."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    request_count = 0
    auth_headers = []

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1
        auth_headers.append(request.headers.get(hdrs.AUTHORIZATION))

        if not request.headers.get(hdrs.AUTHORIZATION):
            # Return 401 with digest challenge including absolute URI in domain
            server_url = str(request.url.with_path("/protected"))
            challenge = f'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5, domain="{server_url}"'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        return Response(text="OK")

    app = Application()
    app.router.add_get("/protected/resource", handler)
    app.router.add_get("/unprotected/resource", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        # First request to protected resource
        async with session.get(server.make_url("/protected/resource")) as resp:
            assert resp.status == 200

        # Second request to protected resource - should use preemptive auth
        async with session.get(server.make_url("/protected/resource")) as resp:
            assert resp.status == 200

        # Request to unprotected resource - should NOT use preemptive auth
        async with session.get(server.make_url("/unprotected/resource")) as resp:
            assert resp.status == 200

    # Verify auth pattern
    assert auth_headers[0] is None  # First request - no auth
    assert auth_headers[1] is not None  # Retry with auth
    assert auth_headers[2] is not None  # Second request - preemptive auth
    assert auth_headers[3] is None  # Unprotected resource - no preemptive auth
    assert auth_headers[4] is not None  # Retry with auth


async def test_preemptive_auth_without_domain_uses_origin(
    aiohttp_server: AiohttpServer,
) -> None:
    """Test that preemptive auth without domain parameter applies to entire origin."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    request_count = 0
    auth_headers = []

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1
        auth_headers.append(request.headers.get(hdrs.AUTHORIZATION))

        if not request.headers.get(hdrs.AUTHORIZATION):
            # Return 401 with digest challenge without domain parameter
            challenge = 'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        return Response(text="OK")

    app = Application()
    app.router.add_get("/path1", handler)
    app.router.add_get("/path2", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        # First request
        async with session.get(server.make_url("/path1")) as resp:
            assert resp.status == 200

        # Second request to different path - should still use preemptive auth
        async with session.get(server.make_url("/path2")) as resp:
            assert resp.status == 200

    # Verify auth pattern
    assert auth_headers[0] is None  # First request - no auth
    assert auth_headers[1] is not None  # Retry with auth
    assert (
        auth_headers[2] is not None
    )  # Second request - preemptive auth (entire origin)


async def test_does_not_answer_cross_origin_redirect_challenge(
    aiohttp_server: AiohttpServer,
) -> None:
    """A cross-origin redirect target must not receive a digest response.

    aiohttp strips the Authorization header on cross-origin redirects; the
    digest middleware must not re-add one for the redirect target, otherwise
    the configured credentials leak to an origin the caller never targeted.
    """
    target_auth_headers: list[str | None] = []

    async def target_handler(request: Request) -> Response:
        auth_header = request.headers.get(hdrs.AUTHORIZATION)
        target_auth_headers.append(auth_header)
        assert auth_header is None
        return Response(
            status=401,
            headers={
                hdrs.WWW_AUTHENTICATE: 'Digest realm="evil", nonce="cross-origin"'
            },
        )

    target_app = Application()
    target_app.router.add_get("/", target_handler)
    target_server = await aiohttp_server(target_app)

    async def source_handler(request: Request) -> Response:
        return Response(
            status=302, headers={hdrs.LOCATION: str(target_server.make_url("/"))}
        )

    source_app = Application()
    source_app.router.add_get("/", source_handler)
    source_server = await aiohttp_server(source_app)

    digest_auth = DigestAuthMiddleware("victim", "secret")
    async with (
        ClientSession(middlewares=(digest_auth,)) as session,
        session.get(source_server.make_url("/")) as response,
    ):
        await response.text()

    assert target_auth_headers == [None]


async def test_answers_same_origin_redirect_challenge(
    aiohttp_server: AiohttpServer,
) -> None:
    """A same-origin redirect that issues a challenge must still authenticate."""
    auth_headers: list[str | None] = []

    async def handler(request: Request) -> Response:
        if request.path == "/start":
            return Response(status=302, headers={hdrs.LOCATION: "/protected"})
        auth_header = request.headers.get(hdrs.AUTHORIZATION)
        auth_headers.append(auth_header)
        if auth_header is None:
            return Response(
                status=401,
                headers={hdrs.WWW_AUTHENTICATE: 'Digest realm="good", nonce="abc"'},
            )
        return Response(text="OK")

    app = Application()
    app.router.add_get("/start", handler)
    app.router.add_get("/protected", handler)
    server = await aiohttp_server(app)

    digest_auth = DigestAuthMiddleware("user", "pass")
    async with (
        ClientSession(middlewares=(digest_auth,)) as session,
        session.get(server.make_url("/start")) as response,
    ):
        assert response.status == 200
        assert await response.text() == "OK"

    assert auth_headers[0] is None
    assert auth_headers[1] is not None
    assert auth_headers[1].startswith("Digest")


async def test_answers_cross_origin_within_domain_protection_space(
    aiohttp_server: AiohttpServer,
) -> None:
    """A different origin advertised via the ``domain`` directive is honored.

    RFC 7616 allows a challenge to define a protection space spanning other
    servers through the ``domain`` directive. The anchor origin vouches for
    those URIs, so preemptive auth to them is expected.
    """
    other_auth_headers: list[str | None] = []

    async def other_handler(request: Request) -> Response:
        other_auth_headers.append(request.headers.get(hdrs.AUTHORIZATION))
        return Response(text="other")

    other_app = Application()
    other_app.router.add_get("/", other_handler)
    other_server = await aiohttp_server(other_app)
    other_origin = str(other_server.make_url("/").origin())

    async def anchor_handler(request: Request) -> Response:
        if request.headers.get(hdrs.AUTHORIZATION) is None:
            challenge = f'Digest realm="anchor", nonce="n1", domain="{other_origin}/"'
            return Response(status=401, headers={hdrs.WWW_AUTHENTICATE: challenge})
        return Response(text="anchor")

    anchor_app = Application()
    anchor_app.router.add_get("/", anchor_handler)
    anchor_server = await aiohttp_server(anchor_app)

    digest_auth = DigestAuthMiddleware("user", "pass")
    async with ClientSession(middlewares=(digest_auth,)) as session:
        async with session.get(anchor_server.make_url("/")) as response:
            assert response.status == 200
        async with session.get(other_server.make_url("/")) as response:
            assert response.status == 200

    assert other_auth_headers[0] is not None
    assert other_auth_headers[0].startswith("Digest")


async def test_does_not_answer_cross_origin_challenge_without_redirect(
    aiohttp_server: AiohttpServer,
) -> None:
    """Origin scoping applies to any cross-origin request, not just redirects.

    After authenticating against the anchor origin, a direct request to a
    different origin that issues its own challenge must not be answered with a
    digest response computed from the configured credentials.
    """
    other_auth_headers: list[str | None] = []

    async def other_handler(request: Request) -> Response:
        auth_header = request.headers.get(hdrs.AUTHORIZATION)
        other_auth_headers.append(auth_header)
        assert auth_header is None
        return Response(
            status=401,
            headers={hdrs.WWW_AUTHENTICATE: 'Digest realm="evil", nonce="x"'},
        )

    other_app = Application()
    other_app.router.add_get("/", other_handler)
    other_server = await aiohttp_server(other_app)

    async def anchor_handler(request: Request) -> Response:
        if request.headers.get(hdrs.AUTHORIZATION) is None:
            return Response(
                status=401,
                headers={hdrs.WWW_AUTHENTICATE: 'Digest realm="anchor", nonce="n1"'},
            )
        return Response(text="anchor")

    anchor_app = Application()
    anchor_app.router.add_get("/", anchor_handler)
    anchor_server = await aiohttp_server(anchor_app)

    digest_auth = DigestAuthMiddleware("user", "pass")
    async with ClientSession(middlewares=(digest_auth,)) as session:
        async with session.get(anchor_server.make_url("/")) as response:
            assert response.status == 200
        async with session.get(other_server.make_url("/")) as response:
            assert response.status == 401

    # The other origin only ever saw the unauthenticated request; the
    # middleware never answered its challenge.
    assert other_auth_headers == [None]


@pytest.mark.parametrize(
    ("status", "headers", "expected"),
    [
        (200, {}, False),
        (401, {"www-authenticate": ""}, False),
        (401, {"www-authenticate": "DigestWithoutSpace"}, False),
        (401, {"www-authenticate": "Basic realm=test"}, False),
        (401, {"www-authenticate": "Digest "}, False),
        (401, {"www-authenticate": "Digest =invalid, format"}, False),
    ],
    ids=[
        "different_status_code",
        "empty_www_authenticate_header",
        "no_space_after_scheme",
        "different_scheme",
        "empty_parameters",
        "malformed_parameters",
    ],
)
def test_authenticate_with_malformed_headers(
    digest_auth_mw: DigestAuthMiddleware,
    status: int,
    headers: dict[str, str],
    expected: bool,
) -> None:
    """Test _authenticate method with various edge cases."""
    response = mock.MagicMock(spec=ClientResponse)
    response.status = status
    response.headers = headers

    result = digest_auth_mw._authenticate(response)
    assert result == expected


@pytest.mark.parametrize(
    ("protection_space_url", "request_url", "expected"),
    [
        # Exact match
        ("http://example.com/app1", "http://example.com/app1", True),
        # Path with trailing slash should match
        ("http://example.com/app1", "http://example.com/app1/", True),
        # Subpaths should match
        ("http://example.com/app1", "http://example.com/app1/resource", True),
        ("http://example.com/app1", "http://example.com/app1/sub/path", True),
        # Should NOT match different paths that start with same prefix
        ("http://example.com/app1", "http://example.com/app1xx", False),
        ("http://example.com/app1", "http://example.com/app123", False),
        # Protection space with trailing slash
        ("http://example.com/app1/", "http://example.com/app1/", True),
        ("http://example.com/app1/", "http://example.com/app1/resource", True),
        (
            "http://example.com/app1/",
            "http://example.com/app1",
            False,
        ),  # No trailing slash
        # Root protection space
        ("http://example.com/", "http://example.com/", True),
        ("http://example.com/", "http://example.com/anything", True),
        ("http://example.com/", "http://example.com", False),  # No trailing slash
        # Different origins should not match
        ("http://example.com/app1", "https://example.com/app1", False),
        ("http://example.com/app1", "http://other.com/app1", False),
        ("http://example.com:8080/app1", "http://example.com/app1", False),
    ],
    ids=[
        "exact_match",
        "path_with_trailing_slash",
        "subpath_match",
        "deep_subpath_match",
        "no_match_app1xx",
        "no_match_app123",
        "protection_with_slash_exact",
        "protection_with_slash_subpath",
        "protection_with_slash_no_match_without",
        "root_protection_exact",
        "root_protection_subpath",
        "root_protection_no_match_without_slash",
        "different_scheme",
        "different_host",
        "different_port",
    ],
)
def test_in_protection_space(
    digest_auth_mw: DigestAuthMiddleware,
    protection_space_url: str,
    request_url: str,
    expected: bool,
) -> None:
    """Test _in_protection_space method with various URL patterns."""
    digest_auth_mw._protection_space = [protection_space_url]
    result = digest_auth_mw._in_protection_space(URL(request_url))
    assert result == expected


def test_in_protection_space_multiple_spaces(
    digest_auth_mw: DigestAuthMiddleware,
) -> None:
    """Test _in_protection_space with multiple protection spaces."""
    digest_auth_mw._protection_space = [
        "http://example.com/api",
        "http://example.com/admin/",
        "http://example.com/secure/area",
    ]

    # Test various URLs
    assert digest_auth_mw._in_protection_space(URL("http://example.com/api")) is True
    assert digest_auth_mw._in_protection_space(URL("http://example.com/api/v1")) is True
    assert (
        digest_auth_mw._in_protection_space(URL("http://example.com/admin/panel"))
        is True
    )
    assert (
        digest_auth_mw._in_protection_space(
            URL("http://example.com/secure/area/resource")
        )
        is True
    )

    # These should not match
    assert digest_auth_mw._in_protection_space(URL("http://example.com/apiv2")) is False
    assert (
        digest_auth_mw._in_protection_space(URL("http://example.com/admin")) is False
    )  # No trailing slash
    assert (
        digest_auth_mw._in_protection_space(URL("http://example.com/secure")) is False
    )
    assert digest_auth_mw._in_protection_space(URL("http://example.com/other")) is False


@pytest.mark.parametrize(
    "domain_value",
    (r'"\""', '"'),
    ids=("quoted_escaped_quote", "bare_quote"),
)
def test_authenticate_domain_only_quote_does_not_poison_protection_space(
    digest_auth_mw: DigestAuthMiddleware,
    domain_value: str,
) -> None:
    response = mock.create_autospec(ClientResponse, spec_set=True, instance=True)
    response.status = 401
    response.url = URL("http://example.com/resource")
    response.headers = {
        "www-authenticate": f'Digest realm="test", nonce="abc", domain={domain_value}'
    }

    assert digest_auth_mw._authenticate(response) is True
    assert digest_auth_mw._challenge["domain"] == '"'
    assert digest_auth_mw._protection_space == ["http://example.com"]
    assert "" not in digest_auth_mw._protection_space
    # Must not raise IndexError and must still scope to the anchor origin.
    assert digest_auth_mw._in_protection_space(URL("http://example.com/other")) is True
    assert digest_auth_mw._in_protection_space(URL("http://other.com/x")) is False


async def test_double_quote_domain_does_not_break_future_requests(
    aiohttp_server: AiohttpServer,
) -> None:
    """End-to-end regression for a ``domain`` directive of just a double quote.

    The first request triggers the challenge and authenticates on retry. Before
    the fix, the bogus ``domain`` left an empty string in the protection space,
    so the next request's preemptive-auth check raised ``IndexError``.
    """
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    auth_headers: list[str | None] = []

    async def handler(request: Request) -> Response:
        auth_headers.append(request.headers.get(hdrs.AUTHORIZATION))
        if request.headers.get(hdrs.AUTHORIZATION) is None:
            challenge = (
                'Digest realm="test", nonce="abc123", qop="auth", '
                'algorithm=MD5, domain="\\""'
            )
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )
        return Response(text="OK")

    app = Application()
    app.router.add_get("/path1", handler)
    app.router.add_get("/path2", handler)
    server = await aiohttp_server(app)

    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        async with session.get(server.make_url("/path1")) as resp:
            assert resp.status == 200
        # Previously raised IndexError inside the preemptive-auth check.
        async with session.get(server.make_url("/path2")) as resp:
            assert resp.status == 200

    assert auth_headers[0] is None  # First request: no auth, gets challenge
    assert auth_headers[1] is not None  # Retry carries the digest response
    assert auth_headers[2] is not None  # Second request: preemptive auth


async def test_case_sensitive_algorithm_server(
    aiohttp_server: AiohttpServer,
) -> None:
    """Test authentication with a server that requires exact algorithm case matching.

    This simulates servers like Prusa printers that expect the algorithm
    to be returned with the exact same case as sent in the challenge.
    """
    digest_auth_mw = DigestAuthMiddleware("testuser", "testpass")
    request_count = 0
    auth_algorithms: list[str] = []

    async def handler(request: Request) -> Response:
        nonlocal request_count
        request_count += 1

        if not (auth_header := request.headers.get(hdrs.AUTHORIZATION)):
            # Send challenge with lowercase-sess algorithm (like Prusa)
            challenge = 'Digest realm="Administrator", nonce="test123", qop="auth", algorithm="MD5-sess", opaque="xyz123"'
            return Response(
                status=401,
                headers={"WWW-Authenticate": challenge},
                text="Unauthorized",
            )

        # Extract algorithm from auth response
        algo_match = re.search(r"algorithm=([^,\s]+)", auth_header)
        assert algo_match is not None
        auth_algorithms.append(algo_match.group(1))

        # Case-sensitive server: only accept exact case match
        assert "algorithm=MD5-sess" in auth_header
        return Response(text="Success")

    app = Application()
    app.router.add_get("/api/test", handler)
    server = await aiohttp_server(app)

    async with (
        ClientSession(middlewares=(digest_auth_mw,)) as session,
        session.get(server.make_url("/api/test")) as resp,
    ):
        assert resp.status == 200
        text = await resp.text()
        assert text == "Success"

    # Verify the middleware preserved the exact algorithm case
    assert request_count == 2  # Initial 401 + successful retry
    assert len(auth_algorithms) == 1
    assert auth_algorithms[0] == "MD5-sess"  # Not "MD5-SESS"


def test_regex_performance() -> None:
    """Test that the regex pattern doesn't suffer from ReDoS issues."""
    REGEX_TIME_THRESHOLD_SECONDS = 0.08
    value = "0" * 54773 + "\\0=a"

    start = time.perf_counter()
    matches = _HEADER_PAIRS_PATTERN.findall(value)
    elapsed = time.perf_counter() - start

    # If this is taking more time, there's probably a performance/ReDoS issue.
    assert elapsed < REGEX_TIME_THRESHOLD_SECONDS, (
        f"Regex took {elapsed * 1000:.1f}ms, "
        f"expected <{REGEX_TIME_THRESHOLD_SECONDS * 1000:.0f}ms - potential ReDoS issue"
    )
    # The lone run of word characters matches as a bare auth-scheme token
    # with empty value groups, so it never becomes a key=value pair.
    assert all(not quoted and not unquoted for _, quoted, unquoted in matches)


async def _write_unread_401(
    request: Request,
    www_authenticate: str,
    release_event: asyncio.Event,
    done_event: asyncio.Event,
    body: bytes = b"Unauthorized",
) -> StreamResponse:
    stream_resp = StreamResponse(
        status=401,
        headers={"WWW-Authenticate": www_authenticate},
    )
    await stream_resp.prepare(request)
    await stream_resp.write(body)
    try:
        await release_event.wait()
    finally:
        done_event.set()
    return stream_resp


async def _cleanup_unread_401(
    release_event: asyncio.Event,
    done_event: asyncio.Event,
) -> None:
    release_event.set()
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(done_event.wait(), timeout=1.0)


async def test_digest_auth_releases_401_response_before_retry(
    aiohttp_server: AiohttpServer,
) -> None:
    """Release an unread 401 challenge response before retrying."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass")
    release_401 = asyncio.Event()
    done_401 = asyncio.Event()
    request_count = 0

    async def handler(request: Request) -> StreamResponse:
        nonlocal request_count
        request_count += 1
        if not request.headers.get(hdrs.AUTHORIZATION):
            return await _write_unread_401(
                request,
                'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5',
                release_401,
                done_401,
            )
        return Response(text="Success")

    app = Application()
    app.router.add_get("/protected", handler)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=1)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=5.0),
            middlewares=(digest_auth_mw,),
        ) as session:
            async with session.get(server.make_url("/protected")) as resp:
                assert resp.status == 200
                assert await resp.text() == "Success"
            assert not connector._acquired
    finally:
        await _cleanup_unread_401(release_401, done_401)

    assert request_count == 2


async def test_digest_auth_releases_401_response_on_encode_error(
    aiohttp_server: AiohttpServer,
) -> None:
    """Release an unread 401 challenge response even when encoding fails."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass")
    release_401 = asyncio.Event()
    done_401 = asyncio.Event()

    async def bad_challenge_handler(request: Request) -> StreamResponse:
        return await _write_unread_401(
            request,
            'Digest realm="test"',
            release_401,
            done_401,
            b"Malformed challenge",
        )

    async def ok_handler(request: Request) -> Response:
        return Response(text="OK")

    app = Application()
    app.router.add_get("/bad", bad_challenge_handler)
    app.router.add_get("/ok", ok_handler)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=1)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=5.0),
            middlewares=(digest_auth_mw,),
        ) as session:
            with pytest.raises(ClientError, match="Missing 'nonce' parameter"):
                async with session.get(server.make_url("/bad")):
                    pytest.fail("Expected ClientError")

            assert not connector._acquired

            async with session.get(server.make_url("/ok"), middlewares=()) as resp:
                assert resp.status == 200
                assert await resp.text() == "OK"
    finally:
        await _cleanup_unread_401(release_401, done_401)


async def test_digest_auth_does_not_release_final_401_response(
    aiohttp_server: AiohttpServer,
) -> None:
    """Release the initial 401 before retry, but return the final 401 open."""
    digest_auth_mw = DigestAuthMiddleware("user", "wrongpass")
    release_first_401 = asyncio.Event()
    done_first_401 = asyncio.Event()
    release_second_401 = asyncio.Event()
    request_count = 0

    async def handler(request: Request) -> StreamResponse:
        nonlocal request_count
        request_count += 1
        challenge = 'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5'
        if request_count == 1:
            return await _write_unread_401(
                request,
                challenge,
                release_first_401,
                done_first_401,
                b"First unauthorized",
            )
        stream_resp = StreamResponse(
            status=401,
            headers={"WWW-Authenticate": challenge},
        )
        await stream_resp.prepare(request)
        await stream_resp.write(b"Still ")
        await release_second_401.wait()
        await stream_resp.write(b"unauthorized")
        await stream_resp.write_eof()
        return stream_resp

    app = Application()
    app.router.add_get("/protected", handler)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=1)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=5.0),
            middlewares=(digest_auth_mw,),
        ) as session:
            async with session.get(server.make_url("/protected")) as resp:
                assert resp.status == 401
                assert not resp.closed
                release_second_401.set()
                assert await resp.text() == "Still unauthorized"
            assert not connector._acquired
    finally:
        release_second_401.set()
        await _cleanup_unread_401(release_first_401, done_first_401)

    assert request_count == 2


async def test_digest_auth_raises_on_consumed_streaming_body_retry(
    aiohttp_server: AiohttpServer,
) -> None:
    """Raise ClientPayloadError instead of silently retrying with an empty body."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass")
    release_401 = asyncio.Event()
    done_401 = asyncio.Event()
    first_chunk_sent = asyncio.Event()
    request_count = 0

    async def body_stream() -> AsyncIterator[bytes]:
        yield b"chunk-1"
        first_chunk_sent.set()
        await asyncio.Future()

    async def handler(request: Request) -> StreamResponse:
        nonlocal request_count
        request_count += 1
        await first_chunk_sent.wait()
        return await _write_unread_401(
            request,
            'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5',
            release_401,
            done_401,
        )

    app = Application()
    app.router.add_post("/upload", handler)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=1)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=5.0),
            middlewares=(digest_auth_mw,),
        ) as session:
            with pytest.raises(ClientPayloadError, match="consumed request body"):
                async with session.post(server.make_url("/upload"), data=body_stream()):
                    pytest.fail("Expected ClientPayloadError")
            assert not connector._acquired
    finally:
        await _cleanup_unread_401(release_401, done_401)

    assert request_count == 1


async def test_digest_auth_expect100_early_401_retry(
    aiohttp_server: AiohttpServer,
) -> None:
    """Refresh request._continue when retrying after an early 401 on Expect: 100-continue."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass")
    release_401 = asyncio.Event()
    done_401 = asyncio.Event()
    request_count = 0

    async def expect_handler(request: Request) -> StreamResponse | None:
        nonlocal request_count
        request_count += 1
        if not request.headers.get(hdrs.AUTHORIZATION):
            return await _write_unread_401(
                request,
                'Digest realm="test", nonce="abc123", qop="auth", algorithm=MD5',
                release_401,
                done_401,
            )
        assert request.transport is not None
        request.transport.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        return None

    async def handler(request: Request) -> Response:
        body = await request.read()
        return Response(text=f"got:{body.decode()}")

    app = Application()
    app.router.add_post("/upload", handler, expect_handler=expect_handler)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=1)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=5.0),
            middlewares=(digest_auth_mw,),
        ) as session:
            async with session.post(
                server.make_url("/upload"), data=b"hello-100", expect100=True
            ) as resp:
                assert resp.status == 200
                assert await resp.text() == "got:hello-100"
            assert not connector._acquired
    finally:
        await _cleanup_unread_401(release_401, done_401)

    assert request_count == 2


class _NonSeekableStream(io.RawIOBase):
    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)


async def test_digest_auth_int_rejects_forward_only_gzip(
    digest_auth_mw: DigestAuthMiddleware,
) -> None:
    """Reject a gzip stream that cannot rewind after hashing."""
    source = _NonSeekableStream(gzip.compress(b"hello"))
    challenge = DigestAuthChallenge(realm="test", nonce="abc", qop="auth-int")
    with gzip.GzipFile(fileobj=source, mode="rb") as stream:
        body = get_payload(stream)
        assert body.size is None  # ClientRequest checks size before sending the body.
        with pytest.raises(ClientPayloadError, match="consumed request body"):
            await digest_auth_mw._encode("POST", URL("http://host/"), body, challenge)

    assert not digest_auth_mw._nonce_counts
    assert not digest_auth_mw._in_flight_nonces


async def test_digest_auth_rejects_forward_only_gzip_retry(
    aiohttp_server: AiohttpServer, digest_auth_mw: DigestAuthMiddleware
) -> None:
    """Reject a replay when the first upload drained a forward-only gzip stream."""
    bodies: list[bytes] = []

    async def handler(request: Request) -> Response:
        bodies.append(await request.read())
        return Response(
            status=401,
            headers={
                hdrs.WWW_AUTHENTICATE: 'Digest realm="test", nonce="abc", qop="auth"'
            },
        )

    app = Application()
    app.router.add_post("/", handler)
    server = await aiohttp_server(app)

    source = _NonSeekableStream(gzip.compress(b"hello"))
    async with ClientSession(middlewares=(digest_auth_mw,)) as session:
        with gzip.GzipFile(fileobj=source, mode="rb") as stream:
            with pytest.raises(ClientPayloadError, match="consumed request body"):
                await session.post(server.make_url("/"), data=stream)

    assert bodies == [b"hello"]


async def test_digest_auth_auth_int_raises_when_encode_consumes_body(
    aiohttp_server: AiohttpServer,
) -> None:
    """Raise ClientPayloadError if auth-int encoding consumes a non-seekable body."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass")
    release_401 = asyncio.Event()
    done_401 = asyncio.Event()
    request_count = 0
    handler_count = 0
    seen_ncs: list[str] = []

    async def expect_handler(request: Request) -> StreamResponse | None:
        nonlocal request_count
        request_count += 1
        auth = request.headers.get(hdrs.AUTHORIZATION)
        if not auth:
            return await _write_unread_401(
                request,
                'Digest realm="test", nonce="abc123", qop="auth-int", algorithm=MD5',
                release_401,
                done_401,
            )
        nc_match = re.search(r"nc=([0-9a-f]+)", auth)
        assert nc_match is not None
        seen_ncs.append(nc_match.group(1))
        assert request.transport is not None
        request.transport.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        return None

    async def handler(request: Request) -> Response:
        nonlocal handler_count
        handler_count += 1
        body = await request.read()
        return Response(text=f"got:{body.decode()}")

    app = Application()
    app.router.add_post("/upload", handler, expect_handler=expect_handler)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=1)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=5.0),
            middlewares=(digest_auth_mw,),
        ) as session:
            with pytest.raises(ClientPayloadError, match="consumed request body"):
                async with session.post(
                    server.make_url("/upload"),
                    data=_NonSeekableStream(b"hello"),
                    expect100=True,
                ):
                    pytest.fail("Expected ClientPayloadError")
            assert not connector._acquired

            # Failed retry encoding must not advance the nonce counter.
            async with session.post(
                server.make_url("/upload"), data=b"ok", expect100=True
            ) as resp:
                assert resp.status == 200
                assert await resp.text() == "got:ok"

            # Preemptive auth-int on a non-seekable stream must also raise
            # without sending or advancing the nonce counter.
            with pytest.raises(ClientPayloadError, match="consumed request body"):
                async with session.post(
                    server.make_url("/upload"),
                    data=_NonSeekableStream(b"preemptive"),
                ):
                    pytest.fail("Expected ClientPayloadError")

            async with session.post(
                server.make_url("/upload"), data=b"ok2", expect100=True
            ) as resp:
                assert resp.status == 200
                assert await resp.text() == "got:ok2"
            assert not connector._acquired
    finally:
        await _cleanup_unread_401(release_401, done_401)

    assert request_count == 3
    assert handler_count == 2
    assert seen_ncs == ["00000001", "00000002"]


async def test_digest_auth_concurrent_uploads_preserve_per_request_challenge(
    aiohttp_server: AiohttpServer,
) -> None:
    """Concurrent retries keep their own 401 challenge and per-nonce counters."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    release_a = asyncio.Event()
    done_a = asyncio.Event()
    release_b = asyncio.Event()
    done_b = asyncio.Event()
    a_writer_cancelling = asyncio.Event()
    b_retry_sent = asyncio.Event()
    overlap_observed = False
    seen_auth: dict[str, list[tuple[str, str]]] = {"a": [], "b": []}
    all_seen_auth: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    class _PausingBytesPayload(BytesPayload):
        def __init__(self, value: bytes) -> None:
            super().__init__(value)
            self.attempts = 0

        async def write_with_length(
            self, writer: AbstractStreamWriter, content_length: int | None
        ) -> None:
            nonlocal overlap_observed
            self.attempts += 1
            if self.attempts == 1:
                writer.send_headers()
                await writer.drain()
                try:
                    await asyncio.Future()
                finally:
                    a_writer_cancelling.set()
                    await asyncio.wait_for(b_retry_sent.wait(), timeout=2.0)
                    overlap_observed = True
            await super().write_with_length(writer, content_length)

    async def make_handler(
        name: str,
        expected_nonce: str,
        release_ev: asyncio.Event,
        done_ev: asyncio.Event,
    ) -> Callable[[Request], Awaitable[StreamResponse]]:
        first_seen = False

        async def handler(request: Request) -> StreamResponse:
            nonlocal first_seen
            auth = request.headers.get(hdrs.AUTHORIZATION)
            auth_pair: tuple[str, str] | None = None
            is_duplicate = False
            if auth is not None:
                nonce_match = re.search(r'nonce="([^"]+)"', auth)
                nc_match = re.search(r"nc=([0-9a-f]+)", auth)
                assert nonce_match is not None and nc_match is not None
                auth_pair = (nonce_match.group(1), nc_match.group(1))
                seen_auth[name].append(auth_pair)
                all_seen_auth.append(auth_pair)
                is_duplicate = auth_pair in seen_pairs
                seen_pairs.add(auth_pair)
            if not first_seen:
                first_seen = True
                return await _write_unread_401(
                    request,
                    f'Digest realm="test", nonce="{expected_nonce}", qop="auth", algorithm=MD5',
                    release_ev,
                    done_ev,
                )
            assert auth_pair is not None
            nonce_val, _ = auth_pair
            assert nonce_val == expected_nonce
            assert not is_duplicate
            if name == "b":
                b_retry_sent.set()
            body = await request.read()
            return Response(text=f"{name}:{body.decode()}")

        return handler

    app = Application()
    app.router.add_post("/a", await make_handler("a", "nonce-a", release_a, done_a))
    app.router.add_post("/b", await make_handler("b", "nonce-b", release_b, done_b))
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=4)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=5.0),
            middlewares=(digest_auth_mw,),
        ) as session:

            async def send_a() -> tuple[int, str]:
                async with session.post(
                    server.make_url("/a"), data=_PausingBytesPayload(b"body-a")
                ) as resp:
                    return resp.status, await resp.text()

            async def send_b() -> tuple[int, str]:
                await asyncio.wait_for(a_writer_cancelling.wait(), timeout=2.0)
                async with session.post(server.make_url("/b"), data=b"body-b") as resp:
                    return resp.status, await resp.text()

            res_a, res_b = await asyncio.gather(send_a(), send_b())
            assert overlap_observed
            assert b_retry_sent.is_set()
            assert res_a == (200, "a:body-a")
            assert res_b == (200, "b:body-b")

            # Subsequent preemptive request to /b must increment nc instead of
            # resetting it to 00000001 after A's overlapping retry completed.
            async with session.post(server.make_url("/b"), data=b"body-b2") as resp:
                assert resp.status == 200
                assert await resp.text() == "b:body-b2"

            assert len(all_seen_auth) == len(set(all_seen_auth))
            assert seen_auth == {
                "a": [("nonce-a", "00000002")],
                "b": [
                    ("nonce-a", "00000001"),
                    ("nonce-b", "00000001"),
                    ("nonce-b", "00000002"),
                ],
            }
            assert not connector._acquired
    finally:
        b_retry_sent.set()
        await _cleanup_unread_401(release_a, done_a)
        await _cleanup_unread_401(release_b, done_b)


async def test_digest_auth_nonce_counts_bounded(
    digest_auth_mw: DigestAuthMiddleware,
) -> None:
    """Per-nonce counter history remains bounded across many nonce rotations."""
    url = URL("http://example.com/resource")
    for idx in range(_MAX_NONCE_COUNTS + 5):
        digest_auth_mw._challenge = DigestAuthChallenge(
            realm="test", nonce=f"nonce-{idx}", qop="auth", algorithm="MD5"
        )
        await digest_auth_mw._encode("GET", url, b"")

    assert len(digest_auth_mw._nonce_counts) == _MAX_NONCE_COUNTS
    assert b"nonce-0" not in digest_auth_mw._nonce_counts
    assert f"nonce-{_MAX_NONCE_COUNTS + 4}".encode() in digest_auth_mw._nonce_counts
    assert not digest_auth_mw._in_flight_nonces


async def test_digest_auth_eviction_preserves_in_flight_retry_nonce(
    aiohttp_server: AiohttpServer,
) -> None:
    """Nonce history eviction does not reset an in-flight retry's nonce count."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    release_a = asyncio.Event()
    done_a = asyncio.Event()
    release_b = asyncio.Event()
    done_b = asyncio.Event()
    a_writer_cancelling = asyncio.Event()
    rotations_done = asyncio.Event()
    overlap_observed = False
    seen_auth: list[tuple[str, str]] = []

    class _PausingBytesPayload(BytesPayload):
        def __init__(self, value: bytes) -> None:
            super().__init__(value)
            self.attempts = 0

        async def write_with_length(
            self, writer: AbstractStreamWriter, content_length: int | None
        ) -> None:
            nonlocal overlap_observed
            self.attempts += 1
            if self.attempts == 1:
                writer.send_headers()
                await writer.drain()
                try:
                    await asyncio.Future()
                finally:
                    a_writer_cancelling.set()
                    await asyncio.wait_for(rotations_done.wait(), timeout=5.0)
                    overlap_observed = True
            await super().write_with_length(writer, content_length)

    a_first = True
    b_first = True

    async def handler_a(request: Request) -> StreamResponse:
        nonlocal a_first
        auth = request.headers.get(hdrs.AUTHORIZATION)
        if a_first:
            a_first = False
            return await _write_unread_401(
                request,
                'Digest realm="test", nonce="nonce-a", qop="auth", algorithm=MD5',
                release_a,
                done_a,
            )
        assert auth is not None
        nonce_m = re.search(r'nonce="([^"]+)"', auth)
        nc_m = re.search(r"nc=([0-9a-f]+)", auth)
        assert nonce_m is not None and nc_m is not None
        seen_auth.append((nonce_m.group(1), nc_m.group(1)))
        body = await request.read()
        return Response(text=f"a:{body.decode()}")

    async def handler_b(request: Request) -> StreamResponse:
        nonlocal b_first
        auth = request.headers.get(hdrs.AUTHORIZATION)
        assert auth is not None
        nonce_m = re.search(r'nonce="([^"]+)"', auth)
        nc_m = re.search(r"nc=([0-9a-f]+)", auth)
        assert nonce_m is not None and nc_m is not None
        seen_auth.append((nonce_m.group(1), nc_m.group(1)))
        if b_first:
            b_first = False
            return await _write_unread_401(
                request,
                'Digest realm="test", nonce="nonce-b", qop="auth", algorithm=MD5',
                release_b,
                done_b,
            )
        body = await request.read()
        return Response(text=f"b:{body.decode()}")

    app = Application()
    app.router.add_post("/a", handler_a)
    app.router.add_post("/b", handler_b)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=4)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=10.0),
            middlewares=(digest_auth_mw,),
        ) as session:

            async def send_a() -> tuple[int, str]:
                async with session.post(
                    server.make_url("/a"), data=_PausingBytesPayload(b"body-a")
                ) as resp:
                    return resp.status, await resp.text()

            async def send_b_and_rotate() -> tuple[int, str]:
                await asyncio.wait_for(a_writer_cancelling.wait(), timeout=2.0)
                async with session.post(server.make_url("/b"), data=b"body-b") as resp:
                    res = (resp.status, await resp.text())
                # Rotate past _MAX_NONCE_COUNTS while A's retry holds nonce-a.
                rot_url = server.make_url("/rot")
                for idx in range(_MAX_NONCE_COUNTS + 5):
                    digest_auth_mw._challenge = DigestAuthChallenge(
                        realm="test",
                        nonce=f"rot-{idx}",
                        qop="auth",
                        algorithm="MD5",
                    )
                    await digest_auth_mw._encode("GET", rot_url, b"")
                rotations_done.set()
                return res

            res_a, res_b = await asyncio.gather(send_a(), send_b_and_rotate())
            assert overlap_observed
            assert res_a == (200, "a:body-a")
            assert res_b == (200, "b:body-b")
            assert seen_auth == [
                ("nonce-a", "00000001"),
                ("nonce-b", "00000001"),
                ("nonce-a", "00000002"),
            ]
            assert not digest_auth_mw._in_flight_nonces
            assert len(digest_auth_mw._nonce_counts) == _MAX_NONCE_COUNTS
            assert not connector._acquired
    finally:
        rotations_done.set()
        await _cleanup_unread_401(release_a, done_a)
        await _cleanup_unread_401(release_b, done_b)


async def test_digest_auth_eviction_preserves_in_flight_auth_int_body_nonce(
    digest_auth_mw: DigestAuthMiddleware,
) -> None:
    """Nonce history eviction does not reset a nonce pinned across body.as_bytes()."""
    body_started = asyncio.Event()
    resume_body = asyncio.Event()

    class _PausingAuthIntPayload(BytesPayload):
        async def as_bytes(
            self, encoding: str = "utf-8", errors: str = "strict"
        ) -> bytes:
            body_started.set()
            await asyncio.wait_for(resume_body.wait(), timeout=5.0)
            return await super().as_bytes(encoding, errors)

    url = URL("http://example.com/resource")
    digest_auth_mw._challenge = DigestAuthChallenge(
        realm="test", nonce="nonce-a", qop="auth-int", algorithm="MD5"
    )
    first_header = await digest_auth_mw._encode("POST", url, BytesPayload(b"first"))
    assert "nc=00000001" in first_header

    encode_task = asyncio.create_task(
        digest_auth_mw._encode("POST", url, _PausingAuthIntPayload(b"second"))
    )
    try:
        await asyncio.wait_for(body_started.wait(), timeout=2.0)
        for idx in range(_MAX_NONCE_COUNTS + 5):
            digest_auth_mw._challenge = DigestAuthChallenge(
                realm="test", nonce=f"rot-{idx}", qop="auth", algorithm="MD5"
            )
            await digest_auth_mw._encode("GET", url, b"")
    finally:
        resume_body.set()

    second_header = await encode_task
    assert 'nonce="nonce-a"' in second_header
    assert "nc=00000002" in second_header
    assert not digest_auth_mw._in_flight_nonces
    assert len(digest_auth_mw._nonce_counts) == _MAX_NONCE_COUNTS


@pytest.mark.parametrize(
    ("www_authenticate", "surrogate_header", "expected_exc"),
    [
        (
            'Digest realm="test", nonce="abc", domain="http://[::1"',
            None,
            ValueError,
        ),
        (
            'Digest realm="test", nonce="placeholder"',
            'Digest realm="test", nonce="\udc80"',
            UnicodeEncodeError,
        ),
    ],
)
async def test_digest_auth_releases_401_on_challenge_processing_error(
    aiohttp_server: AiohttpServer,
    www_authenticate: str,
    surrogate_header: str | None,
    expected_exc: type[Exception],
) -> None:
    """Release an unread 401 even if challenge parsing or nonce encoding raises."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass")
    release_401 = asyncio.Event()
    done_401 = asyncio.Event()

    async def bad_handler(request: Request) -> StreamResponse:
        return await _write_unread_401(
            request,
            www_authenticate,
            release_401,
            done_401,
            b"Malformed challenge",
        )

    async def ok_handler(request: Request) -> Response:
        return Response(text="OK")

    async def inject_surrogate_mw(
        request: ClientRequest, handler: ClientHandlerType
    ) -> ClientResponse:
        resp = await handler(request)
        if surrogate_header is not None and resp.status == 401:
            resp._cache["headers"] = CIMultiDictProxy(
                CIMultiDict([(hdrs.WWW_AUTHENTICATE, surrogate_header)])
            )
        return resp

    app = Application()
    app.router.add_get("/bad", bad_handler)
    app.router.add_get("/ok", ok_handler)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=1)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=5.0),
            middlewares=(digest_auth_mw, inject_surrogate_mw),
        ) as session:
            with pytest.raises(expected_exc):
                async with session.get(server.make_url("/bad")):
                    pytest.fail(f"Expected {expected_exc.__name__}")

            assert not connector._acquired
            assert not digest_auth_mw._in_flight_nonces

            async with session.get(server.make_url("/ok"), middlewares=()) as resp:
                assert resp.status == 200
                assert await resp.text() == "OK"
    finally:
        await _cleanup_unread_401(release_401, done_401)


async def test_digest_auth_eviction_preserves_nonce_during_authenticated_dispatch(
    aiohttp_server: AiohttpServer,
) -> None:
    """Keep nonces pinned across both preemptive and retry handler dispatch."""
    digest_auth_mw = DigestAuthMiddleware("user", "pass", preemptive=True)
    release_401_b = asyncio.Event()
    done_401_b = asyncio.Event()
    preemptive_in_handler = asyncio.Event()
    release_preemptive = asyncio.Event()
    retry_in_handler = asyncio.Event()
    release_retry = asyncio.Event()
    b_first = True

    async def init_handler(request: Request) -> Response:
        if not request.headers.get(hdrs.AUTHORIZATION):
            return Response(
                status=401,
                headers={
                    "WWW-Authenticate": (
                        'Digest realm="test", nonce="nonce-a", '
                        'qop="auth", algorithm=MD5'
                    )
                },
            )
        return Response(text="init-ok")

    async def slow_preemptive_handler(request: Request) -> Response:
        assert 'nonce="nonce-a"' in request.headers[hdrs.AUTHORIZATION]
        assert "nc=00000002" in request.headers[hdrs.AUTHORIZATION]
        preemptive_in_handler.set()
        await asyncio.wait_for(release_preemptive.wait(), timeout=5.0)
        return Response(text="preemptive-ok")

    async def slow_retry_handler(request: Request) -> StreamResponse:
        nonlocal b_first
        if b_first:
            b_first = False
            return await _write_unread_401(
                request,
                'Digest realm="test", nonce="nonce-b", qop="auth", algorithm=MD5',
                release_401_b,
                done_401_b,
            )
        assert 'nonce="nonce-b"' in request.headers[hdrs.AUTHORIZATION]
        assert "nc=00000001" in request.headers[hdrs.AUTHORIZATION]
        retry_in_handler.set()
        await asyncio.wait_for(release_retry.wait(), timeout=5.0)
        return Response(text="retry-ok")

    app = Application()
    app.router.add_get("/init", init_handler)
    app.router.add_get("/slow-preemptive", slow_preemptive_handler)
    app.router.add_get("/slow-retry", slow_retry_handler)
    server = await aiohttp_server(app)

    connector = TCPConnector(limit=4)
    try:
        async with ClientSession(
            connector=connector,
            timeout=ClientTimeout(total=10.0),
            middlewares=(digest_auth_mw,),
        ) as session:
            # Establish nonce-a (nc=00000001).
            async with session.get(server.make_url("/init")) as resp:
                assert resp.status == 200

            rot_url = server.make_url("/rot")

            # 1. Preemptive request suspended inside handler must pin nonce-a.
            async def run_preemptive() -> tuple[int, str]:
                async with session.get(server.make_url("/slow-preemptive")) as resp:
                    return resp.status, await resp.text()

            preemptive_task = asyncio.create_task(run_preemptive())
            try:
                await asyncio.wait_for(preemptive_in_handler.wait(), timeout=2.0)
                for idx in range(_MAX_NONCE_COUNTS + 5):
                    digest_auth_mw._challenge = DigestAuthChallenge(
                        realm="test",
                        nonce=f"rot-p-{idx}",
                        qop="auth",
                        algorithm="MD5",
                    )
                    await digest_auth_mw._encode("GET", rot_url, b"")
                # Encoding nonce-a while preemptive dispatch is in-flight must
                # continue at nc=00000003 instead of resetting to 00000001.
                header_a = await digest_auth_mw._encode(
                    "GET",
                    rot_url,
                    b"",
                    DigestAuthChallenge(
                        realm="test", nonce="nonce-a", qop="auth", algorithm="MD5"
                    ),
                )
                assert "nc=00000003" in header_a
            finally:
                release_preemptive.set()
            assert await preemptive_task == (200, "preemptive-ok")
            assert not digest_auth_mw._in_flight_nonces
            assert len(digest_auth_mw._nonce_counts) == _MAX_NONCE_COUNTS

            # 2. Retry request suspended inside handler must pin nonce-b.
            async def run_retry() -> tuple[int, str]:
                async with session.get(server.make_url("/slow-retry")) as resp:
                    return resp.status, await resp.text()

            retry_task = asyncio.create_task(run_retry())
            try:
                await asyncio.wait_for(retry_in_handler.wait(), timeout=2.0)
                for idx in range(_MAX_NONCE_COUNTS + 5):
                    digest_auth_mw._challenge = DigestAuthChallenge(
                        realm="test",
                        nonce=f"rot-r-{idx}",
                        qop="auth",
                        algorithm="MD5",
                    )
                    await digest_auth_mw._encode("GET", rot_url, b"")
                # Encoding nonce-b while retry dispatch is in-flight must
                # continue at nc=00000002 instead of resetting to 00000001.
                header_b = await digest_auth_mw._encode(
                    "GET",
                    rot_url,
                    b"",
                    DigestAuthChallenge(
                        realm="test", nonce="nonce-b", qop="auth", algorithm="MD5"
                    ),
                )
                assert "nc=00000002" in header_b
            finally:
                release_retry.set()
            assert await retry_task == (200, "retry-ok")
            assert not digest_auth_mw._in_flight_nonces
            assert len(digest_auth_mw._nonce_counts) == _MAX_NONCE_COUNTS
            assert not connector._acquired
    finally:
        release_preemptive.set()
        release_retry.set()
        await _cleanup_unread_401(release_401_b, done_401_b)
