import asyncio
import codecs
import contextlib
import functools
import io
import re
import sys
import traceback
import warnings
from asyncio.base_events import BaseEventLoop
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from hashlib import md5, sha1, sha256
from http.cookies import BaseCookie, SimpleCookie
from types import MappingProxyType, TracebackType
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, TypedDict

from multidict import CIMultiDict, CIMultiDictProxy, MultiDict, MultiDictProxy
from yarl import URL, Query

from . import hdrs, multipart, payload
from ._cookie_helpers import (
    parse_cookie_header,
    parse_set_cookie_headers,
    preserve_morsel_with_coded_value,
)
from .abc import AbstractStreamWriter
from .base_protocol import BaseProtocol
from .client_exceptions import (
    ClientConnectionError,
    ClientOSError,
    ClientResponseError,
    ContentTypeError,
    InvalidURL,
    ServerFingerprintMismatch,
    UploadAbortedError,
)
from .compression_utils import HAS_BROTLI, HAS_ZSTD
from .formdata import FormData
from .helpers import (
    _SENTINEL,
    DEFAULT_CHUNK_SIZE,
    HTTP_AND_EMPTY_SCHEMA_SET,
    BaseTimerContext,
    HeadersDictProxy,
    HeadersMixin,
    TimerNoop,
    copy_attributes,
    encode_basic_auth,
    frozen_dataclass_decorator,
    is_expected_content_type,
    parse_mimetype,
    reify,
    sentinel,
    set_exception,
    set_result,
)
from .http import (
    SERVER_SOFTWARE,
    HttpProcessingError,
    HttpVersion,
    HttpVersion10,
    HttpVersion11,
    StreamWriter,
)
from .streams import EMPTY_PAYLOAD, StreamReader
from .typedefs import DEFAULT_JSON_DECODER, JSONDecoder, RawHeaders

try:
    import ssl
    from ssl import SSLContext
except ImportError:  # pragma: no cover
    ssl = None  # type: ignore[assignment]
    SSLContext = object  # type: ignore[misc,assignment]


__all__ = ("ClientRequest", "ClientResponse", "RequestInfo", "Fingerprint")


if TYPE_CHECKING:
    from .client import ClientSession
    from .connector import Connection
    from .tracing import Trace


_CONNECTION_CLOSED_EXCEPTION = ClientConnectionError("Connection closed")
_CONTAINS_CONTROL_CHAR_RE = re.compile(r"[^-!#$%&'*+.^_`|~0-9a-zA-Z]")
_DIGITS_RE = re.compile(r"\d+", re.ASCII)
_LINK_PARAM_RE = re.compile(r"^([^\s=]+)\s*=\s*(?:(['\"])(.*?)\2|(\S*))$", re.M)


@frozen_dataclass_decorator
class ClientTimeout:
    total: float | None = 5 * 60  # 5 minute default timeout
    connect: float | None = None
    sock_read: float | None = None
    sock_connect: float | None = None
    ceil_threshold: float = 5

    # pool_queue_timeout: Optional[float] = None
    # dns_resolution_timeout: Optional[float] = None
    # socket_connect_timeout: Optional[float] = None
    # connection_acquiring_timeout: Optional[float] = None
    # new_connection_timeout: Optional[float] = None
    # http_header_timeout: Optional[float] = None
    # response_body_timeout: Optional[float] = None

    # to create a timeout specific for a single request, either
    # - create a completely new one to overwrite the default
    # - or use https://docs.python.org/3/library/dataclasses.html#dataclasses.replace
    # to overwrite the defaults

    def __post_init__(self) -> None:
        # Ensure total is never lower than a more specific timeout, otherwise
        # the latter would be silently capped by total and rendered useless.
        # total=None means the user explicitly disabled the total timeout.
        if self.total is None:
            return
        object.__setattr__(
            self,
            "total",
            max(
                self.total,
                self.connect or 0,
                self.sock_read or 0,
                self.sock_connect or 0,
            ),
        )

        if self.total == 0:
            raise ValueError(
                "total timeout must be a positive number or None to disable, "
                "got 0. Using 0 to disable timeouts is no longer supported, "
                "use None instead."
            )


def _gen_default_accept_encoding() -> str:
    encodings = [
        "gzip",
        "deflate",
    ]
    if HAS_BROTLI:
        encodings.append("br")
    if HAS_ZSTD:
        encodings.append("zstd")
    return ", ".join(encodings)


@frozen_dataclass_decorator
class ContentDisposition:
    type: str | None
    parameters: "MappingProxyType[str, str]"
    filename: str | None


class _RequestInfo(NamedTuple):
    url: URL
    method: str
    headers: "CIMultiDictProxy[str]"
    real_url: URL


class RequestInfo(_RequestInfo):

    def __new__(
        cls,
        url: URL,
        method: str,
        headers: "CIMultiDictProxy[str]",
        real_url: URL | _SENTINEL = sentinel,
    ) -> "RequestInfo":
        """Create a new RequestInfo instance.

        For backwards compatibility, the real_url parameter is optional.
        """
        return tuple.__new__(
            cls, (url, method, headers, url if real_url is sentinel else real_url)
        )

    def __reduce__(self) -> tuple[Any, ...]:
        # CIMultiDictProxy cannot be pickled, so pickle a copy of its content.
        headers = CIMultiDict(self.headers)
        args = (type(self), self.url, self.method, headers, self.real_url)
        return (_restore_request_info, args)


def _restore_request_info(
    cls: type[RequestInfo],
    url: URL,
    method: str,
    headers: CIMultiDict[str],
    real_url: URL,
) -> RequestInfo:
    return cls(url, method, CIMultiDictProxy(headers), real_url)


class Fingerprint:
    HASHFUNC_BY_DIGESTLEN = {
        16: md5,
        20: sha1,
        32: sha256,
    }

    def __init__(self, fingerprint: bytes) -> None:
        digestlen = len(fingerprint)
        hashfunc = self.HASHFUNC_BY_DIGESTLEN.get(digestlen)
        if not hashfunc:
            raise ValueError("fingerprint has invalid length")
        elif hashfunc is md5 or hashfunc is sha1:
            raise ValueError("md5 and sha1 are insecure and not supported. Use sha256.")
        self._hashfunc = hashfunc
        self._fingerprint = fingerprint

    @property
    def fingerprint(self) -> bytes:
        return self._fingerprint

    def check(self, transport: asyncio.Transport) -> None:
        if not transport.get_extra_info("sslcontext"):
            return
        sslobj = transport.get_extra_info("ssl_object")
        cert = sslobj.getpeercert(binary_form=True)
        got = self._hashfunc(cert).digest()
        if got != self._fingerprint:
            host, port, *_ = transport.get_extra_info("peername")
            raise ServerFingerprintMismatch(self._fingerprint, got, host, port)


if ssl is not None:
    SSL_ALLOWED_TYPES = (ssl.SSLContext, bool, Fingerprint)
else:  # pragma: no cover
    SSL_ALLOWED_TYPES = (bool,)  # type: ignore[unreachable]


_CONNECTION_CLOSED_EXCEPTION = ClientConnectionError("Connection closed")
_SSL_SCHEMES = frozenset(("https", "wss"))


# ConnectionKey is a NamedTuple because it is used as a key in a dict
# and a set in the connector. Since a NamedTuple is a tuple it uses
# the fast native tuple __hash__ and __eq__ implementation in CPython.
class ConnectionKey(NamedTuple):
    # the key should contain an information about used proxy / TLS
    # to prevent reusing wrong connections from a pool
    host: str
    port: int | None
    is_ssl: bool
    ssl: SSLContext | bool | Fingerprint
    proxy: URL | None
    proxy_headers_hash: int | None  # hash(CIMultiDict)
    server_hostname: str | None = None


class ResponseParams(TypedDict):
    timer: BaseTimerContext | None
    skip_payload: bool
    read_until_eof: bool
    auto_decompress: bool
    read_timeout: float | None
    read_bufsize: int
    timeout_ceil_threshold: float
    max_line_size: int
    max_field_size: int
    max_headers: int


# Unflushed checkpoints kept before forcing a refresh in _add_bytes.
_MAX_UPLOAD_CHECKPOINTS = 256


class UploadTracker:
    """Tracks upload progress of a single client request.

    Pass a fresh instance via the request's ``upload_tracker`` argument and
    read ``bytes_written``, ``attempts`` and ``upload_complete`` while the
    request runs.

    Must be created inside a running event loop. A tracker observes exactly
    one request: passing it to a second request raises :exc:`RuntimeError`.
    """

    def __init__(self) -> None:
        self.attempts = 0
        self.upload_complete: asyncio.Future[None] = (
            asyncio.get_running_loop().create_future()
        )
        self._bound = False
        # Outcome of the latest attempt: finished, failed with _exc, or
        # neither (never sent, or cut short).
        self._finished = False
        self._exc: BaseException | None = None
        # Set once the request reaches a terminal point (returned or raised);
        # no further attempts can start after that.
        self._final = False
        # Set while the current attempt's body is being written.
        self._writer: AbstractStreamWriter | None = None
        # Payload bytes handed to the writer for the current attempt.
        self._accepted = 0
        # Payload bytes known to have left the transport for the kernel.
        self._flushed = 0
        # (payload total, wire total) pairs: the last fully flushed point
        # first, then accepted chunks not yet out of the transport's buffer.
        self._checkpoints: deque[tuple[int, int]] = deque()

    @property
    def bytes_written(self) -> int:
        """Payload bytes of the current attempt sent to the kernel.

        Computed from the transport's unsent buffer on access, so it
        excludes bytes still queued in the event loop; it cannot see past
        the kernel's own socket buffering.
        """
        self._refresh_flushed()
        return self._flushed

    def _refresh_flushed(self) -> None:
        writer = self._writer
        if writer is None:
            return
        transport = writer.transport
        if transport is None or transport.is_closing():
            # Torn down: bytes dropped from the buffer were never sent,
            # so keep the last confirmed value.
            return
        wire_sent = writer.output_size - transport.get_write_buffer_size()
        checkpoints = self._checkpoints
        while len(checkpoints) > 1 and checkpoints[1][1] <= wire_sent:
            checkpoints.popleft()
        # A live _writer implies the sentinel pair from _attempt_writing
        # is present, and the loop above never pops the head.
        flushed, wire = checkpoints[0]
        if len(checkpoints) > 1 and wire_sent > wire:
            # Inside a partially flushed chunk: scale the payload bytes
            # linearly over the chunk's wire bytes (exact for identity
            # writes, an estimate under compression).
            payload_cum, wire_cum = checkpoints[1]
            flushed += (payload_cum - flushed) * (wire_sent - wire) // (wire_cum - wire)
        self._flushed = flushed

    def _bind(self) -> None:
        if self._bound:
            raise RuntimeError("UploadTracker is already bound to a request")
        self._bound = True

    def _attempt_started(self) -> int:
        """A new upload attempt is dispatched; returns its generation token.

        Called before connecting, so a resend failing early settles as
        aborted instead of reporting the superseded attempt's outcome.
        """
        self.attempts += 1
        self._writer = None
        self._accepted = 0
        self._flushed = 0
        self._checkpoints.clear()
        self._finished = False
        self._exc = None
        return self.attempts

    def _attempt_writing(self, gen: int, writer: AbstractStreamWriter) -> None:
        """The attempt's body write has begun; settling now defers to it."""
        if gen == self.attempts:
            self._writer = writer
            # Baseline past any bytes already on the wire (e.g. headers
            # sent for the 100-continue preamble).
            self._checkpoints.append((0, writer.output_size))

    def _add_bytes(self, gen: int, size: int, wire_position: int) -> None:
        # A stale writer of a superseded attempt (e.g. still being torn
        # down while a redirect resends the body) must not corrupt the counter.
        if gen == self.attempts and self._writer is not None:
            self._accepted += size
            checkpoints = self._checkpoints
            # A compressor may swallow a chunk without producing output;
            # the wire position is then unchanged and no checkpoint is due.
            if wire_position > checkpoints[-1][1]:
                checkpoints.append((self._accepted, wire_position))
                # Bound the queue when nobody polls bytes_written: flushed
                # entries are only dropped on refresh.
                if len(checkpoints) > _MAX_UPLOAD_CHECKPOINTS:
                    self._refresh_flushed()

    def _attempt_finished(self, gen: int) -> None:
        if gen == self.attempts:
            self._finished = True
            # The body was written in full; the tail still in transit is
            # ordered ahead of the response that completes the request.
            self._flushed = self._accepted
            self._checkpoints.clear()
            self._writer = None
            if self._final:
                self._settle()

    def _attempt_failed(self, gen: int, exc: BaseException | None) -> None:
        """The attempt did not send the body in full.

        ``exc`` is the upload error, or ``None`` when the attempt was cut
        short (cancelled) rather than failed.
        """
        if gen == self.attempts:
            self._exc = exc
            # Keep the last kernel-confirmed value and drop the writer.
            self._refresh_flushed()
            self._checkpoints.clear()
            self._writer = None
            if self._final:
                self._settle()

    def _finalize(self) -> None:
        """Mark the request terminal: no further attempts will start.

        Settles upload_complete unless the final attempt is still writing,
        in which case the attempt's own terminal event settles it.
        """
        self._final = True
        if self._writer is None:
            self._settle()

    def _settle(self) -> None:
        fut = self.upload_complete
        if fut.done():
            return
        if self._finished:
            fut.set_result(None)
            return
        if self._exc is not None:
            fut.set_exception(self._exc)
        else:
            fut.set_exception(UploadAbortedError("The request body was not fully sent"))
        # Avoid 'exception was never retrieved' when doing a .done() poll.
        fut.exception()


class ClientResponse(HeadersMixin):
    # Some of these attributes are None when created,
    # but will be set by the start() method.
    # As the end user will likely never see the None values, we cheat the types below.
    # from the Status-Line of the response
    version: HttpVersion | None = None  # HTTP-Version
    status: int = None  # type: ignore[assignment] # Status-Code
    reason: str | None = None  # Reason-Phrase

    content: StreamReader = None  # type: ignore[assignment] # Payload stream
    _body: bytes | None = None
    _headers: HeadersDictProxy = None  # type: ignore[assignment]
    _history: tuple["ClientResponse", ...] = ()
    _raw_headers: RawHeaders = None  # type: ignore[assignment]
    _upgraded: bool = False  # parser saw a Connection: upgrade token

    _connection: "Connection | None" = None  # current connection
    _cookies: SimpleCookie | None = None
    _raw_cookie_headers: tuple[str, ...] | None = None
    _continue: asyncio.Future[bool] | None = None
    _source_traceback: traceback.StackSummary | None = None
    _session: "ClientSession | None" = None
    # None on a response restored from a pickle.
    _loop: asyncio.AbstractEventLoop = None  # type: ignore[assignment]
    # set up by ClientRequest after ClientResponse object creation
    # post-init stage allows to not change ctor signature
    _closed = True  # to allow __del__ for non-initialized properly response
    _released = False
    _in_context = False

    _resolve_charset: Callable[["ClientResponse", bytes], str] = lambda *_: "utf-8"

    __writer: asyncio.Task[None] | None = None
    _stream_writer: AbstractStreamWriter | None = None
    _output_size: int = 0
    _upload_complete: asyncio.Future[None] | None = None

    # The response data that a pickle keeps. All other state belongs to the request.
    # New response data must be listed here, or a pickle drops it.
    _PICKLED_ATTRIBUTES = (
        "method",
        "_url",
        "_real_url",
        "_original_url",
        "_request_headers",
        "version",
        "status",
        "reason",
        "_headers",
        "_raw_headers",
        "_cookies",
        "_raw_cookie_headers",
        "_history",
        "_body",
        "_output_size",
    )

    def __init__(
        self,
        method: str,
        url: URL,
        *,
        writer: asyncio.Task[None] | None,
        continue100: asyncio.Future[bool] | None,
        timer: BaseTimerContext | None,
        traces: Sequence["Trace"],
        loop: asyncio.AbstractEventLoop,
        session: "ClientSession | None",
        request_headers: CIMultiDict[str],
        original_url: URL,
        stream_writer: AbstractStreamWriter,
        **kwargs: object,
    ) -> None:
        # kwargs exists so authors of subclasses should expect to pass through unknown
        # arguments. This allows us to safely add new arguments in future releases.
        # But, we should never receive unknown arguments here in the parent class, this
        # would indicate an argument has been named wrong or similar in the subclass.
        assert not kwargs, "Unexpected arguments to ClientResponse"
        # URL forbids subclasses, so a simple type check is enough.
        assert type(url) is URL

        self.method = method

        self._real_url = url
        self._url = url.with_fragment(None) if url.raw_fragment else url
        if writer is None:  # Request already sent
            self._output_size = stream_writer.output_size
        else:
            self._stream_writer = stream_writer
            self._writer = writer
        if continue100 is not None:
            self._continue = continue100
        self._request_headers = request_headers
        self._original_url = original_url
        self._timer = timer if timer is not None else TimerNoop()
        self._cache: dict[str, Any] = {}
        self._traces = traces
        self._loop = loop
        # Save reference to _resolve_charset, so that get_encoding() will still
        # work after the response has finished reading the body.
        if session is not None:
            # store a reference to session #1985
            self._session = session
            self._resolve_charset = session._resolve_charset
        if loop.get_debug():
            self._source_traceback = traceback.extract_stack(sys._getframe(1))

    def __getstate__(self) -> tuple[dict[str, Any], str | None]:
        """Pickle a closed snapshot, detached from the connection."""
        attributes = {name: getattr(self, name) for name in self._PICKLED_ATTRIBUTES}
        if self._stream_writer is not None:  # Still uploading.
            attributes["_output_size"] = self._stream_writer.output_size
        # The fallback charset resolver may not be picklable, so pickle its result.
        encoding = None if self._body is None else self.get_encoding()
        return attributes, encoding

    def __setstate__(self, state: tuple[dict[str, Any], str | None]) -> None:
        attributes, encoding = state
        self.__dict__.update(attributes)
        self._cache = {}
        # A stream at EOF never needs a protocol or an event loop. EMPTY_PAYLOAD is
        # not suitable, because all its users share the state of readchunk().
        self.content = StreamReader(None, DEFAULT_CHUNK_SIZE, loop=None)  # type: ignore[arg-type]
        self.content._eof = True
        if self._body is None:
            self.content.set_exception(
                ClientConnectionError("Response body was not read before pickling")
            )
        else:
            # The resolver may have returned None, so keep whatever it returned.
            self._resolve_charset = lambda *_: encoding  # type: ignore[assignment]

    def __copy__(self) -> "ClientResponse":
        # Unlike pickling, copy.copy() keeps the connection and the stream.
        response = type(self).__new__(type(self))
        copy_attributes(self, response)
        return response

    def __reset_writer(self, _: object = None) -> None:
        self.__writer = None
        if self._stream_writer is not None:
            self._output_size = self._stream_writer.output_size
            self._stream_writer = None
        if self._upload_complete is not None and not self._upload_complete.done():
            self._upload_complete.set_result(None)

    @property
    def _writer(self) -> asyncio.Task[None] | None:
        """The writer task for streaming data.

        _writer is only provided for backwards compatibility
        for subclasses that may need to access it.
        """
        return self.__writer

    @_writer.setter
    def _writer(self, writer: asyncio.Task[None] | None) -> None:
        """Set the writer task for streaming data."""
        if self.__writer is not None:
            self.__writer.remove_done_callback(self.__reset_writer)
        self.__writer = writer
        if writer is None:
            return
        if writer.done():
            # The writer is already done, so we can clear it immediately.
            self.__reset_writer()
        else:
            writer.add_done_callback(self.__reset_writer)

    @property
    def output_size(self) -> int:
        """Number of bytes sent for this request.

        .. deprecated:: 3.14.4
           Use :class:`UploadTracker` instead.
        """
        warnings.warn(
            "ClientResponse.output_size is deprecated, "
            "use aiohttp.UploadTracker instead",
            DeprecationWarning,
            stacklevel=2,
        )
        if self._stream_writer is not None:
            return self._stream_writer.output_size
        return self._output_size

    @property
    def upload_complete(self) -> "asyncio.Future[None]":
        """Future set when the request body has been fully sent.

        .. deprecated:: 3.14.4
           Use :class:`UploadTracker` instead.
        """
        warnings.warn(
            "ClientResponse.upload_complete is deprecated, "
            "use aiohttp.UploadTracker instead",
            DeprecationWarning,
            stacklevel=2,
        )
        if self._upload_complete is None:
            self._upload_complete = self._loop.create_future()
            if self._stream_writer is None:  # upload already finished
                self._upload_complete.set_result(None)
        return self._upload_complete

    @property
    def cookies(self) -> SimpleCookie:
        if self._cookies is None:
            if self._raw_cookie_headers is not None:
                # Parse cookies for response.cookies (SimpleCookie for backward compatibility)
                cookies = SimpleCookie()
                # Use parse_set_cookie_headers for more lenient parsing that handles
                # malformed cookies better than SimpleCookie.load
                cookies.update(parse_set_cookie_headers(self._raw_cookie_headers))
                self._cookies = cookies
            else:
                self._cookies = SimpleCookie()
        return self._cookies

    @cookies.setter
    def cookies(self, cookies: SimpleCookie) -> None:
        self._cookies = cookies
        # Generate raw cookie headers from the SimpleCookie
        if cookies:
            self._raw_cookie_headers = tuple(
                morsel.OutputString() for morsel in cookies.values()
            )
        else:
            self._raw_cookie_headers = None

    @reify
    def url(self) -> URL:
        return self._url

    @reify
    def real_url(self) -> URL:
        return self._real_url

    @reify
    def host(self) -> str:
        assert self._url.host is not None
        return self._url.host

    @reify
    def headers(self) -> HeadersDictProxy:
        return self._headers

    @reify
    def raw_headers(self) -> RawHeaders:
        return self._raw_headers

    @reify
    def request_info(self) -> RequestInfo:
        # Build RequestInfo lazily from components
        headers = CIMultiDictProxy(self._request_headers)
        return tuple.__new__(
            RequestInfo, (self._url, self.method, headers, self._original_url)
        )

    @reify
    def content_disposition(self) -> ContentDisposition | None:
        raw = self._headers.get(hdrs.CONTENT_DISPOSITION)
        if raw is None:
            return None
        disposition_type, params_dct = multipart.parse_content_disposition(raw)
        params = MappingProxyType(params_dct)
        filename = multipart.content_disposition_filename(params)
        return ContentDisposition(disposition_type, params, filename)

    def __del__(self, _warnings: Any = warnings) -> None:
        if self._closed:
            return

        if self._connection is not None:
            self._connection.release()
            self._cleanup_writer()

            if self._loop.get_debug():
                _warnings.warn(
                    f"Unclosed response {self!r}", ResourceWarning, source=self
                )
                context = {"client_response": self, "message": "Unclosed response"}
                if self._source_traceback:
                    context["source_traceback"] = self._source_traceback
                self._loop.call_exception_handler(context)

    def __repr__(self) -> str:
        out = io.StringIO()
        ascii_encodable_url = str(self.url)
        if self.reason:
            ascii_encodable_reason = self.reason.encode(
                "ascii", "backslashreplace"
            ).decode("ascii")
        else:
            ascii_encodable_reason = "None"
        print(
            f"<ClientResponse({ascii_encodable_url}) [{self.status} {ascii_encodable_reason}]>",
            file=out,
        )
        print(self.headers, file=out)
        return out.getvalue()

    @property
    def connection(self) -> "Connection | None":
        return self._connection

    @reify
    def history(self) -> tuple["ClientResponse", ...]:
        """A sequence of responses, if redirects occurred."""
        return self._history

    @reify
    def links(self) -> "MultiDictProxy[MultiDictProxy[str | URL]]":
        links: MultiDict[MultiDictProxy[str | URL]] = MultiDict()
        for val in self.headers.getall("link"):
            match = re.match(r"\s*<(.*)>(.*)", val)
            if match is None:  # Malformed link
                continue
            url, params_str = match.groups()
            params = params_str.split(";")[1:]

            link: MultiDict[str | URL] = MultiDict()

            for param in params:
                match = _LINK_PARAM_RE.match(param.strip())
                if match is None:  # Malformed param
                    continue
                key, _, value_quoted, value_unquoted = match.groups()

                link.add(key, value_unquoted if value_quoted is None else value_quoted)

            key = link.get("rel", url)

            link.add("url", self.url.join(URL(url)))

            links.add(str(key), MultiDictProxy(link))

        return MultiDictProxy(links)

    async def start(self, connection: "Connection") -> "ClientResponse":
        """Start response processing."""
        self._closed = False
        self._protocol = connection.protocol
        self._connection = connection

        with self._timer:
            while True:
                # read response
                try:
                    protocol = self._protocol
                    message, payload = await protocol.read()  # type: ignore[union-attr]
                except HttpProcessingError as exc:
                    raise ClientResponseError(
                        self.request_info,
                        self.history,
                        status=exc.code,
                        message=exc.message,
                        headers=exc.headers,
                    ) from exc

                if message.code < 100 or message.code > 199 or message.code == 101:
                    break

                if self._continue is not None:
                    set_result(self._continue, True)
                    self._continue = None

        # payload eof handler
        payload.on_eof(self._response_eof)

        # response status
        self.version = message.version
        self.status = message.code
        self.reason = message.reason

        # headers
        self._headers = message.headers
        self._raw_headers = message.raw_headers
        self._upgraded = message.upgrade

        # payload
        self.content = payload

        if self._traces and payload is not EMPTY_PAYLOAD:
            payload._on_chunk_received = self._on_chunk_response_received

        # cookies
        if cookie_hdrs := self.headers._md.getall(hdrs.SET_COOKIE, ()):
            # Store raw cookie headers for CookieJar
            self._raw_cookie_headers = tuple(cookie_hdrs)
        return self

    def _response_eof(self) -> None:
        if self._closed:
            return

        # protocol could be None because connection could be detached
        protocol = self._connection and self._connection.protocol
        if protocol is not None and protocol.upgraded:
            return

        self._closed = True
        self._cleanup_writer()
        self._release_connection()

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        if not self._released:
            self._notify_content()

        self._closed = True
        if self._loop is None or self._loop.is_closed():  # type: ignore[redundant-expr]
            return

        self._cleanup_writer()
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def release(self) -> None:
        if not self._released:
            self._notify_content()

        self._closed = True

        self._cleanup_writer()
        self._release_connection()

    @property
    def ok(self) -> bool:
        """Returns ``True`` if ``status`` is less than ``400``, ``False`` if not.

        This is **not** a check for ``200 OK`` but a check that the response
        status is under 400.
        """
        return 400 > self.status

    def raise_for_status(self) -> None:
        if not self.ok:
            # reason should always be not None for a started response
            assert self.reason is not None

            # If we're in a context we can rely on __aexit__() to release as the
            # exception propagates.
            if not self._in_context:
                self.release()

            raise ClientResponseError(
                self.request_info,
                self.history,
                status=self.status,
                message=self.reason,
                headers=self.headers,
            )

    def _release_connection(self) -> None:
        if self._connection is not None:
            if self.__writer is None:
                self._connection.release()
                self._connection = None
            else:
                self.__writer.add_done_callback(lambda f: self._release_connection())

    async def _wait_released(self) -> None:
        if self.__writer is not None:
            try:
                await self.__writer
            except asyncio.CancelledError:
                if (task := asyncio.current_task()) and task.cancelling():
                    raise
        self._release_connection()

    def _cleanup_writer(self) -> None:
        if self.__writer is not None:
            self.__writer.cancel()
        if self._stream_writer is not None:
            self._output_size = self._stream_writer.output_size
            self._stream_writer = None
        self._session = None

    def _notify_content(self) -> None:
        content = self.content
        # content can be None here, but the types are cheated elsewhere.
        if content:  # type: ignore[truthy-bool]
            if content.exception() is None:
                set_exception(content, _CONNECTION_CLOSED_EXCEPTION)
            # The bound method installed in start() captures self, creating a
            # response→payload→method→self cycle. Clear it eagerly so the
            # response is reclaimable without waiting for cycle GC.
            if content._on_chunk_received is not None:
                content._on_chunk_received = None
        self._released = True

    async def wait_for_close(self) -> None:
        if self.__writer is not None:
            try:
                await self.__writer
            except asyncio.CancelledError:
                if (task := asyncio.current_task()) and task.cancelling():
                    raise
        self.release()

    async def _on_chunk_response_received(self, chunk: bytes) -> None:
        try:
            for trace in self._traces:
                await trace.send_response_chunk_received(self.method, self.url, chunk)
        except BaseException:
            self.close()
            raise

    async def read(self) -> bytes:
        """Read response payload."""
        if self._body is None:
            try:
                self._body = await self.content.read()
            except BaseException:
                self.close()
                raise
        elif self._released:  # Response explicitly released
            raise ClientConnectionError("Connection closed")

        protocol = self._connection and self._connection.protocol
        if protocol is None or not protocol.upgraded:
            await self._wait_released()  # Underlying connection released
        return self._body

    def get_encoding(self) -> str:
        ctype = self.headers.get(hdrs.CONTENT_TYPE, "").lower()
        mimetype = parse_mimetype(ctype)

        encoding = mimetype.parameters.get("charset")
        if encoding:
            with contextlib.suppress(LookupError, ValueError):
                return codecs.lookup(encoding).name

        if mimetype.type == "application" and (
            mimetype.subtype == "json" or mimetype.subtype == "rdap"
        ):
            # RFC 7159 states that the default encoding is UTF-8.
            # RFC 7483 defines application/rdap+json
            return "utf-8"

        if self._body is None:
            raise RuntimeError(
                "Cannot compute fallback encoding of a not yet read body"
            )

        return self._resolve_charset(self, self._body)

    async def text(self, encoding: str | None = None, errors: str = "strict") -> str:
        """Read response payload and decode."""
        await self.read()

        if encoding is None:
            encoding = self.get_encoding()

        return self._body.decode(encoding, errors=errors)  # type: ignore[union-attr]

    async def json(
        self,
        *,
        encoding: str | None = None,
        loads: JSONDecoder = DEFAULT_JSON_DECODER,
        content_type: str | None = "application/json",
    ) -> Any:
        """Read and decodes JSON response."""
        await self.read()

        if content_type:
            if not is_expected_content_type(self.content_type, content_type):
                raise ContentTypeError(
                    self.request_info,
                    self.history,
                    status=self.status,
                    message=(
                        "Attempt to decode JSON with "
                        "unexpected mimetype: %s" % self.content_type
                    ),
                    headers=self.headers,
                )

        if encoding is None:
            encoding = self.get_encoding()

        return loads(self._body.decode(encoding))  # type: ignore[union-attr]

    async def __aenter__(self) -> "ClientResponse":
        self._in_context = True
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self._in_context = False
        # similar to _RequestContextManager, we do not need to check
        # for exceptions, response object can close connection
        # if state is broken
        self.release()
        await self.wait_for_close()


class ClientRequestBase:
    """An internal class for proxy requests."""

    POST_METHODS = {hdrs.METH_PATCH, hdrs.METH_POST, hdrs.METH_PUT}

    proxy: URL | None = None
    response_class = ClientResponse
    server_hostname: str | None = None  # Needed in connector.py
    version = HttpVersion11
    _response = None

    # These class defaults help create_autospec() work correctly.
    # If autospec is improved in future, maybe these can be removed.
    url = URL()
    method = "GET"

    _writer_task: asyncio.Task[None] | None = None  # async task for streaming data

    _upload_tracker: UploadTracker | None = None
    _upload_gen = 0

    _skip_auto_headers: "CIMultiDict[None] | None" = None

    # N.B.
    # Adding __del__ method with self._writer closing doesn't make sense
    # because _writer is instance method, thus it keeps a reference to self.
    # Until writer has finished finalizer will not be called.

    def __init__(
        self,
        method: str,
        url: URL,
        *,
        headers: CIMultiDict[str],
        loop: asyncio.AbstractEventLoop,
        ssl: SSLContext | bool | Fingerprint,
        trust_env: bool = False,
    ):
        if match := _CONTAINS_CONTROL_CHAR_RE.search(method):
            raise ValueError(
                f"Method cannot contain non-token characters {method!r} "
                f"(found at least {match.group()!r})"
            )
        # URL forbids subclasses, so a simple type check is enough.
        assert type(url) is URL, url
        self.original_url = url
        self.url = url.with_fragment(None) if url.raw_fragment else url
        self.method = method.upper()
        self.loop = loop
        self._ssl = ssl

        if loop.get_debug():
            self._source_traceback = traceback.extract_stack(sys._getframe(1))

        if not url.raw_host:
            raise InvalidURL(url)
        self._update_headers(headers)
        if url.raw_user or url.raw_password:
            self.headers[hdrs.AUTHORIZATION] = encode_basic_auth(
                url.user or "", url.password or ""
            )

    def _reset_writer(self, _: object = None) -> None:
        self._writer_task = None

    def _get_content_length(self) -> int | None:
        """Extract and validate Content-Length header value.

        Returns parsed Content-Length value or None if not set.
        Raises ValueError if header exists but cannot be parsed as an integer.
        """
        if hdrs.CONTENT_LENGTH not in self.headers:
            return None

        content_length_hdr = self.headers[hdrs.CONTENT_LENGTH]
        if not _DIGITS_RE.fullmatch(content_length_hdr):
            raise ValueError(f"Invalid Content-Length header: {content_length_hdr!r}")
        return int(content_length_hdr)

    @property
    def _writer(self) -> asyncio.Task[None] | None:
        return self._writer_task

    @_writer.setter
    def _writer(self, writer: asyncio.Task[None]) -> None:
        if self._writer_task is not None:
            self._writer_task.remove_done_callback(self._reset_writer)
        self._writer_task = writer
        writer.add_done_callback(self._reset_writer)

    def is_ssl(self) -> bool:
        return self.url.scheme in _SSL_SCHEMES

    @property
    def ssl(self) -> "SSLContext | bool | Fingerprint":
        return self._ssl

    @property
    def connection_key(self) -> ConnectionKey:
        url = self.url
        return tuple.__new__(
            ConnectionKey,
            (
                url.raw_host or "",
                url.port,
                url.scheme in _SSL_SCHEMES,
                self._ssl,
                None,
                None,
                self.server_hostname,
            ),
        )

    def _update_headers(self, headers: CIMultiDict[str]) -> None:
        """Update request headers."""
        self.headers: CIMultiDict[str] = CIMultiDict()

        # Build the host header
        host = self.url.host_port_subcomponent

        # host_port_subcomponent is None when the URL is a relative URL.
        # but we know we do not have a relative URL here.
        assert host is not None
        self.headers[hdrs.HOST] = headers.popall(hdrs.HOST, (host,))[0]
        self.headers.extend(headers)

    def _create_response(
        self,
        task: asyncio.Task[None] | None,
        stream_writer: AbstractStreamWriter,
    ) -> ClientResponse:
        return self.response_class(
            self.method,
            self.original_url,
            writer=task,
            continue100=None,
            timer=TimerNoop(),
            traces=(),
            loop=self.loop,
            session=None,
            request_headers=self.headers,
            original_url=self.original_url,
            stream_writer=stream_writer,
        )

    def _create_writer(self, protocol: BaseProtocol) -> StreamWriter:
        return StreamWriter(protocol, self.loop)

    def _should_write(self, protocol: BaseProtocol) -> bool:
        return protocol.writing_paused

    async def _send(self, conn: "Connection") -> ClientResponse:
        # Specify request target:
        # - CONNECT request must send authority form URI
        # - not CONNECT proxy must send absolute form URI
        # - most common is origin form URI
        if self.method == hdrs.METH_CONNECT:
            connect_host = self.url.host_subcomponent
            assert connect_host is not None
            path = f"{connect_host}:{self.url.port}"
        elif self.proxy and not self.is_ssl():
            path = str(self.url)
        else:
            path = self.url.raw_path_qs

        protocol = conn.protocol
        assert protocol is not None
        writer = self._create_writer(protocol)

        # set default content-type
        if (
            self.method in self.POST_METHODS
            and (
                self._skip_auto_headers is None
                or hdrs.CONTENT_TYPE not in self._skip_auto_headers
            )
            and hdrs.CONTENT_TYPE not in self.headers
        ):
            self.headers[hdrs.CONTENT_TYPE] = "application/octet-stream"

        v = self.version
        if hdrs.CONNECTION not in self.headers:
            if conn._connector.force_close:
                if v == HttpVersion11:
                    self.headers[hdrs.CONNECTION] = "close"
            elif v == HttpVersion10:
                self.headers[hdrs.CONNECTION] = "keep-alive"

        # status + headers
        status_line = f"{self.method} {path} HTTP/{v.major}.{v.minor}"

        # Buffer headers for potential coalescing with body
        await writer.write_headers(status_line, self.headers)

        task: asyncio.Task[None] | None
        if self._should_write(protocol):
            coro = self._write_bytes(writer, conn, self._get_content_length())
            if sys.version_info >= (3, 14):
                # Try to write bytes immediately to avoid having to schedule
                # the task on the event loop.
                loop = asyncio.get_running_loop()
                if isinstance(loop, BaseEventLoop):
                    task = asyncio.create_task(coro, eager_start=True)
                else:
                    task = asyncio.Task(coro, loop=loop, eager_start=True)
            elif sys.version_info >= (3, 12):
                task = asyncio.Task(
                    coro, loop=asyncio.get_running_loop(), eager_start=True
                )
            else:
                task = asyncio.create_task(coro)
            if task.done():
                task = None
            else:
                self._writer = task
        else:
            # We have nothing to write because
            # - there is no body
            # - the protocol does not have writing paused
            # - we are not waiting for a 100-continue response
            protocol.start_timeout()
            writer.set_eof()
            task = None
            if (tracker := self._upload_tracker) is not None:
                # The request went out without a body-writer task: the
                # dispatched attempt is trivially complete with zero bytes.
                tracker._attempt_finished(self._upload_gen)
        self._response = self._create_response(task, stream_writer=writer)
        return self._response

    async def _write_bytes(
        self,
        writer: AbstractStreamWriter,
        conn: "Connection",
        content_length: int | None,
    ) -> None:
        # Base class never has a body, this will never be run.
        assert False


class ClientRequestArgs(TypedDict, total=False):
    params: Query
    headers: CIMultiDict[str]
    skip_auto_headers: Iterable[str] | None
    data: Any
    cookies: BaseCookie[str]
    version: HttpVersion
    compress: Literal["deflate", "gzip"] | bool
    chunked: bool | None
    expect100: bool
    loop: asyncio.AbstractEventLoop
    response_class: type[ClientResponse]
    proxy: URL | None
    response_params: ResponseParams
    timer: BaseTimerContext
    timeout: ClientTimeout
    session: "ClientSession"
    ssl: SSLContext | bool | Fingerprint
    proxy_headers: CIMultiDict[str] | None
    traces: list["Trace"]
    trust_env: bool
    server_hostname: str | None


class ClientRequest(ClientRequestBase):
    _EMPTY_BODY = payload.PAYLOAD_REGISTRY.get(b"", disposition=None)
    _body = _EMPTY_BODY
    _continue = None  # waiter future for '100 Continue' response
    _response_params: ResponseParams = None  # type: ignore[assignment]
    _session: "ClientSession" = None  # type: ignore[assignment]
    _timeout = ClientTimeout()
    _traces: list["Trace"] = ()  # type: ignore[assignment]

    GET_METHODS = {
        hdrs.METH_GET,
        hdrs.METH_HEAD,
        hdrs.METH_OPTIONS,
        hdrs.METH_TRACE,
    }
    DEFAULT_HEADERS = {
        hdrs.ACCEPT: "*/*",
        hdrs.ACCEPT_ENCODING: _gen_default_accept_encoding(),
    }

    def __init__(
        self,
        method: str,
        url: URL,
        *,
        params: Query,
        headers: CIMultiDict[str],
        skip_auto_headers: Iterable[str] | None,
        data: Any,
        cookies: BaseCookie[str],
        version: HttpVersion,
        compress: Literal["deflate", "gzip"] | bool,
        chunked: bool | None,
        expect100: bool,
        loop: asyncio.AbstractEventLoop,
        response_class: type[ClientResponse],
        proxy: URL | None,
        response_params: ResponseParams,
        timer: BaseTimerContext,
        timeout: ClientTimeout,
        session: "ClientSession",
        ssl: SSLContext | bool | Fingerprint,
        proxy_headers: CIMultiDict[str] | None,
        traces: list["Trace"],
        trust_env: bool,
        server_hostname: str | None,
        **kwargs: object,
    ):
        # kwargs exists so authors of subclasses should expect to pass through unknown
        # arguments. This allows us to safely add new arguments in future releases.
        # But, we should never receive unknown arguments here in the parent class, this
        # would indicate an argument has been named wrong or similar in the subclass.
        assert not kwargs, "Unexpected arguments to ClientRequest"

        if params:
            url = url.extend_query(params)
        super().__init__(method, url, headers=headers, loop=loop, ssl=ssl)

        if proxy is not None:
            assert type(proxy) is URL, proxy
        self._session = session
        self.chunked = chunked
        self.response_class = response_class
        self._response_params = response_params
        self._timer = timer
        self._timeout = timeout
        self.server_hostname = server_hostname
        self.version = version

        self._update_auto_headers(skip_auto_headers)
        self._update_cookies(cookies)
        self._update_content_encoding(data, compress)
        self._update_proxy(proxy, proxy_headers)

        self._update_body_from_data(data)
        if data is not None or self.method not in self.GET_METHODS:
            self._update_transfer_encoding()
        self._update_expect_continue(expect100)
        self._traces = traces

    @property
    def body(self) -> payload.Payload:
        return self._body

    @property
    def skip_auto_headers(self) -> CIMultiDict[None]:
        return self._skip_auto_headers or CIMultiDict()

    @property
    def timeout(self) -> ClientTimeout:
        """The timeout configuration this request runs under (read-only)."""
        return self._timeout

    @property
    def connection_key(self) -> ConnectionKey:
        if proxy_headers := self.proxy_headers:
            h: int | None = hash(tuple(proxy_headers.items()))
        else:
            h = None
        url = self.url
        return tuple.__new__(
            ConnectionKey,
            (
                url.raw_host or "",
                url.port,
                url.scheme in _SSL_SCHEMES,
                self._ssl,
                self.proxy,
                h,
                self.server_hostname,
            ),
        )

    @property
    def session(self) -> "ClientSession":
        """Return the ClientSession instance.

        This property provides access to the ClientSession that initiated
        this request, allowing middleware to make additional requests
        using the same session.
        """
        return self._session

    def _update_auto_headers(self, skip_auto_headers: Iterable[str] | None) -> None:
        if skip_auto_headers is not None:
            self._skip_auto_headers = CIMultiDict(
                (hdr, None) for hdr in sorted(skip_auto_headers)
            )
            used_headers = self.headers.copy()
            used_headers.extend(self._skip_auto_headers)  # type: ignore[arg-type]
        else:
            # Fast path when there are no headers to skip
            # which is the most common case.
            used_headers = self.headers

        for hdr, val in self.DEFAULT_HEADERS.items():
            if hdr not in used_headers:
                self.headers[hdr] = val

        if hdrs.USER_AGENT not in used_headers:
            self.headers[hdrs.USER_AGENT] = SERVER_SOFTWARE

    def _update_cookies(self, cookies: BaseCookie[str]) -> None:
        """Update request cookies header."""
        if not cookies:
            return

        c = SimpleCookie()
        if hdrs.COOKIE in self.headers:
            # parse_cookie_header for RFC 6265 compliant Cookie header parsing
            c.update(parse_cookie_header(self.headers.get(hdrs.COOKIE, "")))
            del self.headers[hdrs.COOKIE]

        for name, value in cookies.items():
            # Use helper to preserve coded_value exactly as sent by server
            c[name] = preserve_morsel_with_coded_value(value)

        self.headers[hdrs.COOKIE] = c.output(header="", sep=";").strip()

    def _update_content_encoding(
        self, data: Any, compress: bool | Literal["deflate", "gzip"]
    ) -> None:
        """Set request content encoding."""
        self.compress = None
        if not data:
            return

        if self.headers.get(hdrs.CONTENT_ENCODING):
            if compress:
                raise ValueError(
                    "compress can not be set if Content-Encoding header is set"
                )
        elif compress:
            if isinstance(compress, str) and compress not in {"deflate", "gzip"}:
                raise ValueError(
                    "compress must be one of True, False, 'deflate', or 'gzip'"
                )
            self.compress = compress if isinstance(compress, str) else "deflate"
            self.headers[hdrs.CONTENT_ENCODING] = self.compress
            self.chunked = True  # enable chunked, no need to deal with length

    def _update_transfer_encoding(self) -> None:
        """Analyze transfer-encoding header."""
        te = self.headers.get(hdrs.TRANSFER_ENCODING, "").lower()

        if "chunked" in te:
            if self.chunked:
                raise ValueError(
                    "chunked can not be set "
                    'if "Transfer-Encoding: chunked" header is set'
                )

        elif self.chunked:
            if hdrs.CONTENT_LENGTH in self.headers:
                raise ValueError(
                    "chunked can not be set if Content-Length header is set"
                )

            self.headers[hdrs.TRANSFER_ENCODING] = "chunked"

    def _update_body_from_data(self, body: Any) -> None:
        """Update request body from data."""
        if body is None:
            self._body = self._EMPTY_BODY
            # Set Content-Length to 0 when body is None for methods that expect a body
            if (
                self.method not in self.GET_METHODS
                and not self.chunked
                and hdrs.CONTENT_LENGTH not in self.headers
            ):
                self.headers[hdrs.CONTENT_LENGTH] = "0"
            return

        # FormData
        if isinstance(body, FormData):
            body = body()
        else:
            try:
                body = payload.PAYLOAD_REGISTRY.get(body, disposition=None)
            except payload.LookupError:
                boundary = None
                if hdrs.CONTENT_TYPE in self.headers:
                    boundary = parse_mimetype(
                        self.headers[hdrs.CONTENT_TYPE]
                    ).parameters.get("boundary")
                body = FormData(body, boundary=boundary)()

        self._body = body

        # enable chunked encoding if needed
        if not self.chunked and hdrs.CONTENT_LENGTH not in self.headers:
            if (size := body.size) is not None:
                self.headers[hdrs.CONTENT_LENGTH] = str(size)
            else:
                self.chunked = True

        # copy payload headers
        assert body.headers
        headers = self.headers
        skip_headers = self._skip_auto_headers
        for key, value in body.headers.items():
            if key in headers or (skip_headers is not None and key in skip_headers):
                continue
            headers[key] = value

    def _update_body(self, body: Any) -> None:
        """Update request body after its already been set."""
        # Remove existing Content-Length header since body is changing
        if hdrs.CONTENT_LENGTH in self.headers:
            del self.headers[hdrs.CONTENT_LENGTH]

        # Remove existing Transfer-Encoding header to avoid conflicts
        if self.chunked and hdrs.TRANSFER_ENCODING in self.headers:
            del self.headers[hdrs.TRANSFER_ENCODING]

        # Now update the body using the existing method
        self._update_body_from_data(body)

        # Update transfer encoding headers if needed (same logic as __init__)
        if body is not None or self.method not in self.GET_METHODS:
            self._update_transfer_encoding()

    async def update_body(self, body: Any) -> None:
        """
        Update request body and close previous payload if needed.

        This method safely updates the request body by first closing any existing
        payload to prevent resource leaks, then setting the new body.

        IMPORTANT: Always use this method instead of setting request.body directly.
        Direct assignment to request.body will leak resources if the previous body
        contains file handles, streams, or other resources that need cleanup.

        Args:
            body: The new body content. Can be:
                - bytes/bytearray: Raw binary data
                - str: Text data (will be encoded using charset from Content-Type)
                - FormData: Form data that will be encoded as multipart/form-data
                - Payload: A pre-configured payload object
                - AsyncIterable: An async iterable of bytes chunks
                - File-like object: Will be read and sent as binary data
                - None: Clears the body

        Usage:
            # CORRECT: Use update_body
            await request.update_body(b"new request data")

            # WRONG: Don't set body directly
            # request.body = b"new request data"  # This will leak resources!

            # Update with form data
            form_data = FormData()
            form_data.add_field('field', 'value')
            await request.update_body(form_data)

            # Clear body
            await request.update_body(None)

        Note:
            This method is async because it may need to close file handles or
            other resources associated with the previous payload. Always await
            this method to ensure proper cleanup.

        Warning:
            Setting request.body directly is highly discouraged and can lead to:
            - Resource leaks (unclosed file handles, streams)
            - Memory leaks (unreleased buffers)
            - Unexpected behavior with streaming payloads

            It is not recommended to change the payload type in middleware. If the
            body was already set (e.g., as bytes), it's best to keep the same type
            rather than converting it (e.g., to str) as this may result in unexpected
            behavior.

        See Also:
            - update_body_from_data: Synchronous body update without cleanup
            - body property: Direct body access (STRONGLY DISCOURAGED)

        """
        # Close existing payload if it exists and needs closing
        if self._body is not None:
            await self._body.close()
        self._update_body(body)

    def _update_expect_continue(self, expect: bool = False) -> None:
        if expect:
            self.headers[hdrs.EXPECT] = "100-continue"
        elif (
            hdrs.EXPECT in self.headers
            and self.headers[hdrs.EXPECT].lower() == "100-continue"
        ):
            expect = True

        if expect:
            self._continue = self.loop.create_future()

    def _update_proxy(
        self,
        proxy: URL | None,
        proxy_headers: CIMultiDict[str] | None,
    ) -> None:
        if proxy is None:
            self.proxy = None
            self.proxy_headers = None
            return

        if proxy.scheme not in HTTP_AND_EMPTY_SCHEMA_SET:
            raise ValueError(
                f"aiohttp only supports http(s) proxies (got: {proxy.scheme!r}).\n"
                "See third-party libraries for other proxy schemes."
            )

        # URL-embedded credentials on the proxy map to Proxy-Authorization.
        if proxy.raw_user or proxy.raw_password:
            auth_header = encode_basic_auth(proxy.user or "", proxy.password or "")
            if proxy_headers is None:
                proxy_headers = CIMultiDict()
            proxy_headers.setdefault(hdrs.PROXY_AUTHORIZATION, auth_header)
            proxy = proxy.with_user(None)
        self.proxy = proxy
        self.proxy_headers = proxy_headers

    def _create_response(
        self,
        task: asyncio.Task[None] | None,
        stream_writer: AbstractStreamWriter,
    ) -> ClientResponse:
        return self.response_class(
            self.method,
            self.original_url,
            writer=task,
            continue100=self._continue,
            timer=self._timer,
            traces=self._traces,
            loop=self.loop,
            session=self._session,
            request_headers=self.headers,
            original_url=self.original_url,
            stream_writer=stream_writer,
        )

    def _create_writer(self, protocol: BaseProtocol) -> StreamWriter:
        writer = StreamWriter(
            protocol,
            self.loop,
            on_chunk_sent=(
                functools.partial(self._on_chunk_request_sent, self.method, self.url)
                if self._traces
                else None
            ),
            on_headers_sent=(
                functools.partial(self._on_headers_request_sent, self.method, self.url)
                if self._traces
                else None
            ),
        )

        if self.compress:
            writer.enable_compression(self.compress)

        if self.chunked is not None:
            writer.enable_chunking()
        return writer

    def _should_write(self, protocol: BaseProtocol) -> bool:
        return (
            self.body.size != 0 or self._continue is not None or protocol.writing_paused
        )

    async def _write_bytes(
        self,
        writer: AbstractStreamWriter,
        conn: "Connection",
        content_length: int | None,
    ) -> None:
        """
        Write the request body to the connection stream.

        This method handles writing different types of request bodies:
        1. Payload objects (using their specialized write_with_length method)
        2. Bytes/bytearray objects
        3. Iterable body content

        Args:
            writer: The stream writer to write the body to
            conn: The connection being used for this request
            content_length: Optional maximum number of bytes to write from the body
                            (None means write the entire body)

        The method properly handles:
        - Waiting for 100-Continue responses if required
        - Content length constraints for chunked encoding
        - Error handling for network issues, cancellation, and other exceptions
        - Signaling EOF and timeout management
        - Upload progress reporting to the request's UploadTracker

        Raises:
            ClientOSError: When there's an OS-level error writing the body
            ClientConnectionError: When there's a general connection error
            asyncio.CancelledError: When the operation is cancelled

        """
        tracker = self._upload_tracker
        gen = self._upload_gen
        if tracker is not None:
            writer.on_body_write = functools.partial(tracker._add_bytes, gen)
            tracker._attempt_writing(gen, writer)
        try:
            # 100 response
            if self._continue is not None:
                # Force headers to be sent before waiting for 100-continue
                writer.send_headers()
                await writer.drain()
                await self._continue

            protocol = conn.protocol
            assert protocol is not None
            try:
                await self._body.write_with_length(writer, content_length)
            except OSError as underlying_exc:
                reraised_exc = underlying_exc

                # Distinguish between timeout and other OS errors for better error reporting
                exc_is_not_timeout = underlying_exc.errno is not None or not isinstance(
                    underlying_exc, asyncio.TimeoutError
                )
                if exc_is_not_timeout:
                    reraised_exc = ClientOSError(
                        underlying_exc.errno,
                        f"Can not write request body for {self.url !s}",
                    )

                set_exception(protocol, reraised_exc, underlying_exc)
                if tracker is not None:
                    tracker._attempt_failed(gen, reraised_exc)
            except Exception as underlying_exc:
                wrapped_exc = ClientConnectionError(
                    "Failed to send bytes into the underlying connection "
                    f"{conn !s}: {underlying_exc!r}",
                )
                set_exception(protocol, wrapped_exc, underlying_exc)
                if tracker is not None:
                    tracker._attempt_failed(gen, wrapped_exc)
            else:
                # Successfully wrote the body, signal EOF and start response timeout
                await writer.write_eof()
                if tracker is not None:
                    tracker._attempt_finished(gen)
                protocol.start_timeout()
        except BaseException as underlying_exc:
            # Cancellation, or a failure escaping the inner handlers
            # (100-continue preamble, write_eof), leaves the body unsent:
            # the connection can't be reused, and the tracker must still
            # be notified. Record the attempt first: the tracker
            # transitions cannot fail, while conn.close() conceivably can.
            if tracker is not None:
                tracker._attempt_failed(
                    gen,
                    (
                        None
                        if isinstance(underlying_exc, asyncio.CancelledError)
                        else underlying_exc
                    ),
                )
            conn.close()
            raise

    async def _close(self) -> None:
        if self._writer_task is not None:
            try:
                await self._writer_task
            except asyncio.CancelledError:
                if (task := asyncio.current_task()) and task.cancelling():
                    raise

    def _terminate(self) -> None:
        if self._writer_task is not None:
            if not self.loop.is_closed():
                self._writer_task.cancel()
            self._writer_task.remove_done_callback(self._reset_writer)
            self._writer_task = None

    async def _on_chunk_request_sent(self, method: str, url: URL, chunk: bytes) -> None:
        for trace in self._traces:
            await trace.send_request_chunk_sent(method, url, chunk)

    async def _on_headers_request_sent(
        self, method: str, url: URL, headers: "CIMultiDict[str]"
    ) -> None:
        for trace in self._traces:
            await trace.send_request_headers(method, url, headers)
