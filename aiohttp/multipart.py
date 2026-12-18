import asyncio
import base64
import binascii
import builtins
import json
import re
import sys
import uuid
import warnings
from collections import deque
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Iterator,
    Mapping,
    Sequence,
)
from types import TracebackType
from typing import TYPE_CHECKING, Any, Self, cast
from urllib.parse import parse_qsl, unquote, urlencode

from multidict import CIMultiDict

from .abc import AbstractStreamWriter
from .client_exceptions import ClientConnectionResetError
from .compression_utils import ZLibCompressor, ZLibDecompressor
from .hdrs import (
    CONTENT_DISPOSITION,
    CONTENT_ENCODING,
    CONTENT_LENGTH,
    CONTENT_TRANSFER_ENCODING,
    CONTENT_TYPE,
)
from .helpers import (
    CHAR,
    DEFAULT_CHUNK_SIZE,
    TOKEN,
    HeadersDictProxy,
    parse_mimetype,
    reify,
)
from .http import HeadersParser
from .http_exceptions import BadHttpMessage
from .log import internal_logger
from .payload import (
    JsonPayload,
    LookupError,
    Order,
    Payload,
    StringPayload,
    get_payload,
    payload_type,
)
from .streams import StreamReader

__all__ = (
    "MultipartReader",
    "MultipartWriter",
    "BodyPartReader",
    "BadContentDispositionHeader",
    "BadContentDispositionParam",
    "parse_content_disposition",
    "content_disposition_filename",
)


# The base64 alphabet plus the padding character.
_BASE64_CHARS = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)
_NON_BASE64_BYTES = bytes(b for b in range(256) if b not in _BASE64_CHARS)
_QP_BLOCK_SIZE = 4096
_QP_SOFT_BREAK = b"=\r\n"


if TYPE_CHECKING:
    from .client_reqrep import ClientResponse


def _encode_qp_block(block: bytes | bytearray) -> bytes:
    r"""Encode a newline-free block of bytes as quoted-printable.

    binascii.b2a_qp does the wrapping, but its raw output is not safe to
    glue soft breaks onto: it picks LF-only soft breaks when the input
    contains no ``\r\n``, and its last line can be the full 76 characters,
    so a soft break appended after it would make a 77-character line.
    Normalize soft breaks to CRLF (a literal ``=`` is always encoded as
    ``=3D``, so ``=\n`` can only be a soft break) and split the last line
    once if it exceeds 75 characters, without splitting an ``=XX`` escape.
    """
    quoted = binascii.b2a_qp(block).replace(b"=\n", b"=\r\n")
    last_len = len(quoted) - quoted.rfind(b"\n") - 1
    if last_len > 75:
        cut = len(quoted) - last_len + 75
        if quoted[cut - 1] == 0x3D:  # =X|X: escape starts on this line
            cut -= 1
        elif quoted[cut - 2] == 0x3D:  # =|XX
            cut -= 2
        quoted = quoted[:cut] + _QP_SOFT_BREAK + quoted[cut:]
    return quoted


def _encode_quoted_printable_line(line: bytes | bytearray) -> bytes:
    r"""Encode one line (any ``\n`` is its final byte) as quoted-printable.

    Lines longer than _QP_BLOCK_SIZE raw bytes are encoded one
    _QP_BLOCK_SIZE block at a time, with a soft line break inserted
    between blocks (binascii.a2b_qp decodes a soft break to nothing).
    A block never ends with ``\r``: the cut moves back one byte so a
    ``\r\n`` pair is never split across blocks. Cut positions depend only
    on the bytes before the final ``\n``, matching the cuts the streaming
    writer makes before that ``\n`` has arrived, so the encoding stays a
    pure function of the line bytes regardless of chunking.
    """
    newline = b""
    if line.endswith(b"\n"):
        line, newline = line[:-1], b"\n"
    parts: list[bytes] = []
    pos = 0
    while len(line) - pos > _QP_BLOCK_SIZE:
        block_end = pos + _QP_BLOCK_SIZE
        if line[block_end - 1] == 0x0D:  # \r: don't split a \r\n pair
            block_end -= 1
        parts.append(_encode_qp_block(line[pos:block_end]))
        parts.append(_QP_SOFT_BREAK)
        pos = block_end
    rest = line[pos:]
    if newline and rest.endswith(b"\r"):
        rest, newline = rest[:-1], b"\r\n"
    parts.append(_encode_qp_block(rest) + newline)
    return b"".join(parts)


class BadContentDispositionHeader(RuntimeWarning):
    pass


class BadContentDispositionParam(RuntimeWarning):
    pass


def parse_content_disposition(
    header: str | None,
) -> tuple[str | None, dict[str, str]]:
    def is_token(string: str) -> bool:
        return bool(string) and TOKEN >= set(string)

    def is_quoted(string: str) -> bool:
        return len(string) >= 2 and string[0] == string[-1] == '"'

    def is_rfc5987(string: str) -> bool:
        return is_token(string) and string.count("'") == 2

    def is_extended_param(string: str) -> bool:
        return string.endswith("*")

    def is_continuous_param(string: str) -> bool:
        pos = string.find("*") + 1
        if not pos:
            return False
        substring = string[pos:-1] if string.endswith("*") else string[pos:]
        return substring.isdigit()

    def unescape(text: str, *, chars: str = "".join(map(re.escape, CHAR))) -> str:
        return re.sub(f"\\\\([{chars}])", "\\1", text)

    if not header:
        return None, {}

    # https://www.rfc-editor.org/info/rfc9110/#section-5.6.6-2
    disptype, *parts = header.split(";")
    disptype = disptype.strip()
    if not is_token(disptype):
        warnings.warn(BadContentDispositionHeader(header))
        return None, {}

    params: dict[str, str] = {}
    while parts:
        item = parts.pop(0)

        if not item:  # To handle trailing semicolons
            warnings.warn(BadContentDispositionHeader(header))
            continue

        if "=" not in item:
            warnings.warn(BadContentDispositionHeader(header))
            return None, {}

        key, value = item.split("=", 1)
        key = key.lower().strip()
        value = value.lstrip()

        if key in params:
            warnings.warn(BadContentDispositionHeader(header))
            return None, {}

        if not is_token(key):
            warnings.warn(BadContentDispositionParam(item))
            continue

        elif is_continuous_param(key):
            if is_quoted(value):
                value = unescape(value[1:-1])
            elif not is_token(value):
                warnings.warn(BadContentDispositionParam(item))
                continue

        elif is_extended_param(key):
            if is_rfc5987(value):
                encoding, _, value = value.split("'", 2)
                encoding = encoding or "utf-8"
            else:
                warnings.warn(BadContentDispositionParam(item))
                continue

            try:
                value = unquote(value, encoding, "strict").lstrip("\\/")
            except (builtins.LookupError, UnicodeDecodeError):
                # The charset is attacker-controlled here; an unknown name
                # raises the builtin LookupError (the bare name is shadowed in
                # this module by payload.LookupError).
                warnings.warn(BadContentDispositionParam(item))
                continue

        else:
            failed = True
            rstripped = value.rstrip()
            if is_quoted(rstripped):
                failed = False
                value = unescape(rstripped[1:-1].lstrip("\\/"))
            elif is_token(value):
                failed = False
            elif parts:
                # maybe just ; in filename, in any case this is just
                # one case fix, for proper fix we need to redesign parser
                _value = f"{value};{parts[0]}"
                if is_quoted(_value):
                    parts.pop(0)
                    value = unescape(_value[1:-1].lstrip("\\/"))
                    failed = False

            if failed:
                warnings.warn(BadContentDispositionHeader(header))
                return None, {}

        params[key] = value

    return disptype.lower(), params


def content_disposition_filename(
    params: Mapping[str, str], name: str = "filename"
) -> str | None:
    name_suf = "%s*" % name
    if not params:
        return None
    elif name_suf in params:
        return params[name_suf]
    elif name in params:
        return params[name]
    else:
        # The index is capped at six digits so a header cannot push int() past
        # CPython's int-to-str limit; a longer run of digits simply never matches.
        section_re = re.compile(re.escape(name) + r"\*([0-9]{1,6})(\*)?")
        matches = (
            (m, value)
            for key, value in params.items()
            if (m := section_re.fullmatch(key)) is not None
        )
        # https://www.rfc-editor.org/info/rfc2231/#section-3
        # Order numerically.
        fnparams = sorted(matches, key=lambda mv: int(mv[0].group(1)))
        parts: list[str] = []
        # Consecutive encoded sections are decoded as one unit, because a
        # single multibyte character may be split across a section boundary.
        pending: list[str] = []
        encoding = "utf-8"
        for num, (m, value) in enumerate(fnparams):
            if m.group(1) != str(num):  # Missing section or leading zero.
                return None
            if m.group(2) is not None:  # encoded parameter
                # https://www.rfc-editor.org/info/rfc2231/#section-4.1
                if num == 0 and value.count("'") >= 2:
                    encoding, _, value = value.split("'", 2)
                    encoding = encoding or "utf-8"
                pending.append(value)
                continue
            if pending:
                # Current value is not encoded, so process encoding of previous parts
                try:
                    parts.append(unquote("".join(pending), encoding, "strict"))
                except (builtins.LookupError, UnicodeDecodeError):
                    return None
                pending.clear()
            parts.append(value)
        if pending:
            try:
                parts.append(unquote("".join(pending), encoding, "strict"))
            except (builtins.LookupError, UnicodeDecodeError):
                return None
        if not parts:
            return None
        return "".join(parts).lstrip("\\/")


class MultipartResponseWrapper:
    """Wrapper around the MultipartReader.

    It takes care about
    underlying connection and close it when it needs in.
    """

    def __init__(
        self,
        resp: "ClientResponse",
        stream: "MultipartReader",
    ) -> None:
        self.resp = resp
        self.stream = stream

    def __aiter__(self) -> "MultipartResponseWrapper":
        return self

    async def __anext__(
        self,
    ) -> "MultipartReader | BodyPartReader":
        part = await self.next()
        if part is None:
            raise StopAsyncIteration
        return part

    def at_eof(self) -> bool:
        """Returns True when all response data had been read."""
        return self.resp.content.at_eof()

    async def next(
        self,
    ) -> "MultipartReader | BodyPartReader | None":
        """Emits next multipart reader object."""
        item = await self.stream.next()
        if self.stream.at_eof():
            await self.release()
        return item

    async def release(self) -> None:
        """Release the connection gracefully.

        All remaining content is read to the void.
        """
        self.resp.release()


class BodyPartReader:
    """Multipart reader for single body part."""

    chunk_size = 8192

    def __init__(
        self,
        boundary: bytes,
        headers: HeadersDictProxy,
        content: StreamReader,
        *,
        subtype: str = "mixed",
        default_charset: str | None = None,
        max_decompress_size: int = DEFAULT_CHUNK_SIZE,
        client_max_size: int = sys.maxsize,
        max_size_error_cls: type[Exception] = ValueError,
    ) -> None:
        self.headers = headers
        self._boundary = boundary
        self._boundary_len = len(boundary) + 2  # Boundary + \r\n
        self._content = content
        self._default_charset = default_charset
        self._at_eof = False
        self._is_form_data = subtype == "form-data"
        # https://datatracker.ietf.org/doc/html/rfc7578#section-4.8
        length = None if self._is_form_data else self.headers.get(CONTENT_LENGTH, None)
        if length is not None and not (length.isascii() and length.isdigit()):
            # Reject sign prefixes, underscores, whitespace and non-ASCII
            # digits that int() would otherwise accept.
            # https://www.rfc-editor.org/rfc/rfc9110#section-8.6
            raise ValueError(f"invalid Content-Length: {length!r}")
        self._length = int(length) if length is not None else None
        self._read_bytes = 0
        self._b64_carry = b""
        self._unread: deque[bytes] = deque()
        self._prev_chunk: bytes | None = None
        self._content_eof = 0
        self._cache: dict[str, Any] = {}
        self._max_decompress_size = max_decompress_size
        self._client_max_size = client_max_size
        self._max_size_error_cls = max_size_error_cls

    def __aiter__(self) -> Self:
        return self

    async def __anext__(self) -> bytes:
        part = await self.next()
        if part is None:
            raise StopAsyncIteration
        return part

    async def next(self) -> bytes | None:
        item = await self.read()
        if not item:
            return None
        return item

    async def read(self, *, decode: bool = False) -> bytes:
        """Reads body part data.

        decode: Decodes data following by encoding
                method from Content-Encoding header. If it missed
                data remains untouched
        """
        if self._at_eof:
            return b""
        data = bytearray()
        while not self._at_eof:
            data.extend(await self.read_chunk(self.chunk_size))
            if len(data) > self._client_max_size:
                raise self._max_size_error_cls(self._client_max_size)
        # https://github.com/python/mypy/issues/17537
        if decode:  # type: ignore[unreachable]
            decoded_data = bytearray()
            async for d in self.decode_iter(data):
                decoded_data.extend(d)
                if len(decoded_data) > self._client_max_size:
                    raise self._max_size_error_cls(self._client_max_size)
            return decoded_data
        return data

    async def read_chunk(self, size: int = chunk_size) -> bytes:
        """Reads body part content chunk of the specified size.

        size: chunk size
        """
        if self._at_eof:
            return b""
        carry = self._b64_carry
        want = size - len(carry)
        if carry:
            self._b64_carry = b""
            want = max(want, self._boundary_len)
        if self._length is not None:
            fresh = await self._read_chunk_from_length(want)
        else:
            fresh = await self._read_chunk_from_stream(want)
        chunk = carry + fresh
        self._read_bytes += len(fresh)

        # base64 decodes in quartets and every chunk is decoded on its own, so
        # a chunk should not end mid-quartet.
        encoding = self.headers.get(CONTENT_TRANSFER_ENCODING)
        if encoding and encoding.lower() == "base64":
            chunk = self._align_base64_chunk(chunk, len(carry) + want)

        if self._read_bytes == self._length:
            self._at_eof = True
        if self._at_eof and await self._content.readline() != b"\r\n":
            raise ValueError("Reader did not read all the data or it is malformed")
        return chunk

    def _align_base64_chunk(self, chunk: bytes, size: int) -> bytes:
        at_end = self._at_eof or (
            self._length is not None and self._read_bytes >= self._length
        )
        if not at_end and len(chunk) > size:
            self._b64_carry = chunk[size:]
            chunk = chunk[:size]

        remainder = len(chunk.translate(None, _NON_BASE64_BYTES)) % 4
        if not remainder or at_end:
            return chunk

        # Walk back over the trailing partial quartet and carry it into the
        # next chunk.
        cut = len(chunk)
        left = remainder
        while left:
            cut -= 1
            if chunk[cut] in _BASE64_CHARS:
                left -= 1
        if not cut:
            # No whole quartet to hand back, and carrying the lot would make
            # no progress: the caller asked for this many bytes, and a part
            # that holds no quartet within them holds none to give.
            return chunk

        self._b64_carry = chunk[cut:] + self._b64_carry
        return chunk[:cut]

    async def _read_chunk_from_length(self, size: int) -> bytes:
        # Reads body part content chunk of the specified size.
        # The body part must has Content-Length header with proper value.
        assert self._length is not None, "Content-Length required for chunked read"
        chunk_size = min(size, self._length - self._read_bytes)
        chunk = await self._content.read(chunk_size)
        if self._content.at_eof():
            self._at_eof = True
        return chunk

    async def _read_chunk_from_stream(self, size: int) -> bytes:
        # Reads content chunk of body part with unknown length.
        # The Content-Length header for body part is not necessary.
        assert (
            size >= self._boundary_len
        ), "Chunk size must be greater or equal than boundary length + 2"
        first_chunk = self._prev_chunk is None
        if first_chunk:
            # We need to re-add the CRLF that got removed from headers parsing.
            self._prev_chunk = b"\r\n" + await self._content.read(size)

        chunk = b""
        # content.read() may return less than size, so we need to loop to ensure
        # we have enough data to detect the boundary.
        while len(chunk) < self._boundary_len:
            chunk += await self._content.read(size)
            self._content_eof += int(self._content.at_eof())
            if self._content_eof > 2:
                raise ValueError("Reading after EOF")
            if self._content_eof:
                break
        if len(chunk) > size:
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", category=DeprecationWarning)
                self._content.unread_data(chunk[size:])
            chunk = chunk[:size]

        assert self._prev_chunk is not None
        window = self._prev_chunk + chunk
        sub = b"\r\n" + self._boundary
        search_from = 0 if first_chunk else max(0, len(self._prev_chunk) - len(sub))
        idx = -1
        while True:
            found = window.find(sub, search_from)
            if found < 0:
                break
            verdict = self._is_delimiter(window, found + len(sub))
            if verdict is True:
                idx = found
                break
            if verdict is False:
                # A line that merely starts with the boundary is body
                # content, not a delimiter; keep searching after it.
                search_from = found + 1
                continue
            # Not enough data yet to tell whether this is a delimiter.
            if self._content.at_eof():
                idx = found
                break
            more = await self._content.read(self._boundary_len)
            if not more:
                idx = found
                break
            window += more
        if idx >= 0:
            # pushing boundary back to content
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", category=DeprecationWarning)
                self._content.unread_data(window[idx:])
            self._prev_chunk = self._prev_chunk[:idx]
            chunk = window[len(self._prev_chunk) : idx]
            if not chunk:
                self._at_eof = True
        else:
            chunk = window[len(self._prev_chunk) :]
        result = self._prev_chunk[2 if first_chunk else 0 :]  # Strip initial CRLF
        self._prev_chunk = chunk
        return result

    def _is_boundary_line(self, line: bytes) -> bool:
        """Return True if the line is exactly a boundary delimiter line."""
        sline = line.rstrip(b"\r\n").rstrip(b" \t")
        return sline == self._boundary or sline == self._boundary + b"--"

    def _is_delimiter(self, window: bytes, pos: int) -> bool | None:
        """Return True if window[pos:] starts a valid boundary delimiter.

        A delimiter is the boundary followed by CRLF, by ``--`` (the final
        boundary), by transport padding (spaces/tabs) and then CRLF, or by
        the end of the input. Returns None when more data is needed to
        decide.
        """
        rest = window[pos:]
        if rest.startswith(b"--"):
            rest = rest[2:]
        rest = rest.lstrip(b" \t")
        if rest.startswith(b"\r\n"):
            return True
        if rest in (b"", b"\r", b"-"):
            return None
        return False

    async def readline(self) -> bytes:
        """Reads body part by line by line."""
        if self._at_eof:
            return b""

        if self._unread:
            line = self._unread.popleft()
        else:
            line = await self._content.readline()

        if not line:
            # The stream ended before the boundary.
            self._at_eof = True
            return b""

        if line.startswith(self._boundary):
            # the very last boundary may not come with \r\n,
            # so set single rules for everyone
            # ensure that we read exactly the boundary, not something alike
            if self._is_boundary_line(line):
                self._at_eof = True
                self._unread.append(line)
                return b""
        else:
            next_line = await self._content.readline()
            if self._is_boundary_line(next_line):
                line = line[:-2]  # strip CRLF but only once
            self._unread.append(next_line)

        return line

    async def release(self) -> None:
        """Like read(), but reads all the data to the void."""
        if self._at_eof:
            return
        while not self._at_eof:
            await self.read_chunk(self.chunk_size)

    async def text(self, *, encoding: str | None = None) -> str:
        """Like read(), but assumes that body part contains text data."""
        data = await self.read(decode=True)
        # see https://www.w3.org/TR/html5/forms.html#multipart/form-data-encoding-algorithm
        # and https://dvcs.w3.org/hg/xhr/raw-file/tip/Overview.html#dom-xmlhttprequest-send
        encoding = encoding or self.get_charset(default="utf-8")
        return data.decode(encoding)

    async def json(self, *, encoding: str | None = None) -> dict[str, Any] | None:
        """Like read(), but assumes that body parts contains JSON data."""
        data = await self.read(decode=True)
        if not data:
            return None
        encoding = encoding or self.get_charset(default="utf-8")
        return cast(dict[str, Any], json.loads(data.decode(encoding)))

    async def form(self, *, encoding: str | None = None) -> list[tuple[str, str]]:
        """Like read(), but assumes that body parts contain form urlencoded data."""
        data = await self.read(decode=True)
        if not data:
            return []
        if encoding is not None:
            real_encoding = encoding
        else:
            real_encoding = self.get_charset(default="utf-8")
        try:
            decoded_data = data.rstrip().decode(real_encoding)
        except UnicodeDecodeError:
            raise ValueError("data cannot be decoded with %s encoding" % real_encoding)

        return parse_qsl(
            decoded_data,
            keep_blank_values=True,
            encoding=real_encoding,
        )

    def at_eof(self) -> bool:
        """Returns True if the boundary or the end of the body was reached."""
        return self._at_eof

    def _apply_content_transfer_decoding(self, data: bytes) -> bytes:
        """Apply Content-Transfer-Encoding decoding if header is present."""
        if CONTENT_TRANSFER_ENCODING in self.headers:
            return self._decode_content_transfer(data)
        return data

    def _needs_content_decoding(self) -> bool:
        """Check if Content-Encoding decoding should be applied."""
        # https://datatracker.ietf.org/doc/html/rfc7578#section-4.8
        return not self._is_form_data and CONTENT_ENCODING in self.headers

    def decode(self, data: bytes) -> bytes:
        """Decodes data synchronously.

        Decodes data according the specified Content-Encoding
        or Content-Transfer-Encoding headers value.

        Note: For large payloads, consider using decode_iter() instead
        to avoid blocking the event loop during decompression.
        """
        data = self._apply_content_transfer_decoding(data)
        if self._needs_content_decoding():
            return self._decode_content(data)
        return data

    async def decode_iter(self, data: bytes) -> AsyncIterator[bytes]:
        """Async generator that yields decoded data chunks.

        Decodes data according the specified Content-Encoding
        or Content-Transfer-Encoding headers value.

        This method offloads decompression to an executor for large payloads
        to avoid blocking the event loop.
        """
        data = self._apply_content_transfer_decoding(data)
        if self._needs_content_decoding():
            async for d in self._decode_content_async(data):
                yield d
        else:
            yield data

    def _decode_content(self, data: bytes) -> bytes:
        encoding = self.headers.get(CONTENT_ENCODING, "").lower()
        if encoding == "identity":
            return data
        if encoding in {"deflate", "gzip"}:
            return ZLibDecompressor(
                encoding=encoding,
                suppress_deflate_header=True,
            ).decompress_sync(data, max_length=self._max_decompress_size)

        raise RuntimeError(f"unknown content encoding: {encoding}")

    async def _decode_content_async(self, data: bytes) -> AsyncIterator[bytes]:
        encoding = self.headers.get(CONTENT_ENCODING, "").lower()
        if encoding == "identity":
            yield data
        elif encoding in {"deflate", "gzip"}:
            d = ZLibDecompressor(
                encoding=encoding,
                suppress_deflate_header=True,
            )
            yield await d.decompress(data, max_length=self._max_decompress_size)
            while d.data_available:
                yield await d.decompress(b"", max_length=self._max_decompress_size)
        else:
            raise RuntimeError(f"unknown content encoding: {encoding}")

    def _decode_content_transfer(self, data: bytes) -> bytes:
        encoding = self.headers.get(CONTENT_TRANSFER_ENCODING, "").lower()

        if encoding == "base64":
            return base64.b64decode(data)
        elif encoding == "quoted-printable":
            return binascii.a2b_qp(data)
        elif encoding in ("binary", "8bit", "7bit"):
            return data
        else:
            raise RuntimeError(f"unknown content transfer encoding: {encoding}")

    def get_charset(self, default: str) -> str:
        """Returns charset parameter from Content-Type header or default."""
        ctype = self.headers.get(CONTENT_TYPE, "")
        mimetype = parse_mimetype(ctype)
        return mimetype.parameters.get("charset", self._default_charset or default)

    @reify
    def name(self) -> str | None:
        """Returns name specified in Content-Disposition header.

        If the header is missing or malformed, returns None.
        """
        _, params = parse_content_disposition(self.headers.get(CONTENT_DISPOSITION))
        return content_disposition_filename(params, "name")

    @reify
    def filename(self) -> str | None:
        """Returns filename specified in Content-Disposition header.

        Returns None if the header is missing or malformed.
        """
        _, params = parse_content_disposition(self.headers.get(CONTENT_DISPOSITION))
        return content_disposition_filename(params, "filename")


@payload_type(BodyPartReader, order=Order.try_first)
class BodyPartReaderPayload(Payload):
    _value: BodyPartReader
    # _autoclose = False (inherited) - Streaming reader that may have resources

    def __init__(self, value: BodyPartReader, *args: Any, **kwargs: Any) -> None:
        super().__init__(value, *args, **kwargs)

        params: dict[str, str] = {}
        if value.name is not None:
            params["name"] = value.name
        if value.filename is not None:
            params["filename"] = value.filename

        if params:
            self.set_content_disposition("attachment", True, **params)

    def decode(self, encoding: str = "utf-8", errors: str = "strict") -> str:
        raise TypeError("Unable to decode.")

    async def as_bytes(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
        """Raises TypeError as body parts should be consumed via write().

        This is intentional: BodyPartReader payloads are designed for streaming
        large data (potentially gigabytes) and must be consumed only once via
        the write() method to avoid memory exhaustion. They cannot be buffered
        in memory for reuse.
        """
        raise TypeError("Unable to read body part as bytes. Use write() to consume.")

    async def write(self, writer: AbstractStreamWriter) -> None:
        field = self._value
        # Reading the part drains the underlying stream irreversibly, so mark the
        # payload consumed up front: even an interrupted write leaves nothing that
        # a retry or redirect could replay.
        self._consumed = True
        while chunk := await field.read_chunk(size=DEFAULT_CHUNK_SIZE):
            async for d in field.decode_iter(chunk):
                await writer.write(d)


class MultipartReader:
    """Multipart body reader."""

    #: Response wrapper, used when multipart readers constructs from response.
    response_wrapper_cls = MultipartResponseWrapper
    #: Multipart reader class, used to handle multipart/* body parts.
    #: None points to type(self)
    multipart_reader_cls: type["MultipartReader"] | None = None
    #: Body part reader class for non multipart/* content types.
    part_reader_cls = BodyPartReader

    def __init__(
        self,
        headers: Mapping[str, str],
        content: StreamReader,
        *,
        client_max_size: int = sys.maxsize,
        max_field_size: int = 8190,
        max_headers: int = 128,
        max_size_error_cls: type[Exception] = ValueError,
    ) -> None:
        self._mimetype = parse_mimetype(headers[CONTENT_TYPE])
        assert self._mimetype.type == "multipart", "multipart/* content type expected"
        if "boundary" not in self._mimetype.parameters:
            raise ValueError(
                "boundary missed for Content-Type: %s" % headers[CONTENT_TYPE]
            )

        self.headers = headers
        self._boundary = ("--" + self._get_boundary()).encode()
        self._client_max_size = client_max_size
        self._content = content
        self._default_charset: str | None = None
        self._last_part: MultipartReader | BodyPartReader | None = None
        self._max_field_size = max_field_size
        self._max_headers = max_headers
        self._max_size_error_cls = max_size_error_cls
        self._at_eof = False
        self._at_bof = True
        self._unread: list[bytes] = []

    def __aiter__(self) -> Self:
        return self

    async def __anext__(
        self,
    ) -> "MultipartReader | BodyPartReader | None":
        part = await self.next()
        if part is None:
            raise StopAsyncIteration
        return part

    @classmethod
    def from_response(
        cls,
        response: "ClientResponse",
    ) -> MultipartResponseWrapper:
        """Constructs reader instance from HTTP response.

        :param response: :class:`~aiohttp.client.ClientResponse` instance
        """
        obj = cls.response_wrapper_cls(
            response, cls(response.headers, response.content)
        )
        return obj

    def at_eof(self) -> bool:
        """Returns True if the final boundary was reached, false otherwise."""
        return self._at_eof

    async def next(
        self,
    ) -> "MultipartReader | BodyPartReader | None":
        """Emits the next multipart body part."""
        # So, if we're at BOF, we need to skip till the boundary.
        if self._at_eof:
            return None
        await self._maybe_release_last_part()
        if self._at_bof:
            await self._read_until_first_boundary()
            self._at_bof = False
        else:
            await self._read_boundary()
        if self._at_eof:  # we just read the last boundary, nothing to do there
            # https://github.com/python/mypy/issues/17537
            return None  # type: ignore[unreachable]

        part = await self.fetch_next_part()
        # https://datatracker.ietf.org/doc/html/rfc7578#section-4.6
        if (
            self._last_part is None
            and self._mimetype.subtype == "form-data"
            and isinstance(part, BodyPartReader)
        ):
            _, params = parse_content_disposition(part.headers.get(CONTENT_DISPOSITION))
            if params.get("name") == "_charset_":
                # Longest encoding in https://encoding.spec.whatwg.org/encodings.json
                # is 19 characters, so 32 should be more than enough for any valid encoding.
                # read_chunk() takes no less than the boundary length.
                size = max(32, part._boundary_len)
                charset = bytearray()
                while not part.at_eof():
                    charset += await part.read_chunk(size)
                    if len(charset) > 31:
                        raise RuntimeError("Invalid default charset")
                self._default_charset = charset.strip().decode()
                await part.release()
                await self._read_boundary()
                if self._at_eof:
                    # https://github.com/python/mypy/issues/9457
                    return None  # type: ignore[unreachable]
                part = await self.fetch_next_part()
        self._last_part = part
        return self._last_part

    async def release(self) -> None:
        """Reads all the body parts to the void till the final boundary."""
        while not self._at_eof:
            item = await self.next()
            if item is None:
                break
            await item.release()

    async def fetch_next_part(
        self,
    ) -> "MultipartReader | BodyPartReader":
        """Returns the next body part reader."""
        headers = await self._read_headers()
        return self._get_part_reader(headers)

    def _get_part_reader(
        self,
        headers: HeadersDictProxy,
    ) -> "MultipartReader | BodyPartReader":
        """Dispatches the response by the `Content-Type` header.

        Returns a suitable reader instance.

        :param dict headers: Response headers
        """
        ctype = headers.get(CONTENT_TYPE, "")
        mimetype = parse_mimetype(ctype)

        if mimetype.type == "multipart":
            if self.multipart_reader_cls is None:
                return type(self)(
                    headers,
                    self._content,
                    client_max_size=self._client_max_size,
                    max_field_size=self._max_field_size,
                    max_headers=self._max_headers,
                    max_size_error_cls=self._max_size_error_cls,
                )
            return self.multipart_reader_cls(
                headers,
                self._content,
                client_max_size=self._client_max_size,
                max_field_size=self._max_field_size,
                max_headers=self._max_headers,
                max_size_error_cls=self._max_size_error_cls,
            )
        else:
            return self.part_reader_cls(
                self._boundary,
                headers,
                self._content,
                subtype=self._mimetype.subtype,
                default_charset=self._default_charset,
                client_max_size=self._client_max_size,
                max_size_error_cls=self._max_size_error_cls,
            )

    def _get_boundary(self) -> str:
        boundary = self._mimetype.parameters["boundary"]
        if len(boundary) > 70:
            raise ValueError("boundary %r is too long (70 chars max)" % boundary)

        return boundary

    async def _readline(self, *, max_line_length: int | None = None) -> bytes:
        if self._unread:
            return self._unread.pop()
        return await self._content.readline(max_line_length=max_line_length)

    async def _read_until_first_boundary(self) -> None:
        # Each line of the preamble costs a readline() call, so cap its size.
        preamble_size = 0
        while True:
            chunk = await self._readline()
            if chunk == b"":
                raise ValueError(f"Could not find starting boundary {self._boundary!r}")
            preamble_size += len(chunk)
            chunk = chunk.rstrip()
            if chunk == self._boundary:
                return
            elif chunk == self._boundary + b"--":
                self._at_eof = True
                return
            if preamble_size > self._max_field_size:
                raise BadHttpMessage(
                    f"Multipart preamble is longer than {self._max_field_size} bytes"
                )

    async def _read_boundary(self) -> None:
        chunk = (await self._readline()).rstrip()
        if chunk == self._boundary:
            pass
        elif chunk == self._boundary + b"--":
            self._at_eof = True
            epilogue = await self._readline()
            # Without an epilogue, the line just read is the parent's boundary
            # and the next one may be a header of the parent's next part.
            limit = self._max_field_size if epilogue[:2] == b"--" else None
            next_line = await self._readline(max_line_length=limit)

            # the epilogue is expected and then either the end of input or the
            # parent multipart boundary, if the parent boundary is found then
            # it should be marked as unread and handed to the parent for
            # processing
            if next_line[:2] == b"--":
                self._unread.append(next_line)
            # otherwise the request is likely missing an epilogue and both
            # lines should be passed to the parent for processing
            # (this handles the old behavior gracefully)
            else:
                self._unread.extend([next_line, epilogue])
        else:
            raise ValueError(f"Invalid boundary {chunk!r}, expected {self._boundary!r}")

    async def _read_headers(self) -> HeadersDictProxy:
        lines = []
        while True:
            chunk = await self._readline(max_line_length=self._max_field_size)
            chunk = chunk.rstrip(b"\r\n")
            lines.append(chunk)
            if not chunk:
                break
            if len(lines) > self._max_headers:
                raise BadHttpMessage("Too many headers received")
        parser = HeadersParser(max_field_size=self._max_field_size)
        headers, _ = parser.parse_headers(lines)
        return headers

    async def _maybe_release_last_part(self) -> None:
        """Ensures that the last read body part is read completely."""
        if self._last_part is not None:
            if not self._last_part.at_eof():
                await self._last_part.release()
            self._unread.extend(self._last_part._unread)
            self._last_part = None


_Part = tuple[Payload, str, str]


class MultipartWriter(Payload):
    """Multipart body writer."""

    _value: None
    # _consumed = False (inherited) - Can be encoded multiple times
    _autoclose = True  # No file handles, just collects parts in memory

    def __init__(self, subtype: str = "mixed", boundary: str | None = None) -> None:
        boundary = boundary if boundary is not None else uuid.uuid4().hex
        # The underlying Payload API demands a str (utf-8), not bytes,
        # so we need to ensure we don't lose anything during conversion.
        # As a result, require the boundary to be ASCII only.
        # In both situations.

        try:
            self._boundary = boundary.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError("boundary should contain ASCII only chars") from None

        if len(boundary) > 70:
            raise ValueError("boundary %r is too long (70 chars max)" % boundary)

        ctype = f"multipart/{subtype}; boundary={self._boundary_value}"

        super().__init__(None, content_type=ctype)

        self._parts: list[_Part] = []
        self._is_form_data = subtype == "form-data"

    def __enter__(self) -> "MultipartWriter":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        pass

    @property
    def consumed(self) -> bool:
        """Whether the writer or any of its parts can no longer be replayed."""
        return self._consumed or any(part.consumed for part, _, _ in self._parts)

    def __iter__(self) -> Iterator[_Part]:
        return iter(self._parts)

    def __len__(self) -> int:
        return len(self._parts)

    def __bool__(self) -> bool:
        return True

    _valid_tchar_regex = re.compile(rb"\A[!#$%&'*+\-.^_`|~\w]+\Z")
    _invalid_qdtext_char_regex = re.compile(rb"[\x00-\x08\x0A-\x1F\x7F]")

    @property
    def _boundary_value(self) -> str:
        """Wrap boundary parameter value in quotes, if necessary.

        Reads self.boundary and returns a unicode string.
        """
        # Refer to RFCs 7231, 7230, 5234.
        #
        # parameter      = token "=" ( token / quoted-string )
        # token          = 1*tchar
        # quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE
        # qdtext         = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text
        # obs-text       = %x80-FF
        # quoted-pair    = "\" ( HTAB / SP / VCHAR / obs-text )
        # tchar          = "!" / "#" / "$" / "%" / "&" / "'" / "*"
        #                  / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~"
        #                  / DIGIT / ALPHA
        #                  ; any VCHAR, except delimiters
        # VCHAR           = %x21-7E
        value = self._boundary
        if re.match(self._valid_tchar_regex, value):
            return value.decode("ascii")  # cannot fail

        if re.search(self._invalid_qdtext_char_regex, value):
            raise ValueError("boundary value contains invalid characters")

        # escape %x5C and %x22
        quoted_value_content = value.replace(b"\\", b"\\\\")
        quoted_value_content = quoted_value_content.replace(b'"', b'\\"')

        return '"' + quoted_value_content.decode("ascii") + '"'

    @property
    def boundary(self) -> str:
        return self._boundary.decode("ascii")

    def append(self, obj: Any, headers: Mapping[str, str] | None = None) -> Payload:
        if headers is None:
            headers = CIMultiDict()

        if isinstance(obj, Payload):
            obj.headers.update(headers)
            return self.append_payload(obj)
        else:
            try:
                payload = get_payload(obj, headers=headers)
            except LookupError:
                raise TypeError("Cannot create payload from %r" % obj)
            else:
                return self.append_payload(payload)

    def append_payload(self, payload: Payload) -> Payload:
        """Adds a new body part to multipart writer."""
        encoding: str | None = None
        te_encoding: str | None = None
        if self._is_form_data:
            # https://datatracker.ietf.org/doc/html/rfc7578#section-4.7
            # https://datatracker.ietf.org/doc/html/rfc7578#section-4.8
            assert (
                not {CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TRANSFER_ENCODING}
                & payload.headers.keys()
            )
            # Set default Content-Disposition in case user doesn't create one
            if CONTENT_DISPOSITION not in payload.headers:
                name = f"section-{len(self._parts)}"
                payload.set_content_disposition("form-data", name=name)
        else:
            # compression
            encoding = payload.headers.get(CONTENT_ENCODING, "").lower()
            if encoding and encoding not in ("deflate", "gzip", "identity"):
                raise RuntimeError(f"unknown content encoding: {encoding}")
            if encoding == "identity":
                encoding = None

            # te encoding
            te_encoding = payload.headers.get(CONTENT_TRANSFER_ENCODING, "").lower()
            if te_encoding not in ("", "base64", "quoted-printable", "binary"):
                raise RuntimeError(f"unknown content transfer encoding: {te_encoding}")
            if te_encoding == "binary":
                te_encoding = None

            # size
            size = payload.size
            if size is not None and not (encoding or te_encoding):
                payload.headers[CONTENT_LENGTH] = str(size)

        self._parts.append((payload, encoding, te_encoding))  # type: ignore[arg-type]
        return payload

    def append_json(
        self, obj: Any, headers: Mapping[str, str] | None = None
    ) -> Payload:
        """Helper to append JSON part."""
        if headers is None:
            headers = CIMultiDict()

        return self.append_payload(JsonPayload(obj, headers=headers))

    def append_form(
        self,
        obj: Sequence[tuple[str, str]] | Mapping[str, str],
        headers: Mapping[str, str] | None = None,
    ) -> Payload:
        """Helper to append form urlencoded part."""
        assert isinstance(obj, (Sequence, Mapping))

        if headers is None:
            headers = CIMultiDict()

        if isinstance(obj, Mapping):
            obj = list(obj.items())
        data = urlencode(obj, doseq=True)

        return self.append_payload(
            StringPayload(
                data, headers=headers, content_type="application/x-www-form-urlencoded"
            )
        )

    @property
    def size(self) -> int | None:
        """Size of the payload."""
        total = 0
        for part, encoding, te_encoding in self._parts:
            part_size = part.size
            if encoding or te_encoding or part_size is None:
                return None

            total += int(
                2
                + len(self._boundary)
                + 2
                + part_size  # b'--'+self._boundary+b'\r\n'
                + len(part._binary_headers)
                + 2  # b'\r\n'
            )

        total += 2 + len(self._boundary) + 4  # b'--'+self._boundary+b'--\r\n'
        return total

    def decode(self, encoding: str = "utf-8", errors: str = "strict") -> str:
        """Return string representation of the multipart data.

        .. deprecated:: 3.15
            Use ``(await writer.as_bytes()).decode()`` instead; this method may
            do blocking I/O if parts contain file payloads and should
            not be called in the event loop.
        """
        warnings.warn(
            "MultipartWriter.decode() is deprecated and will be removed "
            "in a future release, use (await writer.as_bytes()).decode() instead",
            DeprecationWarning,
            stacklevel=2,
        )
        return "".join(
            "--"
            + self.boundary
            + "\r\n"
            + part._binary_headers.decode(encoding, errors)
            + part.decode()
            for part, _e, _te in self._parts
        )

    async def as_bytes(
        self, encoding: str | None = None, errors: str | None = None
    ) -> bytes:
        """Return the multipart data exactly as write() would serialize it.

        ``encoding`` and ``errors`` are ignored and deprecated: the result
        is the raw serialized body, where each part is encoded according
        to its own headers.

        .. deprecated:: 3.15
            The ``encoding`` and ``errors`` parameters have no effect.
        """
        if encoding is not None or errors is not None:
            warnings.warn(
                "The encoding and errors parameters are ignored by "
                "MultipartWriter.as_bytes() and are deprecated",
                DeprecationWarning,
                stacklevel=2,
            )
        buffer: list[bytes] = []
        await self._write(None, True, buffer)
        return b"".join(buffer)

    async def write(
        self, writer: AbstractStreamWriter, close_boundary: bool = True
    ) -> None:
        """Write body."""
        await self._write(writer, close_boundary)

    async def _write(
        self,
        writer: AbstractStreamWriter | None,
        close_boundary: bool,
        buffer: list[bytes] | None = None,
    ) -> None:
        """Serialize all parts into ``writer``, or into ``buffer`` if given."""
        emit: Callable[[bytes], Awaitable[None]]
        if buffer is None:
            assert writer is not None
            emit = writer.write
        else:
            emit = MultipartPayloadWriter(None, buffer)._write_chunk

        for part, encoding, te_encoding in self._parts:
            if self._is_form_data:
                # https://datatracker.ietf.org/doc/html/rfc7578#section-4.2
                assert CONTENT_DISPOSITION in part.headers
                assert "name=" in part.headers[CONTENT_DISPOSITION]

            await emit(b"--" + self._boundary + b"\r\n")
            await emit(part._binary_headers)

            if encoding or te_encoding:
                w = MultipartPayloadWriter(writer, buffer=buffer)
                if encoding:
                    w.enable_compression(encoding)
                if te_encoding:
                    w.enable_encoding(te_encoding)
                if buffer is not None:
                    # as_bytes() caches async-iterable parts so a later
                    # network send can replay them, and raises for parts
                    # that cannot be buffered, before anything is drained.
                    await w.write(await part.as_bytes())
                else:
                    await part.write(w)  # type: ignore[arg-type]
                await w.write_eof()
            elif buffer is not None:
                buffer.append(await part.as_bytes())
            else:
                assert writer is not None
                await part.write(writer)

            await emit(b"\r\n")

        if close_boundary:
            await emit(b"--" + self._boundary + b"--\r\n")

    async def close(self) -> None:
        """
        Close all part payloads that need explicit closing.

        IMPORTANT: This method must not await anything that might not finish
        immediately, as it may be called during cleanup/cancellation. Schedule
        any long-running operations without awaiting them.
        """
        if self._consumed:
            return
        self._consumed = True

        # Close all parts that need explicit closing
        # We catch and log exceptions to ensure all parts get a chance to close
        # we do not use asyncio.gather() here because we are not allowed
        # to suspend given we may be called during cleanup
        for idx, (part, _, _) in enumerate(self._parts):
            if not part.autoclose and not part.consumed:
                try:
                    await part.close()
                except Exception as exc:
                    internal_logger.error(
                        "Failed to close multipart part %d: %s", idx, exc, exc_info=True
                    )


class MultipartPayloadWriter:
    def __init__(
        self,
        writer: AbstractStreamWriter | None,
        buffer: list[bytes] | None = None,
    ) -> None:
        self._writer = writer
        self._buffer = buffer
        self._encoding: str | None = None
        self._compress: ZLibCompressor | None = None
        self._compress_cancelled = False
        self._encoding_buffer: bytearray | None = None

    async def _write_chunk(self, chunk: bytes) -> None:
        if self._buffer is not None:
            self._buffer.append(chunk)
        else:
            assert self._writer is not None
            await self._writer.write(chunk)

    def enable_encoding(self, encoding: str) -> None:
        if encoding == "base64":
            self._encoding = encoding
            self._encoding_buffer = bytearray()
        elif encoding == "quoted-printable":
            self._encoding = "quoted-printable"
            self._encoding_buffer = bytearray()

    def enable_compression(
        self, encoding: str = "deflate", strategy: int | None = None
    ) -> None:
        self._compress = ZLibCompressor(
            encoding=encoding,
            suppress_deflate_header=True,
            strategy=strategy,
        )

    async def write_eof(self) -> None:
        if self._compress is not None:
            if self._compress_cancelled:
                raise ClientConnectionResetError(
                    "Cannot write after a compressed write was cancelled"
                )
            chunk = self._compress.flush()
            if chunk:
                self._compress = None
                await self.write(chunk)

        if self._encoding == "base64":
            if self._encoding_buffer:
                await self._write_chunk(base64.b64encode(self._encoding_buffer))
        elif self._encoding == "quoted-printable":
            if self._encoding_buffer:
                await self._write_chunk(
                    _encode_quoted_printable_line(self._encoding_buffer)
                )

    async def write(self, chunk: bytes) -> None:
        if self._compress is not None:
            if self._compress_cancelled:
                raise ClientConnectionResetError(
                    "Cannot write after a compressed write was cancelled"
                )
            if chunk:
                try:
                    chunk = await self._compress.compress(chunk)
                except asyncio.CancelledError:
                    # The executor can't be interrupted, so the compressor may have
                    # consumed a chunk whose output was dropped. Nothing written
                    # after that would decompress, so the part can't be completed.
                    self._compress_cancelled = True
                    raise
                if not chunk:
                    return

        if self._encoding == "base64":
            buf = self._encoding_buffer
            assert buf is not None
            buf.extend(chunk)

            if buf:
                div, mod = divmod(len(buf), 3)
                enc_chunk, self._encoding_buffer = (buf[: div * 3], buf[div * 3 :])
                if enc_chunk:
                    b64chunk = base64.b64encode(enc_chunk)
                    await self._write_chunk(b64chunk)
        elif self._encoding == "quoted-printable":
            buf = self._encoding_buffer
            assert buf is not None
            buf.extend(chunk)

            # b2a_qp output depends on seeing a complete line, so encode up
            # to the last newline and keep the partial line buffered until
            # more data or write_eof() completes it. To bound that buffer,
            # also flush every complete _QP_BLOCK_SIZE block of the partial
            # line (with the soft break _encode_quoted_printable_line() puts
            # after non-final blocks). Flushed data always ends on a line or
            # block boundary, so the wire bytes stay a pure function of the
            # payload bytes regardless of chunking.
            parts: list[bytes] = []
            start = 0
            while (end := buf.find(b"\n", start)) != -1:
                parts.append(_encode_quoted_printable_line(buf[start : end + 1]))
                start = end + 1
            while len(buf) - start > _QP_BLOCK_SIZE:
                block_end = start + _QP_BLOCK_SIZE
                if buf[block_end - 1] == 0x0D:  # \r: don't split a \r\n pair
                    block_end -= 1
                parts.append(_encode_qp_block(buf[start:block_end]))
                parts.append(_QP_SOFT_BREAK)
                start = block_end
            if start:
                del buf[:start]
                await self._write_chunk(b"".join(parts))
        else:
            await self._write_chunk(chunk)
