import asyncio
import io
from pathlib import Path
from stat import S_IFREG, S_IRUSR, S_IWUSR
from unittest import mock

import pytest

from aiohttp import hdrs
from aiohttp.http_writer import StreamWriter
from aiohttp.test_utils import make_mocked_request
from aiohttp.web_fileresponse import FileResponse

MOCK_MODE = S_IFREG | S_IRUSR | S_IWUSR


def test_using_gzip_if_header_present_and_file_available(
    event_loop: asyncio.AbstractEventLoop,
) -> None:
    request = make_mocked_request(
        "GET",
        "http://python.org/logo.png",
        # Header uses some uppercase to ensure case-insensitive treatment
        headers={hdrs.ACCEPT_ENCODING: "GZip"},
    )

    gz_filepath = mock.create_autospec(Path, spec_set=True)
    gz_filepath.lstat.return_value.st_size = 1024
    gz_filepath.lstat.return_value.st_mtime_ns = 1603733507222449291
    gz_filepath.lstat.return_value.st_mode = MOCK_MODE

    filepath = mock.create_autospec(Path, spec_set=True)
    filepath.name = "logo.png"
    filepath.with_suffix.return_value = gz_filepath

    file_sender = FileResponse(filepath)
    file_sender._path = filepath
    file_sender._sendfile = mock.AsyncMock(return_value=None)  # type: ignore[method-assign]

    event_loop.run_until_complete(file_sender.prepare(request))

    assert not filepath.open.called
    assert gz_filepath.open.called


def test_gzip_if_header_not_present_and_file_available(
    event_loop: asyncio.AbstractEventLoop,
) -> None:
    request = make_mocked_request("GET", "http://python.org/logo.png", headers={})

    gz_filepath = mock.create_autospec(Path, spec_set=True)
    gz_filepath.lstat.return_value.st_size = 1024
    gz_filepath.lstat.return_value.st_mtime_ns = 1603733507222449291
    gz_filepath.lstat.return_value.st_mode = MOCK_MODE

    filepath = mock.create_autospec(Path, spec_set=True)
    filepath.name = "logo.png"
    filepath.with_suffix.return_value = gz_filepath
    filepath.stat.return_value.st_size = 1024
    filepath.stat.return_value.st_mtime_ns = 1603733507222449291
    filepath.stat.return_value.st_mode = MOCK_MODE

    file_sender = FileResponse(filepath)
    file_sender._path = filepath
    file_sender._sendfile = mock.AsyncMock(return_value=None)  # type: ignore[method-assign]

    event_loop.run_until_complete(file_sender.prepare(request))

    assert filepath.open.called
    assert not gz_filepath.open.called


def test_gzip_if_header_not_present_and_file_not_available(
    event_loop: asyncio.AbstractEventLoop,
) -> None:
    request = make_mocked_request("GET", "http://python.org/logo.png", headers={})

    gz_filepath = mock.create_autospec(Path, spec_set=True)
    gz_filepath.stat.side_effect = OSError(2, "No such file or directory")

    filepath = mock.create_autospec(Path, spec_set=True)
    filepath.name = "logo.png"
    filepath.with_suffix.return_value = gz_filepath
    filepath.stat.return_value.st_size = 1024
    filepath.stat.return_value.st_mtime_ns = 1603733507222449291
    filepath.stat.return_value.st_mode = MOCK_MODE

    file_sender = FileResponse(filepath)
    file_sender._path = filepath
    file_sender._sendfile = mock.AsyncMock(return_value=None)  # type: ignore[method-assign]

    event_loop.run_until_complete(file_sender.prepare(request))

    assert filepath.open.called
    assert not gz_filepath.open.called


def test_gzip_if_header_present_and_file_not_available(
    event_loop: asyncio.AbstractEventLoop,
) -> None:
    request = make_mocked_request(
        "GET", "http://python.org/logo.png", headers={hdrs.ACCEPT_ENCODING: "gzip"}
    )

    gz_filepath = mock.create_autospec(Path, spec_set=True)
    gz_filepath.lstat.side_effect = OSError(2, "No such file or directory")

    filepath = mock.create_autospec(Path, spec_set=True)
    filepath.name = "logo.png"
    filepath.with_suffix.return_value = gz_filepath
    filepath.stat.return_value.st_size = 1024
    filepath.stat.return_value.st_mtime_ns = 1603733507222449291
    filepath.stat.return_value.st_mode = MOCK_MODE

    file_sender = FileResponse(filepath)
    file_sender._path = filepath
    file_sender._sendfile = mock.AsyncMock(return_value=None)  # type: ignore[method-assign]

    event_loop.run_until_complete(file_sender.prepare(request))

    assert filepath.open.called
    assert not gz_filepath.open.called


def test_status_controlled_by_user(event_loop: asyncio.AbstractEventLoop) -> None:
    request = make_mocked_request("GET", "http://python.org/logo.png", headers={})

    filepath = mock.create_autospec(Path, spec_set=True)
    filepath.name = "logo.png"
    filepath.stat.return_value.st_size = 1024
    filepath.stat.return_value.st_mtime_ns = 1603733507222449291
    filepath.stat.return_value.st_mode = MOCK_MODE

    file_sender = FileResponse(filepath, status=203)
    file_sender._path = filepath
    file_sender._sendfile = mock.AsyncMock(return_value=None)  # type: ignore[method-assign]

    event_loop.run_until_complete(file_sender.prepare(request))

    assert file_sender._status == 203


async def test_file_response_sends_headers_immediately() -> None:
    """Test that FileResponse sends headers immediately (inherits from StreamResponse)."""
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)

    request = make_mocked_request("GET", "http://python.org/logo.png", writer=writer)

    filepath = mock.create_autospec(Path, spec_set=True)
    filepath.name = "logo.png"
    filepath.stat.return_value.st_size = 1024
    filepath.stat.return_value.st_mtime_ns = 1603733507222449291
    filepath.stat.return_value.st_mode = MOCK_MODE

    file_sender = FileResponse(filepath)
    file_sender._path = filepath

    # FileResponse inherits from StreamResponse, so should send immediately
    assert file_sender._send_headers_immediately is True

    # Mock the actual transfer but let _sendfile call super().prepare() to write headers
    with (
        mock.patch.object(
            file_sender, "_sendfile_fallback", autospec=True, spec_set=True
        ) as sendfile_fallback,
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", True),
    ):
        sendfile_fallback.return_value = writer
        await file_sender.prepare(request)

    # Headers should be sent immediately
    writer.send_headers.assert_called_once()


async def test_sendfile_fallback_respects_count_boundary() -> None:
    """Regression test: _sendfile_fallback should not read beyond the requested count.

    Previously the first chunk used the full chunk_size even when count was smaller,
    and the loop subtracted chunk_size instead of the actual bytes read.  Both bugs
    could cause extra data to be sent when serving range requests.
    """
    file_data = b"A" * 100 + b"B" * 50  # 150 bytes total
    fobj = io.BytesIO(file_data)

    writer = mock.AsyncMock()
    written = bytearray()

    async def capture_write(data: bytes) -> None:
        written.extend(data)

    writer.write = capture_write
    writer.drain = mock.AsyncMock()

    file_sender = FileResponse("dummy.bin")
    file_sender._chunk_size = 64  # smaller than count to test multi-chunk

    # Request only the first 100 bytes (offset=0, count=100)
    await file_sender._sendfile_fallback(writer, fobj, offset=0, count=100)

    assert bytes(written) == b"A" * 100
    assert len(written) == 100


async def test_prepare_twice(tmp_path: Path) -> None:
    filepath = tmp_path / "logo.png"
    filepath.write_bytes(b"data")
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    request = make_mocked_request("GET", "http://python.org/logo.png", writer=writer)
    file_sender = FileResponse(filepath)

    with (
        mock.patch.object(
            file_sender, "_sendfile_fallback", autospec=True, spec_set=True
        ) as sendfile_fallback,
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", True),
    ):
        sendfile_fallback.return_value = writer
        await file_sender.prepare(request)
        assert await file_sender.prepare(request) is writer
        await file_sender.write_eof()
        assert await file_sender.prepare(request) is None

    sendfile_fallback.assert_called_once()


async def test_prepare_after_interrupted_before_start(tmp_path: Path) -> None:
    filepath = tmp_path / "logo.png"
    filepath.write_bytes(b"data")
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    request = make_mocked_request("GET", "http://python.org/logo.png", writer=writer)
    file_sender = FileResponse(filepath)

    with mock.patch.object(
        file_sender, "_make_response", autospec=True, spec_set=True
    ) as make_response:
        make_response.side_effect = RuntimeError
        with pytest.raises(RuntimeError):
            await file_sender.prepare(request)

    with (
        mock.patch.object(
            file_sender, "_sendfile_fallback", autospec=True, spec_set=True
        ) as sendfile_fallback,
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", True),
    ):
        sendfile_fallback.return_value = writer
        assert await file_sender.prepare(request) is writer

    sendfile_fallback.assert_called_once()


@pytest.mark.parametrize("connection_lost", (False, True))
@pytest.mark.parametrize(
    ("method", "interrupted"),
    (("GET", "_sendfile_fallback"), ("HEAD", "_write_headers")),
)
async def test_prepare_after_interrupted(
    tmp_path: Path, method: str, interrupted: str, connection_lost: bool
) -> None:
    filepath = tmp_path / "logo.png"
    filepath.write_bytes(b"data")
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    request = make_mocked_request(method, "http://python.org/logo.png", writer=writer)
    transport = request.transport
    assert transport is not None
    file_sender = FileResponse(filepath)

    with (
        mock.patch.object(
            file_sender, interrupted, autospec=True, spec_set=True
        ) as interrupted_call,
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", True),
    ):
        interrupted_call.side_effect = TimeoutError
        with pytest.raises(TimeoutError):
            await file_sender.prepare(request)
        if connection_lost:
            request.protocol.transport = None
        with pytest.raises(ConnectionResetError, match="was interrupted"):
            await file_sender.prepare(request)

    interrupted_call.assert_called_once()
    assert transport.close.called is not connection_lost  # type: ignore[attr-defined]


async def test_interrupted_sendfile_aborts_transport(tmp_path: Path) -> None:
    filepath = tmp_path / "logo.png"
    filepath.write_bytes(b"data")
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    request = make_mocked_request("GET", "http://python.org/logo.png", writer=writer)
    transport = request.transport
    assert transport is not None
    file_sender = FileResponse(filepath)

    with (
        mock.patch.object(
            request._loop, "sendfile", autospec=True, spec_set=True
        ) as sendfile,
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", False),
    ):
        sendfile.side_effect = BaseException
        with pytest.raises(BaseException):
            await file_sender.prepare(request)

    sendfile.assert_called_once()
    transport.abort.assert_called_once_with()  # type: ignore[attr-defined]


async def test_sendfile_dead_ssl_restore_reraises_cancelled_error(
    tmp_path: Path,
) -> None:
    filepath = tmp_path / "logo.png"
    filepath.write_bytes(b"data")
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    request = make_mocked_request("GET", "http://python.org/logo.png", writer=writer)
    transport = request.transport
    assert transport is not None
    transport.is_closing.return_value = True  # type: ignore[attr-defined]
    file_sender = FileResponse(filepath)

    async def fake_sendfile(*args: object, **kwargs: object) -> None:
        try:
            raise asyncio.CancelledError("peer closed")
        except asyncio.CancelledError:
            # Trigger real AttributeError with .name == "_set_app_protocol"
            ssl_protocol: None = None
            ssl_protocol._set_app_protocol(None)  # type: ignore[attr-defined]

    with (
        mock.patch.object(request._loop, "sendfile", side_effect=fake_sendfile),
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", False),
        pytest.raises(asyncio.CancelledError, match="peer closed"),
    ):
        await file_sender.prepare(request)

    transport.abort.assert_called_once_with()  # type: ignore[attr-defined]


async def test_sendfile_dead_ssl_restore_raises_connection_reset(
    tmp_path: Path,
) -> None:
    filepath = tmp_path / "logo.png"
    filepath.write_bytes(b"data")
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    request = make_mocked_request("GET", "http://python.org/logo.png", writer=writer)
    transport = request.transport
    assert transport is not None
    transport.is_closing.return_value = True  # type: ignore[attr-defined]
    file_sender = FileResponse(filepath)

    async def fake_sendfile(*args: object, **kwargs: object) -> None:
        ssl_protocol: None = None
        ssl_protocol._set_app_protocol(None)  # type: ignore[attr-defined]

    with (
        mock.patch.object(request._loop, "sendfile", side_effect=fake_sendfile),
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", False),
        pytest.raises(ConnectionResetError, match="Connection lost"),
    ):
        await file_sender.prepare(request)

    transport.abort.assert_called_once_with()  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("is_closing", "attr_name"),
    ((False, "_set_app_protocol"), (True, "other_attr")),
)
async def test_sendfile_unrelated_attribute_error_propagates(
    tmp_path: Path, is_closing: bool, attr_name: str
) -> None:
    filepath = tmp_path / "logo.png"
    filepath.write_bytes(b"data")
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    request = make_mocked_request("GET", "http://python.org/logo.png", writer=writer)
    transport = request.transport
    assert transport is not None
    closing = is_closing

    def mark_closing() -> None:
        nonlocal closing
        closing = True

    transport.is_closing.side_effect = lambda: closing  # type: ignore[attr-defined]
    transport.abort.side_effect = mark_closing  # type: ignore[attr-defined]
    file_sender = FileResponse(filepath)

    async def fake_sendfile(*args: object, **kwargs: object) -> None:
        getattr(None, attr_name)

    with (
        mock.patch.object(request._loop, "sendfile", side_effect=fake_sendfile),
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", False),
        pytest.raises(AttributeError, match=attr_name),
    ):
        await file_sender.prepare(request)

    transport.abort.assert_called_once_with()  # type: ignore[attr-defined]
