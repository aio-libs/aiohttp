import logging

import pytest
from pytest_aiohttp import AiohttpClient

from aiohttp import _raw_log, web


@pytest.fixture
def raw_log(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> pytest.LogCaptureFixture:
    monkeypatch.setattr(_raw_log, "ENABLED", True)
    caplog.set_level(logging.INFO, logger="aiohttp.raw")
    return caplog


async def test_raw_log_records_both_directions(
    aiohttp_client: AiohttpClient, raw_log: pytest.LogCaptureFixture
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="raw-log-body")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert await resp.text() == "raw-log-body"

    lines = [r.getMessage() for r in raw_log.records if r.name == "aiohttp.raw"]
    assert "C> GET / HTTP/1.1" in lines
    assert any(line.startswith("S> HTTP/1.1 200 OK") for line in lines)
    assert "S> raw-log-body" in lines


async def test_raw_log_disabled_by_default(
    aiohttp_client: AiohttpClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="aiohttp.raw")

    async def handler(request: web.Request) -> web.Response:
        return web.Response(text="not-logged")

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/")
    assert await resp.text() == "not-logged"

    assert not [r for r in caplog.records if r.name == "aiohttp.raw"]
