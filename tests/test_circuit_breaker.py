import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from pytest_aiohttp import AiohttpClient, AiohttpServer
from yarl import URL

import aiohttp
from aiohttp import ClientConnectionError, ClientError, ClientSession, web
from aiohttp.circuit_breaker import (
    CircuitBreaker,
    CircuitBreakerConfig,
    CircuitBreakerRegistry,
    CircuitBreakerState,
)
from aiohttp.client_exceptions import CircuitBreakerOpenError
from aiohttp.client_middlewares import _cached_build_client_middlewares
from aiohttp.test_utils import TestServer

CLOSED = CircuitBreakerState.CLOSED
OPEN = CircuitBreakerState.OPEN
HALF_OPEN = CircuitBreakerState.HALF_OPEN


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# --- exception and config ---


def test_open_error_attributes() -> None:
    err = CircuitBreakerOpenError("http://example.com", 1.5)
    assert isinstance(err, ClientError)
    assert err.key == "http://example.com"
    assert err.retry_after == 1.5
    assert str(err) == (
        "Circuit breaker is open for 'http://example.com', retry after 1.500s"
    )


def test_config_defaults() -> None:
    cfg = CircuitBreakerConfig()
    assert cfg.failure_threshold == 5
    assert cfg.recovery_timeout == 30
    assert cfg.success_threshold == 2
    assert cfg.half_open_max_calls == 1
    assert cfg.expected_exception == (ClientConnectionError, asyncio.TimeoutError)
    assert cfg.failure_statuses == frozenset(range(500, 600))
    assert cfg.key_func is None
    assert cfg.on_state_change is None


@pytest.mark.parametrize(
    "kwargs",
    [
        {"failure_threshold": 0},
        {"success_threshold": 0},
        {"half_open_max_calls": 0},
        {"recovery_timeout": 0},
        {"recovery_timeout": -1},
        {"expected_exception": ()},
        {"expected_exception": (int,)},
    ],
)
def test_config_invalid(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        CircuitBreakerConfig(**kwargs)  # type: ignore[arg-type]


def test_config_normalizes() -> None:
    cfg = CircuitBreakerConfig(expected_exception=OSError, failure_statuses=[429])
    assert cfg.expected_exception == (OSError,)
    assert cfg.failure_statuses == frozenset({429})
    assert CircuitBreakerConfig(failure_statuses=()).failure_statuses == frozenset()


def test_states() -> None:
    assert {s.name for s in CircuitBreakerState} == {"CLOSED", "OPEN", "HALF_OPEN"}


# --- state machine ---


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def cfg() -> CircuitBreakerConfig:
    return CircuitBreakerConfig(
        failure_threshold=3, recovery_timeout=10, success_threshold=2
    )


def fail(cb: CircuitBreaker, cfg: CircuitBreakerConfig, n: int = 1) -> None:
    for _ in range(n):
        cb.record_failure(cb.acquire(cfg), cfg)


def succeed(cb: CircuitBreaker, cfg: CircuitBreakerConfig, n: int = 1) -> None:
    for _ in range(n):
        cb.record_success(cb.acquire(cfg), cfg)


def test_starts_closed(clock: FakeClock) -> None:
    assert CircuitBreaker("k", clock=clock).state is CLOSED


def test_closed_to_open(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 2)
    assert cb.state is CLOSED
    fail(cb, cfg)
    assert cb.state is OPEN


def test_success_resets_failures(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 2)
    succeed(cb, cfg)
    fail(cb, cfg, 2)
    assert cb.state is CLOSED


def test_open_rejects_with_retry_after(
    clock: FakeClock, cfg: CircuitBreakerConfig
) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 3)
    clock.advance(4)
    with pytest.raises(CircuitBreakerOpenError) as ei:
        cb.acquire(cfg)
    assert ei.value.key == "k"
    assert ei.value.retry_after == pytest.approx(6)
    assert cb.state is OPEN


def test_no_background_transition(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 3)
    clock.advance(1000)
    assert cb.state is OPEN


def test_open_to_half_open_after_timeout(
    clock: FakeClock, cfg: CircuitBreakerConfig
) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 3)
    clock.advance(10)
    ticket = cb.acquire(cfg)
    assert cb.state is HALF_OPEN
    cb.release(ticket)


def test_half_open_probe_limit(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 3)
    clock.advance(10)
    ticket = cb.acquire(cfg)
    with pytest.raises(CircuitBreakerOpenError):
        cb.acquire(cfg)
    cb.record_success(ticket, cfg)
    cb.acquire(cfg)  # slot is free again


def test_half_open_max_calls_greater_than_one(clock: FakeClock) -> None:
    cfg = CircuitBreakerConfig(
        failure_threshold=1, recovery_timeout=1, half_open_max_calls=2
    )
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg)
    clock.advance(1)
    cb.acquire(cfg)
    cb.acquire(cfg)
    with pytest.raises(CircuitBreakerOpenError):
        cb.acquire(cfg)


def test_half_open_recovery(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 3)
    clock.advance(10)
    succeed(cb, cfg)
    assert cb.state is HALF_OPEN
    succeed(cb, cfg)
    assert cb.state is CLOSED
    fail(cb, cfg, 2)  # failure count restarted from zero
    assert cb.state is CLOSED


def test_failed_probe_reopens_and_restarts_timer(
    clock: FakeClock, cfg: CircuitBreakerConfig
) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 3)
    clock.advance(10)
    fail(cb, cfg)
    assert cb.state is OPEN
    clock.advance(9)
    with pytest.raises(CircuitBreakerOpenError) as ei:
        cb.acquire(cfg)
    assert ei.value.retry_after == pytest.approx(1)


def test_release_frees_probe_slot(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 3)
    clock.advance(10)
    ticket = cb.acquire(cfg)
    cb.release(ticket)
    assert cb.state is HALF_OPEN
    s = cb.stats()
    assert s.successes == 0 and s.failures == 3
    cb.acquire(cfg)  # another probe is allowed


def test_release_of_closed_ticket_is_noop(
    clock: FakeClock, cfg: CircuitBreakerConfig
) -> None:
    cb = CircuitBreaker("k", clock=clock)
    ticket = cb.acquire(cfg)
    fail(cb, cfg, 3)
    clock.advance(10)
    probe = cb.acquire(cfg)
    cb.release(ticket)  # stale ticket must not free the probe slot
    with pytest.raises(CircuitBreakerOpenError):
        cb.acquire(cfg)
    cb.release(probe)


def test_stale_outcome_is_ignored(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    cb = CircuitBreaker("k", clock=clock)
    slow = cb.acquire(cfg)
    fail(cb, cfg, 3)
    assert cb.state is OPEN
    cb.record_success(slow, cfg)
    assert cb.state is OPEN


# --- statistics and callbacks ---


def test_stats_counters(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    cb = CircuitBreaker("k", clock=clock)
    succeed(cb, cfg)
    fail(cb, cfg, 3)
    with pytest.raises(CircuitBreakerOpenError):
        cb.acquire(cfg)
    s = cb.stats()
    assert s.key == "k"
    assert s.state is OPEN
    assert s.requests[CLOSED] == 4
    assert s.requests[OPEN] == 1
    assert s.requests[HALF_OPEN] == 0
    assert s.rejected == 1
    assert s.successes == 1
    assert s.failures == 3


def test_open_time_includes_running_period(
    clock: FakeClock, cfg: CircuitBreakerConfig
) -> None:
    cb = CircuitBreaker("k", clock=clock)
    fail(cb, cfg, 3)
    clock.advance(4)
    assert cb.stats().open_time == pytest.approx(4)
    clock.advance(6)
    succeed(cb, cfg, 2)  # moves to Half-Open, then Closed
    clock.advance(50)
    s = cb.stats()
    assert s.state is CLOSED
    assert s.open_time == pytest.approx(10)
    assert s.last_state_change is not None


def test_callback_arguments(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    events: list[tuple[str, CircuitBreakerState, CircuitBreakerState]] = []
    cb = CircuitBreaker("k", clock=clock, on_state_change=lambda *a: events.append(a))
    fail(cb, cfg, 3)
    clock.advance(10)
    succeed(cb, cfg, 2)
    assert events == [
        ("k", CLOSED, OPEN),
        ("k", OPEN, HALF_OPEN),
        ("k", HALF_OPEN, CLOSED),
    ]


def test_raising_callback_is_logged(
    clock: FakeClock, cfg: CircuitBreakerConfig, caplog: pytest.LogCaptureFixture
) -> None:
    def boom(*args: object) -> None:
        raise RuntimeError("boom")

    cb = CircuitBreaker("k", clock=clock, on_state_change=boom)
    with caplog.at_level(logging.ERROR, logger="aiohttp.client"):
        fail(cb, cfg, 3)
    assert cb.state is OPEN
    assert "callback failed" in caplog.text


# --- registry ---


def test_registry_isolates_keys(clock: FakeClock, cfg: CircuitBreakerConfig) -> None:
    reg = CircuitBreakerRegistry(cfg, clock=clock)
    fail(reg.get("a"), cfg, 3)
    assert reg.get("a").state is OPEN
    assert reg.get("b").state is CLOSED
    assert reg.get("a") is reg.get("a")
    assert len(reg) == 2
    assert "a" in reg


def test_registry_configure_override(clock: FakeClock) -> None:
    default = CircuitBreakerConfig()
    special = CircuitBreakerConfig(failure_threshold=1)
    reg = CircuitBreakerRegistry(default, clock=clock)
    reg.configure("a", special)
    assert reg.config_for("a") is special
    assert reg.config_for("b") is default


def test_registry_callback_from_config(clock: FakeClock) -> None:
    events: list[str] = []
    cfg = CircuitBreakerConfig(
        failure_threshold=1, on_state_change=lambda k, o, n: events.append(k)
    )
    reg = CircuitBreakerRegistry(cfg, clock=clock)
    fail(reg.get("a"), cfg)
    assert events == ["a"]


def test_registry_configure_updates_existing_callback(clock: FakeClock) -> None:
    events: list[str] = []
    reg = CircuitBreakerRegistry(CircuitBreakerConfig(failure_threshold=1), clock=clock)
    cb = reg.get("a")
    cfg = CircuitBreakerConfig(
        failure_threshold=1, on_state_change=lambda k, o, n: events.append(k)
    )
    reg.configure("a", cfg)
    fail(cb, cfg)
    assert events == ["a"]


def test_registry_stats_for_one_key(
    clock: FakeClock, cfg: CircuitBreakerConfig
) -> None:
    reg = CircuitBreakerRegistry(cfg, clock=clock)
    succeed(reg.get("a"), cfg)
    reg.get("b")
    assert reg.get_stats("a").successes == 1
    assert reg.get_stats("b").successes == 0
    assert set(reg.get_all_stats()) == {"a", "b"}
    with pytest.raises(KeyError):
        reg.get_stats("missing")


# --- session integration ---


class Backend:
    def __init__(self) -> None:
        self.status = 200
        self.hits = 0
        self.hold: asyncio.Event | None = None
        self.target_hits: int | None = None
        self.entered = asyncio.Event()

    async def handler(self, request: web.Request) -> web.Response:
        self.hits += 1
        if self.target_hits is not None and self.hits >= self.target_hits:
            self.entered.set()
        if self.hold is not None:
            await self.hold.wait()
        return web.Response(status=self.status, text="x")


@pytest.fixture
def backend() -> Backend:
    return Backend()


@pytest.fixture
async def server(aiohttp_server: AiohttpServer, backend: Backend) -> TestServer:
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", backend.handler)
    return await aiohttp_server(app)


def url_of(server: TestServer, path: str = "/") -> URL:
    return server.make_url(path)


def key_of(server: TestServer) -> str:
    return str(server.make_url("/").origin())


async def test_unconfigured_session_unchanged(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 503
    async with ClientSession() as session:
        assert session.circuit_breaker is None
        assert not session.circuit_breaker_registry.active
        for _ in range(10):
            async with session.get(url_of(server)) as resp:
                assert resp.status == 503
        assert len(session.circuit_breaker_registry) == 0
    assert backend.hits == 10


async def test_opens_after_5xx_and_rejects_without_hit(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 503
    cfg = CircuitBreakerConfig(failure_threshold=3)
    async with ClientSession(circuit_breaker=cfg) as session:
        assert session.circuit_breaker is cfg
        for _ in range(3):
            async with session.get(url_of(server)) as resp:
                assert resp.status == 503  # response is returned unchanged
        with pytest.raises(CircuitBreakerOpenError) as ei:
            await session.get(url_of(server, "/other"))
        assert ei.value.key == key_of(server)
        assert 0 < ei.value.retry_after <= 30
        assert backend.hits == 3
        reg = session.circuit_breaker_registry
        assert reg.get(key_of(server)).state is OPEN


async def test_4xx_is_success(server: TestServer, backend: Backend) -> None:
    backend.status = 404
    async with ClientSession(
        circuit_breaker=CircuitBreakerConfig(failure_threshold=1)
    ) as session:
        for _ in range(3):
            async with session.get(url_of(server)):
                pass
        stats = session.circuit_breaker_registry.get_stats(key_of(server))
        assert stats.successes == 3 and stats.failures == 0


async def test_empty_failure_statuses(server: TestServer, backend: Backend) -> None:
    backend.status = 503
    cfg = CircuitBreakerConfig(failure_threshold=1, failure_statuses=())
    async with ClientSession(circuit_breaker=cfg) as session:
        for _ in range(3):
            async with session.get(url_of(server)):
                pass
        stats = session.circuit_breaker_registry.get_stats(key_of(server))
        assert stats.failures == 0 and stats.successes == 3


async def test_custom_failure_statuses(server: TestServer, backend: Backend) -> None:
    backend.status = 429
    cfg = CircuitBreakerConfig(failure_threshold=2, failure_statuses={429})
    async with ClientSession(circuit_breaker=cfg) as session:
        for _ in range(2):
            async with session.get(url_of(server)):
                pass
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server))


async def test_connect_error_counts_and_propagates() -> None:
    cfg = CircuitBreakerConfig(failure_threshold=2)
    async with ClientSession(circuit_breaker=cfg) as session:
        for _ in range(2):
            with pytest.raises(aiohttp.ClientConnectorError):
                await session.get("http://127.0.0.1:1/")
        with pytest.raises(CircuitBreakerOpenError):
            await session.get("http://127.0.0.1:1/")


async def test_unrelated_exception_not_counted(server: TestServer) -> None:
    cfg = CircuitBreakerConfig(failure_threshold=1, expected_exception=KeyError)
    async with ClientSession(circuit_breaker=cfg) as session:
        for _ in range(3):
            with pytest.raises(aiohttp.ClientConnectorError):
                await session.get("http://127.0.0.1:1/")
        stats = session.circuit_breaker_registry.get_stats("http://127.0.0.1:1")
        assert stats.failures == 0
        assert stats.state is CLOSED


async def test_total_timeout_is_neutral(server: TestServer, backend: Backend) -> None:
    backend.hold = asyncio.Event()
    cfg = CircuitBreakerConfig(failure_threshold=1)
    async with ClientSession(
        circuit_breaker=cfg, timeout=aiohttp.ClientTimeout(total=0.1)
    ) as session:
        for _ in range(2):
            with pytest.raises(asyncio.TimeoutError):
                await session.get(url_of(server))
        stats = session.circuit_breaker_registry.get_stats(key_of(server))
        assert stats.failures == 0 and stats.successes == 0
        assert stats.state is CLOSED


async def test_half_open_cancel_frees_slot(
    server: TestServer, backend: Backend
) -> None:
    clock = FakeClock()
    cfg = CircuitBreakerConfig(failure_threshold=1, recovery_timeout=10)
    backend.status = 500
    async with ClientSession(circuit_breaker=cfg) as session:
        session.circuit_breaker_registry.clock = clock
        async with session.get(url_of(server)):
            pass
        clock.advance(10)
        backend.hold = asyncio.Event()
        task = asyncio.ensure_future(session.get(url_of(server)))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        backend.hold.set()
        backend.status = 200
        async with session.get(url_of(server)) as resp:  # probe slot was freed
            assert resp.status == 200


async def test_precedence_and_override(server: TestServer, backend: Backend) -> None:
    backend.status = 500
    default = CircuitBreakerConfig(failure_threshold=100)
    strict = CircuitBreakerConfig(failure_threshold=1)
    async with ClientSession(circuit_breaker=default) as session:
        reg = session.circuit_breaker_registry
        reg.configure(key_of(server), strict)
        async with session.get(url_of(server)):
            pass
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server))
        # other key still uses the default
        assert reg.config_for("http://other:1") is default


async def test_request_config_overrides_registry(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 500
    default = CircuitBreakerConfig(failure_threshold=100)
    strict = CircuitBreakerConfig(failure_threshold=2)
    async with ClientSession(circuit_breaker=default) as session:
        for _ in range(2):
            async with session.get(url_of(server), circuit_breaker=strict):
                pass
        # state is shared: the key is now open for requests using any config
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server))


async def test_request_config_without_session_default(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 500
    strict = CircuitBreakerConfig(failure_threshold=1)
    async with ClientSession() as session:
        async with session.get(url_of(server), circuit_breaker=strict):
            pass
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server), circuit_breaker=strict)
        # no session default and no override: plain requests are not guarded
        async with session.get(url_of(server)) as resp:
            assert resp.status == 500


async def test_request_config_does_not_override_open_circuit(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 500
    async with ClientSession(
        circuit_breaker=CircuitBreakerConfig(failure_threshold=1)
    ) as session:
        async with session.get(url_of(server)):
            pass
        permissive = CircuitBreakerConfig(failure_threshold=1000, recovery_timeout=1)
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server), circuit_breaker=permissive)
        assert backend.hits == 1


async def test_bypass_ignores_open_circuit_and_stats(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 500
    events: list[object] = []
    cfg = CircuitBreakerConfig(
        failure_threshold=1, on_state_change=lambda *a: events.append(a)
    )
    async with ClientSession(circuit_breaker=cfg) as session:
        session.circuit_breaker_registry.clock = FakeClock()
        async with session.get(url_of(server)):
            pass
        reg = session.circuit_breaker_registry
        before = reg.get_stats(key_of(server))
        assert before.state is OPEN
        for _ in range(3):
            async with session.get(url_of(server), circuit_breaker=False) as resp:
                assert resp.status == 500
        assert backend.hits == 4
        assert reg.get_stats(key_of(server)) == before
        assert len(events) == 1


async def test_bypass_does_not_take_probe_slot(
    server: TestServer, backend: Backend
) -> None:
    clock = FakeClock()
    cfg = CircuitBreakerConfig(failure_threshold=1, recovery_timeout=10)
    backend.status = 500
    async with ClientSession(circuit_breaker=cfg) as session:
        session.circuit_breaker_registry.clock = clock
        async with session.get(url_of(server)):
            pass
        clock.advance(10)
        backend.status = 200
        async with session.get(url_of(server), circuit_breaker=False):
            pass
        reg = session.circuit_breaker_registry
        assert reg.get_stats(key_of(server)).requests[HALF_OPEN] == 0
        async with session.get(url_of(server)):  # probe slot still available
            pass


async def test_recovery_through_half_open(server: TestServer, backend: Backend) -> None:
    clock = FakeClock()
    events: list[tuple[str, CircuitBreakerState, CircuitBreakerState]] = []
    cfg = CircuitBreakerConfig(
        failure_threshold=2,
        recovery_timeout=10,
        success_threshold=2,
        on_state_change=lambda *a: events.append(a),
    )
    backend.status = 500
    async with ClientSession(circuit_breaker=cfg) as session:
        session.circuit_breaker_registry.clock = clock
        for _ in range(2):
            async with session.get(url_of(server)):
                pass
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server))
        hits = backend.hits
        clock.advance(10)
        backend.status = 200
        for _ in range(2):
            async with session.get(url_of(server)):
                pass
        assert backend.hits == hits + 2
        key = key_of(server)
        assert session.circuit_breaker_registry.get(key).state is CLOSED
        assert [(o, n) for _, o, n in events] == [
            (CLOSED, OPEN),
            (OPEN, HALF_OPEN),
            (HALF_OPEN, CLOSED),
        ]


async def test_middleware_chain_cache_is_reused(
    server: TestServer, backend: Backend
) -> None:
    async with ClientSession(
        circuit_breaker=CircuitBreakerConfig(failure_threshold=1000)
    ) as session:
        async with session.get(url_of(server)):
            pass
        before = _cached_build_client_middlewares.cache_info()
        for _ in range(5):
            async with session.get(url_of(server)):
                pass
            async with session.get(
                url_of(server),
                circuit_breaker=CircuitBreakerConfig(failure_threshold=7),
            ):
                pass
        after = _cached_build_client_middlewares.cache_info()
        assert after.misses == before.misses
        assert after.currsize == before.currsize
        assert after.hits >= before.hits + 10


async def test_user_middleware_runs_outside_breaker(
    server: TestServer, backend: Backend
) -> None:
    order: list[str] = []

    async def user_mw(req: Any, handler: Any) -> Any:
        order.append("user-before")
        resp = await handler(req)
        order.append("user-after")
        return resp

    backend.status = 500
    cfg = CircuitBreakerConfig(failure_threshold=1)
    async with ClientSession(circuit_breaker=cfg, middlewares=(user_mw,)) as session:
        async with session.get(url_of(server)):
            pass
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server))
    assert order == ["user-before", "user-after", "user-before"]


def test_public_exports() -> None:
    for name in (
        "CircuitBreaker",
        "CircuitBreakerConfig",
        "CircuitBreakerOpenError",
        "CircuitBreakerRegistry",
        "CircuitBreakerState",
        "CircuitBreakerStats",
    ):
        assert name in aiohttp.__all__
        assert hasattr(aiohttp, name)


async def test_read_timeout_counts_as_failure(
    server: TestServer, backend: Backend
) -> None:
    backend.hold = asyncio.Event()
    cfg = CircuitBreakerConfig(failure_threshold=2)
    async with ClientSession(
        circuit_breaker=cfg, timeout=aiohttp.ClientTimeout(sock_read=0.05)
    ) as session:
        for _ in range(2):
            with pytest.raises(aiohttp.SocketTimeoutError):
                await session.get(url_of(server))
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server))


async def test_timeout_subclass_outside_expected_exception_is_neutral(
    server: TestServer, backend: Backend
) -> None:
    backend.hold = asyncio.Event()
    cfg = CircuitBreakerConfig(
        failure_threshold=1, expected_exception=aiohttp.ClientOSError
    )
    async with ClientSession(
        circuit_breaker=cfg, timeout=aiohttp.ClientTimeout(sock_read=0.05)
    ) as session:
        for _ in range(3):
            with pytest.raises(aiohttp.SocketTimeoutError):
                await session.get(url_of(server))
        stats = session.circuit_breaker_registry.get_stats(key_of(server))
    assert stats.failures == 0 and stats.successes == 0
    assert stats.state is CLOSED
    backend.hold.set()


async def test_timeout_subclass_outside_expected_exception_frees_probe_slot(
    server: TestServer, backend: Backend
) -> None:
    clock = FakeClock()
    cfg = CircuitBreakerConfig(
        failure_threshold=1,
        recovery_timeout=10,
        expected_exception=aiohttp.ClientOSError,
    )
    async with ClientSession(
        circuit_breaker=cfg, timeout=aiohttp.ClientTimeout(sock_read=0.05)
    ) as session:
        reg = session.circuit_breaker_registry
        reg.clock = clock
        backend.status = 500
        async with session.get(url_of(server)):  # a 5xx opens the circuit
            pass
        clock.advance(10)

        backend.hold = asyncio.Event()
        with pytest.raises(aiohttp.SocketTimeoutError):  # the probe times out
            await session.get(url_of(server))
        stats = reg.get_stats(key_of(server))
        assert stats.state is HALF_OPEN
        assert stats.failures == 1  # only the 5xx that opened the circuit

        backend.hold.set()
        backend.status = 200
        async with session.get(url_of(server)) as resp:  # the slot was freed
            assert resp.status == 200
        assert reg.get_stats(key_of(server)).successes == 1


async def test_registry_override_for_other_key_passes_through(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 503
    async with ClientSession() as session:
        reg = session.circuit_breaker_registry
        reg.configure("http://other.example:1", CircuitBreakerConfig())
        assert reg.active and session.circuit_breaker is None
        for _ in range(10):
            async with session.get(url_of(server)) as resp:
                assert resp.status == 503
        assert backend.hits == 10
        assert key_of(server) not in reg
        assert len(reg) == 0


async def test_key_func_from_session_default(server: TestServer) -> None:
    cfg = CircuitBreakerConfig(key_func=lambda url: str(url))
    async with ClientSession(circuit_breaker=cfg) as session:
        for path in ("/a", "/b"):
            async with session.get(url_of(server, path)):
                pass
        reg = session.circuit_breaker_registry
        assert len(reg) == 2
        assert str(url_of(server, "/a")) in reg


async def test_default_key_is_origin(server: TestServer) -> None:
    async with ClientSession(circuit_breaker=CircuitBreakerConfig()) as session:
        for path in ("/a", "/b?x=1"):
            async with session.get(url_of(server, path)):
                pass
        assert len(session.circuit_breaker_registry) == 1
        assert key_of(server) in session.circuit_breaker_registry


# --- concurrency ---


async def test_concurrent_probes_are_limited(
    server: TestServer, backend: Backend
) -> None:
    clock = FakeClock()
    cfg = CircuitBreakerConfig(
        failure_threshold=1, recovery_timeout=10, half_open_max_calls=2
    )
    backend.status = 500
    async with ClientSession(circuit_breaker=cfg) as session:
        session.circuit_breaker_registry.clock = clock
        async with session.get(url_of(server)):
            pass
        clock.advance(10)
        backend.hits = 0
        backend.status = 200
        backend.hold = asyncio.Event()
        backend.target_hits = 2
        backend.entered.clear()

        rejected = 0
        all_rejected = asyncio.Event()

        async def call() -> object:
            nonlocal rejected
            try:
                async with session.get(url_of(server)) as resp:
                    return resp.status
            except CircuitBreakerOpenError as exc:
                rejected += 1
                if rejected == 18:
                    all_rejected.set()
                return exc

        tasks = [asyncio.ensure_future(call()) for _ in range(20)]
        try:
            await asyncio.wait_for(
                asyncio.gather(backend.entered.wait(), all_rejected.wait()),
                timeout=5,
            )
            assert backend.hits == 2  # only half_open_max_calls probes were sent
        finally:
            backend.hold.set()
        results = await asyncio.gather(*tasks)
    assert sum(r == 200 for r in results) == 2
    assert sum(isinstance(r, CircuitBreakerOpenError) for r in results) == 18


async def test_concurrent_failures_open_once(
    server: TestServer, backend: Backend
) -> None:
    events: list[object] = []
    cfg = CircuitBreakerConfig(
        failure_threshold=5, on_state_change=lambda *a: events.append(a)
    )
    backend.status = 500
    async with ClientSession(circuit_breaker=cfg) as session:

        async def call() -> None:
            async with session.get(url_of(server)):
                pass

        results = await asyncio.gather(
            *(call() for _ in range(30)), return_exceptions=True
        )
        stats = session.circuit_breaker_registry.get_stats(key_of(server))
    assert all(r is None or isinstance(r, CircuitBreakerOpenError) for r in results)
    assert stats.state is OPEN
    assert len(events) == 1


# --- retry interaction ---


def make_retry_middleware(
    max_retries: int,
) -> tuple[Callable[..., Awaitable[Any]], list[int]]:
    attempts: list[int] = []

    async def retry(req: Any, handler: Any) -> Any:
        attempt = 0
        while True:
            attempts.append(attempt)
            resp = await handler(req)
            if resp.status < 500 or attempt == max_retries:
                return resp
            resp.release()
            attempt += 1

    return retry, attempts


async def test_each_retry_attempt_is_recorded(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 503
    retry, attempts = make_retry_middleware(2)
    cfg = CircuitBreakerConfig(failure_threshold=100)
    async with ClientSession(circuit_breaker=cfg, middlewares=(retry,)) as session:
        async with session.get(url_of(server)) as resp:
            assert resp.status == 503
        stats = session.circuit_breaker_registry.get_stats(key_of(server))
    assert attempts == [0, 1, 2]
    assert stats.failures == 3
    assert backend.hits == 3


async def test_open_circuit_stops_retry_loop(
    server: TestServer, backend: Backend
) -> None:
    backend.status = 503
    retry, attempts = make_retry_middleware(10)
    cfg = CircuitBreakerConfig(failure_threshold=3)
    async with ClientSession(circuit_breaker=cfg, middlewares=(retry,)) as session:
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(url_of(server))
    assert attempts == [0, 1, 2, 3]  # the fourth attempt was rejected
    assert backend.hits == 3


async def test_internal_connection_retry_records_both_attempts(
    aiohttp_client: AiohttpClient,
) -> None:
    hits = 0

    async def handler(request: web.Request) -> web.Response:
        nonlocal hits
        hits += 1
        if hits == 1:
            assert request.transport is not None
            request.transport.close()
        return web.Response()

    app = web.Application()
    app.router.add_get("/", handler)
    client = await aiohttp_client(
        app, circuit_breaker=CircuitBreakerConfig(failure_threshold=100)
    )
    client.session._retry_connection = True
    async with client.get("/") as resp:
        assert resp.status == 200
    assert hits == 2
    reg = client.session.circuit_breaker_registry
    (stats,) = reg.get_all_stats().values()
    assert stats.failures == 1  # the dropped connection
    assert stats.successes == 1  # the retried request
    assert stats.requests[CLOSED] == 2


# --- keys and redirects ---


async def test_redirect_to_other_origin_uses_other_circuit(
    aiohttp_server: AiohttpServer,
) -> None:
    other_app = web.Application()

    async def other(request: web.Request) -> web.Response:
        return web.Response(text="ok")

    other_app.router.add_get("/", other)
    other_server = await aiohttp_server(other_app)

    async def redirect(request: web.Request) -> web.Response:
        raise web.HTTPFound(str(other_server.make_url("/")))

    app = web.Application()
    app.router.add_get("/", redirect)
    first = await aiohttp_server(app)

    async with ClientSession(circuit_breaker=CircuitBreakerConfig()) as session:
        async with session.get(first.make_url("/")) as resp:
            assert await resp.text() == "ok"
        reg = session.circuit_breaker_registry
        assert key_of(first) in reg
        assert key_of(other_server) in reg
        assert len(reg) == 2


async def test_independent_circuits_per_origin(
    aiohttp_server: AiohttpServer,
) -> None:
    bad, good = Backend(), Backend()
    bad.status = 500
    servers = []
    for b in (bad, good):
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", b.handler)
        servers.append(await aiohttp_server(app))
    cfg = CircuitBreakerConfig(failure_threshold=1)
    async with ClientSession(circuit_breaker=cfg) as session:
        async with session.get(servers[0].make_url("/")):
            pass
        with pytest.raises(CircuitBreakerOpenError):
            await session.get(servers[0].make_url("/"))
        async with session.get(servers[1].make_url("/")) as resp:
            assert resp.status == 200


# --- websocket ---


async def test_ws_connect_handshake_is_covered(aiohttp_server: AiohttpServer) -> None:
    async def ws_handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_get("/ws", ws_handler)
    srv = await aiohttp_server(app)
    cfg = CircuitBreakerConfig(failure_threshold=1)
    async with ClientSession(circuit_breaker=cfg) as session:
        async with session.ws_connect(srv.make_url("/ws")) as ws:
            await ws.close()
        stats = session.circuit_breaker_registry.get_stats(key_of(srv))
        assert stats.successes == 1


async def test_ws_connect_failure_counts_and_opens() -> None:
    cfg = CircuitBreakerConfig(failure_threshold=1)
    async with ClientSession(circuit_breaker=cfg) as session:
        with pytest.raises(aiohttp.ClientConnectorError):
            await session.ws_connect("http://127.0.0.1:1/ws")
        with pytest.raises(CircuitBreakerOpenError):
            await session.ws_connect("http://127.0.0.1:1/ws")
