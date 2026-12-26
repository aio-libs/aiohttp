"""Circuit breaker for the HTTP client."""

import asyncio
import enum
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from yarl import URL

from .client_exceptions import CircuitBreakerOpenError, ClientConnectionError
from .log import client_logger

if TYPE_CHECKING:
    from .client_middlewares import ClientHandlerType
    from .client_reqrep import ClientRequest, ClientResponse

__all__ = (
    "CircuitBreaker",
    "CircuitBreakerConfig",
    "CircuitBreakerRegistry",
    "CircuitBreakerState",
    "CircuitBreakerStats",
)


class CircuitBreakerState(enum.Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


StateChangeCallback = Callable[[str, CircuitBreakerState, CircuitBreakerState], None]

_DEFAULT_FAILURE_STATUSES: frozenset[int] = frozenset(range(500, 600))


@dataclass(frozen=True)
class CircuitBreakerConfig:
    """Circuit breaker settings.

    ``failure_statuses`` is an extension: aiohttp does not raise on HTTP
    status by default, so without it a failing server would never open the
    circuit. Pass an empty set to count only exceptions.

    ``ClientTimeout.total`` expiry reaches the circuit as a bare
    ``TimeoutError`` and is neither a success nor a failure. Connect and read
    timeouts are ``ClientError`` subclasses and are failures through
    ``expected_exception``.
    """

    failure_threshold: int = 5
    recovery_timeout: float = 30.0
    success_threshold: int = 2
    half_open_max_calls: int = 1
    expected_exception: tuple[type[BaseException], ...] | type[BaseException] = (
        ClientConnectionError,
        asyncio.TimeoutError,
    )
    failure_statuses: Iterable[int] = field(
        default=_DEFAULT_FAILURE_STATUSES, repr=False
    )
    key_func: Callable[[URL], str] | None = None
    on_state_change: StateChangeCallback | None = field(
        default=None, compare=False, repr=False
    )

    def __post_init__(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if self.success_threshold < 1:
            raise ValueError("success_threshold must be >= 1")
        if self.half_open_max_calls < 1:
            raise ValueError("half_open_max_calls must be >= 1")
        if self.recovery_timeout <= 0:
            raise ValueError("recovery_timeout must be > 0")

        raw: Any = self.expected_exception
        candidates: tuple[Any, ...] = (raw,) if isinstance(raw, type) else tuple(raw)
        if not candidates or not all(
            isinstance(e, type) and issubclass(e, BaseException) for e in candidates
        ):
            raise ValueError("expected_exception must be exception type(s)")
        object.__setattr__(self, "expected_exception", candidates)
        object.__setattr__(self, "failure_statuses", frozenset(self.failure_statuses))


@dataclass(frozen=True)
class CircuitBreakerStats:
    """Snapshot of one circuit.

    ``requests`` counts requests by the state the circuit was in when they
    arrived, rejected ones included. ``open_time`` includes the current Open
    period.
    """

    key: str
    state: CircuitBreakerState
    requests: Mapping[CircuitBreakerState, int]
    rejected: int
    successes: int
    failures: int
    open_time: float
    last_state_change: float | None


class _Ticket:
    __slots__ = ("generation", "probe")

    def __init__(self, generation: int, probe: bool) -> None:
        self.generation = generation
        self.probe = probe


class CircuitBreaker:
    """State machine for one key.

    All methods are synchronous and never await, so on a single event loop
    each transition is atomic and no lock is needed.
    """

    __slots__ = (
        "key",
        "on_state_change",
        "_clock",
        "_state",
        "_generation",
        "_consecutive_failures",
        "_in_flight",
        "_half_open_successes",
        "_opened_at",
        "_open_total",
        "_last_change",
        "_requests",
        "_rejected",
        "_successes",
        "_failures",
    )

    def __init__(
        self,
        key: str,
        *,
        clock: Callable[[], float] = time.monotonic,
        on_state_change: StateChangeCallback | None = None,
    ) -> None:
        self.key = key
        self.on_state_change = on_state_change
        self._clock = clock
        self._state = CircuitBreakerState.CLOSED
        self._generation = 0
        self._consecutive_failures = 0
        self._in_flight = 0
        self._half_open_successes = 0
        self._opened_at = 0.0
        self._open_total = 0.0
        self._last_change: float | None = None
        self._requests = dict.fromkeys(CircuitBreakerState, 0)
        self._rejected = 0
        self._successes = 0
        self._failures = 0

    @property
    def state(self) -> CircuitBreakerState:
        return self._state

    def acquire(self, config: CircuitBreakerConfig) -> _Ticket:
        """Admit a request or raise CircuitBreakerOpenError.

        Every acquired ticket must be passed to exactly one of
        record_success(), record_failure() or release().
        """
        now = self._clock()
        if self._state is CircuitBreakerState.OPEN:
            remaining = self._opened_at + config.recovery_timeout - now
            if remaining > 0:
                self._requests[CircuitBreakerState.OPEN] += 1
                self._rejected += 1
                raise CircuitBreakerOpenError(self.key, remaining)
            self._set_state(CircuitBreakerState.HALF_OPEN, now)
        if self._state is CircuitBreakerState.HALF_OPEN:
            self._requests[CircuitBreakerState.HALF_OPEN] += 1
            if self._in_flight >= config.half_open_max_calls:
                self._rejected += 1
                raise CircuitBreakerOpenError(self.key, 0.0)
            self._in_flight += 1
            return _Ticket(self._generation, True)
        self._requests[CircuitBreakerState.CLOSED] += 1
        return _Ticket(self._generation, False)

    def record_success(self, ticket: _Ticket, config: CircuitBreakerConfig) -> None:
        self._successes += 1
        if ticket.generation != self._generation:
            return
        if self._state is CircuitBreakerState.CLOSED:
            self._consecutive_failures = 0
        elif self._state is CircuitBreakerState.HALF_OPEN:
            self._in_flight -= 1
            self._half_open_successes += 1
            if self._half_open_successes >= config.success_threshold:
                self._set_state(CircuitBreakerState.CLOSED, self._clock())
        else:  # pragma: no cover - OPEN is unreachable for a current-generation ticket
            pass

    def record_failure(self, ticket: _Ticket, config: CircuitBreakerConfig) -> None:
        self._failures += 1
        if ticket.generation != self._generation:
            return
        if self._state is CircuitBreakerState.CLOSED:
            self._consecutive_failures += 1
            if self._consecutive_failures >= config.failure_threshold:
                self._set_state(CircuitBreakerState.OPEN, self._clock())
        elif self._state is CircuitBreakerState.HALF_OPEN:
            self._in_flight -= 1
            self._set_state(CircuitBreakerState.OPEN, self._clock())
        else:  # pragma: no cover - OPEN is unreachable for a current-generation ticket
            pass

    def release(self, ticket: _Ticket) -> None:
        """Neutral outcome (cancellation, unexpected error): free the slot."""
        if (
            ticket.probe
            and ticket.generation == self._generation
            and self._state is CircuitBreakerState.HALF_OPEN
        ):
            self._in_flight -= 1

    def stats(self) -> CircuitBreakerStats:
        open_time = self._open_total
        if self._state is CircuitBreakerState.OPEN:
            open_time += self._clock() - self._opened_at
        return CircuitBreakerStats(
            key=self.key,
            state=self._state,
            requests=MappingProxyType(dict(self._requests)),
            rejected=self._rejected,
            successes=self._successes,
            failures=self._failures,
            open_time=open_time,
            last_state_change=self._last_change,
        )

    def _set_state(self, new: CircuitBreakerState, now: float) -> None:
        old = self._state
        if old is CircuitBreakerState.OPEN:
            self._open_total += now - self._opened_at
        if new is CircuitBreakerState.OPEN:
            self._opened_at = now
        self._consecutive_failures = 0
        self._in_flight = 0
        self._half_open_successes = 0
        self._generation += 1
        self._state = new
        self._last_change = now
        callback = self.on_state_change
        if callback is not None:
            try:
                callback(self.key, old, new)
            except Exception:
                client_logger.exception(
                    "Circuit breaker state change callback failed for %r", self.key
                )


class CircuitBreakerRegistry:
    """Circuits by key.

    Circuits are never evicted: a key space that grows without bound grows
    memory without bound. The state-change callback of a circuit is taken from
    the config registered for its key (override, then default) when the
    circuit is created or reconfigured, falling back to the config of the
    request that created it.

    ``clock`` may be replaced at any time, including on a live session's
    registry; circuits read it on every use.
    """

    def __init__(
        self,
        default_config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.default_config = default_config
        self.clock = clock
        self._overrides: dict[str, CircuitBreakerConfig] = {}
        self._breakers: dict[str, CircuitBreaker] = {}

    @property
    def active(self) -> bool:
        """Whether any config is registered, so requests need a circuit."""
        return self.default_config is not None or bool(self._overrides)

    def _now(self) -> float:
        return self.clock()

    def configure(self, key: str, config: CircuitBreakerConfig) -> None:
        self._overrides[key] = config
        breaker = self._breakers.get(key)
        if breaker is not None:
            breaker.on_state_change = config.on_state_change

    def config_for(self, key: str) -> CircuitBreakerConfig | None:
        """Config registered for the key: override, else the default."""
        return self._overrides.get(key, self.default_config)

    def get(
        self, key: str, request_config: CircuitBreakerConfig | None = None
    ) -> CircuitBreaker:
        breaker = self._breakers.get(key)
        if breaker is None:
            base = self.config_for(key) or request_config
            breaker = CircuitBreaker(
                key,
                clock=self._now,
                on_state_change=None if base is None else base.on_state_change,
            )
            self._breakers[key] = breaker
        return breaker

    def get_stats(self, key: str) -> CircuitBreakerStats:
        """Statistics for one key; raises KeyError if it has no circuit."""
        return self._breakers[key].stats()

    def get_all_stats(self) -> dict[str, CircuitBreakerStats]:
        return {key: b.stats() for key, b in self._breakers.items()}

    def __len__(self) -> int:
        return len(self._breakers)

    def __contains__(self, key: object) -> bool:
        return key in self._breakers


def _origin_key(url: URL) -> str:
    return str(url.origin())


async def circuit_breaker_middleware(
    req: "ClientRequest", handler: "ClientHandlerType"
) -> "ClientResponse":
    """Innermost client middleware.

    A module-level function (not a closure) so the middleware chain cache
    keeps a stable key. The per-request config travels on the request.
    """
    registry = req._session._circuit_breaker_registry
    request_config = req._circuit_breaker
    default_config = registry.default_config
    key_func = (
        (request_config and request_config.key_func)
        or (default_config and default_config.key_func)
        or _origin_key
    )
    key = key_func(req.url)

    config = request_config or registry.config_for(key)
    if config is None:
        return await handler(req)

    breaker = registry.get(key, request_config)
    ticket = breaker.acquire(config)
    try:
        resp = await handler(req)
    except asyncio.CancelledError:
        breaker.release(ticket)
        raise
    except TimeoutError as exc:
        # ClientTimeout.total expires as a bare TimeoutError raised inside the
        # chain. Connect and read timeouts are ClientError subclasses.
        if type(exc) is TimeoutError:
            breaker.release(ticket)
            raise
        if isinstance(exc, config.expected_exception):
            breaker.record_failure(ticket, config)
        else:
            breaker.release(ticket)
        raise
    except config.expected_exception:
        breaker.record_failure(ticket, config)
        raise
    except BaseException:
        breaker.release(ticket)
        raise
    if resp.status in config.failure_statuses:
        breaker.record_failure(ticket, config)
    else:
        breaker.record_success(ticket, config)
    return resp
