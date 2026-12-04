import asyncio
from typing import Any

from .client_proto import ResponseHandler
from .http2.adapter import _get_version
from .http2.connection import Http2Protocol
from .log import client_logger


class _PreNegotiationProtocol(asyncio.Protocol):
    """Placeholder that holds the transport until ALPN is resolved.

    Exists only to prevent the transport from delivering application data
    before the real protocol is chosen. Reading is paused in
    ``connection_made`` and only resumed by the caller once a real handler
    is installed. Not used when ALPN is not needed (plain HTTP, no h2
    support on our side, Unix sockets, named pipes).
    """

    __slots__ = ()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        # apparently, BaseTransport doesn't have `pause_reading`
        transport.pause_reading()

    def data_received(self, data: bytes) -> None:  # pragma: no cover
        raise RuntimeError("data received before ALPN negotiation completed")

    def eof_received(self) -> bool:
        return False

    def connection_lost(self, exc: BaseException | None) -> None:
        pass


def _select_protocol(
    loop: asyncio.AbstractEventLoop, transport: asyncio.BaseTransport
) -> Any:
    """Return the handler for the negotiated ALPN protocol.

    ``transport`` must already be in the post-handshake state (either a
    freshly-created TLS transport or the transport returned by
    ``loop.start_tls``).
    """
    alpn = _get_version(transport)
    client_logger.debug("negotiated ALPN protocol: %r", alpn)
    if alpn == "h2":
        return Http2Protocol(loop)
    return ResponseHandler(loop)
