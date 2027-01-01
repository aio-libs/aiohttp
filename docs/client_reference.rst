.. _aiohttp-client-reference:

Client Reference
================

.. currentmodule:: aiohttp


Client Session
--------------

Client session is the recommended interface for making HTTP requests.

Session encapsulates a *connection pool* (*connector* instance) and
supports keepalives by default. Unless you are connecting to a large,
unknown number of different servers over the lifetime of your
application, it is suggested you use a single session for the
lifetime of your application to benefit from connection pooling.

Usage example::

     import aiohttp
     import asyncio

     async def fetch(client):
         async with client.get('http://python.org') as resp:
             assert resp.status == 200
             return await resp.text()

     async def main():
         async with aiohttp.ClientSession() as client:
             html = await fetch(client)
             print(html)

     asyncio.run(main())


The client session supports the context manager protocol for self closing.

.. class:: ClientSession(base_url=None, *, \
                         connector=None, cookies=None, \
                         headers=None, skip_auto_headers=None, \
                         json_serialize=json.dumps, \
                         request_class=ClientRequest, \
                         response_class=ClientResponse, \
                         ws_response_class=ClientWebSocketResponse, \
                         version=aiohttp.HttpVersion11, \
                         cookie_jar=None, \
                         connector_owner=True, \
                         raise_for_status=False, \
                         timeout=sentinel, \
                         auto_decompress=True, \
                         ssl=True, \
                         trust_env=False, \
                         requote_redirect_url=True, \
                         trace_configs=None, \
                         middlewares=(), \
                         circuit_breaker=None, \
                         read_bufsize=2**18, \
                         max_line_size=8190, \
                         max_field_size=8190, \
                         max_headers=128, \
                         fallback_charset_resolver=lambda r, b: "utf-8", \
                         ssl_shutdown_timeout=0)
   :canonical: aiohttp.client.ClientSession

   The class for creating client sessions and making requests.


   :param base_url: Base part of the URL (optional)
      If set, allows to join a base part to relative URLs in request calls.
      If the URL has a path it must have a trailing ``/`` (as in
      https://docs.aiohttp.org/en/stable/).

      Note that URL joining follows :rfc:`3986`. This means, in the most
      common case the request URLs should have no leading slash, e.g.::

        session = ClientSession(base_url="http://example.com/foo/")

        await session.request("GET", "bar")
        # request for http://example.com/foo/bar

        await session.request("GET", "/bar")
        # request for http://example.com/bar

      .. versionadded:: 3.8

      .. versionchanged:: 3.12

         Added support for overriding the base URL with an absolute one in client sessions.

   :param aiohttp.BaseConnector connector: BaseConnector
      sub-class instance to support connection pooling.

   :param dict cookies: Cookies to send with the request (optional)

   :param headers: HTTP Headers to send with every request (optional).

                   May be either *iterable of key-value pairs* or
                   :class:`~collections.abc.Mapping`
                   (e.g. :class:`dict`,
                   :class:`~multidict.CIMultiDict`).

   :param skip_auto_headers: set of headers for which autogeneration
      should be skipped.

      *aiohttp* autogenerates headers like ``User-Agent`` or
      ``Content-Type`` if these headers are not explicitly
      passed. Using ``skip_auto_headers`` parameter allows to skip
      that generation. Note that ``Content-Length`` autogeneration can't
      be skipped.

      Iterable of :class:`str` or :class:`~multidict.istr` (optional)

   :param collections.abc.Callable json_serialize: Json *serializer* callable.

      By default :func:`json.dumps` function.

   :param aiohttp.ClientRequest request_class: Custom class to use for client requests.

   :param ClientResponse response_class: Custom class to use for client responses.

   :param ClientWebSocketResponse ws_response_class: Custom class to use for websocket responses.

   :param version: supported HTTP version, ``HTTP 1.1`` by default.

   :param cookie_jar: Cookie Jar, :class:`~aiohttp.abc.AbstractCookieJar` instance.

      By default every session instance has own private cookie jar for
      automatic cookies processing but user may redefine this behavior
      by providing own jar implementation.

      One example is not processing cookies at all when working in
      proxy mode.

      If no cookie processing is needed, a
      :class:`aiohttp.DummyCookieJar` instance can be
      provided.

   :param bool connector_owner:

      Close connector instance on session closing.

      Setting the parameter to ``False`` allows to share
      connection pool between sessions without sharing session state:
      cookies etc.

   :param bool raise_for_status:

      Automatically call :meth:`ClientResponse.raise_for_status` for
      each response, ``False`` by default.

      This parameter can be overridden when making a request, e.g.::

          client_session = aiohttp.ClientSession(raise_for_status=True)
          resp = await client_session.get(url, raise_for_status=False)
          async with resp:
              assert resp.status == 200

      Set the parameter to ``True`` if you need ``raise_for_status``
      for most of cases but override ``raise_for_status`` for those
      requests where you need to handle responses with status 400 or
      higher.

   :param timeout: a :class:`ClientTimeout` settings structure, 300 seconds (5min)
        total timeout, 30 seconds socket connect timeout by default.

      .. versionadded:: 3.3

      .. versionchanged:: 3.10.9

         The default value for the ``sock_connect`` timeout has been changed to 30 seconds.

   :param bool auto_decompress: Automatically decompress response body (``True`` by default).

      .. versionadded:: 2.3

   :param ssl: Default SSL validation mode for requests made through this
      session. ``True`` for default SSL check
      (:func:`ssl.create_default_context` is used),
      ``False`` for skip SSL certificate validation,
      :class:`aiohttp.Fingerprint` for fingerprint
      validation, :class:`ssl.SSLContext` for custom SSL
      certificate validation (``True`` by default).

      A per-request ``ssl`` argument overrides this value.

      .. versionadded:: 3.15

   :param bool trust_env: Trust environment settings for proxy configuration if the parameter
      is ``True`` (``False`` by default). See :ref:`aiohttp-client-proxy-support` for
      more information.

      Get proxy credentials from ``~/.netrc`` file if present.

      Get HTTP Basic Auth credentials from :file:`~/.netrc` file if present.

      If :envvar:`NETRC` environment variable is set, read from file specified
      there rather than from :file:`~/.netrc`.

      .. seealso::

         ``.netrc`` documentation: https://www.gnu.org/software/inetutils/manual/html_node/The-_002enetrc-file.html

      .. versionadded:: 2.3

      .. versionchanged:: 3.0

         Added support for ``~/.netrc`` file.

      .. versionchanged:: 3.9

         Added support for reading HTTP Basic Auth credentials from :file:`~/.netrc` file.

   :param bool requote_redirect_url: Apply *URL requoting* for redirection URLs if
                                     automatic redirection is enabled (``True`` by
                                     default).

      .. versionadded:: 3.5

   :param trace_configs: A list of :class:`TraceConfig` instances used for client
                         tracing.  ``None`` (default) is used for request tracing
                         disabling.  See :ref:`aiohttp-client-tracing-reference` for
                         more information.

   :param middlewares: A sequence of middleware instances to apply to all session requests.
                      Each middleware must match the :type:`ClientMiddlewareType` signature.
                      ``()`` (empty tuple, default) is used when no middleware is needed.
                      See :ref:`aiohttp-client-middleware` for more information.

      .. versionadded:: 3.12

   :param CircuitBreakerConfig circuit_breaker: Default
      :ref:`circuit breaker <aiohttp-client-circuit-breaker>` configuration
      applied to every origin. ``None`` (default) disables circuit breaking
      unless a configuration is given per request or per key through
      :attr:`circuit_breaker_registry`.

      .. versionadded:: 4.0

   :param int read_bufsize: Size of the read buffer (:attr:`ClientResponse.content`).
                            256 KiB by default. On a WebSocket connection it
                            also bounds what is buffered between the handshake
                            and the reader being installed.

      .. versionadded:: 3.7

   :param int max_line_size: Maximum allowed size of lines in responses.

   :param int max_field_size: Maximum allowed size of header name and value combined in responses.

   :param int max_headers: Maximum number of headers and trailers combined in responses.

   :param Callable[[ClientResponse,bytes],str] fallback_charset_resolver:
      A :term:`callable` that accepts a :class:`ClientResponse` and the
      :class:`bytes` contents, and returns a :class:`str` which will be used as
      the encoding parameter to :meth:`bytes.decode()`.

      This function will be called when the charset is not known (e.g. not specified in the
      Content-Type header). The default function simply defaults to ``utf-8``.

      .. versionadded:: 3.8.6

   :param float ssl_shutdown_timeout: **(DEPRECATED)** This parameter is deprecated
      and will be removed in aiohttp 4.0. Grace period for SSL shutdown handshake on
      TLS connections when the connector is closed (``0`` seconds by default).
      By default (``0``), SSL connections are aborted immediately when the
      connector is closed, without performing the shutdown handshake. During
      normal operation, SSL connections use Python's default SSL shutdown
      behavior. Setting this to a positive value (e.g., ``0.1``) will perform
      a graceful shutdown when closing the connector, notifying the remote
      peer which can help prevent "connection reset" errors at the cost of
      additional cleanup time. This timeout is passed to the underlying
      :class:`TCPConnector` when one is created automatically.

      .. versionadded:: 3.12.5

      .. versionchanged:: 3.12.11
         Changed default from ``0.1`` to ``0`` to abort SSL connections
         immediately when the connector is closed. Added support for
         ``ssl_shutdown_timeout=0`` on all Python versions.

      .. deprecated:: 3.12.11
         This parameter is deprecated and will be removed in aiohttp 4.0.

   .. attribute:: closed

      ``True`` if the session has been closed, ``False`` otherwise.

      A read-only property.

   .. attribute:: circuit_breaker

      Default :class:`CircuitBreakerConfig` of the session, or ``None``.

      A read-only property.

      .. versionadded:: 4.0

   .. attribute:: circuit_breaker_registry

      The :class:`CircuitBreakerRegistry` holding the circuit of every key
      the session has talked to. It is always available, also when no default
      configuration was given.

      A read-only property.

      .. versionadded:: 4.0

   .. attribute:: connector

      :class:`aiohttp.BaseConnector` derived instance used
      for the session.

      A read-only property.

   .. attribute:: cookie_jar

      The session cookies, :class:`~aiohttp.abc.AbstractCookieJar` instance.

      Gives access to cookie jar's content and modifiers.

      A read-only property.

   .. attribute:: requote_redirect_url

      aiohttp re quote's redirect urls by default, but some servers
      require exact url from location header. To disable *re-quote* system
      set :attr:`requote_redirect_url` attribute to ``False``.

      .. versionadded:: 2.1

      .. note:: This parameter affects all subsequent requests.

      .. deprecated:: 3.5

         The attribute modification is deprecated.

   .. attribute:: loop

      A loop instance used for session creation.

      A read-only property.

      .. deprecated:: 3.5

   .. attribute:: timeout

      Default client timeouts, :class:`ClientTimeout` instance.  The value can
      be tuned by passing *timeout* parameter to :class:`ClientSession`
      constructor.

      .. versionadded:: 3.7

   .. attribute:: headers

      HTTP Headers that sent with every request

      May be either *iterable of key-value pairs* or
      :class:`~collections.abc.Mapping`
      (e.g. :class:`dict`,
      :class:`~multidict.CIMultiDict`).

      .. versionadded:: 3.7

   .. attribute:: skip_auto_headers

      Set of headers for which autogeneration skipped.

      :class:`frozenset` of :class:`str` or :class:`~multidict.istr` (optional)

      .. versionadded:: 3.7

   .. attribute:: json_serialize

      Json serializer callable.

      By default :func:`json.dumps` function.

      .. versionadded:: 3.7

   .. attribute:: connector_owner

      Should connector be closed on session closing

      :class:`bool` (optional)

      .. versionadded:: 3.7

   .. attribute:: raise_for_status

      Should :meth:`ClientResponse.raise_for_status` be called for each response

      Either :class:`bool` or :class:`collections.abc.Callable`

      .. versionadded:: 3.7

   .. attribute:: auto_decompress

      Should the body response be automatically decompressed

      :class:`bool` default is ``True``

      .. versionadded:: 3.7

   .. attribute:: trust_env

      Trust environment settings for proxy configuration
      or ~/.netrc file if present. See :ref:`aiohttp-client-proxy-support` for
      more information.

      :class:`bool` default is ``False``

      .. versionadded:: 3.7

   .. attribute:: trace_configs

      A list of :class:`TraceConfig` instances used for client
      tracing.  ``None`` (default) is used for request tracing
      disabling.  See :ref:`aiohttp-client-tracing-reference` for more information.

      .. versionadded:: 3.7

   .. method:: request(method, url, *, params=None, data=None, json=None,\
                         cookies=None, headers=None, skip_auto_headers=None, \
                         allow_redirects=True,\
                         max_redirects=10,\
                         compress=None, chunked=None, expect100=False, raise_for_status=None,\
                         read_until_eof=True, \
                         proxy=None,\
                         timeout=sentinel, ssl=True, \
                         server_hostname=None, \
                         proxy_headers=None, \
                         trace_request_ctx=None, \
                         middlewares=None, \
                         read_bufsize=None, \
                         auto_decompress=None, \
                         max_line_size=None, \
                         max_field_size=None, \
                         max_headers=None)
      :async:
      :noindexentry:

      Performs an asynchronous HTTP request. Returns a response object that
      should be used as an async context manager.

      :param str method: HTTP method

      :param url: Request URL, :class:`~yarl.URL` or :class:`str` that will
                  be encoded with :class:`~yarl.URL` (see :class:`~yarl.URL`
                  to skip encoding).

      :param params: Mapping, iterable of tuple of *key*/*value* pairs or
                     string to be sent as parameters in the query
                     string of the new request. Ignored for subsequent
                     redirected requests (optional)

                     Allowed values are:

                     - :class:`collections.abc.Mapping` e.g. :class:`dict`,
                       :class:`multidict.MultiDict` or
                       :class:`multidict.MultiDictProxy`
                     - :class:`collections.abc.Iterable` e.g. :class:`tuple` or
                       :class:`list`
                     - :class:`str` with preferably url-encoded content
                       (**Warning:** content will not be encoded by *aiohttp*)

      :param data: The data to send in the body of the request. This can be a
                   :class:`FormData` object or anything that can be passed into
                   :class:`FormData`, e.g. a dictionary, bytes, or file-like object.
                   (optional)

      :param json: Any json compatible python object
                   (optional). *json* and *data* parameters could not
                   be used at the same time.

      :param dict cookies: HTTP Cookies to send with
                           the request (optional)

         Global session cookies and the explicitly set cookies will be merged
         when sending the request.

         .. versionadded:: 3.5

      :param dict headers: HTTP Headers to send with
                           the request (optional)

      :param skip_auto_headers: set of headers for which autogeneration
         should be skipped.

         *aiohttp* autogenerates headers like ``User-Agent`` or
         ``Content-Type`` if these headers are not explicitly
         passed. Using ``skip_auto_headers`` parameter allows to skip
         that generation.

         Iterable of :class:`str` or :class:`~multidict.istr`
         (optional)

      :param bool allow_redirects: Whether to process redirects or not.
         When ``True``, redirects are followed (up to ``max_redirects`` times)
         and logged into :attr:`ClientResponse.history` and ``trace_configs``.
         When ``False``, the original response is returned.
         ``True`` by default (optional).

      :param int max_redirects: Maximum number of redirects to follow.
         :exc:`TooManyRedirects` is raised if the number is exceeded.
         ``0`` means no limit, redirects are followed until the request
         times out. Use ``allow_redirects=False`` to not follow redirects at all.
         Ignored when ``allow_redirects=False``.
         ``10`` by default.

      :param bool compress: Set to ``True`` if request has to be compressed
         with deflate encoding. If `compress` can not be combined
         with a *Content-Encoding* and *Content-Length* headers.
         ``None`` by default (optional).

      :param int chunked: Enable chunked transfer encoding.
         It is up to the developer
         to decide how to chunk data streams. If chunking is enabled, aiohttp
         encodes the provided chunks in the "Transfer-encoding: chunked" format.
         If *chunked* is set, then the *Transfer-encoding* and *content-length*
         headers are disallowed. ``None`` by default (optional).

      :param bool expect100: Expect 100-continue response from server.
                             ``False`` by default (optional).

      :param bool raise_for_status: Automatically call :meth:`ClientResponse.raise_for_status` for
                                    response if set to ``True``.
                                    If set to ``None`` value from ``ClientSession`` will be used.
                                    ``None`` by default (optional).

          .. versionadded:: 3.4

      :param bool read_until_eof: Read response until EOF if response
                                  does not have Content-Length header.
                                  ``True`` by default (optional).

      :param proxy: Proxy URL, :class:`str` or :class:`~yarl.URL` (optional)

      :param int timeout: override the session's timeout.

         .. versionchanged:: 3.3

            The parameter is :class:`ClientTimeout` instance,
            :class:`float` is still supported for sake of backward
            compatibility.

            If :class:`float` is passed it is a *total* timeout (in seconds).

      :param ssl: SSL validation mode. ``True`` for default SSL check
                  (:func:`ssl.create_default_context` is used),
                  ``False`` for skip SSL certificate validation,
                  :class:`aiohttp.Fingerprint` for fingerprint
                  validation, :class:`ssl.SSLContext` for custom SSL
                  certificate validation.

                  Supersedes *verify_ssl*, *ssl_context* and
                  *fingerprint* parameters.

                  When not given, the session's ``ssl`` value is used
                  (``True`` unless set).

         .. versionadded:: 3.0

         .. versionchanged:: 3.15

            Defaults to the session's ``ssl`` value.

      :param str server_hostname: Sets or overrides the host name that the
         target server's certificate will be matched against.

         See :py:meth:`asyncio.loop.create_connection` for more information.

         .. versionadded:: 3.9

      :param collections.abc.Mapping proxy_headers: HTTP headers to send to the proxy if the
         parameter proxy has been provided.

         .. versionadded:: 2.3

      :param trace_request_ctx: Object used to give as a kw param for each new
        :class:`TraceConfig` object instantiated,
        used to give information to the
        tracers that is only available at request time.

         .. versionadded:: 3.0

      :param middlewares: A sequence of middleware instances to apply to this request only.
                         Each middleware must match the :type:`ClientMiddlewareType` signature.
                         ``None`` by default which uses session middlewares.
                         See :ref:`aiohttp-client-middleware` for more information.

         .. versionadded:: 3.12

      :param upload_tracker: An :class:`UploadTracker` instance observing
                             this request's body upload.
                             ``None`` by default (no tracking).

         .. versionadded:: 3.14.4

      :param circuit_breaker: ``None`` (default) uses the key's registered
         configuration, then the session default. A
         :class:`CircuitBreakerConfig` supplies the thresholds and the
         failure classification for this request only. ``False`` bypasses the
         circuit breaker completely. See :ref:`aiohttp-client-circuit-breaker`
         for what a per-request configuration can and cannot change.

         .. versionadded:: 4.0

      :param int read_bufsize: Size of the read buffer (:attr:`ClientResponse.content`).
                              ``None`` by default,
                              it means that the session global value is used.

          .. versionadded:: 3.7

      :param bool auto_decompress: Automatically decompress response body.
         Overrides :attr:`ClientSession.auto_decompress`.
         May be used to enable/disable auto decompression on a per-request basis.

      :param int max_line_size: Maximum allowed size of lines in responses.

      :param int max_field_size: Maximum allowed size of header name and value combined in responses.

      :param int max_headers: Maximum number of headers and trailers combined in responses.

      :return ClientResponse: a :class:`client response <ClientResponse>`
         object.

   .. method:: get(url, *, allow_redirects=True, **kwargs)
      :async:

      Perform a ``GET`` request. Returns an async context manager.

      In order to modify inner
      :meth:`request<aiohttp.ClientSession.request>`
      parameters, provide `kwargs`.

      :param url: Request URL, :class:`str` or :class:`~yarl.URL`

      :param bool allow_redirects: Whether to process redirects or not.
         When ``True``, redirects are followed and logged into
         :attr:`ClientResponse.history`.
         When ``False``, the original response is returned.
         ``True`` by default (optional).

      :return ClientResponse: a :class:`client response
                              <ClientResponse>` object.

   .. method:: post(url, *, data=None, **kwargs)
      :async:

      Perform a ``POST`` request. Returns an async context manager.

      In order to modify inner
      :meth:`request<aiohttp.ClientSession.request>`
      parameters, provide `kwargs`.


      :param url: Request URL, :class:`str` or :class:`~yarl.URL`

      :param data: Data to send in the body of the request; see
                   :meth:`request<aiohttp.ClientSession.request>`
                   for details (optional)

      :return ClientResponse: a :class:`client response
                              <ClientResponse>` object.

   .. method:: put(url, *, data=None, **kwargs)
      :async:

      Perform a ``PUT`` request. Returns an async context manager.

      In order to modify inner
      :meth:`request<aiohttp.ClientSession.request>`
      parameters, provide `kwargs`.


      :param url: Request URL, :class:`str` or :class:`~yarl.URL`

      :param data: Data to send in the body of the request; see
                   :meth:`request<aiohttp.ClientSession.request>`
                   for details (optional)

      :return ClientResponse: a :class:`client response
                              <ClientResponse>` object.

   .. method:: delete(url, **kwargs)
      :async:

      Perform a ``DELETE`` request. Returns an async context manager.

      In order to modify inner
      :meth:`request<aiohttp.ClientSession.request>`
      parameters, provide `kwargs`.

      :param url: Request URL, :class:`str` or :class:`~yarl.URL`

      :return ClientResponse: a :class:`client response
                              <ClientResponse>` object.

   .. method:: head(url, *, allow_redirects=False, **kwargs)
      :async:

      Perform a ``HEAD`` request. Returns an async context manager.

      In order to modify inner
      :meth:`request<aiohttp.ClientSession.request>`
      parameters, provide `kwargs`.

      :param url: Request URL, :class:`str` or :class:`~yarl.URL`

      :param bool allow_redirects: Whether to process redirects or not.
         When ``True``, redirects are followed and logged into
         :attr:`ClientResponse.history`.
         When ``False``, the original response is returned.
         ``False`` by default (optional).

      :return ClientResponse: a :class:`client response
                              <ClientResponse>` object.

   .. method:: options(url, *, allow_redirects=True, **kwargs)
      :async:

      Perform an ``OPTIONS`` request. Returns an async context manager.

      In order to modify inner
      :meth:`request<aiohttp.ClientSession.request>`
      parameters, provide `kwargs`.


      :param url: Request URL, :class:`str` or :class:`~yarl.URL`

      :param bool allow_redirects: Whether to process redirects or not.
         When ``True``, redirects are followed and logged into
         :attr:`ClientResponse.history`.
         When ``False``, the original response is returned.
         ``True`` by default (optional).

      :return ClientResponse: a :class:`client response
                              <ClientResponse>` object.

   .. method:: patch(url, *, data=None, **kwargs)
      :async:

      Perform a ``PATCH`` request. Returns an async context manager.

      In order to modify inner
      :meth:`request<aiohttp.ClientSession.request>`
      parameters, provide `kwargs`.

      :param url: Request URL, :class:`str` or :class:`~yarl.URL`

      :param data: Data to send in the body of the request; see
                   :meth:`request<aiohttp.ClientSession.request>`
                   for details (optional)

      :return ClientResponse: a :class:`client response
                              <ClientResponse>` object.

   .. method:: ws_connect(url, *, method='GET', \
                            protocols=(), \
                            timeout=sentinel,\
                            autoclose=True,\
                            autoping=True,\
                            heartbeat=None,\
                            origin=None, \
                            params=None, \
                            headers=None, \
                            proxy=None, ssl=True, \
                            verify_ssl=None, fingerprint=None, \
                            ssl_context=None, proxy_headers=None, \
                            compress=0, max_msg_size=4194304, \
                            decode_text=True)
      :async:

      Create a websocket connection. Returns a
      :class:`ClientWebSocketResponse` async context manager object.

      :param url: Websocket server url, :class:`~yarl.URL` or :class:`str` that
                  will be encoded with :class:`~yarl.URL` (see :class:`~yarl.URL`
                  to skip encoding).

      :param tuple protocols: Websocket protocols

      :param timeout: a :class:`ClientWSTimeout` timeout for websocket.
                      By default, the value
                      `ClientWSTimeout(ws_receive=None, ws_close=10.0)` is used
                      (``10.0`` seconds for the websocket to close).
                      ``None`` means no timeout will be used.

      :param bool autoclose: Automatically close websocket connection on close
                             message from server. If *autoclose* is False
                             then close procedure has to be handled manually.
                             ``True`` by default

      :param bool autoping: automatically send *pong* on *ping*
                            message from server. ``True`` by default

      :param float heartbeat: Send *ping* message every *heartbeat*
                              seconds and wait *pong* response, if
                              *pong* response is not received then
                              close connection. The timer is reset on any
                              inbound data reception (coalesced per event loop
                              iteration). (optional)

      :param str origin: Origin header to send to server(optional)

      :param params: Mapping, iterable of tuple of *key*/*value* pairs or
                     string to be sent as parameters in the query
                     string of the new request. Ignored for subsequent
                     redirected requests (optional)

                     Allowed values are:

                     - :class:`collections.abc.Mapping` e.g. :class:`dict`,
                       :class:`multidict.MultiDict` or
                       :class:`multidict.MultiDictProxy`
                     - :class:`collections.abc.Iterable` e.g. :class:`tuple` or
                       :class:`list`
                     - :class:`str` with preferably url-encoded content
                       (**Warning:** content will not be encoded by *aiohttp*)

      :param dict headers: HTTP Headers to send with
                           the request (optional)

      :param str proxy: Proxy URL, :class:`str` or :class:`~yarl.URL` (optional)

      :param ssl: SSL validation mode. ``True`` for default SSL check
                  (:func:`ssl.create_default_context` is used),
                  ``False`` for skip SSL certificate validation,
                  :class:`aiohttp.Fingerprint` for fingerprint
                  validation, :class:`ssl.SSLContext` for custom SSL
                  certificate validation.

                  Supersedes *verify_ssl*, *ssl_context* and
                  *fingerprint* parameters.

                  When not given, the session's ``ssl`` value is used
                  (``True`` unless set).

         .. versionadded:: 3.0

         .. versionchanged:: 3.15

            Defaults to the session's ``ssl`` value.

      :param bool verify_ssl: Perform SSL certificate validation for
         *HTTPS* requests (enabled by default). May be disabled to
         skip validation for sites with invalid certificates.

         .. versionadded:: 2.3

         .. deprecated:: 3.0

            Use ``ssl=False``

      :param bytes fingerprint: Pass the SHA256 digest of the expected
         certificate in DER format to verify that the certificate the
         server presents matches. Useful for `certificate pinning
         <https://en.wikipedia.org/wiki/HTTP_Public_Key_Pinning>`_.

         Note: use of MD5 or SHA1 digests is insecure and deprecated.

         .. versionadded:: 2.3

         .. deprecated:: 3.0

            Use ``ssl=aiohttp.Fingerprint(digest)``

      :param ssl.SSLContext ssl_context: ssl context used for processing
         *HTTPS* requests (optional).

         *ssl_context* may be used for configuring certification
         authority channel, supported SSL options etc.

         .. versionadded:: 2.3

         .. deprecated:: 3.0

            Use ``ssl=ssl_context``

      :param dict proxy_headers: HTTP headers to send to the proxy if the
         parameter proxy has been provided.

         .. versionadded:: 2.3

      :param int compress: Enable Per-Message Compress Extension support.
                           0 for disable, 9 to 15 for window bit support.
                           Default value is 0.

         .. versionadded:: 2.3

      :param int max_msg_size: maximum size of read websocket message,
                               4 MB by default. To disable the size
                               limit use ``0``.

         .. versionadded:: 3.3

      :param str method: HTTP method to establish WebSocket connection,
                         ``'GET'`` by default.

         .. versionadded:: 3.5

      :param bool decode_text: If ``True`` (default), TEXT messages are
                               decoded to strings. If ``False``, TEXT messages
                               are returned as raw bytes, which can improve
                               performance when using JSON parsers like
                               ``orjson`` that accept bytes directly.

         .. versionadded:: 3.14


   .. method:: close()
      :async:

      Close underlying connector.

      Release all acquired resources.

   .. method:: detach()

      Detach connector from session without closing the former.

      Session is switched to closed state anyway.



Basic API
---------

While we encourage :class:`ClientSession` usage we also provide simple
coroutines for making HTTP requests.

Basic API is good for performing simple HTTP requests without
keepaliving, cookies and complex connection stuff like properly configured SSL
certification chaining.


.. function:: request(method, url, *, params=None, data=None, \
                        json=None,\
                        cookies=None, headers=None, skip_auto_headers=None, \
                        allow_redirects=True, max_redirects=10, \
                        compress=False, chunked=None, expect100=False, raise_for_status=None, \
                        read_until_eof=True, \
                        proxy=None, \
                        timeout=sentinel, ssl=True, \
                        server_hostname=None, \
                        proxy_headers=None, \
                        trace_request_ctx=None, \
                        read_bufsize=None, \
                        auto_decompress=None, \
                        max_line_size=None, \
                        max_field_size=None, \
                        max_headers=None, \
                        version=aiohttp.HttpVersion11, \
                        connector=None)
   :canonical: aiohttp.client.request
   :async:

   Asynchronous context manager for performing an asynchronous HTTP
   request. Returns a :class:`ClientResponse` response object. Use as
   an async context manager.

   :param str method: HTTP method

   :param url: Request URL, :class:`~yarl.URL` or :class:`str` that will
               be encoded with :class:`~yarl.URL` (see :class:`~yarl.URL`
               to skip encoding).

   :param params: Mapping, iterable of tuple of *key*/*value* pairs or
                  string to be sent as parameters in the query
                  string of the new request. Ignored for subsequent
                  redirected requests (optional)

                  Allowed values are:

                  - :class:`collections.abc.Mapping` e.g. :class:`dict`,
                     :class:`multidict.MultiDict` or
                     :class:`multidict.MultiDictProxy`
                  - :class:`collections.abc.Iterable` e.g. :class:`tuple` or
                     :class:`list`
                  - :class:`str` with preferably url-encoded content
                     (**Warning:** content will not be encoded by *aiohttp*)

   :param data: The data to send in the body of the request. This can be a
                :class:`FormData` object or anything that can be passed into
                :class:`FormData`, e.g. a dictionary, bytes, or file-like object.
                (optional)

   :param json: Any json compatible python object (optional). *json* and *data*
                parameters could not be used at the same time.

   :param dict cookies: HTTP Cookies to send with the request (optional)

   :param dict headers: HTTP Headers to send with the request (optional)

   :param skip_auto_headers: set of headers for which autogeneration
      should be skipped.

      *aiohttp* autogenerates headers like ``User-Agent`` or
      ``Content-Type`` if these headers are not explicitly
      passed. Using ``skip_auto_headers`` parameter allows to skip
      that generation.

      Iterable of :class:`str` or :class:`~multidict.istr`
      (optional)

   :param bool allow_redirects: Whether to process redirects or not.
      When ``True``, redirects are followed (up to ``max_redirects`` times)
      and logged into :attr:`ClientResponse.history` and ``trace_configs``.
      When ``False``, the original response is returned.
      ``True`` by default (optional).

   :param int max_redirects: Maximum number of redirects to follow.
      :exc:`TooManyRedirects` is raised if the number is exceeded.
      ``0`` means no limit, redirects are followed until the request
      times out. Use ``allow_redirects=False`` to not follow redirects at all.
      Ignored when ``allow_redirects=False``.
      ``10`` by default.

   :param compress: Set to ``True`` to compress the request body with
                    ``deflate`` encoding, or pass ``"deflate"`` or ``"gzip"``
                    explicitly to choose the content encoding. ``False`` by
                    default.

                    This parameter cannot be combined with
                    *Content-Encoding* or *Content-Length* headers.

   :param int chunked: Enables chunked transfer encoding.
      It is up to the developer
      to decide how to chunk data streams. If chunking is enabled, aiohttp
      encodes the provided chunks in the "Transfer-encoding: chunked" format.
      If *chunked* is set, then the *Transfer-encoding* and *content-length*
      headers are disallowed. ``None`` by default (optional).

   :param bool expect100: Expect 100-continue response from server.
                          ``False`` by default (optional).

   :param bool raise_for_status: Automatically call
                                 :meth:`ClientResponse.raise_for_status`
                                 for response if set to ``True``.  If
                                 set to ``None`` value from
                                 ``ClientSession`` will be used.
                                 ``None`` by default (optional).

      .. versionadded:: 3.4

   :param bool read_until_eof: Read response until EOF if response
                               does not have Content-Length header.
                               ``True`` by default (optional).

   :param proxy: Proxy URL, :class:`str` or :class:`~yarl.URL` (optional)

   :param timeout: a :class:`ClientTimeout` settings structure, 300 seconds (5min)
        total timeout, 30 seconds socket connect timeout by default.

   :param ssl: SSL validation mode. ``True`` for default SSL check
               (:func:`ssl.create_default_context` is used),
               ``False`` for skip SSL certificate validation,
               :class:`aiohttp.Fingerprint` for fingerprint
               validation, :class:`ssl.SSLContext` for custom SSL
               certificate validation.

               Supersedes *verify_ssl*, *ssl_context* and
               *fingerprint* parameters.

   :param str server_hostname: Sets or overrides the host name that the
      target server's certificate will be matched against.

      See :py:meth:`asyncio.loop.create_connection`
      for more information.

   :param collections.abc.Mapping proxy_headers: HTTP headers to send to the proxy
      if the parameter proxy has been provided.

   :param trace_request_ctx: Object used to give as a kw param for each new
      :class:`TraceConfig` object instantiated,
      used to give information to the
      tracers that is only available at request time.

   :param int read_bufsize: Size of the read buffer (:attr:`ClientResponse.content`).
                            ``None`` by default,
                            it means that the session global value is used.

      .. versionadded:: 3.7

   :param bool auto_decompress: Automatically decompress response body.
      May be used to enable/disable auto decompression on a per-request basis.

   :param int max_line_size: Maximum allowed size of lines in responses.

   :param int max_field_size: Maximum allowed size of header name and value combined in responses.

   :param int max_headers: Maximum number of headers and trailers combined in responses.

   :param aiohttp.protocol.HttpVersion version: Request HTTP version,
      ``HTTP 1.1`` by default. (optional)

   :param aiohttp.BaseConnector connector: BaseConnector sub-class
      instance to support connection pooling. (optional)

   :return ClientResponse: a :class:`client response <ClientResponse>` object.

   Usage::

      import aiohttp

      async def fetch():
          async with aiohttp.request('GET',
                  'http://python.org/') as resp:
              assert resp.status == 200
              print(await resp.text())


.. _aiohttp-client-reference-connectors:

Connectors
----------

Connectors are transports for aiohttp client API.

There are standard connectors:

1. :class:`TCPConnector` for regular *TCP sockets* (both *HTTP* and
   *HTTPS* schemes supported).
2. :class:`UnixConnector` for connecting via UNIX socket (it's used mostly for
   testing purposes).

All connector classes should be derived from :class:`BaseConnector`.

By default all *connectors* support *keep-alive connections* (behavior
is controlled by *force_close* constructor's parameter).


.. class:: BaseConnector(*, keepalive_timeout=15, \
                         force_close=False, limit=100, limit_per_host=0, \
                         enable_cleanup_closed=False, loop=None)
   :canonical: aiohttp.connector.BaseConnector

   Base class for all connectors.

   :param keepalive_timeout: timeout for connection reusing
                             after releasing (optional). Set to
                             ``None`` to reuse connections
                             indefinitely, regardless of how long
                             they've been idle. For disabling
                             *keep-alive* feature entirely use
                             ``force_close=True`` flag instead.
   :type keepalive_timeout: float | None

   :param int limit: total number simultaneous connections. If *limit* is
                     ``0`` the connector has no limit (default: 100).

   :param int limit_per_host: limit simultaneous connections to the same
      endpoint.  Endpoints are the same if they are
      have equal ``(host, port, is_ssl)`` triple.
      If *limit* is ``0`` the connector has no limit (default: 0).

   :param bool force_close: close underlying sockets after
                            connection releasing (optional).

   :param bool enable_cleanup_closed: some SSL servers do not properly complete
      SSL shutdown process, in that case asyncio leaks SSL connections.
      If this parameter is set to True, aiohttp additionally aborts underlining
      transport after 2 seconds. It is off by default.

      For Python version 3.12.7+, or 3.13.1 and later,
      this parameter is ignored because the asyncio SSL connection
      leak is fixed in these versions of Python.


   :param loop: :ref:`event loop<asyncio-event-loop>`
      used for handling connections.
      If param is ``None``, :func:`asyncio.get_event_loop`
      is used for getting default event loop.

      .. deprecated:: 2.0

   .. attribute:: closed

      Read-only property, ``True`` if connector is closed.

   .. attribute:: force_close

      Read-only property, ``True`` if connector should ultimately
      close connections on releasing.

   .. attribute:: limit

      The total number for simultaneous connections.
      If limit is 0 the connector has no limit. The default limit size is 100.

   .. attribute:: limit_per_host

      The limit for simultaneous connections to the same
      endpoint.

      Endpoints are the same if they are have equal ``(host, port,
      is_ssl)`` triple.

      If *limit_per_host* is ``0`` the connector has no limit per host.

      Read-only property.

   .. method:: close()
      :async:

      Close all opened connections.

   .. method:: connect(request)
      :async:

      Get a free connection from pool or create new one if connection
      is absent in the pool.

      The call may be paused if :attr:`limit` is exhausted until used
      connections returns to pool.

      :param aiohttp.ClientRequest request: request object
                                                   which is connection
                                                   initiator.

      :return: :class:`Connection` object.

   .. method:: _create_connection(req)
      :async:

      Abstract method for actual connection establishing, should be
      overridden in subclasses.


.. py:class:: AddrInfoType

   Refer to :py:data:`aiohappyeyeballs.AddrInfoType` for more info.

.. warning::

   Be sure to use ``aiohttp.AddrInfoType`` rather than
   ``aiohappyeyeballs.AddrInfoType`` to avoid import breakage, as
   it is likely to be removed from :mod:`aiohappyeyeballs` in the
   future.


.. py:class:: SocketFactoryType

   Refer to :py:data:`aiohappyeyeballs.SocketFactoryType` for more info.

.. warning::

   Be sure to use ``aiohttp.SocketFactoryType`` rather than
   ``aiohappyeyeballs.SocketFactoryType`` to avoid import breakage,
   as it is likely to be removed from :mod:`aiohappyeyeballs` in the
   future.


.. class:: TCPConnector(*, ssl=True, verify_ssl=True, fingerprint=None, \
                 use_dns_cache=True, ttl_dns_cache=10, \
                 family=0, ssl_context=None, local_addr=None, \
                 resolver=None, keepalive_timeout=sentinel, \
                 force_close=False, limit=100, limit_per_host=0, \
                 enable_cleanup_closed=False, timeout_ceil_threshold=5, \
                 happy_eyeballs_delay=0.25, interleave=None, loop=None, \
                 socket_factory=None, ssl_shutdown_timeout=0)
   :canonical: aiohttp.connector.TCPConnector

   Connector for working with *HTTP* and *HTTPS* via *TCP* sockets.

   The most common transport. When you don't know what connector type
   to use, use a :class:`TCPConnector` instance.

   :class:`TCPConnector` inherits from :class:`BaseConnector`.

   Constructor accepts all parameters suitable for
   :class:`BaseConnector` plus several TCP-specific ones:

      :param ssl: **(DEPRECATED)** SSL validation mode. ``True`` for default
                  SSL check (:func:`ssl.create_default_context` is used),
                  ``False`` for skip SSL certificate validation,
                  :class:`aiohttp.Fingerprint` for fingerprint
                  validation, :class:`ssl.SSLContext` for custom SSL
                  certificate validation.

                  Supersedes *verify_ssl*, *ssl_context* and
                  *fingerprint* parameters.

         .. versionadded:: 3.0

         .. deprecated:: 4.0

            Scheduled for removal in 5.0. Pass *ssl* to
            :class:`ClientSession` for a session-wide default, or to
            :meth:`ClientSession.get` and others per request.

   :param bool verify_ssl: perform SSL certificate validation for
      *HTTPS* requests (enabled by default). May be disabled to
      skip validation for sites with invalid certificates.

      .. deprecated:: 2.3

         Pass *verify_ssl* to ``ClientSession.get()`` etc.

   :param bytes fingerprint: pass the SHA256 digest of the expected
      certificate in DER format to verify that the certificate the
      server presents matches. Useful for `certificate pinning
      <https://en.wikipedia.org/wiki/HTTP_Public_Key_Pinning>`_.

      Note: use of MD5 or SHA1 digests is insecure and deprecated.

      .. deprecated:: 2.3

         Pass *verify_ssl* to ``ClientSession.get()`` etc.

   :param bool use_dns_cache: use internal cache for DNS lookups, ``True``
      by default.

      Enabling an option *may* speedup connection
      establishing a bit but may introduce some
      *side effects* also.

   :param int ttl_dns_cache: expire after some seconds the DNS entries, ``None``
      means cached forever. By default 10 seconds (optional).

      In some environments the IP addresses related to a specific HOST can
      change after a specific time. Use this option to keep the DNS cache
      updated refreshing each entry after N seconds.

   :param int limit: total number simultaneous connections. If *limit* is
                     ``0`` the connector has no limit (default: 100).

   :param int limit_per_host: limit simultaneous connections to the same
      endpoint.  Endpoints are the same if they are
      have equal ``(host, port, is_ssl)`` triple.
      If *limit* is ``0`` the connector has no limit (default: 0).

   :param aiohttp.abc.AbstractResolver resolver: custom resolver
      instance to use.  ``aiohttp.DefaultResolver`` by
      default (asynchronous if ``aiodns>=1.1`` is installed).

      Custom resolvers allow to resolve hostnames differently than the
      way the host is configured.

      The resolver is ``aiohttp.ThreadedResolver`` by default,
      asynchronous version is pretty robust but might fail in
      very rare cases.

   :param int family: TCP socket family, both IPv4 and IPv6 by default.
                      For *IPv4* only use :data:`socket.AF_INET`,
                      for  *IPv6* only -- :data:`socket.AF_INET6`.

                      *family* is ``0`` by default, that means both
                      IPv4 and IPv6 are accepted. To specify only
                      concrete version please pass
                      :data:`socket.AF_INET` or
                      :data:`socket.AF_INET6` explicitly.

   :param ssl.SSLContext ssl_context: SSL context used for processing
      *HTTPS* requests (optional).

      *ssl_context* may be used for configuring certification
      authority channel, supported SSL options etc.

   :param tuple local_addr: tuple of ``(local_host, local_port)`` used to bind
      socket locally if specified.

   :param bool force_close: close underlying sockets after
                            connection releasing (optional).

   :param bool enable_cleanup_closed: Some ssl servers do not properly complete
      SSL shutdown process, in that case asyncio leaks SSL connections.
      If this parameter is set to True, aiohttp additionally aborts underlining
      transport after 2 seconds. It is off by default.

   :param float happy_eyeballs_delay: The amount of time in seconds to wait for a
      connection attempt to complete, before starting the next attempt in parallel.
      This is the “Connection Attempt Delay” as defined in RFC 8305. To disable
      Happy Eyeballs, set this to ``None``. The default value recommended by the
      RFC is 0.25 (250 milliseconds).

        .. versionadded:: 3.10

   :param int interleave: controls address reordering when a host name resolves
      to multiple IP addresses. If ``0`` or unspecified, no reordering is done, and
      addresses are tried in the order returned by the resolver. If a positive
      integer is specified, the addresses are interleaved by address family, and
      the given integer is interpreted as “First Address Family Count” as defined
      in RFC 8305. The default is ``0`` if happy_eyeballs_delay is not specified, and
      ``1`` if it is.

        .. versionadded:: 3.10

   :param SocketFactoryType socket_factory: This function takes an
      :py:data:`AddrInfoType` and is used in lieu of
      :py:func:`socket.socket` when creating TCP connections.

        .. versionadded:: 3.12

   :param float ssl_shutdown_timeout: **(DEPRECATED)** This parameter is deprecated
      and will be removed in aiohttp 4.0. Grace period for SSL shutdown on TLS
      connections when the connector is closed (``0`` seconds by default).
      By default (``0``), SSL connections are aborted immediately when the
      connector is closed, without performing the shutdown handshake. During
      normal operation, SSL connections use Python's default SSL shutdown
      behavior. Setting this to a positive value (e.g., ``0.1``) will perform
      a graceful shutdown when closing the connector, notifying the remote
      server which can help prevent "connection reset" errors at the cost of
      additional cleanup time.

        .. versionadded:: 3.12.5

        .. versionchanged:: 3.12.11
           Changed default from ``0.1`` to ``0`` to abort SSL connections
           immediately when the connector is closed. Added support for
           ``ssl_shutdown_timeout=0`` on all Python versions.

        .. deprecated:: 3.12.11
           This parameter is deprecated and will be removed in aiohttp 4.0.

   .. attribute:: family

      *TCP* socket family e.g. :data:`socket.AF_INET` or
      :data:`socket.AF_INET6`

      Read-only property.

   .. attribute:: dns_cache

      Use quick lookup in internal *DNS* cache for host names if ``True``.

      Read-only :class:`bool` property.

   .. attribute:: cached_hosts

      The cache of resolved hosts if :attr:`dns_cache` is enabled.

      Read-only :class:`types.MappingProxyType` property.

   .. method:: clear_dns_cache(self, host=None, port=None)

      Clear internal *DNS* cache.

      Remove specific entry if both *host* and *port* are specified,
      clear all cache otherwise.


.. class:: UnixConnector(path, *, conn_timeout=None, \
                         keepalive_timeout=30, limit=100, \
                         force_close=False, loop=None)
   :canonical: aiohttp.connector.UnixConnector

   Unix socket connector.

   Use :class:`UnixConnector` for sending *HTTP/HTTPS* requests
   through *UNIX Sockets* as underlying transport.

   UNIX sockets are handy for writing tests and making very fast
   connections between processes on the same host.

   :class:`UnixConnector` is inherited from :class:`BaseConnector`.

    Usage::

       conn = UnixConnector(path='/path/to/socket')
       session = ClientSession(connector=conn)
       async with session.get('http://python.org') as resp:
           ...

   Constructor accepts all parameters suitable for
   :class:`BaseConnector` plus UNIX-specific one:

   :param str path: Unix socket path


   .. attribute:: path

      Path to *UNIX socket*, read-only :class:`str` property.


.. class:: Connection
   :canonical: aiohttp.connector.Connection

   Encapsulates single connection in connector object.

   End user should never create :class:`Connection` instances manually
   but get it by :meth:`BaseConnector.connect` coroutine.

   .. attribute:: closed

      :class:`bool` read-only property, ``True`` if connection was
      closed, released or detached.

   .. attribute:: loop

      Event loop used for connection

      .. deprecated:: 3.5

   .. attribute:: transport

      Connection transport

   .. method:: close()

      Close connection with forcibly closing underlying socket.

   .. method:: release()

      Release connection back to connector.

      Underlying socket is not closed, the connection may be reused
      later if timeout (30 seconds by default) for connection was not
      expired.


Response object
---------------

.. class:: ClientResponse
   :canonical: aiohttp.client_reqrep.ClientResponse

   Client response returned by :meth:`aiohttp.ClientSession.request` and family.

   User never creates the instance of ClientResponse class but gets it
   from API calls.

   :class:`ClientResponse` supports async context manager protocol, e.g.::

       resp = await client_session.get(url)
       async with resp:
           assert resp.status == 200

   After exiting from ``async with`` block response object will be
   *released* (see :meth:`release` method).

   .. attribute:: version

      Response's version, :class:`~aiohttp.protocol.HttpVersion` instance.

   .. attribute:: status

      HTTP status code of response (:class:`int`), e.g. ``200``.

   .. attribute:: reason

      HTTP status reason of response (:class:`str`), e.g. ``"OK"``.

   .. attribute:: ok

      Boolean representation of HTTP status code (:class:`bool`).
      ``True`` if ``status`` is less than ``400``; otherwise, ``False``.

   .. attribute:: method

      Request's method (:class:`str`).

   .. attribute:: url

      URL of request (:class:`~yarl.URL`).

   .. attribute:: real_url

      Unmodified URL of request with URL fragment unstripped (:class:`~yarl.URL`).

      .. versionadded:: 3.2

   .. attribute:: connection

      :class:`Connection` used for handling response.

   .. attribute:: content

      Payload stream, which contains response's BODY (:class:`StreamReader`).
      It supports various reading methods depending on the expected format.
      When chunked transfer encoding is used by the server, allows retrieving
      the actual http chunks.

      Reading from the stream may raise
      :exc:`aiohttp.ClientPayloadError` if the response object is
      closed before response receives all data or in case if any
      transfer encoding related errors like malformed chunked
      encoding of broken compression data.

   .. attribute:: cookies

      HTTP cookies of response (*Set-Cookie* HTTP header,
      :class:`~http.cookies.SimpleCookie`).

      .. note::

         Since :class:`~http.cookies.SimpleCookie` uses cookie name as the
         key, cookies with the same name but different domains or paths will
         be overwritten. Only the last cookie with a given name will be
         accessible via this attribute.

         To read each ``Set-Cookie`` field separately, including cookies
         with the same name, use :attr:`raw_headers`.

         At most 50 valid ``Set-Cookie`` fields are parsed, here and for the
         session's cookie jar.

   .. attribute:: headers

      A read-only, case-insensitive mapping of response headers.
      Iteration yields each header name once, in order of first appearance.
      ``len(response.headers)`` counts distinct names.

   .. attribute:: raw_headers

      A sequence of ``(name, value)`` byte pairs that preserves the original
      spelling and order of all response headers, including repeated fields.

   .. attribute:: links

      Link HTTP header parsed into a :class:`~multidict.MultiDictProxy`.

      For each link, key is link param `rel` when it exists, or link url as
      :class:`str` otherwise, and value is :class:`~multidict.MultiDictProxy`
      of link params and url at key `url` as :class:`~yarl.URL` instance.

      .. versionadded:: 3.2

   .. attribute:: content_type

      Read-only property with *content* part of *Content-Type* header.

      .. note::

         Returns ``'application/octet-stream'`` if no Content-Type header
         is present or the value contains invalid syntax according to
         :rfc:`9110`. To see the original header check
         ``resp.headers["Content-Type"]``.

         To make sure Content-Type header is not present in
         the server reply, use :attr:`headers` or :attr:`raw_headers`, e.g.
         ``'Content-Type' not in resp.headers``.

   .. attribute:: charset

      Read-only property that specifies the *encoding* for the request's BODY.

      The value is parsed from the *Content-Type* HTTP header.

      Returns :class:`str` like ``'utf-8'`` or ``None`` if no *Content-Type*
      header present in HTTP headers or it has no charset information.

   .. attribute:: content_disposition

      Read-only property that specified the *Content-Disposition* HTTP header.

      Instance of :class:`ContentDisposition` or ``None`` if no *Content-Disposition*
      header present in HTTP headers.

   .. attribute:: history

      A :class:`~collections.abc.Sequence` of :class:`ClientResponse`
      objects of preceding requests (earliest request first) if there were
      redirects, an empty sequence otherwise.

   .. method:: close()

      Close response and underlying connection.

      For :term:`keep-alive` support see :meth:`release`.

   .. method:: read()
      :async:

      Read the whole response's body as :class:`bytes`.

      Close underlying connection if data reading gets an error,
      release connection otherwise.

      Raise an :exc:`aiohttp.ClientResponseError` if the data can't
      be read.

      :return bytes: read *BODY*.

      .. seealso:: :meth:`close`, :meth:`release`.

   .. method:: release()

      It is not required to call `release` on the response
      object. When the client fully receives the payload, the
      underlying connection automatically returns back to pool. If the
      payload is not fully read, the connection is closed

   .. method:: raise_for_status()

      Raise an :exc:`aiohttp.ClientResponseError` if the response
      status is 400 or higher.

      Do nothing for success responses (less than 400).

   .. method:: text(encoding=None)
      :async:

      Read response's body and return decoded :class:`str` using
      specified *encoding* parameter.

      If *encoding* is ``None`` content encoding is determined from the
      Content-Type header, or using the ``fallback_charset_resolver`` function.

      Close underlying connection if data reading gets an error,
      release connection otherwise.

      :param str encoding: text encoding used for *BODY* decoding, or
                           ``None`` for encoding autodetection
                           (default).


      :raises: :exc:`UnicodeDecodeError` if decoding fails. See also
               :meth:`get_encoding`.

      :return str: decoded *BODY*

   .. method:: json(*, encoding=None, loads=json.loads, \
                      content_type='application/json')
      :async:

      Read response's body as *JSON*, return :class:`dict` using
      specified *encoding* and *loader*. If data is not still available
      a ``read`` call will be done.

      If response's `content-type` does not match `content_type` parameter
      :exc:`aiohttp.ContentTypeError` get raised.
      To disable content type check pass ``None`` value.

      :param str encoding: text encoding used for *BODY* decoding, or
                           ``None`` for encoding autodetection
                           (default).

                           By the standard JSON encoding should be
                           ``UTF-8`` but practice beats purity: some
                           servers return non-UTF
                           responses. Autodetection works pretty fine
                           anyway.

      :param collections.abc.Callable loads: :term:`callable` used for loading *JSON*
                             data, :func:`json.loads` by default.

      :param str content_type: specify response's content-type, if content type
         does not match raise :exc:`aiohttp.ClientResponseError`.
         To disable `content-type` check, pass ``None`` as value.
         (default: `application/json`).

      :return: *BODY* as *JSON* data parsed by *loads* parameter or
               ``None`` if *BODY* is empty or contains white-spaces only.

   .. attribute:: request_info

       A :class:`typing.NamedTuple` with request URL and headers from :class:`~aiohttp.ClientRequest`
       object, :class:`aiohttp.RequestInfo` instance.

   .. method:: get_encoding()

      Retrieve content encoding using ``charset`` info in ``Content-Type`` HTTP header.
      If no charset is present or the charset is not understood by Python, the
      ``fallback_charset_resolver`` function associated with the ``ClientSession`` is called.

      .. versionadded:: 3.0


ClientWebSocketResponse
-----------------------

To connect to a websocket server :func:`aiohttp.ws_connect` or
:meth:`aiohttp.ClientSession.ws_connect` coroutines should be used, do
not create an instance of class :class:`ClientWebSocketResponse`
manually.

.. class:: ClientWebSocketResponse()
   :canonical: aiohttp.client_ws.ClientWebSocketResponse

   Class for handling client-side websockets.

   .. attribute:: closed

      Read-only property, ``True`` if :meth:`close` has been called or
      :const:`~aiohttp.WSMsgType.CLOSE` message has been received from peer.

   .. attribute:: close_code

      Read-only property, the WebSocket close code. Initially ``None``.
      The code may come from the peer's :const:`~aiohttp.WSMsgType.CLOSE`
      message or be set locally, for example to
      :attr:`~aiohttp.WSCloseCode.ABNORMAL_CLOSURE` when closing times out
      or the connection fails.

   .. attribute:: close_reason

      Read-only property, reason from the :const:`~aiohttp.WSMsgType.CLOSE`
      message received from peer, or an empty string if the peer sent none.
      ``None`` until such a message has been received.

      .. versionadded:: 3.15

   .. attribute:: protocol

      Websocket *subprotocol* chosen after :meth:`start` call.

      May be ``None`` if server and client protocols are
      not overlapping.

   .. method:: get_extra_info(name, default=None)

      Reads optional extra information from the connection's transport.
      If no value associated with ``name`` is found, ``default`` is returned.

      See :meth:`asyncio.BaseTransport.get_extra_info`

      :param str name: The key to look up in the transport extra information.

      :param default: Default value to be used when no value for ``name`` is
                      found (default is ``None``).

   .. method:: exception()

      Returns exception if any occurs or returns None.

   .. method:: ping(message=b'')
      :async:

      Send :const:`~aiohttp.WSMsgType.PING` to peer.

      :param message: optional payload of *ping* message,
                      :class:`str` (converted to *UTF-8* encoded bytes)
                      or :class:`bytes`.

      .. versionchanged:: 3.0

         The method is converted into :term:`coroutine`

   .. method:: pong(message=b'')
      :async:

      Send :const:`~aiohttp.WSMsgType.PONG` to peer.

      :param message: optional payload of *pong* message,
                      :class:`str` (converted to *UTF-8* encoded bytes)
                      or :class:`bytes`.

      .. versionchanged:: 3.0

         The method is converted into :term:`coroutine`

   .. method:: send_str(data, compress=None)
      :async:

      Send *data* to peer as :const:`~aiohttp.WSMsgType.TEXT` message.

      :param str data: data to send.

      :param int compress: sets specific level of compression for
                           single message,
                           ``None`` for not overriding per-socket setting.

      :raise TypeError: if data is not :class:`str`

      .. versionchanged:: 3.0

         The method is converted into :term:`coroutine`,
         *compress* parameter added.

   .. method:: send_bytes(data, compress=None)
      :async:

      Send *data* to peer as :const:`~aiohttp.WSMsgType.BINARY` message.

      :param data: data to send.

      :param int compress: sets specific level of compression for
                           single message,
                           ``None`` for not overriding per-socket setting.

      :raise TypeError: if data is not :class:`bytes`,
                        :class:`bytearray` or :class:`memoryview`.

      .. versionchanged:: 3.0

         The method is converted into :term:`coroutine`,
         *compress* parameter added.

   .. method:: send_json(data, compress=None, *, dumps=json.dumps)
      :async:

      Send *data* to peer as JSON string.

      :param data: data to send.

      :param int compress: sets specific level of compression for
                           single message,
                           ``None`` for not overriding per-socket setting.

      :param collections.abc.Callable dumps: any :term:`callable` that accepts an object and
                             returns a JSON string
                             (:func:`json.dumps` by default).

      :raise RuntimeError: if connection is not started or closing

      :raise ValueError: if data is not serializable object

      :raise TypeError: if value returned by ``dumps(data)`` is not
                        :class:`str`

      .. versionchanged:: 3.0

         The method is converted into :term:`coroutine`,
         *compress* parameter added.

   .. method:: send_json_bytes(data, compress=None, *, dumps)
      :async:

      Send *data* to peer as a JSON binary frame using a bytes-returning encoder.

      :param data: data to send.

      :param int compress: sets specific level of compression for
                           single message,
                           ``None`` for not overriding per-socket setting.

      :param collections.abc.Callable dumps: any :term:`callable` that accepts an object and
                             returns JSON as :class:`bytes`
                             (e.g. ``orjson.dumps``).

      :raise RuntimeError: if connection is not started or closing

      :raise ValueError: if data is not serializable object

      :raise TypeError: if value returned by ``dumps(data)`` is not
                        :class:`bytes`

   .. method:: send_frame(message, opcode, compress=None)
      :async:

      Send a :const:`~aiohttp.WSMsgType` message *message* to peer.

      This method is low-level and should be used with caution as it
      only accepts bytes which must conform to the correct message type
      for *message*.

      It is recommended to use the :meth:`send_str`, :meth:`send_bytes`
      or :meth:`send_json` methods instead of this method.

      The primary use case for this method is to send bytes that are
      have already been encoded without having to decode and
      re-encode them.

      :param bytes message: message to send.

      :param ~aiohttp.WSMsgType opcode: opcode of the message.

      :param int compress: sets specific level of compression for
                           single message,
                           ``None`` for not overriding per-socket setting.

      .. versionadded:: 3.11

   .. method:: close(*, code=WSCloseCode.OK, message=b'')
      :async:

      A :ref:`coroutine<coroutine>` that initiates closing handshake by sending
      :const:`~aiohttp.WSMsgType.CLOSE` message. It waits for
      close response from server. To add a timeout to `close()` call
      just wrap the call with `asyncio.wait()` or `asyncio.wait_for()`.

      :param int code: closing code. See also :class:`~aiohttp.WSCloseCode`.

      :param message: optional payload of *close* message,
         :class:`str` (converted to *UTF-8* encoded bytes) or :class:`bytes`.

   .. method:: receive()
      :async:

      A :ref:`coroutine<coroutine>` that waits upcoming *data*
      message from peer and returns it.

      The coroutine implicitly handles
      :const:`~aiohttp.WSMsgType.PING`,
      :const:`~aiohttp.WSMsgType.PONG` and
      :const:`~aiohttp.WSMsgType.CLOSE` without returning the
      message.

      It process *ping-pong game* and performs *closing handshake* internally.

      :return: :class:`~aiohttp.WSMessage`

   .. method:: receive_str()
      :async:

      A :ref:`coroutine<coroutine>` that calls :meth:`receive` but
      also asserts the message type is
      :const:`~aiohttp.WSMsgType.TEXT`.

      :return str: peer's message content.

      :raise aiohttp.WSMessageTypeError: if message is not :const:`~aiohttp.WSMsgType.TEXT`.

   .. method:: receive_bytes()
      :async:

      A :ref:`coroutine<coroutine>` that calls :meth:`receive` but
      also asserts the message type is
      :const:`~aiohttp.WSMsgType.BINARY`.

      :return bytes: peer's message content.

      :raise aiohttp.WSMessageTypeError: if message is not :const:`~aiohttp.WSMsgType.BINARY`.

   .. method:: receive_json(*, loads=json.loads)
      :async:

      A :ref:`coroutine<coroutine>` that calls :meth:`receive_str` and loads
      the JSON string to a Python dict.

      :param collections.abc.Callable loads: any :term:`callable` that accepts
                              :class:`str` and returns :class:`dict`
                              with parsed JSON (:func:`json.loads` by
                              default).

      :return dict: loaded JSON content

      :raise TypeError: if message is :const:`~aiohttp.WSMsgType.BINARY`.
      :raise ValueError: if message is not valid JSON.

ClientRequest
-------------

.. class:: ClientRequest
   :canonical: aiohttp.client_reqrep.ClientRequest

   Represents an HTTP request to be sent by the client.

   This object encapsulates all the details of an HTTP request before it is sent.
   It is primarily used within client middleware to inspect or modify requests.

   .. note::

      You typically don't create ``ClientRequest`` instances directly. They are
      created internally by :class:`ClientSession` methods and passed to middleware.

   For more information about using middleware, see :ref:`aiohttp-client-middleware`.

   .. attribute:: body
      :type: Payload | Literal[b""]

      The request body payload (defaults to ``b""`` if no body passed).

      .. danger::

         **DO NOT set this attribute directly!** Direct assignment will cause resource
         leaks. Always use :meth:`update_body` instead:

         .. code-block:: python

            # WRONG - This will leak resources!
            request.body = b"new data"

            # CORRECT - Use update_body
            await request.update_body(b"new data")

         Setting body directly bypasses cleanup of the previous payload, which can
         leave file handles open, streams unclosed, and buffers unreleased.

         Additionally, setting body directly must be done from within an event loop
         and is not thread-safe. Setting body outside of an event loop may raise
         RuntimeError when closing file-based payloads.

   .. attribute:: chunked
      :type: bool | None

      Whether to use chunked transfer encoding:

      - ``True``: Use chunked encoding
      - ``False``: Don't use chunked encoding
      - ``None``: Automatically determine based on body

   .. attribute:: compress
      :type: str | None

      The compression encoding for the request body. Common values include
      ``'gzip'`` and ``'deflate'``, but any string value is technically allowed.
      ``None`` means no compression.

   .. attribute:: headers
      :type: multidict.CIMultiDict

      The HTTP headers that will be sent with the request. This is a case-insensitive
      multidict that can be modified by middleware.

      .. code-block:: python

         # Add or modify headers
         request.headers['X-Custom-Header'] = 'value'
         request.headers['User-Agent'] = 'MyApp/1.0'

   .. attribute:: is_ssl
      :type: bool

      ``True`` if the request uses a secure scheme (e.g., HTTPS, WSS), ``False`` otherwise.

   .. attribute:: method
      :type: str

      The HTTP method of the request (e.g., ``'GET'``, ``'POST'``, ``'PUT'``, etc.).

   .. attribute:: original_url
      :type: yarl.URL

      The original URL passed to the request method, including any fragment.
      This preserves the exact URL as provided by the user.

   .. attribute:: proxy
      :type: yarl.URL | None

      The proxy URL if the request will be sent through a proxy, ``None`` otherwise.

   .. attribute:: proxy_headers
      :type: multidict.CIMultiDict | None

      Headers to be sent to the proxy server (e.g., ``Proxy-Authorization``).
      Only set when :attr:`proxy` is not ``None``.

   .. attribute:: response_class
      :type: type[ClientResponse]

      The class to use for creating the response object. Defaults to
      :class:`ClientResponse` but can be customized for special handling.

   .. attribute:: server_hostname
      :type: str | None

      Override the hostname for SSL certificate verification. Useful when
      connecting through proxies or to IP addresses.

   .. attribute:: session
      :type: ClientSession

      The client session that created this request. Useful for accessing
      session-level configuration or making additional requests within middleware.

      .. warning::
         Be careful when making requests with the same session inside middleware
         to avoid infinite recursion. Use ``middlewares=()`` parameter when needed.

   .. attribute:: ssl
      :type: ssl.SSLContext | bool | Fingerprint

      SSL validation configuration for this request:

      - ``True``: Use default SSL verification
      - ``False``: Skip SSL verification
      - :class:`ssl.SSLContext`: Custom SSL context
      - :class:`Fingerprint`: Verify specific certificate fingerprint

   .. attribute:: timeout
      :type: ClientTimeout

      The timeout configuration this request runs under (read-only): the
      per-request timeout when one was passed to the request method, the
      session's default otherwise. Useful in middleware to bound waits or
      retries by the caller's time budget.

      .. versionadded:: 3.15

   .. attribute:: url
      :type: yarl.URL

      The target URL of the request with the fragment (``#...``) part stripped.
      This is the actual URL that will be used for the connection.

      .. note::
         To access the original URL with fragment, use :attr:`original_url`.

   .. attribute:: version
      :type: HttpVersion

      The HTTP version to use for the request (e.g., ``HttpVersion(1, 1)`` for HTTP/1.1).

   .. method:: update_body(body)

      Update the request body and close any existing payload to prevent resource leaks.

      **This is the ONLY correct way to modify a request body.** Never set the
      :attr:`body` attribute directly.

      This method is particularly useful in middleware when you need to modify the
      request body after the request has been created but before it's sent.

      :param body: The new body content. Can be:

                   - ``bytes``/``bytearray``: Raw binary data
                   - ``str``: Text data (encoded using charset from Content-Type)
                   - :class:`FormData`: Form data encoded as multipart/form-data
                   - :class:`Payload`: A pre-configured payload object
                   - ``AsyncIterable[bytes]``: Async iterable of bytes chunks
                   - File-like object: Will be read and sent as binary data
                   - ``None``: Clears the body

      .. code-block:: python

         async def middleware(request, handler):
             # Modify request body in middleware
             if request.method == 'POST':
                 # CORRECT: Always use update_body
                 await request.update_body(b'{"modified": true}')

                 # WRONG: Never set body directly!
                 # request.body = b'{"modified": true}'  # This leaks resources!

             # Or add authentication data to form
             if isinstance(request.body, FormData):
                 form = FormData()
                 # Copy existing fields and add auth token
                 form.add_field('auth_token', 'secret123')
                 await request.update_body(form)

             return await handler(request)

      .. note::

         This method is async because it may need to close file handles or
         other resources associated with the previous payload. Always await
         this method to ensure proper cleanup.

      .. danger::

         **Never set :attr:`ClientRequest.body` directly!** Direct assignment will cause resource
         leaks. Always use this method instead. Setting the body attribute directly:

         - Bypasses cleanup of the previous payload
         - Leaves file handles and streams open
         - Can cause memory leaks
         - May result in unexpected behavior with async iterables

      .. warning::

         When updating the body, ensure that the Content-Type header is
         appropriate for the new body content. The Content-Length header
         will be updated automatically. When using :class:`FormData` or
         :class:`Payload` objects, headers are updated automatically,
         but you may need to set Content-Type manually for raw bytes or text.

         It is not recommended to change the payload type in middleware. If the
         body was already set (e.g., as bytes), it's best to keep the same type
         rather than converting it (e.g., to str) as this may result in unexpected
         behavior.

      .. versionadded:: 3.12



Utilities
---------


.. class:: ClientTimeout(*, total=5*60, connect=None, \
                         sock_connect=None, sock_read=None)
   :canonical: aiohttp.client.ClientTimeout

   A data class for client timeout settings.

   See :ref:`aiohttp-client-timeouts` for usage examples.

   .. attribute:: total

      Total number of seconds for the whole request.

      :class:`float`, 300 seconds (5 min) by default.

   .. attribute:: connect

      Maximal number of seconds for acquiring a connection from pool.  The time
      consists connection establishment for a new connection or
      waiting for a free connection from a pool if pool connection
      limits are exceeded.

      For pure socket connection establishment time use
      :attr:`sock_connect`.

      :class:`float`, ``None`` by default.

   .. attribute:: sock_connect

      Maximal number of seconds for connecting to a peer for a new connection, not
      given from a pool.  See also :attr:`connect`.

      :class:`float`, ``None`` by default.

   .. attribute:: sock_read

      Maximal number of seconds for reading a portion of data from a peer.

      :class:`float`, ``None`` by default.


.. class:: ClientWSTimeout(*, ws_receive=None, ws_close=None)
   :canonical: aiohttp.client_ws.ClientWSTimeout

   A data class for websocket client timeout settings.

   .. attribute:: ws_receive

      A timeout for websocket to receive a complete message.

      :class:`float`, ``None`` by default.

   .. attribute:: ws_close

      A timeout for the websocket to close.

      :class:`float`, ``10.0`` by default.


   .. note::

      Timeouts of 5 seconds or more are rounded for scheduling on the next
      second boundary (an absolute time where microseconds part is zero) for the
      sake of performance.

      E.g., assume a timeout is ``10``, absolute time when timeout should expire
      is ``loop.time() + 5``, and it points to ``12345.67 + 10`` which is equal
      to ``12355.67``.

      The absolute time for the timeout cancellation is ``12356``.

      It leads to grouping all close scheduled timeout expirations to exactly
      the same time to reduce amount of loop wakeups.

      .. versionchanged:: 3.7

         Rounding to the next seconds boundary is disabled for timeouts smaller
         than 5 seconds for the sake of easy debugging.

         In turn, tiny timeouts can lead to significant performance degradation
         on production environment.


.. class:: ETag(name, is_weak=False)
   :canonical: aiohttp.helpers.ETag

   Represents `ETag` identifier.

   .. attribute:: value

      Value of corresponding etag without quotes.

   .. attribute:: is_weak

      Flag indicates that etag is weak (has `W/` prefix).

   .. versionadded:: 3.8


.. class:: ContentDisposition
   :canonical: aiohttp.client_reqrep.ContentDisposition

    A data class to represent the Content-Disposition header,
    available as :attr:`ClientResponse.content_disposition` attribute.

    .. attribute:: type

    A :class:`str` instance. Value of Content-Disposition header
    itself, e.g. ``attachment``.

    .. attribute:: filename

    A :class:`str` instance. Content filename extracted from
    parameters. May be ``None``.

    .. attribute:: parameters

    Read-only mapping contains all parameters.


.. class:: RequestInfo()
   :canonical: aiohttp.client_reqrep.RequestInfo

   A :class:`typing.NamedTuple` with request URL and headers from :class:`~aiohttp.ClientRequest`
   object, available as :attr:`ClientResponse.request_info` attribute.

   .. attribute:: url

      Requested *url*, :class:`yarl.URL` instance.

   .. attribute:: method

      Request HTTP method like ``'GET'`` or ``'POST'``, :class:`str`.

   .. attribute:: headers

      HTTP headers for request, :class:`multidict.CIMultiDict` instance.

   .. attribute:: real_url

      Requested *url* with URL fragment unstripped, :class:`yarl.URL` instance.

      .. versionadded:: 3.2



.. function:: encode_basic_auth(login, password='', encoding='utf-8')

   Encode HTTP Basic Authentication credentials as a value suitable for the
   ``Authorization`` (or ``Proxy-Authorization``) header::

       headers = {"Authorization": encode_basic_auth("user", "pass")}

   :param str login: login
   :param str password: password (``''`` by default)
   :param str encoding: encoding (``'utf-8'`` by default)
   :return: a string of the form ``"Basic <base64-encoded credentials>"``
   :rtype: str

   .. versionadded:: 3.14


.. class:: UploadTracker()
   :canonical: aiohttp.client_reqrep.UploadTracker

   Tracks upload progress of a single client request.

   Create a tracker inside a running event loop and pass it to a request
   via the ``upload_tracker`` argument; read its attributes while the
   request runs, e.g. from a progress-reporting task::

       tracker = aiohttp.UploadTracker()

       async def report_progress() -> None:
           while not tracker.upload_complete.done():
               print(f"uploaded {tracker.bytes_written} bytes")
               await asyncio.sleep(0.5)

       progress = asyncio.create_task(report_progress())
       async with session.post(url, data=data, upload_tracker=tracker) as resp:
           ...
       await progress
       # Raises if the upload failed, even when the request itself
       # succeeded because the server answered early.
       await tracker.upload_complete

   A tracker observes exactly one request: passing it to a second request
   raises :exc:`RuntimeError`. Two requests uploading the same payload
   each get their own tracker.

   .. attribute:: bytes_written

      Body bytes of the current upload attempt that have been sent to
      the kernel. Counted before transport-level transformations such as compression
      or chunked framing; within a partially sent chunk the value is a
      linear estimate. Resets to ``0`` when the request moves on to a new
      attempt, and equal to the full body size once the attempt has
      written everything.

      .. note::

         Because this only tracks the data sent to the kernel, which then buffers data
         itself, this feature is effectively useless on small payloads.
         Typically, payloads less than ~10 MiB will result in the progress
         appearing to be 100% immediately, even if not a single byte has left
         the machine yet. A payload ~20 MiB might see the progress jump to 40-50%
         immediately, etc. The larger the payload, the less noticeable this skew will be.

   .. attribute:: attempts

      Number of upload attempts dispatched: ``1`` for a plain request,
      incremented each time the request is resent, e.g. following a
      redirect or a middleware retry. A redirect that drops the body
      (such as a *303 See Other*) still counts a zero-byte attempt.

   .. attribute:: upload_complete

      An :class:`asyncio.Future` settled once no more of the body will
      be sent: with ``None`` when the final attempt wrote the body fully
      (even if the server responded first, the future settles when
      writing finishes); with the upload error when the final attempt
      failed (the request raises the same error unless the server
      already responded successfully); or with :exc:`UploadAbortedError`
      when the body was never fully sent, e.g. the request failed before
      writing started, was cancelled, or a middleware answered without
      sending the request.

      When the server answers before reading the whole body, the request
      succeeds without raising; await the future (or check its
      :meth:`~asyncio.Future.exception`) to observe such upload failures.

   .. versionadded:: 3.14.4


.. _aiohttp-client-circuit-breaker:

Circuit breaker
^^^^^^^^^^^^^^^

.. versionadded:: 4.0

A circuit breaker stops a client from sending requests to a service that keeps
failing, so a broken dependency does not tie up connections and tasks of the
caller. There is one circuit per *key* (by default the origin of the request
URL, ``scheme://host:port``). A circuit is in one of three states:

``CLOSED``
   Requests are sent. Consecutive failures are counted; reaching
   ``failure_threshold`` opens the circuit. A success resets the count.

``OPEN``
   Requests are rejected at once with :exc:`CircuitBreakerOpenError`, without
   touching the network. After ``recovery_timeout`` seconds the next request
   moves the circuit to ``HALF_OPEN``. There are no background timers: nothing
   changes until a request arrives.

``HALF_OPEN``
   At most ``half_open_max_calls`` probe requests are in flight; other
   requests are rejected. ``success_threshold`` successful probes close the
   circuit, a single failed probe opens it again and restarts the timer.

Usage::

    from aiohttp import CircuitBreakerConfig, CircuitBreakerOpenError, ClientSession

    config = CircuitBreakerConfig(failure_threshold=5, recovery_timeout=30)
    async with ClientSession(circuit_breaker=config) as session:
        try:
            async with session.get("https://api.example.com/items") as resp:
                ...
        except CircuitBreakerOpenError as exc:
            print(f"{exc.key} is failing, retry in {exc.retry_after:.0f}s")

What counts as a failure
""""""""""""""""""""""""

* A request that raises an exception matching
  ``expected_exception``. By default connection
  errors (:exc:`ClientConnectionError`, including connect and read timeouts)
  count. The exception is re-raised unchanged.
* A response whose status is in
  ``failure_statuses`` (all ``5xx`` by default). The
  response is returned to the caller unchanged; the breaker only records it.
  Pass an empty set to count exceptions only.
* Cancellation is neither a success nor a failure, and a ``HALF_OPEN`` probe
  slot held by a cancelled request is released.
* Expiry of :attr:`ClientTimeout.total <ClientTimeout.total>` is **not**
  counted either: it is neutral, like a cancellation. Use ``connect`` and
  ``sock_read`` timeouts if timeouts should open the circuit.

Per-key and per-request configuration
"""""""""""""""""""""""""""""""""""""

The configuration used for a request is chosen in this order:

1. ``request(..., circuit_breaker=config)``;
2. a configuration registered for the key with
   :meth:`CircuitBreakerRegistry.configure`;
3. the session default, :attr:`ClientSession.circuit_breaker`.

``circuit_breaker=False`` is a **full bypass**: the request does not look at
the circuit, does not record a success or a failure, does not use a
``HALF_OPEN`` probe slot, does not change statistics and does not trigger
callbacks. It is sent even if the circuit for its key is ``OPEN``.

A per-request ``CircuitBreakerConfig`` only supplies the thresholds and the
failure classification for that one request. It does **not** have its own
circuit:

* The state of a key is shared by every request to that key. Failures recorded
  by a request with its own configuration count towards the one circuit of the
  key, so such a request can open the circuit for **all** other requests to
  that key, whatever configuration they use.
* It never overrides an open circuit. If the circuit of the key is ``OPEN``,
  the request gets :exc:`CircuitBreakerOpenError` even when the given
  configuration has a larger ``failure_threshold`` or a shorter
  ``recovery_timeout``.

Middleware and retries
""""""""""""""""""""""

The circuit breaker is the innermost :ref:`middleware <aiohttp-client-middleware>`,
closest to the network. Every attempt made by a user retry middleware passes
through it and is recorded, and the rejection of an open circuit ends the retry
loop, because :exc:`CircuitBreakerOpenError` is not a response. The built-in
retry of a dropped persistent connection is also recorded per attempt.
Redirects are evaluated per hop: a redirect to another origin uses the circuit
of that origin.

Limitations
"""""""""""

* The registry never evicts circuits. A key function that produces an unbounded
  number of keys (for example the full URL) grows memory without bound. Keep
  keys coarse; the default origin key is bounded by the hosts the application
  talks to, including the hosts redirects lead to.
* :attr:`ClientTimeout.total <ClientTimeout.total>` expiry is not a failure,
  see above.
* Errors while reading the response body (for example
  :exc:`ClientPayloadError`) happen after the request has returned and are not
  seen by the circuit breaker. A ``HALF_OPEN`` probe slot is released when the
  response headers arrive, not when the body has been read.
* The handshake of :meth:`ClientSession.ws_connect` passes through the circuit
  breaker with the session configuration, but ``ws_connect`` has no
  ``circuit_breaker`` argument, so it cannot be overridden or bypassed for a
  single call. An established WebSocket connection is not covered.
* State and callbacks are synchronous and not thread-safe; use a session in the
  event loop it was created in. Callbacks run inline and must be fast. An
  exception raised by a callback is logged and otherwise ignored.


.. class:: CircuitBreakerConfig(failure_threshold=5, recovery_timeout=30.0, \
                                success_threshold=2, half_open_max_calls=1, \
                                expected_exception=(ClientConnectionError, asyncio.TimeoutError), \
                                failure_statuses=range(500, 600), \
                                key_func=None, on_state_change=None)
   :canonical: aiohttp.circuit_breaker.CircuitBreakerConfig

   Immutable circuit breaker settings. Invalid values raise :exc:`ValueError`.

   :param int failure_threshold: Consecutive failures that open a closed
      circuit. Must be at least ``1``.

   :param float recovery_timeout: Seconds a circuit stays open before the next
      request is allowed through as a probe. Must be greater than ``0``.

   :param int success_threshold: Successful probes that close a half-open
      circuit. Must be at least ``1``.

   :param int half_open_max_calls: Probe requests allowed in flight at once in
      the half-open state. Must be at least ``1``.

   :param expected_exception: An exception type or a tuple of types that count
      as a failure. A bare :exc:`TimeoutError` raised when
      :attr:`ClientTimeout.total <ClientTimeout.total>` expires is never
      counted, whatever this value is.

   :param failure_statuses: Response statuses counted as failures, an iterable
      of integers stored as a :class:`frozenset`. All ``5xx`` by default; an empty
      set disables status-based failures. This goes beyond the usual circuit
      breaker definition: aiohttp does not raise on an HTTP status by default,
      so without it a server answering ``503`` would never open the circuit.

   :param key_func: ``Callable[[yarl.URL], str]`` returning the circuit key.
      ``None`` (default) uses ``scheme://host:port``. Use a function returning
      ``str(url)`` for a circuit per full URL, mind the registry limitation
      above. The key appears in :exc:`CircuitBreakerOpenError`, in statistics
      and in callbacks, so it must not contain secrets such as tokens in the
      query string or credentials in the URL.

   :param on_state_change: ``Callable[[str, CircuitBreakerState,
      CircuitBreakerState], None]`` called synchronously with the key, the old
      state and the new state on every transition.


.. class:: CircuitBreakerRegistry(default_config=None, *, clock=time.monotonic)
   :canonical: aiohttp.circuit_breaker.CircuitBreakerRegistry

   Holds the circuit of every key. Available as
   :attr:`ClientSession.circuit_breaker_registry`; a session passes its event
   loop time as the clock.

   .. attribute:: default_config

      The default :class:`CircuitBreakerConfig` or ``None``.

   .. attribute:: clock

      ``Callable[[], float]`` used for ``recovery_timeout`` and for the time
      spent open. Assign a fake clock to test recovery without waiting.

   .. attribute:: active

      ``True`` once a default configuration or a per-key override exists.

   .. method:: configure(key, config)

      Use *config* for *key* instead of the default configuration.

   .. method:: config_for(key)

      The configuration registered for *key*: its override, otherwise the
      default (may be ``None``).

   .. method:: get(key, request_config=None)

      Return the :class:`CircuitBreaker` of *key*, creating it if needed.

   .. method:: get_stats(key)

      Return :class:`CircuitBreakerStats` for one key. Raises :exc:`KeyError`
      if no request has used the key yet.

   .. method:: get_all_stats()

      Return a ``dict`` of key to :class:`CircuitBreakerStats`.


.. class:: CircuitBreaker
   :canonical: aiohttp.circuit_breaker.CircuitBreaker

   The state machine of one key. Obtained from
   :meth:`CircuitBreakerRegistry.get`; not created directly by applications.

   .. attribute:: key

      The key of this circuit.

   .. attribute:: state

      Current :class:`CircuitBreakerState`.

   .. method:: stats()

      Return a :class:`CircuitBreakerStats` snapshot.


.. class:: CircuitBreakerState

   :class:`enum.Enum` with the members ``CLOSED``, ``OPEN`` and ``HALF_OPEN``.


.. class:: CircuitBreakerStats
   :canonical: aiohttp.circuit_breaker.CircuitBreakerStats

   Frozen snapshot of one circuit.

   .. attribute:: key
   .. attribute:: state

      Current :class:`CircuitBreakerState`.

   .. attribute:: requests

      Read-only mapping of :class:`CircuitBreakerState` to the number of
      requests that arrived while the circuit was in that state, rejected ones
      included.

   .. attribute:: rejected

      Requests rejected with :exc:`CircuitBreakerOpenError`.

   .. attribute:: successes
   .. attribute:: failures

      Outcomes recorded. Cancelled requests and bypassed requests are not
      included.

   .. attribute:: open_time

      Total seconds spent open, including the current open period.

   .. attribute:: last_state_change

      Clock value of the last transition, ``None`` if there was none.


.. class:: DigestAuthMiddleware(login, password, *, preemptive=True)
   :canonical: aiohttp.client_middleware_digest_auth.DigestAuthMiddleware

   HTTP digest authentication client middleware.

   :param str login: login
   :param str password: password
   :param bool preemptive: Enable preemptive authentication (default: ``True``)

   This middleware supports HTTP digest authentication with both `auth` and
   `auth-int` quality of protection (qop) modes, and a variety of hashing algorithms.

   It automatically handles the digest authentication handshake by:

   - Parsing 401 Unauthorized responses with `WWW-Authenticate: Digest` headers
   - Generating appropriate `Authorization: Digest` headers on retry
   - Maintaining nonce counts and challenge data per request
   - When ``preemptive=True``, reusing authentication credentials for subsequent
     requests to the same protection space (following RFC 7616 Section 3.6)

   **Preemptive Authentication**

   By default (``preemptive=True``), the middleware remembers successful authentication
   challenges and automatically includes the Authorization header in subsequent requests
   to the same protection space. This behavior:

   - Improves server efficiency by avoiding extra round trips
   - Matches how modern web browsers handle digest authentication
   - Follows the recommendation in RFC 7616 Section 3.6

   The server may still respond with a 401 status and ``stale=true`` if the nonce
   has expired, in which case the middleware will automatically retry with the new nonce.

   **Origin scoping**

   The credentials are scoped to the origin of the first request the middleware
   handles. A request to a different origin is passed through untouched, so it
   never receives a digest response computed from those credentials, unless that
   origin falls within a protection space the anchor origin advertised through
   the RFC 7616 ``domain`` directive. Make the first request through the
   middleware against the intended origin, as the anchor is pinned to it and not
   reset for the life of the instance.

   To disable preemptive authentication and require a 401 challenge for every request,
   set ``preemptive=False``::

       # Default behavior - preemptive auth enabled
       digest_auth_middleware = DigestAuthMiddleware(login="user", password="pass")

       # Disable preemptive auth - always wait for 401 challenge
       digest_auth_middleware = DigestAuthMiddleware(login="user", password="pass",
                                                      preemptive=False)

   Usage::

       digest_auth_middleware = DigestAuthMiddleware(login="user", password="pass")
       async with ClientSession(middlewares=(digest_auth_middleware,)) as session:
           async with session.get("http://protected.example.com") as resp:
               # The middleware automatically handles the digest auth handshake
               assert resp.status == 200

           # Subsequent requests include auth header preemptively
           async with session.get("http://protected.example.com/other") as resp:
               assert resp.status == 200  # No 401 round trip needed

   .. versionadded:: 3.12
   .. versionchanged:: 3.12.8
      Added ``preemptive`` parameter to enable/disable preemptive authentication.
   .. versionchanged:: 3.14.1
      Credentials are scoped to the origin of the first request the middleware
      handles; other origins are passed through untouched unless covered by an
      RFC 7616 ``domain`` directive from the anchor origin.


.. class:: CookieJar(*, unsafe=False, quote_cookie=True, treat_as_secure_origin = [])
   :canonical: aiohttp.cookiejar.CookieJar

   The cookie jar instance is available as :attr:`ClientSession.cookie_jar`.

   The jar contains :class:`~http.cookies.Morsel` items for storing
   internal cookie data.

   API provides a count of saved cookies::

       len(session.cookie_jar)

   These cookies may be iterated over::

       for cookie in session.cookie_jar:
           print(cookie.key)
           print(cookie["domain"])

   The class implements :class:`collections.abc.Iterable`,
   :class:`collections.abc.Sized` and
   :class:`aiohttp.abc.AbstractCookieJar` interfaces.

   Implements cookie storage adhering to RFC 6265.

   Cookies parsed from responses are limited to 50 valid ``Set-Cookie``
   fields per response, 4,096 octets for a cookie's name and value, 32
   attributes per field and 1,024 octets per attribute value; anything beyond
   that is ignored. Flags such as ``Secure`` ignore their value, so a value
   over the limit still sets them.

   The jar stores at most 180 cookies per domain and 3,300 in total, and
   sends at most 150 cookies and 8,190 octets, including ``Cookie:``, per
   request header. Eviction follows Firefox: adding a cookie to a full domain
   evicts expired, then non-secure, cookies, least recently used first, down
   to 150 or until none are left. If the domain is full of live ``Secure``
   cookies, they are evicted for a new ``Secure`` cookie and a new non-secure
   cookie is dropped. A full jar evicts expired, then least recently used,
   cookies from any domain down to 3,000.

   The limits do not apply to an explicit ``Cookie`` header or to the
   per-request ``cookies`` argument.

   :param bool unsafe: (optional) Whether to accept cookies from IPs.

   :param bool quote_cookie: (optional) Whether to quote cookies according to
                             :rfc:`2109`.  Some backend systems
                             (not compatible with RFC mentioned above)
                             does not support quoted cookies.

      .. versionadded:: 3.7

   :param treat_as_secure_origin: (optional) Mark origins as secure
                                  for cookies marked as Secured.

                                  Possible types are:

                                  - :class:`tuple` or :class:`list` of
                                    :class:`str` or :class:`yarl.URL`
                                  - :class:`str`
                                  - :class:`yarl.URL`

      .. versionadded:: 3.8

   .. method:: update_cookies(cookies, response_url=None)

      Update cookies returned by server in ``Set-Cookie`` header.

      :param cookies: a :class:`collections.abc.Mapping`
         (e.g. :class:`dict`, :class:`~http.cookies.SimpleCookie`) or
         *iterable* of *pairs* with cookies returned by server's
         response.

      :param ~yarl.URL response_url: URL of response, ``None`` for *shared
         cookies*.  Regular cookies are coupled with server's URL and
         are sent only to this server, shared ones are sent in every
         client request (except that shared cookies marked ``Secure``
         are only sent over encrypted connections or to origins listed
         in *treat_as_secure_origin*).

   .. method:: filter_cookies(request_url)

      Return jar's cookies acceptable for URL and available in
      ``Cookie`` header for sending client requests for given URL.

      :param ~yarl.URL response_url: request's URL for which cookies are asked.

      :return: :class:`http.cookies.SimpleCookie` with filtered
         cookies for given URL.

   .. method:: save(file_path)

      Write a JSON representation of cookies into the file
      at provided path.

      :param file_path: Path to file where cookies will be serialized,
          :class:`str` or :class:`pathlib.Path` instance.

   .. method:: load(file_path)

      Load cookies from a JSON file at the provided path.

      The jar's storage limits apply to the loaded cookies. If the file is
      malformed, an exception is raised and the jar is left unchanged.

      :param file_path: Path to file from where cookies will be
           imported, :class:`str` or :class:`pathlib.Path` instance.

   .. method:: clear(predicate=None)

      Removes all cookies from the jar if the predicate is ``None``. Otherwise remove only those :class:`~http.cookies.Morsel` that ``predicate(morsel)`` returns ``True``.

      :param predicate: callable that gets :class:`~http.cookies.Morsel` as a parameter and returns ``True`` if this :class:`~http.cookies.Morsel` must be deleted from the jar.

          .. versionadded:: 4.0

   .. method:: clear_domain(domain)

      Remove all cookies from the jar that belongs to the specified domain or its subdomains.

      :param str domain: domain for which cookies must be deleted from the jar.

      .. versionadded:: 4.0

   .. attribute:: cookies

      A read-only view of the jar's cookies as a
      :class:`~types.MappingProxyType` mapping ``(domain, path)`` tuples
      to :class:`~http.cookies.SimpleCookie` instances.

      .. versionadded:: 3.14

   .. attribute:: host_only_cookies

      A :class:`frozenset` of ``(domain, path, name)`` tuples indicating
      which cookies are host-only (not sent to subdomains).

      .. versionadded:: 3.14

      .. versionchanged:: 3.14.4

         The tuples gained the *path* element; host-only state is tracked
         per ``(domain, path, name)`` cookie identity so that same-named
         cookies on other paths cannot affect it.

   .. attribute:: treat_as_secure_origin

      A :class:`frozenset` of :class:`~yarl.URL` origins that are
      treated as secure even when the connection is not encrypted, as
      configured by the *treat_as_secure_origin* parameter.

      .. versionadded:: 3.14.4


.. class:: DummyCookieJar(*, loop=None)
   :canonical: aiohttp.cookiejar.DummyCookieJar

   Dummy cookie jar which does not store cookies but ignores them.

   Could be useful e.g. for web crawlers to iterate over Internet
   without blowing up with saved cookies information.

   To install dummy cookie jar pass it into session instance::

      jar = aiohttp.DummyCookieJar()
      session = aiohttp.ClientSession(cookie_jar=DummyCookieJar())


.. class:: Fingerprint(digest)
   :canonical: aiohttp.client_reqrep.Fingerprint

   Fingerprint helper for checking SSL certificates by *SHA256* digest.

   :param bytes digest: *SHA256* digest for certificate in DER-encoded
                        binary form (see
                        :meth:`ssl.SSLSocket.getpeercert`).

   To check fingerprint pass the object into :meth:`ClientSession.get`
   call, e.g.::

      import hashlib

      with open(path_to_cert, 'rb') as f:
          digest = hashlib.sha256(f.read()).digest()

      await session.get(url, ssl=aiohttp.Fingerprint(digest))

   .. versionadded:: 3.0

.. function:: set_zlib_backend(lib)
   :canonical: aiohttp.compression_utils.set_zlib_backend

   Sets the compression backend for zlib-based operations.

   This function allows you to override the default zlib backend
   used internally by passing a module that implements the standard
   compression interface.

   The module should implement at minimum the exact interface offered by the
   latest version of zlib.

   :param types.ModuleType lib: A module that implements the zlib-compatible compression API.

   Example usage::

      import zlib_ng.zlib_ng as zng
      import aiohttp

      aiohttp.set_zlib_backend(zng)

   .. note:: aiohttp has been tested internally with :mod:`zlib`, :mod:`zlib_ng.zlib_ng`, and :mod:`isal.isal_zlib`.

   .. versionadded:: 3.12

FormData
^^^^^^^^

A :class:`FormData` object contains the form data and also handles
encoding it into a body that is either ``multipart/form-data`` or
``application/x-www-form-urlencoded``. ``multipart/form-data`` is
used if at least one field is an :class:`io.IOBase` object or was
added with at least one optional argument to :meth:`add_field<aiohttp.FormData.add_field>`
(``content_type``, ``filename``, or ``content_transfer_encoding``).
Otherwise, ``application/x-www-form-urlencoded`` is used.

:class:`FormData` instances are callable and return a :class:`aiohttp.payload.Payload`
on being called.

.. class:: FormData(fields, quote_fields=True, charset=None)
   :canonical: aiohttp.formdata.FormData

   Helper class for multipart/form-data and application/x-www-form-urlencoded body generation.

   :param fields: A container for the key/value pairs of this form.

                  Possible types are:

                  - :class:`dict`
                  - :class:`tuple` or :class:`list`
                  - :class:`io.IOBase`, e.g. a file-like object
                  - :class:`multidict.MultiDict` or :class:`multidict.MultiDictProxy`

                  If it is a :class:`tuple` or :class:`list`, it must be a valid argument
                  for :meth:`add_fields<aiohttp.FormData.add_fields>`.

                  For :class:`dict`, :class:`multidict.MultiDict`, and :class:`multidict.MultiDictProxy`,
                  the keys and values must be valid `name` and `value` arguments to
                  :meth:`add_field<aiohttp.FormData.add_field>`, respectively.

   .. method:: add_field(name, value, content_type=None, filename=None,\
                         content_transfer_encoding=None)

      Add a field to the form.

      :param str name: Name of the field

      :param value: Value of the field

                    Possible types are:

                    - :class:`str`
                    - :class:`bytes`, :class:`bytearray`, or :class:`memoryview`
                    - :class:`io.IOBase`, e.g. a file-like object

      :param str content_type: The field's content-type header (optional)

      :param str filename: The field's filename (optional)

                           If this is not set and ``value`` is a :class:`bytes`, :class:`bytearray`,
                           or :class:`memoryview` object, the `name` argument is used as the filename
                           unless ``content_transfer_encoding`` is specified.

                           If ``filename`` is not set and ``value`` is an :class:`io.IOBase`
                           object, the filename is extracted from the object if possible.

      :param str content_transfer_encoding: The field's content-transfer-encoding
                                            header (optional)

   .. method:: add_fields(fields)

      Add one or more fields to the form.

      :param fields: An iterable containing:

                     - :class:`io.IOBase`, e.g. a file-like object
                     - :class:`multidict.MultiDict` or :class:`multidict.MultiDictProxy`
                     - :class:`tuple` or :class:`list` of length two, containing a name-value pair

Client exceptions
-----------------

Exception hierarchy has been significantly modified in version
2.0. aiohttp defines only exceptions that covers connection handling
and server response misbehaviors.  For developer specific mistakes,
aiohttp uses python standard exceptions like :exc:`ValueError` or
:exc:`TypeError`.

Reading a response content may raise a :exc:`ClientPayloadError`
exception. This exception indicates errors specific to the payload
encoding. Such as invalid compressed data, malformed chunked-encoded
chunks or not enough data that satisfy the content-length header.

All exceptions are available as members of *aiohttp* module.

.. exception:: ClientError
   :canonical: aiohttp.client_exceptions.ClientError

   Base class for all client specific exceptions.

   Derived from :exc:`Exception`


.. exception:: CircuitBreakerOpenError
   :canonical: aiohttp.client_exceptions.CircuitBreakerOpenError

   Raised instead of sending a request when the circuit of its key is open (or
   half-open with all probe slots taken). No connection was attempted.

   Derived from :exc:`ClientError`

   .. attribute:: key

      The circuit key the request was rejected for.

   .. attribute:: retry_after

      Seconds until a probe request is allowed, never negative. ``0`` when
      the circuit is half-open and only waiting for in-flight probes.

   .. versionadded:: 4.0


.. class:: ClientPayloadError
   :canonical: aiohttp.client_exceptions.ClientPayloadError

   This exception can only be raised while reading the response
   payload if one of these errors occurs:

   1. invalid compression
   2. malformed chunked encoding
   3. not enough data that satisfy ``Content-Length`` HTTP header.

   Derived from :exc:`ClientError`

.. class:: UploadAbortedError
   :canonical: aiohttp.client_exceptions.UploadAbortedError

   Set on :attr:`UploadTracker.upload_complete` when the request body
   was never fully sent.

   Derived from :exc:`ClientError`

   .. versionadded:: 3.14.4

.. exception:: InvalidURL
   :canonical: aiohttp.client_exceptions.InvalidURL

   URL used for fetching is malformed, e.g. it does not contain host
   part.

   Derived from :exc:`ClientError` and :exc:`ValueError`

   .. attribute:: url

      Invalid URL, :class:`yarl.URL` instance.

    .. attribute:: description

      Invalid URL description, :class:`str` instance or :data:`None`.

.. exception:: InvalidUrlClientError
   :canonical: aiohttp.client_exceptions.InvalidUrlClientError

   Base class for all errors related to client url.

   Derived from :exc:`InvalidURL`

.. exception:: RedirectClientError
   :canonical: aiohttp.client_exceptions.RedirectClientError

   Base class for all errors related to client redirects.

   Derived from :exc:`ClientError`

.. exception:: NonHttpUrlClientError
   :canonical: aiohttp.client_exceptions.NonHttpUrlClientError

   Base class for all errors related to non http client urls.

   Derived from :exc:`ClientError`

.. exception:: InvalidUrlRedirectClientError
   :canonical: aiohttp.client_exceptions.InvalidUrlRedirectClientError

   Redirect URL is malformed, e.g. it does not contain host part.

   Derived from :exc:`InvalidUrlClientError` and :exc:`RedirectClientError`

.. exception:: NonHttpUrlRedirectClientError
   :canonical: aiohttp.client_exceptions.NonHttpUrlRedirectClientError

   Redirect URL does not contain http schema.

   Derived from :exc:`RedirectClientError` and :exc:`NonHttpUrlClientError`

Response errors
^^^^^^^^^^^^^^^

.. exception:: ClientResponseError
   :canonical: aiohttp.client_exceptions.ClientResponseError

   These exceptions could happen after we get response from server.

   Derived from :exc:`ClientError`

   .. attribute:: request_info

      Instance of :class:`RequestInfo` object, contains information
      about request.

   .. attribute:: status

      HTTP status code of response (:class:`int`), e.g. ``400``.

   .. attribute:: message

      Message of response (:class:`str`), e.g. ``"OK"``.

   .. attribute:: headers

      Headers in response, a list of pairs.

   .. attribute:: history

      History from failed response, if available, else empty tuple.

      A :class:`tuple` of :class:`ClientResponse` objects used for
      handle redirection responses.

   .. attribute:: code

      HTTP status code of response (:class:`int`), e.g. ``400``.

      .. deprecated:: 3.1


.. class:: ContentTypeError
   :canonical: aiohttp.client_exceptions.ContentTypeError

   Invalid content type.

   Derived from :exc:`ClientResponseError`

   .. versionadded:: 2.3


.. class:: TooManyRedirects
   :canonical: aiohttp.client_exceptions.TooManyRedirects

   Client was redirected too many times.

   Maximum number of redirects can be configured by using
   parameter ``max_redirects`` in :meth:`request<aiohttp.ClientSession.request>`.

   Derived from :exc:`ClientResponseError`

   .. versionadded:: 3.2


.. class:: WSServerHandshakeError
   :canonical: aiohttp.client_exceptions.WSServerHandshakeError

   Web socket server response error.

   Derived from :exc:`ClientResponseError`

.. exception:: WSMessageTypeError
   :canonical: aiohttp.client_exceptions.WSMessageTypeError

   Received WebSocket message of unexpected type

   Derived from :exc:`TypeError`

Connection errors
^^^^^^^^^^^^^^^^^

.. class:: ClientConnectionError
   :canonical: aiohttp.client_exceptions.ClientConnectionError

   These exceptions related to low-level connection problems.

   Derived from :exc:`ClientError`

.. class:: ClientConnectionResetError
   :canonical: aiohttp.client_exceptions.ClientConnectionResetError

   Derived from :exc:`ClientConnectionError` and :exc:`ConnectionResetError`

.. class:: ClientOSError
   :canonical: aiohttp.client_exceptions.ClientOSError

   Subset of connection errors that are initiated by an :exc:`OSError`
   exception.

   Derived from :exc:`ClientConnectionError` and :exc:`OSError`

.. class:: ClientConnectorError
   :canonical: aiohttp.client_exceptions.ClientConnectorError

   Connector related exceptions.

   Derived from :exc:`ClientOSError`

   .. attribute:: ssl

      The value passed as the ``ssl`` parameter of the request: an
      :class:`ssl.SSLContext`, a :class:`bool`, or a
      :class:`~aiohttp.Fingerprint`.

.. class:: ClientConnectorDNSError
   :canonical: aiohttp.client_exceptions.ClientConnectorDNSError

   DNS resolution error.

   Derived from :exc:`ClientConnectorError`

.. class:: ClientProxyConnectionError
   :canonical: aiohttp.client_exceptions.ClientProxyConnectionError

   Derived from :exc:`ClientConnectorError`

.. class:: ClientSSLError
   :canonical: aiohttp.client_exceptions.ClientSSLError

   Derived from :exc:`ClientConnectorError`

.. class:: ClientConnectorSSLError
   :canonical: aiohttp.client_exceptions.ClientConnectorSSLError

   Response ssl error.

   Derived from :exc:`ClientSSLError` and :exc:`ssl.SSLError`

.. class:: ClientConnectorCertificateError
   :canonical: aiohttp.client_exceptions.ClientConnectorCertificateError

   Response certificate error.

   Derived from :exc:`ClientSSLError` and :exc:`ssl.CertificateError`

.. class:: UnixClientConnectorError
   :canonical: aiohttp.client_exceptions.UnixClientConnectorError

   Derived from :exc:`ClientConnectorError`

.. class:: ServerConnectionError
   :canonical: aiohttp.client_exceptions.ServerConnectionError

   Derived from :exc:`ClientConnectionError`

.. class:: ServerDisconnectedError
   :canonical: aiohttp.client_exceptions.ServerDisconnectedError

   Server disconnected.

   Derived from :exc:`~aiohttp.ServerConnectionError`

   .. attribute:: message

      Partially parsed HTTP message (optional).


.. class:: ServerFingerprintMismatch
   :canonical: aiohttp.client_exceptions.ServerFingerprintMismatch

   Server fingerprint mismatch.

   Derived from :exc:`ServerConnectionError`

.. class:: ServerTimeoutError
   :canonical: aiohttp.client_exceptions.ServerTimeoutError

   Server operation timeout: read timeout, etc.

   To catch all timeouts, including the ``total`` timeout, use
   :exc:`asyncio.TimeoutError`.

   Derived from :exc:`ServerConnectionError` and :exc:`asyncio.TimeoutError`

.. class:: ConnectionTimeoutError
   :canonical: aiohttp.client_exceptions.ConnectionTimeoutError

   Connection timeout on ``connect`` and ``sock_connect`` timeouts.

   Derived from :exc:`ServerTimeoutError`

.. class:: SocketTimeoutError
   :canonical: aiohttp.client_exceptions.SocketTimeoutError

   Reading from socket timeout on ``sock_read`` timeout.

   Derived from :exc:`ServerTimeoutError`

Hierarchy of exceptions
^^^^^^^^^^^^^^^^^^^^^^^

* :exc:`ClientError`

  * :exc:`ClientConnectionError`

    * :exc:`ClientConnectionResetError`

    * :exc:`ClientOSError`

      * :exc:`ClientConnectorError`

        * :exc:`ClientProxyConnectionError`

        * :exc:`ClientConnectorDNSError`

        * :exc:`ClientSSLError`

          * :exc:`ClientConnectorCertificateError`

          * :exc:`ClientConnectorSSLError`

        * :exc:`UnixClientConnectorError`

    * :exc:`ServerConnectionError`

      * :exc:`ServerDisconnectedError`

      * :exc:`ServerFingerprintMismatch`

      * :exc:`ServerTimeoutError`

        * :exc:`ConnectionTimeoutError`

        * :exc:`SocketTimeoutError`

  * :exc:`ClientPayloadError`

  * :exc:`UploadAbortedError`

  * :exc:`ClientResponseError`

    * :exc:`~aiohttp.ClientHttpProxyError`

    * :exc:`ContentTypeError`

    * :exc:`TooManyRedirects`

    * :exc:`WSServerHandshakeError`

  * :exc:`InvalidURL`

    * :exc:`InvalidUrlClientError`

      * :exc:`InvalidUrlRedirectClientError`

  * :exc:`NonHttpUrlClientError`

    * :exc:`NonHttpUrlRedirectClientError`

  * :exc:`RedirectClientError`

    * :exc:`InvalidUrlRedirectClientError`

    * :exc:`NonHttpUrlRedirectClientError`


Client Types
------------

.. type:: ClientMiddlewareType

   Type alias for client middleware functions. Middleware functions must have this signature::

      Callable[
          [ClientRequest, ClientHandlerType],
          Awaitable[ClientResponse]
      ]

.. type:: ClientHandlerType

   Type alias for client request handler functions::

      Callable[[ClientRequest], Awaitable[ClientResponse]]
