# Changelog

## v1.12.2

### Security

  * Bound parsed `content-length` header values to unsigned 64-bit integers (`0xFFFFFFFFFFFFFFFF`, at most 20 digits) in `Mint.HTTP1` and `Mint.HTTP2`. Previously, server-supplied `content-length` values were parsed with `String.to_integer/1` without a digit or magnitude limit, letting a malicious HTTP/1 server force repeated full bignum allocations and copies on every body fragment (and raising `SystemLimitError` when `:max_header_list_size` is `:infinity`). This is a fix for **CVE-2026-155482** (GitHub advisory [GHSA-342q-p7p7-qqcm](https://github.com/elixir-mint/mint/security/advisories/GHSA-342q-p7p7-qqcm)).

### Bug Fixes and Improvements

  * Accept `obs-text` (`0x80`–`0xFF`) in HTTP/1 request header and trailer values, matching responses and HTTP/2 requests.

## v1.12.1

### Bug Fixes and Improvements

  * Leave OS trust store certificates from `:public_key.cacerts_get/0` that don't decode as `:plain` out of the default `partial_chain` handler's anchors. Previously, every HTTPS connection using the default trust store raised a `MatchError` when the OS trust store held such a certificate, for example in the macOS System keychain.
  * Decode the `:cacerts` certificates for the default `partial_chain` handler when `:ssl` calls it. Previously, each connection process kept its own decoded copy of the whole `:cacerts` trust store, about 1.3 MB more per connection with the macOS OS store, and a `:cacerts` entry that doesn't decode as `:plain` raised from `connect/4`.
  * Close the TLS socket when ALPN negotiation fails.
  * Close the socket when HTTP/1 connection setup, `CONNECT` tunnel setup or SOCKS5 proxy setup raises.
  * Raise an `ArgumentError` for the `handshake: :hello` TLS option.
  * Establish `CONNECT` tunnels when the proxy options set `optional_responses: [:status_reason]` or `stream_headers: true`.
  * Add `{:status_reason, ref, reason}` to the `Mint.Types.response()` type.

## v1.12.0

This is a minor version bump. Please do upgrade from 1.11.x versions as it contains fixes for six recently-published CVEs. TCP and TLS connections now have a default `send_timeout` of 30 seconds, the default cipher list no longer includes the RFC 7540 blocklisted and CCM_8 cipher suites, and a trust store that holds only an end-entity certificate that isn't self-signed no longer trusts that certificate's server (the connection fails with `unknown_ca`, as with `:ssl`).

### Security

  * Use only CA or self-signed certificates within their validity from the trust store as anchors in the default `partial_chain` handler, and never the server's own certificate. Previously, a client whose `:cacertfile` or `:cacerts` contained an end-entity certificate accepted a server holding that certificate's key for any hostname. Trust stores given as `:public_key.cacerts_get/0` records are now matched too. This is a fix for **CVE-2026-144982** (GitHub advisory [GHSA-7hwx-r6jm-pwgw](https://github.com/elixir-mint/mint/security/advisories/GHSA-7hwx-r6jm-pwgw)).
  * Keep an HTTP/2 header block split over `CONTINUATION` frames as one copied binary in `Mint.HTTP2`. Previously, every fragment larger than 64 bytes kept the whole socket read it arrived in alive, letting a malicious server make one connection hold hundreds of megabytes before `max_header_list_size` was reached. This is a fix for **CVE-2026-140329** (GitHub advisory [GHSA-3c5g-5rm7-34j5](https://github.com/elixir-mint/mint/security/advisories/GHSA-3c5g-5rm7-34j5)).
  * Don't parse an incomplete HTTP/1 response line again on every read in `Mint.HTTP1`. Previously, a malicious server sending a status line, header or trailer line, or chunk-size line a few bytes at a time, or a header folded over many lines, made the client spend CPU time quadratic in the line's length. This is a fix for **CVE-2026-134902** (GitHub advisory [GHSA-jcq9-7987-wwqq](https://github.com/elixir-mint/mint/security/advisories/GHSA-jcq9-7987-wwqq)).
  * Set a default `send_timeout` of 30 seconds with `send_timeout_close: true` on TCP and TLS connections, and close the connection when a send times out. Previously, a malicious HTTP/2 server that flooded PING frames and stopped reading blocked the caller forever in the PING acknowledgement, past the timeout given to `Mint.HTTP.recv/3`. This is a fix for **CVE-2026-143856** (GitHub advisory [GHSA-vw3q-mhhx-gfrp](https://github.com/elixir-mint/mint/security/advisories/GHSA-vw3q-mhhx-gfrp)).
  * Collect repeated HTTP/1 `connection` and `transfer-encoding` header lines in linear time in `Mint.HTTP1`. Previously, a malicious server could make the client spend CPU time quadratic in the number of such lines, repeatable through 1xx responses. This is a fix for **CVE-2026-144881** (GitHub advisory [GHSA-qvvf-x7rf-h74h](https://github.com/elixir-mint/mint/security/advisories/GHSA-qvvf-x7rf-h74h)).
  * Don't format the `content-length` value into the error for an HTTP/2 body shorter than it in `Mint.HTTP2`. Previously, a malicious server could make the client spend CPU time quadratic in the length of a huge `content-length` value. This is a fix for **CVE-2026-142018** (GitHub advisory [GHSA-c7px-qp85-wqm6](https://github.com/elixir-mint/mint/security/advisories/GHSA-c7px-qp85-wqm6)).

### New features

  * Support SOCKS5 proxies with `proxy: {:socks5, host, port, opts}`.
  * Add manual refill of HTTP/2 stream receive windows with `stream_window_refill: :manual` and `Mint.HTTP2.refill_window/3`.
  * Add `:closed_reason` to `Mint.HTTPError` for closed connections.
  * Add `Mint.HTTP2.handshaking?/1`.

### Bug Fixes and Improvements

  * Remove the RFC 7540 blocklisted and CCM_8 cipher suites from the default cipher list.
  * Read a `:cacertfile` again after its contents change.
  * Connect to IP literals using their own address family, and keep `:inet_backend` first in the socket options.
  * Reject proxy target hosts that contain URI delimiters.
  * Accept transfer codings other than `chunked` with parameters in HTTP/1 `Transfer-Encoding`, and treat an empty `Transfer-Encoding` list as no transfer codings.
  * Ignore a malformed `Transfer-Encoding` in HTTP/1 responses to HEAD requests, 204 and 304 responses, and 2xx responses to `CONNECT`.
  * Combine the `Transfer-Encoding` fields of a streamed HTTP/1 request body and append `chunked` to the last one when it isn't already among the codings.
  * Close the HTTP/1 connection after the final response when a 1xx response carries `Connection: close`.
  * Fail HTTP/1 requests pipelined behind a 101 response with `:connection_upgraded`.
  * Return an error instead of raising for invalid trailers in `Mint.HTTP1.stream_request_body/3`.
  * Reject empty HTTP/1 request methods and header names, and CR or LF in request targets when `:skip_target_validation` is set.
  * Don't add `content-length` to an HTTP/1 request body sent with a `transfer-encoding` that ends in `chunked`.
  * Validate HTTP/2 request methods, targets and header fields.
  * Reset HTTP/2 server pushes for other origins.
  * Treat a 204 response to an HTTP/2 `CONNECT` request as an established tunnel.
  * Accept HTTP/2 header blocks split over `CONTINUATION` frames that are larger than `max_header_list_size` on the wire but decode to a header list within it.
  * Cap the HTTP/2 encoding table at 4096 bytes.
  * Log HTTP/2 frames of unknown type instead of crashing when `:log` is enabled, and reject one as the server's first frame.
  * Enforce the HTTP/2 receive flow-control windows.
  * Keep sending HTTP/2 `WINDOW_UPDATE` and `RST_STREAM` frames after a graceful `GOAWAY`, so responses larger than the remaining window complete.
  * Return the HTTP/2 responses received in the same read when Mint's reply to the server (a PING or SETTINGS acknowledgement, `WINDOW_UPDATE` or `RST_STREAM`) fails because the server closed the socket.
  * Allow ending an HTTP/2 request body when the send window is negative, and never return a negative value from `request_body_window/2`.
  * Refill HTTP/2 stream windows after lowering `initial_window_size` with `put_settings/2`.
  * Count only the increment sent when growing an HTTP/2 receive window with `Mint.HTTP2.set_window_size/3`, so the server doesn't run out of window during a download.
  * Return the server's `header_table_size` from `Mint.HTTP2.get_server_setting/2`.
  * Close the HTTP/2 socket when the server answers the preface with `GOAWAY`, when the server closes the connection, when a send finds the socket closed, and when a connect option is invalid.
  * Check the negotiated protocol when upgrading to HTTP/2 over TLS through a proxy.
  * Split iodata HTTP/2 request bodies without concatenating binaries.

## v1.11.0

This is a minor version bump with *no breaking changes*. Please do upgrade from 1.10.x versions as it contains fixes for three recently-published CVEs.

### Security

  * Enforce `max_header_list_size` on the decoded header list in `Mint.HTTP2`. Previously, only the compressed header block was checked, letting a malicious server use HPACK-indexed `cookie` fields to make the client allocate about 1 GB per response. This is a fix for **CVE-2026-91043** (GitHub advisory [GHSA-9x8p-qrf4-jq7g](https://github.com/elixir-mint/mint/security/advisories/GHSA-9x8p-qrf4-jq7g)).
  * Check the HTTP/2 frame length against `max_frame_size` before buffering the payload in `Mint.HTTP2`. Previously, a malicious server could make the client buffer up to 16 MB per connection for a single frame. This is a fix for **CVE-2026-92103** (GitHub advisory [GHSA-q95c-ccq6-j5j6](https://github.com/elixir-mint/mint/security/advisories/GHSA-q95c-ccq6-j5j6)).
  * Use chunked framing in `Mint.HTTP1` only when `chunked` is the final transfer coding, and close the connection after HTTP/1.0 responses with `Transfer-Encoding`. Previously, a malicious server could frame a response differently from a strict intermediary on a shared connection. This is a fix for **CVE-2026-94194** (GitHub advisory [GHSA-gvrc-75rc-7gj9](https://github.com/elixir-mint/mint/security/advisories/GHSA-gvrc-75rc-7gj9)).

### Bug Fixes and Improvements

  * Don't close the connection on a receive timeout.
  * Reject invalid HTTP/1 status lines and header fields, and unfold obsolete line folding.
  * Apply the line size limit to complete HTTP/1 status and chunk-size lines.
  * Fail HTTP/1 requests pipelined behind a response that closes the connection.
  * Return errors from `Mint.HTTP1.stream_request_body/3` for requests that aren't streaming, instead of raising.
  * Return responses before an error in the order they were parsed.
  * Bracket IPv6 literal hostnames in the `Host` header and `:authority`.
  * Keep the caller's `:mode` in forward-proxy mode.
  * Reject HTTP/2 responses with invalid header fields, pseudo-headers or connection-specific headers.
  * Reject HTTP/2 response bodies that don't match the `content-length` header.
  * Reject invalid HTTP/2 DATA, padding, SETTINGS and extension frames.
  * Return an error instead of `{:done, ref}` when an HTTP/2 stream is reset with `NO_ERROR` before the end of the response.
  * Validate and track HTTP/2 server push streams.
  * Apply the acknowledged HTTP/2 header table size to the decoding table.
  * Keep the HTTP/2 receive window in sync when the window shrinks.
  * Ignore HTTP/2 `WINDOW_UPDATE` frames on closed streams.

## v1.10.1

### Security

  * Validate chunk extensions in HTTP/1 chunked responses in `Mint.HTTP1`. Previously, any bytes between the chunk size and the CRLF were accepted, letting a malicious server frame a chunked response differently from a strict intermediary on a shared connection. This is a fix for **CVE-2026-82672** (GitHub advisory [GHSA-rj5m-69wp-cxq9](https://github.com/elixir-mint/mint/security/advisories/GHSA-rj5m-69wp-cxq9)).

### Bug Fixes and Improvements

  * Close TCP sockets on errors in HTTP/1.
  * Keep HTTP/1.0 `CONNECT` tunnel sockets open.

## v1.10.0

This is a minor version bump with *no breaking changes*. Please do upgrade from 1.9.x versions as it contains fixes for two recently-published CVEs.

### Security

  * Set bounds for a HTTP/1 server's returned *status line* and *chunk-extension line*. Previous, `Mint.HTTP1` would parse these without any size cap, allowing a malicious actor to stream bytes indefinitely, exhausting the client's host memory. This is a fix for **CVE-2026-82728** (GitHub advisory [GHSA-g83f-2j6r-q6m4](https://github.com/elixir-mint/mint/security/advisories/GHSA-g83f-2j6r-q6m4)).
  * Set a bound for chunked responses chunk-size field in `Mint.HTTP1`, which prevents an attack where the malicious actor could send a chunk size made of a huge run of hex digits and burn CPU on the client host. This is a fix for **CVE-2026-82729** (GitHub advisory [GHSA-7p8w-j234-7qc8](https://github.com/elixir-mint/mint/security/advisories/GHSA-7p8w-j234-7qc8)).

### New features

  * Support processing HTTP/1.1 headers as they arrive.
  * Add support for HTTPS proxies for HTTPS connections.

### Bug Fixes and Improvements

  * Send origin `Host` header for plain-HTTP proxied requests.
  * Fix `CONNECT` response framing and IPv6 authority in tunnel proxies.
  * Fix a bug where we would "leak" target options into the proxy connection in forward-proxy mode.
  * Return a tunnel timeout error when the `CONNECT` deadline elapses.
  * Fix hostname/address handling in tunnel proxiesFix hostname/address handling in tunnel proxies.
  * Use the request target as the `CONNECT` `:authority` in `Mint.HTTP2`.

## v1.9.3

### Security

  * Prevent signed integers when parsing HTTP/1 chunk sizes. This is a fix for **CVE-2026-59249** ([GitHub advisory](https://github.com/elixir-mint/mint/security/advisories/GHSA-x3x7-96vm-6h2w)).

## v1.9.2

### Security

  * Cap HTTP/1 total header size for responses. This is a fix for **CVE-2026-58229** (GitHub advisory [GHSA-qrfr-wh4c-3qhw](https://github.com/elixir-mint/mint/security/advisories/GHSA-qrfr-wh4c-3qhw)).
  * Do not store empty `CONTINUATION` (HTTP/2) frames. This is a fix for **CVE-2026-59246** (GitHub advisory [GHSA-8pf6-g464-h6h9](https://github.com/elixir-mint/mint/security/advisories/GHSA-8pf6-g464-h6h9)).

## v1.9.1

### Security

  * HTTP/1.1 chunked response bodies are now emitted as `{:data, ref, data}` tuples as soon as data from the chunked body is received. This prevents `CVE-2026-56810`: the previous behavior was to buffer body chunks according to their advertised length. An attacker could craft a chunked response with a very large chunk length, and Mint would keep accumulating incoming chunked bytes in memory until reaching that length—allowing the attacker to OOM the application using Mint. See also [the `GHSA-c59h-fq4p-r36r` GitHub advisory](https://github.com/elixir-mint/mint/security/advisories/GHSA-c59h-fq4p-r36r).

## v1.9.0

### Security

  * Validate the HTTP/1.1 request method as an RFC 9110 token, rejecting CRLF and other control characters. Forwarding attacker-controlled input as the request method was exposed to CRLF injection (request header injection and request smuggling). Fixes [GHSA-2pg6-44cx-c49v](https://github.com/elixir-mint/mint/security/advisories/GHSA-2pg6-44cx-c49v).
  * Reject HTTP/1.1 `content-length` header values that are not strictly `1*DIGIT`, so signed values (such as `+0`) and embedded whitespace no longer parse as valid lengths. This parser disagreement with a strict fronting proxy was a response-smuggling primitive. Fixes [GHSA-mjqx-c6f6-7rc2](https://github.com/elixir-mint/mint/security/advisories/GHSA-mjqx-c6f6-7rc2).
  * Bound the HTTP/2 accumulated header block by the locally advertised `SETTINGS_MAX_HEADER_LIST_SIZE` (now defaulting to 256 KB instead of `:infinity`), so a malicious server can no longer exhaust client memory with an unbounded chain of `CONTINUATION` frames. Fixes [GHSA-2p26-p43x-fhp8](https://github.com/elixir-mint/mint/security/advisories/GHSA-2p26-p43x-fhp8).
  * Count reserved HTTP/2 streams against `max_concurrent_streams` at `PUSH_PROMISE` time and refuse promises past the limit with `RST_STREAM`, so a malicious server can no longer exhaust client memory by flooding `PUSH_PROMISE` frames. Fixes [GHSA-g586-ccqf-7x4r](https://github.com/elixir-mint/mint/security/advisories/GHSA-g586-ccqf-7x4r).

### Bug Fixes and Improvements

  * `Mint.HTTP.stream/2` now returns `:unknown` (not `:unknown_message`) when given a message it does not recognize.

## v1.8.0

### New features

  * Raise the default HTTP/2 receive windows to 16 MB (connection) and 4 MB (stream), and batch HTTP/2 receive-window refills. The larger windows lift the per-stream throughput cap (`window / RTT`), giving substantially higher throughput on higher-latency connections, in exchange for higher peak memory use per connection. The connection-level window is now configurable via the new `:connection_window_size` option to `Mint.HTTP.connect/4`, and refill batching is configurable via the new `:receive_window_update_threshold` option.
  * Add `Mint.HTTP2.set_window_size/3` for advertising a larger receive window to the server after a connection has been established.
  * Add `Mint.HTTP.request_body_window/2` for querying the available send-window when streaming a request body.
  * Introduce the `:optional_responses` option for `Mint.HTTP1.connect/4`, with a `:status_reason` value that surfaces the HTTP/1.1 status reason-phrase as a new `{:status_reason, request_ref, reason_phrase}` response.
  * Change `t:Mint.HTTP.t/0` from an opaque to an open type.
  * Add `t:Mint.HTTPError.reason/0` and `t:Mint.TransportError.reason/0`.

### Bug Fixes and Improvements

  * Fix HTTP/1 handling of `1xx` informational responses.
  * Forbid or replace empty targets in HTTP/1.1 requests.

## v1.7.1

### Bug Fixes and Improvements

  * Fix a bug introduced in the previous version that broke `Mint.HTTP.open?/1`.

## v1.7.0

### Bug Fixes and Improvements

  * Fix a bug with double-wrapping tunnel proxy errors. This only affected HTTP/1 connections using proxies when upgrade errors would happen—see [#438](https://github.com/elixir-mint/mint/issues/438).
  * Introduce `:skip_target_validation` option for HTTP/1.1 connections.
  * Add generic `:custom_error` to HTTP/2 frames. This can be returned by HTTP/2 servers in compliance with the HTTP/2 spec. Before, Mint would error out in such cases, while now it just returns the unaltered custom error code.
  * Fix compilation warning for the next Elixir release (1.19).

## v1.6.2

### Bug Fixes and Improvements

  * Allow for version `~> 1.0` of the `hpax` dependency.

## v1.6.1

### Bug Fixes and Improvements

  * Default to using Erlang certificate store (see [`public_key:cacerts_get/0`](https://www.erlang.org/doc/apps/public_key/public_key.html#cacerts_get-0) and friends) if available, instead of [CAStore](https://github.com/elixir-mint/castore).
  * Don't send `RST_STREAM` frames in HTTP/2 if they are not needed (this is a network optimization, not visible to users of Mint).

## v1.6.0

### New features

  * Add `:case_sensitive_headers` option to `Mint.HTTP1.connect/4`.
  * Add `:inet4` option to `Mint.HTTP.connect/4`.

### Bug Fixes and Improvements

  * Require Elixir 1.11+.
  * Add `match_fun` clause to deal with IP addresses in TLS handshake.
  * Optimize creation of HTTP/2 requests.
  * Fix a compilation warning (unused `set_flag/2` function).
  * Improve performance of downcasing headers.
  * Deprecate `:read_write` option in `Mint.HTTP.open?/2`.
  * Improve performance of checking for the CAStore library.

## v1.5.2

### Bug Fixes and Improvements

  * Fix a memory leak with `Mint.HTTP1` connections which would stay open but
    report as closed on timeouts.

## v1.5.1

### Bug Fixes and Improvements

  * Fix a `FunctionClauseError` that would happen when calling
    `Mint.HTTP2.close/1` on an HTTP/2 connection that hadn't completed the
    handshake yet. This bug was introduced in v1.5.0. See [issue
    #392](https://github.com/elixir-mint/mint/issues/392).

## v1.5.0

### Bug Fixes and Improvements

  * Properly close sockets on erroneous connections.
  * Fix `Mint.HTTP.is_connection_message/2` to support proxy connections.
  * Add support for CAStore v1.0.0+.
  * Support all HTTP/2 settings for clients as well (see
    `Mint.HTTP2.put_settings/2`).
  * Handle the first `SETTINGS` frame sent by the server *asynchronously* in
    HTTP/2. This means lower latency between connecting to a server and being
    able to send data to it.
  * Add more logging and make logging configurable through the `:log` option
    (see `Mint.HTTP.connect/4`, `Mint.HTTP1.connect/4`, `Mint.HTTP2.connect/4`).

## v1.4.2

### Bug Fixes and Improvements

  * Properly handle interim responses (informational `1xx` status codes) in
    HTTP/2. Now you might get zero or more sequences of `:status` and `:headers`
    responses with status `1xx` before the *final response* (with status
    non-`1xx`).

## v1.4.1

### Bug Fixes and Improvements

  * Emit the remaining buffer as a `:data` response when switching protocols
    from HTTP/1.
  * Respect closed-for-writing when streaming data frames in HTTP/2.
  * Fix handling of HTTP/2 frames of an unknown type.

## v1.4.0

### Bug Fixes and Improvements

  * Add support for `SETTINGS_ENABLE_CONNECT_PROTOCOL` HTTP/2 server setting.
  * Omit the `:scheme` and `:path` pseudo headers for HTTP/2 CONNECT.
  * Fix invalid connection state when data can't be sent.
  * Skip expired certs in partial chain hook.
  * Add `Mint.HTTP.get_proxy_headers/1`.
  * Add `Mint.HTTP.module/1`.

## v1.3.0

### Bug Fixes and Improvements

  * Improve compatibility with OTP 24.
  * Support HTTP/1 pipelining when streaming requests.
  * Add `Mint.HTTP.get_socket/1` for returning the connection socket.
  * Improve compatibility with TLS 1.3.

## v1.2.1

### Bug Fixes and Improvements

  * Fix a bug where we were not ignoring the return value of `:ssl.close/1` and `:gen_tcp.close/1`.
  * Fix a bug where we were not properly handling transport errors when doing ALPN protocol negotiation.
  * Fix a bug where we were not handling connection closed errors in a few places.

## v1.2.0

### Bug Fixes and Improvements

  * Fix a few bugs with passing the Mint connection around.
  * Add IPv6 support with `inet6: true` in the transport options.
  * Cache the `:cacertfile` option for faster certificate lookup and decoding.
  * Add TLS 1.3 to default versions.

## v1.1.0

### Bug Fixes and Improvements

  * Concatenate values in one `cookie` header if the `cookie` header is provided more than once in HTTP/2.
  * Fix headers merging in `Mint.UnsafeProxy`.
  * Remove some `Logger.debug/1` calls from the codebase.
  * Assume the HTTP/2 protocol on TCP connections if using `Mint.HTTP2`.
  * Fix a bug where we would send `WINDOW_UPDATE` frames with an increment of `0` in HTTP/2.
  * Make the empty body chunk a no-op for `Mint.HTTP.stream_request_body/3` (only for HTTP/1).
  * Add the `Mint.HTTP.is_connection_message/2` guard.
  * Fix wildcard certificate verification in OTP 23.

## v1.0.0

### Breaking changes

  * Remove the deprecated `Mint.HTTP.request/4`, `Mint.HTTP1.request/4`, and `Mint.HTTP2.request/4`.

## v0.5.0

### Bug Fixes and Improvements

  * Deprecate `Mint.HTTP.request/4` in favor of explicitly passing the body every time in `Mint.HTTP.request/5`. Same for `Mint.HTTP1` and `Mint.HTTP2`.
  * Don't include port in the `authority` header if it's the default port for the used protocol.
  * Add a default `content-length` header in HTTP/2
  * Allow passing headers to proxies with the `:proxy_headers` option.
  * Fix a bug with HTTP/1 chunking.

## v0.4.0

### Bug Fixes and Improvements

  * Fix a small bug with double "wrapping" of some `Mint.TransportError`s.
  * Prevent unnecessary buffer allocations in the connections (less memory waste!).
  * Add support for chunked transfer-encoding in HTTP/1 requests when you don't use `content-encoding`/`transfer-encoding` yourself.
  * Add support for trailer headers in HTTP/* requests through `stream_request_body/3`.
  * Add a page about decompressing responses in the guides.

## v0.3.0

### Breaking changes

  * Remove `Mint.HTTP1.get_socket/1`, `Mint.HTTP2.get_socket/1`, and `Mint.HTTP.get_socket/1`.

### Bug Fixes and Improvements

  * Downcase all headers in HTTP/2 to mimic the behavior in HTTP/1.1.

  * Add `Mint.HTTP.set_mode/2`, `Mint.HTTP1.set_mode/2`, and `Mint.HTTP2.set_mode/2` to change the mode of a socket between active and passive.

  * Add a `:mode` option to the `connect/4` functions to start the socket in active or passive mode.

  * Add `Mint.HTTP.recv/3`, `Mint.HTTP1.recv/3`, and `Mint.HTTP2.recv/3` to receive data from a passive socket in a blocking way.

  * Add `Mint.HTTP.controlling_process/2`, `Mint.HTTP1.controlling_process/2`, and `Mint.HTTP2.controlling_process/2` to change the controlling process of a connection.

  * Support trailer response headers in HTTP/2 connections.

## v0.2.1

### Bug Fixes and Improvements

  * Fix a bug with requests exceeding the window size in HTTP/2. We were sending the headers of a request even if the body was larger than the window size. Now, if the body is larger than the window size, we error out right away.

  * Fix a bug in the HTTP/2 handshake that would crash the connection in case the server sent unforeseen frames.

  * Improve buffering of body chunks in HTTP/1.

## v0.2.0

### Breaking changes

  * Add the `Mint.TransportError` and `Mint.HTTPError` exceptions. Change all the connection functions so that they return these error structs instead of generic terms.
  * Remove `Mint.HTTP2.get_setting/2` in favour of `Mint.HTTP2.get_server_setting/2` and `Mint.HTTP2.get_client_setting/2`.

### Bug fixes and enhancements

  * Add support for HTTP/2 server push with the new `:push_promise` response.
  * Add `Mint.HTTP2.cancel_request/5`.
  * Add `Mint.HTTP2.get_window_size/2`.
  * Add `open_request_count/1` function to `Mint.HTTP`, and `Mint.HTTP1`, `Mint.HTTP2`.
  * Add `open?/2` function to `Mint.HTTP`, and `Mint.HTTP1`, `Mint.HTTP2`.
  * Make the `Mint.HTTP2.HPACK` module private.
  * Take into account the max header list size advertised by the server in HTTP/2 connections.
  * Improve error handling in a bunch of `Mint.HTTP2` functions.
  * Fix flow control on `WINDOW_UPDATE` frames at the connection level in `Mint.HTTP2`.
  * Correctly return timeout errors when connecting.
  * Treat HTTP/1 header keys as case-insensitive.
  * Prohibit users from streaming on unknown requests in HTTP/2.
  * Prohibit the server from violating the client's max concurrent streams setting in HTTP/2.
  * Strip whitespace when parsing the `content-length` header in HTTP/1.
  * Fix path validation when building HTTP/1 requests, fixes paths with `%NN` escapes.
