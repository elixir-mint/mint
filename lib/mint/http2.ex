defmodule Mint.HTTP2 do
  @moduledoc """
  Process-less HTTP/2 client connection.

  This module provides a data structure that represents an HTTP/2 connection to
  a given server. The connection is represented as an opaque struct `%Mint.HTTP2{}`.
  The connection is a data structure and is not backed by a process, and all the
  connection handling happens in the process that creates the struct.

  This module and data structure work exactly like the ones described in the `Mint.HTTP`
  module, with the exception that `Mint.HTTP2` specifically deals with HTTP/2 while
  `Mint.HTTP` deals seamlessly with HTTP/1.1 and HTTP/2. For more information on
  how to use the data structure and client architecture, see `Mint.HTTP`.

  ## HTTP/2 Streams and Requests

  HTTP/2 introduces the concept of **streams**. A stream is an isolated conversation
  between the client and the server. Each stream is unique and identified by a unique
  **stream ID**, which means that there's no order when data comes on different streams
  since they can be identified uniquely. A stream closely corresponds to a request, so
  in this documentation and client we will mostly refer to streams as "requests".
  We mentioned data on streams can come in arbitrary order, and streams are requests,
  so the practical effect of this is that performing request A and then request B
  does not mean that the response to request A will come before the response to request B.
  This is why we identify each request with a unique reference returned by `request/5`.
  See `request/5` for more information.

  ## Closed Connection

  In HTTP/2, the connection can either be open, closed, or only closed for writing.
  When a connection is closed for writing, the client cannot send requests or stream
  body chunks, but it can still read data that the server might be sending. When the
  connection gets closed on the writing side, a `:server_closed_connection` error is
  returned. `{:error, request_ref, error}` is returned for requests that haven't been
  processed by the server, with the reason of `error` being `:unprocessed`.
  These requests are safe to retry.

  ## HTTP/2 Settings

  HTTP/2 supports settings negotiation between servers and clients. The server advertises
  its settings to the client and the client advertises its settings to the server. A peer
  (server or client) has to acknowledge the settings advertised by the other peer before
  those settings come into action (that's why it's called a negotiation).

  A first settings negotiation happens right when the connection starts.
  Servers and clients can renegotiate settings at any time during the life of the
  connection.

  Mint users don't need to care about settings acknowledgements directly since they're
  handled transparently by `stream/2`.

  To retrieve the server settings, you can use `get_server_setting/2`. Doing so is often
  useful to be able to tune your requests based on the server settings.

  To communicate client settings to the server, use `put_settings/2` or pass them when
  starting up a connection with `connect/4`. Note that the server needs to acknowledge
  the settings sent through `put_setting/2` before those settings come into effect. The
  server ack is processed transparently by `stream/2`, but this means that if you change
  a setting through `put_settings/2` and try to retrieve the value of that setting right
  after with `get_client_setting/2`, you'll likely get the old value of that setting. Once
  the server acknowledges the new settings, the updated value will be returned by
  `get_client_setting/2`.

  ## Server Push

  HTTP/2 supports [server push](https://en.wikipedia.org/wiki/HTTP/2_Server_Push), which
  is a way for a server to send a response to a client without the client needing to make
  the corresponding request. The server sends a `:push_promise` response to a normal request:
  this creates a new request reference. Then, the server sends normal responses for the newly
  created request reference.

  Let's see an example. We will ask the server for `"/index.html"` and the server will
  send us a push promise for `"/style.css"`.

      {:ok, conn} = Mint.HTTP2.connect(:https, "example.com", 443)
      {:ok, conn, request_ref} = Mint.HTTP2.request(conn, "GET", "/index.html", _headers = [], _body = "")

      next_message =
        receive do
          msg -> msg
        end

      {:ok, conn, responses} = Mint.HTTP2.stream(conn, next_message)

      [
        {:push_promise, ^request_ref, promised_request_ref, promised_headers},
        {:status, ^request_ref, 200},
        {:headers, ^request_ref, []},
        {:data, ^request_ref, "<html>..."},
        {:done, ^request_ref}
      ] = responses

      promised_headers
      #=> [{":method", "GET"}, {":path", "/style.css"}]

  As you can see in the example above, when the server sends a push promise then a
  `:push_promise` response is returned as a response to a request. The `:push_promise`
  response contains a `promised_request_ref` and some `promised_headers`. The
  `promised_request_ref` is the new request ref that pushed responses will be tagged with.
  `promised_headers` are headers that tell the client *what request* the promised response
  will respond to. The idea is that the server tells the client a request the client will
  want to make and then preemptively sends a response for that request. Promised headers
  will always include `:method`, `:scheme`, `:path`, and `:authority`.

  Mint only accepts pushes for the connection's own origin: the promised `:scheme` and
  `:authority` must match the connection's scheme, host, and port. Mint resets pushes for
  any other origin with a `PROTOCOL_ERROR` and doesn't return them to the caller.

      next_message =
        receive do
          msg -> msg
        end

      {:ok, conn, responses} = Mint.HTTP2.stream(conn, next_message)

      [
        {:status, ^promised_request_ref, 200},
        {:headers, ^promised_request_ref, []},
        {:data, ^promised_request_ref, "body { ... }"},
        {:done, ^promised_request_ref}
      ]

  The response to a promised request is like a response to any normal request.

  > #### Disabling Server Pushes {: .tip}
  >
  > HTTP/2 exposes a boolean setting for enabling or disabling server pushes with `:enable_push`.
  > You can pass this option when connecting or in `put_settings/2`. By default server push
  > is enabled.
  """

  import Mint.HTTP2.Frame, except: [encode: 1, decode_next: 1, inspect: 1]

  alias Mint.{HTTPError, ParsingTools, TransportError}
  alias Mint.Types
  alias Mint.Core.{Headers, Util}
  alias Mint.HTTP2.Frame

  require Logger
  require Integer

  @behaviour Mint.Core.Conn

  ## Constants

  @connection_preface "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
  @transport_opts [alpn_advertised_protocols: ["h2"]]

  @default_window_size 65_535
  @default_connection_window_size 16 * 1024 * 1024
  @default_stream_window_size 4 * 1024 * 1024
  @max_window_size 2_147_483_647

  # Defer refilling the receive window until it has dropped to this many
  # bytes — roughly 10× the default 16 KB max frame size, so the server
  # has a safety margin before the window would starve it. See
  # `refill_client_windows/3`.
  @default_receive_window_update_threshold 160_000

  @default_max_frame_size 16_384
  @valid_max_frame_size_range @default_max_frame_size..16_777_215

  # Default cap on the size of an inbound header block. Advertised to the
  # server as SETTINGS_MAX_HEADER_LIST_SIZE and enforced while accumulating
  # HEADERS/CONTINUATION fragments, so that a server cannot exhaust client
  # memory by streaming an unbounded chain of CONTINUATION frames.
  @default_max_header_list_size 256 * 1024

  @valid_client_settings [
    :header_table_size,
    :max_concurrent_streams,
    :initial_window_size,
    :max_frame_size,
    :enable_push,
    :max_header_list_size
  ]

  @user_agent "mint/" <> Mix.Project.config()[:version]

  # HTTP/2 connection struct.
  defstruct [
    # Transport things.
    :transport,
    :socket,
    :mode,

    # Host things.
    :hostname,
    :port,
    :scheme,
    :authority,

    # Connection state (open, closed, and so on).
    :state,

    # Why the connection was closed, see Mint.HTTPError.closed_reason().
    :closed_reason,

    # Fields of the connection.
    buffer: "",
    # Highest stream ID the server has promised through PUSH_PROMISE. Promised IDs must
    # increase, and it is the last server-initiated stream reported in GOAWAY frames.
    last_promised_stream_id: 0,
    # `send_window_size` is the client *send* window for the connection
    # — how much request-body data we're allowed to send to the server
    # before it refills the window with a WINDOW_UPDATE frame.
    send_window_size: @default_window_size,
    # `receive_window_size` is the client *receive* window for the
    # connection — the peak size we've advertised to the server via
    # `WINDOW_UPDATE` frames on stream 0. Initialized to the configured
    # connection window during `initiate/5`, which also sends the
    # matching WINDOW_UPDATE to bring the server's view from the spec
    # default of 65_535 up to the advertised peak.
    receive_window_size: @default_window_size,
    # `receive_window_remaining` is the server's current view of our receive
    # window — decremented by DATA frame sizes as they arrive, bumped
    # back up to `receive_window_size` whenever we send a
    # WINDOW_UPDATE. When it drops to `receive_window_update_threshold`, we
    # refill it back to the peak in one frame.
    receive_window_remaining: @default_window_size,
    # Minimum remaining receive window before we send a WINDOW_UPDATE.
    # Configurable via the `:receive_window_update_threshold` connect option.
    receive_window_update_threshold: @default_receive_window_update_threshold,
    # `:auto` refills stream receive windows as DATA arrives, `:manual` only
    # refills the bytes released with `refill_window/3`. Configurable via the
    # `:stream_window_refill` connect option.
    stream_window_refill: :auto,
    encode_table: HPAX.new(4096),
    decode_table: HPAX.new(4096),

    # Queue for sent PING frames.
    ping_queue: :queue.new(),

    # Queue for sent SETTINGS frames.
    client_settings_queue: :queue.new(),

    # Stream-set-related things.
    next_stream_id: 3,
    streams: %{},
    open_client_stream_count: 0,
    open_server_stream_count: 0,
    reserved_server_stream_count: 0,
    ref_to_stream_id: %{},

    # Settings that the server communicates to the client.
    server_settings: %{
      header_table_size: 4096,
      enable_push: true,
      max_concurrent_streams: 100,
      initial_window_size: @default_window_size,
      max_frame_size: @default_max_frame_size,
      max_header_list_size: :infinity,
      # Only supported by the server: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
      enable_connect_protocol: false
    },

    # Settings that the client communicates to the server.
    client_settings: %{
      header_table_size: 4096,
      max_concurrent_streams: 100,
      initial_window_size: @default_stream_window_size,
      max_header_list_size: @default_max_header_list_size,
      max_frame_size: @default_max_frame_size,
      enable_push: true
    },

    # Headers being processed (when headers are split into multiple frames with CONTINUATIONS, all
    # the continuation frames must come one right after the other).
    headers_being_processed: nil,

    # Stores the headers returned by the proxy in the `CONNECT` method
    proxy_headers: [],

    # Private store.
    private: %{},

    # Logging
    log: false
  ]

  defmacrop log(conn, level, message) do
    quote do
      conn = unquote(conn)

      if conn.log do
        Logger.log(unquote(level), unquote(message))
      else
        :ok
      end
    end
  end

  ## Types

  @typedoc """
  HTTP/2 setting with its value.

  This type represents both server settings as well as client settings. To retrieve
  server settings use `get_server_setting/2` and to retrieve client settings use
  `get_client_setting/2`. To send client settings to the server, see `put_settings/2`.

  The supported settings are the following:

    * `:header_table_size` - corresponds to `SETTINGS_HEADER_TABLE_SIZE`.

    * `:enable_push` - corresponds to `SETTINGS_ENABLE_PUSH`. Sets whether
      push promises are supported. If you don't want to support push promises,
      use `put_settings/2` to tell the server that your client doesn't want push promises.

    * `:max_concurrent_streams` - corresponds to `SETTINGS_MAX_CONCURRENT_STREAMS`.
      Tells what is the maximum number of streams that the peer sending this (client or server)
      supports. As mentioned in the module documentation, HTTP/2 streams are equivalent to
      requests, so knowing the maximum number of streams that the server supports can be useful
      to know how many concurrent requests can be open at any time. Use `get_server_setting/2`
      to find out how many concurrent streams the server supports.

    * `:initial_window_size` -  corresponds to `SETTINGS_INITIAL_WINDOW_SIZE`.
      Tells what is the value of the initial HTTP/2 window size for the peer
      that sends this setting.

    * `:max_frame_size` - corresponds to `SETTINGS_MAX_FRAME_SIZE`. Tells what is the
      maximum size of an HTTP/2 frame for the peer that sends this setting.

    * `:max_header_list_size` - corresponds to `SETTINGS_MAX_HEADER_LIST_SIZE`. The
      server setting is `:infinity` until the server sends it. The client setting must be
      an integer and defaults to `256 KB`. It limits the decoded size (names, values and
      32 bytes per field) of header lists received from the server. Response headers,
      informational response headers and trailers over the limit reset the request with
      `PROTOCOL_ERROR` and fail it with a `{:max_header_list_size_exceeded, size, max_size}`
      error. Promised request headers over the limit reset the promised stream with
      `REFUSED_STREAM`. The connection stays open in both cases. Header block fragments
      buffered while waiting for `END_HEADERS` close the connection with `PROTOCOL_ERROR`
      if they exceed `max_header_list_size * 30 / 8 + 12` bytes, an upper bound on the
      encoded size of a header list within the limit (assuming minimal integer
      representations and at most two dynamic table size updates).

    * `:enable_connect_protocol` - corresponds to `SETTINGS_ENABLE_CONNECT_PROTOCOL`.
      Sets whether the client may invoke the extended connect protocol which is used to
      bootstrap WebSocket connections.

  """
  @type setting() ::
          {:enable_push, boolean()}
          | {:header_table_size, non_neg_integer()}
          | {:max_concurrent_streams, pos_integer()}
          | {:initial_window_size, 1..2_147_483_647}
          | {:max_frame_size, 16_384..16_777_215}
          | {:max_header_list_size, :infinity | pos_integer()}
          | {:enable_connect_protocol, boolean()}

  @typedoc """
  HTTP/2 settings.

  See `t:setting/0`.
  """
  @type settings() :: [setting()]

  @typedoc """
  An HTTP/2-specific error reason.

  The values can be:

    * `:closed` - when you try to make a request or stream a body chunk but the connection
      is closed. The `:closed_reason` field of the `Mint.HTTPError` tells why the
      connection was closed.

    * `:closed_for_writing` - when you try to make a request or stream a body chunk but
      the connection is closed for writing. This means you cannot issue any more requests.
      See the "Closed connection" section in the module documentation for more information.

    * `:too_many_concurrent_requests` - when the maximum number of concurrent requests
      allowed by the server is reached. To find out what this limit is, use `get_setting/2`
      with the `:max_concurrent_streams` setting name. It's also returned for a promised
      request whose pushed response is refused because it would exceed the client's
      `:max_concurrent_streams` setting.

    * `{:max_header_list_size_exceeded, size, max_size}` - when the maximum size of
      the header list is reached, either for request headers sent to the server or for
      response headers received from it. `size` is the actual value of the header list
      size, `max_size` is the maximum value allowed. See `get_server_setting/2` and
      `get_client_setting/2` to retrieve the value of the max size.

    * `{:exceeds_window_size, what, window_size}` - when the data you're trying to send
      exceeds the window size of the connection (if `what` is `:connection`) or of a request
      (if `what` is `:request`). `window_size` is the allowed window size. See
      `get_window_size/2`.

    * `{:refill_exceeds_received, unreleased, size}` - when `refill_window/3` is called
      with a `size` larger than the `unreleased` number of response body bytes received
      on the request and not released yet.

    * `{:stream_not_found, stream_id}` - when the given request is not found.

    * `:unknown_request_to_stream` - when you're trying to stream data on an unknown
      request.

    * `:request_is_not_streaming` - when you try to send data (with `stream_request_body/3`)
      on a request that is not open for streaming.

    * `:missing_status_header` - when a response has no `:status` pseudo-header.

    * `{:invalid_status_header, value}` - when the `:status` pseudo-header of a response
      is not a three-digit status code. `value` is the received value.

    * `{:invalid_request_method, method}` - when the request method is not a valid
      HTTP token. `method` is the given method.

    * `{:invalid_request_target, target}` - when the request target (the `:path`
      or `:authority` pseudo-header) is empty or contains characters that are not allowed
      in a header value. `target` is the given target.

    * `{:invalid_header_name, name}` - when a request or response header name is invalid,
      for example because it contains a space or control characters.

    * `{:invalid_header_value, name, value}` - when a request or response header value is
      invalid, for example because it contains control characters. `name` is the name of
      the header and `value` is the invalid value.

    * `{:invalid_content_length_header, value}` - when the `content-length` header of a
      response is not a non-negative integer. `value` is the received value.

    * `:disagreeing_content_length_headers` - when a response contains `content-length`
      headers with different values.

    * `:unprocessed` - when a request was closed because it was not processed by the server.
      When this error is returned, it means that the server hasn't processed the request at all,
      so it's safe to retry the given request on a different or new connection.

    * `{:server_closed_request, error_code}` - when the server closes the request before
      the response is complete. `error_code` is the reason why the request was closed,
      which can be `:no_error` when the server ends a response early.

    * `{:server_closed_connection, reason, debug_data}` - when the server closes the connection
      gracefully or because of an error. In HTTP/2, this corresponds to a `GOAWAY` frame.
      `error` is the reason why the connection was closed. `debug_data` is additional debug data.

    * `{:frame_size_error, frame}` - when there's an error with the size of a frame.
      `frame` is the frame type, such as `:settings` or `:window_update`.

    * `{:protocol_error, debug_data}` - when there's a protocol error.
      `debug_data` is a string that explains the nature of the error.

    * `{:compression_error, debug_data}` - when there's a header compression error.
      `debug_data` is a string that explains the nature of the error.

    * `{:flow_control_error, debug_data}` - when there's a flow control error.
      `debug_data` is a string that explains the nature of the error.

  """
  @type error_reason() :: term()

  @typedoc """
  A Mint HTTP/2 connection struct.

  The struct's fields are private.
  """
  @opaque t() :: %__MODULE__{}

  ## Public interface

  @doc """
  Same as `Mint.HTTP.connect/4`, but forces a HTTP/2 connection.
  """
  @spec connect(Types.scheme(), Types.address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:error, Types.error()}
  def connect(scheme, address, port, opts \\ []) do
    hostname = Mint.Core.Util.hostname(opts, address)

    transport_opts =
      opts
      |> Keyword.get(:transport_opts, [])
      |> Keyword.merge(@transport_opts)
      |> Keyword.put(:hostname, hostname)

    case negotiate(address, port, scheme, transport_opts) do
      {:ok, socket} ->
        initiate(scheme, socket, hostname, port, opts)

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc false
  @spec upgrade(
          Types.scheme(),
          Mint.Types.socket(),
          Types.scheme(),
          String.t(),
          :inet.port_number(),
          keyword()
        ) :: {:ok, t()} | {:error, Types.error()}
  def upgrade(old_scheme, socket, new_scheme, hostname, port, opts) do
    transport = Util.scheme_to_transport(new_scheme)

    transport_opts =
      opts
      |> Keyword.get(:transport_opts, [])
      |> Keyword.merge(@transport_opts)

    with {:ok, socket} <- transport.upgrade(socket, old_scheme, hostname, port, transport_opts),
         :ok <- check_negotiated_protocol(new_scheme, socket) do
      initiate(new_scheme, socket, hostname, port, opts)
    end
  end

  @doc """
  See `Mint.HTTP.close/1`.
  """
  @impl true
  @spec close(t()) :: {:ok, t()}
  def close(conn)

  def close(%__MODULE__{state: :open} = conn) do
    send_connection_error!(conn, :no_error, "connection peacefully closed by client")
  catch
    {:mint, conn, %HTTPError{reason: {:no_error, _}}} ->
      {:ok, %{conn | closed_reason: :client_closed}}
  end

  def close(%__MODULE__{state: {:goaway, _error_code, _debug_data}} = conn) do
    _ = conn.transport.close(conn.socket)
    {:ok, %{conn | state: :closed, closed_reason: :client_closed}}
  end

  def close(%__MODULE__{state: :handshaking} = conn) do
    _ = conn.transport.close(conn.socket)
    {:ok, %{conn | state: :closed, closed_reason: :client_closed}}
  end

  def close(%__MODULE__{state: :closed} = conn) do
    {:ok, conn}
  end

  @doc """
  See `Mint.HTTP.open?/1`.
  """
  @impl true
  @spec open?(t(), :read | :write) :: boolean()
  def open?(%__MODULE__{state: state} = _conn, type \\ :write)
      when type in [:read, :write, :read_write] do
    case state do
      :handshaking -> true
      :open -> true
      {:goaway, _error_code, _debug_data} -> type == :read
      :closed -> false
    end
  end

  @doc """
  Returns `true` if the connection is waiting for the server's connection
  preface (its initial SETTINGS frame), `false` otherwise.

  *Available since v1.12.0*.
  """
  @spec handshaking?(t()) :: boolean()
  def handshaking?(%__MODULE__{state: state} = _conn), do: state == :handshaking

  @doc """
  See `Mint.HTTP.request/5`.

  In HTTP/2, opening a request means opening a new HTTP/2 stream (see the
  module documentation). This means that a request could fail because the
  maximum number of concurrent streams allowed by the server has been reached.
  In that case, the error reason `:too_many_concurrent_requests` is returned.
  If you want to avoid incurring in this error, you can retrieve the value of
  the maximum number of concurrent streams supported by the server through
  `get_server_setting/2` (passing in the `:max_concurrent_streams` setting name).

  ## Header list size

  In HTTP/2, the server can optionally specify a maximum header list size that
  the client needs to respect when sending headers. The header list size is calculated
  by summing the length (in bytes) of each header name plus value, plus 32 bytes for
  each header. Note that pseudo-headers (like `:path` or `:method`) count towards
  this size. If the size is exceeded, an error is returned. To check what the size
  is, use `get_server_setting/2`.

  ## Request body size

  If the request body size will exceed the window size of the HTTP/2 stream created by the
  request or the window size of the connection Mint will return a `:exceeds_window_size`
  error.

  To ensure you do not exceed the window size it is recommended to stream the request
  body by initially passing `:stream` as the body and sending the body in chunks using
  `stream_request_body/3` and using `get_window_size/2` to get the window size of the
  request and connection.

  ## CONNECT requests

  You can open a tunnel to a target host through the server with the `CONNECT`
  method ([RFC 9113, section 8.5](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.5)).
  For `CONNECT` requests (other than extended CONNECT, see below), `path` is not a
  path: it's the host and port of the tunnel target, such as `"example.com:443"`
  (IPv6 addresses must be enclosed in square brackets). Mint sends it as the
  `:authority` pseudo-header and omits the `:scheme` and `:path` pseudo-headers.
  *Available since v1.10.0*.

  Pass `:stream` as the body. Once the server replies with a 2xx status, the stream
  becomes a tunnel: iodata you pass to `stream_request_body/3` is delivered to the
  tunnel target, and bytes coming from the target are returned by `stream/2` as
  `{:data, request_ref, data}` responses. The tunnel counts towards the limit of
  concurrent requests for as long as it's open.

  Mint doesn't support the TCP-style half-close that RFC 9113 describes for tunnels:
  when the server ends its side of the stream, Mint considers the whole tunnel closed,
  returns `{:done, request_ref}`, and doesn't let you send more data for that request.
  If instead you end your side first (by passing `:eof` to `stream_request_body/3`),
  you keep receiving data until the server ends the stream.

  ### Extended CONNECT

  Mint also supports the extended CONNECT protocol
  ([RFC 8441](https://www.rfc-editor.org/rfc/rfc8441.html)), which is used to bootstrap
  protocols such as WebSocket over HTTP/2. If you pass a `:protocol` pseudo-header in
  `headers`, the request is treated as an extended CONNECT request: you're expected to
  also pass the `:scheme` and `:path` pseudo-headers explicitly (the `path` argument is
  not used), and Mint sets `:authority` to the connection's authority, as in a normal
  request. Note that servers only allow extended CONNECT after advertising the
  `:enable_connect_protocol` setting (see `get_server_setting/2`); Mint doesn't
  enforce this, so it's up to you to check the setting first.
  """
  @impl true
  @spec request(
          t(),
          method :: String.t(),
          path :: String.t(),
          Types.headers(),
          body :: iodata() | nil | :stream
        ) ::
          {:ok, t(), Types.request_ref()}
          | {:error, t(), Types.error()}
  def request(conn, method, path, headers, body)

  def request(%__MODULE__{state: :closed} = conn, _method, _path, _headers, _body) do
    {:error, conn, %HTTPError{wrap_error(:closed) | closed_reason: conn.closed_reason}}
  end

  def request(
        %__MODULE__{state: {:goaway, _error_code, _debug_data}} = conn,
        _method,
        _path,
        _headers,
        _body
      ) do
    {:error, conn, wrap_error(:closed_for_writing)}
  end

  def request(%__MODULE__{} = conn, method, path, headers, body)
      when is_binary(method) and is_binary(path) and is_list(headers) do
    headers =
      headers
      |> Headers.lower_raws()
      |> add_pseudo_headers(conn, method, path)
      |> add_default_headers(body)
      |> sort_pseudo_headers_to_front()

    validate_request_headers!(conn, headers)
    {conn, stream_id, ref} = open_stream(conn, method)
    {conn, payload} = encode_request_payload(conn, stream_id, headers, body)
    conn = send!(conn, payload)
    {:ok, conn, ref}
  catch
    :throw, {:mint, failed_conn, reason} ->
      # The stream is invalid and "failed_conn" may be tracking it, so we return the original
      # connection instead, closed if sending found the socket closed.
      {:error, keep_closed_state(conn, failed_conn), reason}
  end

  @doc """
  See `Mint.HTTP.stream_request_body/3`.
  """
  @impl true
  @spec stream_request_body(
          t(),
          Types.request_ref(),
          iodata() | :eof | {:eof, trailer_headers :: Types.headers()}
        ) :: {:ok, t()} | {:error, t(), Types.error()}
  def stream_request_body(conn, request_ref, chunk)

  def stream_request_body(%__MODULE__{state: :closed} = conn, _request_ref, _chunk) do
    {:error, conn, %HTTPError{wrap_error(:closed) | closed_reason: conn.closed_reason}}
  end

  def stream_request_body(
        %__MODULE__{state: {:goaway, _error_code, _debug_data}} = conn,
        _request_ref,
        _chunk
      ) do
    {:error, conn, wrap_error(:closed_for_writing)}
  end

  def stream_request_body(%__MODULE__{} = conn, request_ref, chunk)
      when is_reference(request_ref) do
    case Map.fetch(conn.ref_to_stream_id, request_ref) do
      {:ok, stream_id} ->
        {conn, payload} = encode_stream_body_request_payload(conn, stream_id, chunk)
        conn = send!(conn, payload)
        {:ok, conn}

      :error ->
        {:error, conn, wrap_error(:unknown_request_to_stream)}
    end
  catch
    :throw, {:mint, failed_conn, reason} ->
      # The stream is invalid and "failed_conn" may be tracking it, so we return the original
      # connection instead, closed if sending found the socket closed.
      {:error, keep_closed_state(conn, failed_conn), reason}
  end

  @doc """
  Pings the server.

  This function is specific to HTTP/2 connections. It sends a **ping** request to
  the server `conn` is connected to. A `{:ok, conn, request_ref}` tuple is returned,
  where `conn` is the updated connection and `request_ref` is a unique reference that
  identifies this ping request. The response to a ping request is returned by `stream/2`
  as a `{:pong, request_ref}` tuple. If there's an error, this function returns
  `{:error, conn, reason}` where `conn` is the updated connection and `reason` is the
  error reason.

  `payload` must be an 8-byte binary with arbitrary content. When the server responds to
  a ping request, it will use that same payload. By default, the payload is an 8-byte
  binary with all bits set to `0`.

  Pinging can be used to measure the latency with the server and to ensure the connection
  is alive and well.

  ## Examples

      {:ok, conn, ref} = Mint.HTTP2.ping(conn)

  """
  @spec ping(t(), <<_::8>>) :: {:ok, t(), Types.request_ref()} | {:error, t(), Types.error()}
  def ping(%__MODULE__{} = conn, payload \\ :binary.copy(<<0>>, 8))
      when byte_size(payload) == 8 do
    {conn, ref} = send_ping(conn, payload)
    {:ok, conn, ref}
  catch
    :throw, {:mint, conn, error} -> {:error, conn, error}
  end

  @doc """
  Communicates the given **client settings** to the server.

  This function is HTTP/2-specific.

  This function takes a connection and a keyword list of HTTP/2 settings and sends
  the values of those settings to the server. The settings won't be effective until
  the server acknowledges them, which will be handled transparently by `stream/2`.

  This function returns `{:ok, conn}` when sending the settings to the server is
  successful, with `conn` being the updated connection. If there's an error, this
  function returns `{:error, conn, reason}` with `conn` being the updated connection
  and `reason` being the reason of the error.

  ## Supported Settings

  See `t:setting/0` for the supported settings. You can see the meaning
  of these settings [in the corresponding section in the HTTP/2
  RFC](https://httpwg.org/specs/rfc7540.html#SettingValues).

  See the "HTTP/2 settings" section in the module documentation for more information.

  ## Examples

      {:ok, conn} = Mint.HTTP2.put_settings(conn, max_frame_size: 100)

  """
  @spec put_settings(t(), settings()) :: {:ok, t()} | {:error, t(), Types.error()}
  def put_settings(%__MODULE__{} = conn, settings) when is_list(settings) do
    conn = send_settings(conn, settings)
    {:ok, conn}
  catch
    :throw, {:mint, conn, error} -> {:error, conn, error}
  end

  @doc """
  Gets the value of the given HTTP/2 server settings.

  This function returns the value of the given HTTP/2 setting that the server
  advertised to the client. This function is HTTP/2 specific.
  For more information on HTTP/2 settings, see [the related section in
  the RFC](https://httpwg.org/specs/rfc7540.html#SettingValues).

  See the "HTTP/2 settings" section in the module documentation for more information.

  ## Supported settings

  The possible settings that can be retrieved are described in `t:setting/0`.
  Any other atom passed as `name` will raise an error.

  ## Examples

      Mint.HTTP2.get_server_setting(conn, :max_concurrent_streams)
      #=> 500

  """
  @spec get_server_setting(t(), atom()) :: term()
  def get_server_setting(%__MODULE__{} = conn, name) when is_atom(name) do
    get_setting(conn.server_settings, name)
  end

  @doc """
  Gets the value of the given HTTP/2 client setting.

  This function returns the value of the given HTTP/2 setting that the client
  advertised to the server. Client settings can be advertised through `put_settings/2`
  or when starting up a connection.

  Client settings have to be acknowledged by the server before coming into effect.

  This function is HTTP/2 specific. For more information on HTTP/2 settings, see
  [the related section in the RFC](https://httpwg.org/specs/rfc7540.html#SettingValues).

  See the "HTTP/2 settings" section in the module documentation for more information.

  ## Supported settings

  The possible settings that can be retrieved are described in `t:setting/0`.
  Any other atom passed as `name` will raise an error.

  ## Examples

      Mint.HTTP2.get_client_setting(conn, :max_concurrent_streams)
      #=> 500

  """
  @spec get_client_setting(t(), atom()) :: term()
  def get_client_setting(%__MODULE__{} = conn, name) when is_atom(name) do
    get_setting(conn.client_settings, name)
  end

  defp get_setting(settings, name) do
    case Map.fetch(settings, name) do
      {:ok, value} -> value
      :error -> raise ArgumentError, "unknown HTTP/2 setting: #{inspect(name)}"
    end
  end

  @doc """
  Cancels an in-flight request.

  This function is HTTP/2 specific. It cancels an in-flight request. The server could have
  already sent responses for the request you want to cancel: those responses will be parsed
  by the connection but not returned to the user. No more responses
  to a request will be returned after you call `cancel_request/2` on that request.

  If there's no error in canceling the request, `{:ok, conn}` is returned where `conn` is
  the updated connection. If there's an error, `{:error, conn, reason}` is returned where
  `conn` is the updated connection and `reason` is the error reason.

  ## Examples

      {:ok, conn, ref} = Mint.HTTP2.request(conn, "GET", "/", _headers = [])
      {:ok, conn} = Mint.HTTP2.cancel_request(conn, ref)

  """
  @spec cancel_request(t(), Types.request_ref()) :: {:ok, t()} | {:error, t(), Types.error()}
  def cancel_request(%__MODULE__{} = conn, request_ref) when is_reference(request_ref) do
    case Map.fetch(conn.ref_to_stream_id, request_ref) do
      {:ok, stream_id} ->
        conn = close_stream!(conn, stream_id, _error_code = :cancel, &send!/2)
        {:ok, conn}

      :error ->
        {:ok, conn}
    end
  catch
    :throw, {:mint, conn, error} -> {:error, conn, error}
  end

  @doc """
  Returns the client **send** window size for the connection or a request.

  > #### Send vs receive windows {: .warning}
  >
  > This function returns the *send* window — how much body data this client
  > is still permitted to send to the server before being throttled. It is
  > decremented by `request/5` and `stream_request_body/3` and refilled by
  > the server, which `stream/2` handles transparently.
  >
  > It does **not** return the client *receive* window (how much the server
  > is permitted to send us). To influence that, use `set_window_size/3`.

  This function is HTTP/2 specific. It returns the send window of either the
  connection if `connection_or_request` is `:connection` or of a single request
  if `connection_or_request` is `{:request, request_ref}`.

  Use this function to check the window size of the connection before sending a
  full request. Also use this function to check the window size of both the
  connection and of a request if you want to stream body chunks on that request.

  For more information on flow control and window sizes in HTTP/2, see the section
  below.

  ## HTTP/2 Flow Control

  In HTTP/2, flow control is implemented through a window size. When the client
  sends data to the server, the window size is decreased and the server needs
  to "refill" it on the client side, which `stream/2` handles transparently.
  Symmetrically, the server's outbound flow toward the client is bounded by a
  receive window the client advertises and refills — see `set_window_size/3`.

  A window size is kept for the entire connection and all requests affect this
  window size. A window size is also kept per request.

  The only thing that affects the send window size is the body of a request,
  regardless of whether it's a full request sent with `request/5` or body chunks
  sent through `stream_request_body/3`. That means that if we make a request with
  a body that is five bytes long, like `"hello"`, the send window size of the
  connection and the send window size of that particular request will decrease
  by five bytes.

  If we use all the send window size before the server refills it, functions like
  `request/5` will return an error.

  ## Examples

  On the connection:

      HTTP2.get_window_size(conn, :connection)
      #=> 65_536

  On a single streamed request:

      {:ok, conn, request_ref} = HTTP2.request(conn, "GET", "/", [], :stream)
      HTTP2.get_window_size(conn, {:request, request_ref})
      #=> 65_536

      {:ok, conn} = HTTP2.stream_request_body(conn, request_ref, "hello")
      HTTP2.get_window_size(conn, {:request, request_ref})
      #=> 65_531

  """
  @spec get_window_size(t(), :connection | {:request, Types.request_ref()}) :: non_neg_integer()
  def get_window_size(conn, connection_or_request)

  def get_window_size(%__MODULE__{} = conn, :connection) do
    conn.send_window_size
  end

  def get_window_size(%__MODULE__{} = conn, {:request, request_ref}) do
    case Map.fetch(conn.ref_to_stream_id, request_ref) do
      {:ok, stream_id} ->
        conn.streams[stream_id].send_window_size

      :error ->
        raise ArgumentError,
              "request with request reference #{inspect(request_ref)} was not found"
    end
  end

  @doc """
  Advertises a larger client **receive** window to the server.

  > #### Receive vs send windows {: .warning}
  >
  > This function sets the *receive* window — the peak amount of body data
  > the server is permitted to send us before being throttled. It does
  > **not** set the *send* window (how much body data we're permitted to
  > send to the server) — the server controls that. See `get_window_size/2`
  > for the send window.

  Without calling this, `stream/2` refills the receive window in small
  increments as response body data is consumed. Each refill costs a
  round-trip before the server can send more, so bulk throughput is capped
  at roughly `window / RTT`; on higher-latency links the default 64 KB
  window makes that cap well below the link bandwidth. Raising the window
  removes those pauses and is the main HTTP/2 tuning knob for bulk or
  highly parallel downloads.

  Mint exposes the per-stream initial window as the `:initial_window_size`
  client setting passed to `connect/4`, but there is no connection-level
  equivalent — use this function for the connection window, and for any
  per-stream adjustment after a request has started.

  `connection_or_request` is `:connection` for the whole connection or
  `{:request, request_ref}` for a single request. `new_size` must be in
  `1..2_147_483_647`. Windows can only grow: `new_size` smaller than the
  current receive window returns
  `{:error, conn, %Mint.HTTPError{reason: :window_size_too_small}}`, and
  `new_size` equal to the current window is a no-op.

  For more information on flow control and window sizes in HTTP/2, see the
  section below.

  ## HTTP/2 Flow Control

  See `get_window_size/2` for a description of the client *send* window.
  The client *receive* window is the symmetric bound on the server's
  outbound flow: it starts at 64 KB for the connection and for each new
  request, is decremented by response body bytes, and is refilled by
  `stream/2` as the body is consumed. On connections started with
  `stream_window_refill: :manual`, request windows are refilled by
  `refill_window/3` instead. A window size is kept for the entire
  connection and all responses affect this window size; a window size is
  also kept per request.

  This function raises the *advertised* receive window — the peak the
  server is allowed to fill before pausing. It does not pre-allocate any
  buffers; it only permits the server to send further ahead of the
  client's reads.

  ## Examples

  Bump the connection-level receive window right after connect so the server
  can stream multi-MB bodies without flow-control pauses:

      {:ok, conn} = Mint.HTTP2.connect(:https, host, 443)
      {:ok, conn} = Mint.HTTP2.set_window_size(conn, :connection, 8_000_000)

  Give one specific request a bigger window than the per-stream default:

      {:ok, conn, ref} = Mint.HTTP2.request(conn, "GET", "/huge", [], nil)
      {:ok, conn} = Mint.HTTP2.set_window_size(conn, {:request, ref}, 16_000_000)

  """
  @doc since: "1.8.0"
  @spec set_window_size(t(), :connection | {:request, Types.request_ref()}, pos_integer()) ::
          {:ok, t()} | {:error, t(), Types.error()}
  def set_window_size(conn, connection_or_request, new_size)

  def set_window_size(%__MODULE__{} = _conn, _target, new_size)
      when not (is_integer(new_size) and new_size >= 1 and new_size <= @max_window_size) do
    raise ArgumentError,
          "new window size must be an integer in 1..#{@max_window_size}, got: #{inspect(new_size)}"
  end

  def set_window_size(%__MODULE__{} = conn, :connection, new_size) do
    do_set_window_size(conn, 0, conn.receive_window_size, new_size, fn conn, size, increment ->
      conn = put_in(conn.receive_window_size, size)
      update_in(conn.receive_window_remaining, &(&1 + increment))
    end)
  catch
    :throw, {:mint, conn, error} -> {:error, conn, error}
  end

  def set_window_size(%__MODULE__{} = conn, {:request, request_ref}, new_size) do
    case Map.fetch(conn.ref_to_stream_id, request_ref) do
      {:ok, stream_id} ->
        current = conn.streams[stream_id].receive_window_size

        do_set_window_size(conn, stream_id, current, new_size, fn conn, size, increment ->
          conn = put_in(conn.streams[stream_id].receive_window_size, size)
          update_in(conn.streams[stream_id].receive_window_remaining, &(&1 + increment))
        end)

      :error ->
        {:error, conn, wrap_error({:unknown_request_to_stream, request_ref})}
    end
  catch
    :throw, {:mint, conn, error} -> {:error, conn, error}
  end

  defp do_set_window_size(conn, _stream_id, current, new_size, _update)
       when new_size == current do
    {:ok, conn}
  end

  defp do_set_window_size(conn, _stream_id, current, new_size, _update) when new_size < current do
    {:error, conn, wrap_error({:window_size_too_small, current, new_size})}
  end

  defp do_set_window_size(conn, stream_id, current, new_size, update) do
    increment = new_size - current
    frame = window_update(stream_id: stream_id, window_size_increment: increment)
    conn = send!(conn, Frame.encode(frame))
    {:ok, update.(conn, new_size, increment)}
  end

  @doc """
  Releases `size` bytes of a request's response body so the server can send more.

  Only available on connections started with the `stream_window_refill: :manual`
  option (see `Mint.HTTP.connect/4`). On those connections, `stream/2` doesn't refill
  the receive window of a request as `{:data, request_ref, data}` responses arrive.
  Call this function with `byte_size(data)` once you're done with `data`. The server
  can have at most the request's receive window of unreleased body data in flight
  (`:initial_window_size` in the client settings, or the size set with
  `set_window_size/3`), so a request whose body isn't consumed stops receiving data
  without pausing the other requests on the connection. Use this to apply
  backpressure to a single request.

  Released bytes are batched the same way as automatic refills: a `WINDOW_UPDATE`
  frame is sent only once the window the server can still fill drops to the
  `:receive_window_update_threshold` connect option.

  Returns `{:ok, conn}` without doing anything if the request has already completed
  or was closed, so it's safe to release data after `{:done, request_ref}`.
  Releasing more bytes than were received and not yet released returns
  `{:error, conn, %Mint.HTTPError{reason: {:refill_exceeds_received, unreleased, size}}}`.

  ## Examples

      {:ok, conn} = Mint.HTTP2.connect(:https, host, 443, stream_window_refill: :manual)
      {:ok, conn, ref} = Mint.HTTP2.request(conn, "GET", "/large", [], nil)

      # After receiving {:data, ^ref, data} from stream/2 and handling data:
      {:ok, conn} = Mint.HTTP2.refill_window(conn, ref, byte_size(data))

  """
  @doc since: "1.12.0"
  @spec refill_window(t(), Types.request_ref(), non_neg_integer()) ::
          {:ok, t()} | {:error, t(), Types.error()}
  def refill_window(conn, request_ref, size)

  def refill_window(%__MODULE__{stream_window_refill: :auto}, _request_ref, _size) do
    raise ArgumentError,
          "refill_window/3 requires the connection to be started with " <>
            "the stream_window_refill: :manual option"
  end

  def refill_window(%__MODULE__{}, _request_ref, size)
      when not (is_integer(size) and size >= 0) do
    raise ArgumentError, "size must be a non-negative integer, got: #{inspect(size)}"
  end

  def refill_window(%__MODULE__{} = conn, _request_ref, 0) do
    {:ok, conn}
  end

  def refill_window(%__MODULE__{} = conn, request_ref, size) do
    with {:ok, stream_id} <- Map.fetch(conn.ref_to_stream_id, request_ref),
         {:ok, stream} <- Map.fetch(conn.streams, stream_id) do
      unreleased = stream.receive_window_unreleased

      if size > unreleased do
        {:error, conn, wrap_error({:refill_exceeds_received, unreleased, size})}
      else
        released_conn =
          put_in(conn.streams[stream_id].receive_window_unreleased, unreleased - size)

        frames = maybe_refill_stream([], released_conn, stream_id)

        try do
          {:ok, send_refills(released_conn, frames, &send!/2)}
        catch
          # The WINDOW_UPDATE wasn't sent, so the bytes stay unreleased and the
          # caller can release them again.
          :throw, {:mint, failed_conn, error} ->
            failed_conn =
              put_in(failed_conn.streams[stream_id].receive_window_unreleased, unreleased)

            {:error, failed_conn, error}
        end
      end
    else
      :error -> {:ok, conn}
    end
  catch
    :throw, {:mint, conn, error} -> {:error, conn, error}
  end

  @doc """
  See `Mint.HTTP.stream/2`.
  """
  @impl true
  @spec stream(t(), term()) ::
          {:ok, t(), [Types.response()]}
          | {:error, t(), Types.error(), [Types.response()]}
          | :unknown
  def stream(conn, message)

  def stream(%__MODULE__{socket: socket} = conn, {tag, socket, reason})
      when tag in [:tcp_error, :ssl_error] do
    error = conn.transport.wrap_error(reason)
    conn = %{conn | state: :closed, closed_reason: conn.closed_reason || :recv_failed}
    {:error, conn, error, _responses = []}
  end

  def stream(%__MODULE__{socket: socket} = conn, {tag, socket})
      when tag in [:tcp_closed, :ssl_closed] do
    handle_closed(conn)
  end

  def stream(%__MODULE__{transport: transport, socket: socket} = conn, {tag, socket, data})
      when tag in [:tcp, :ssl] do
    case maybe_concat_and_handle_new_data(conn, data) do
      {:ok, %{mode: mode, state: state} = conn, responses}
      when mode == :active and state != :closed ->
        case transport.setopts(socket, active: :once) do
          :ok ->
            {:ok, conn, responses}

          {:error, reason} ->
            {:error, %{conn | state: :closed, closed_reason: :recv_failed}, reason, responses}
        end

      other ->
        other
    end
  catch
    :throw, {:mint, conn, error, responses} -> {:error, conn, error, Enum.reverse(responses)}
  end

  def stream(%__MODULE__{}, _message) do
    :unknown
  end

  @doc """
  See `Mint.HTTP.open_request_count/1`.

  In HTTP/2, the number of open requests is the number of requests **opened by the client**
  that have not yet received a `:done` response. It's important to note that only
  requests opened by the client (with `request/5`) count towards the number of open
  requests, as requests opened from the server with server pushes (see the "Server push"
  section in the module documentation) are not considered open requests. We do this because
  clients might need to know how many open requests there are because the server limits
  the number of concurrent requests the client can open. To know how many requests the client
  can open, see `get_server_setting/2` with the `:max_concurrent_streams` setting.
  """
  @impl true
  @spec open_request_count(t()) :: non_neg_integer()
  def open_request_count(%__MODULE__{} = conn) do
    conn.open_client_stream_count
  end

  @doc """
  See `Mint.HTTP.recv/3`.
  """
  @impl true
  @spec recv(t(), non_neg_integer(), timeout()) ::
          {:ok, t(), [Types.response()]}
          | {:error, t(), Types.error(), [Types.response()]}
  def recv(conn, byte_count, timeout)

  def recv(%__MODULE__{mode: :passive} = conn, byte_count, timeout) do
    case conn.transport.recv(conn.socket, byte_count, timeout) do
      {:ok, data} ->
        maybe_concat_and_handle_new_data(conn, data)

      {:error, %TransportError{reason: :closed}} ->
        handle_closed(conn)

      {:error, %TransportError{reason: :timeout} = error} ->
        {:error, conn, error, []}

      {:error, error} ->
        {:error, %{conn | state: :closed, closed_reason: :recv_failed}, error, _responses = []}
    end
  catch
    :throw, {:mint, conn, error, responses} -> {:error, conn, error, Enum.reverse(responses)}
  end

  def recv(_conn, _byte_count, _timeout) do
    raise ArgumentError,
          "can't use recv/3 to synchronously receive data when the mode is :active. " <>
            "Use Mint.HTTP.set_mode/2 to set the connection to passive mode"
  end

  @doc """
  See `Mint.HTTP.set_mode/2`.
  """
  @impl true
  @spec set_mode(t(), :active | :passive) :: {:ok, t()} | {:error, Types.error()}
  def set_mode(%__MODULE__{} = conn, mode) when mode in [:active, :passive] do
    active =
      case mode do
        :active -> :once
        :passive -> false
      end

    with :ok <- conn.transport.setopts(conn.socket, active: active) do
      {:ok, put_in(conn.mode, mode)}
    end
  end

  @doc """
  See `Mint.HTTP.controlling_process/2`.
  """
  @impl true
  @spec controlling_process(t(), pid()) :: {:ok, t()} | {:error, Types.error()}
  def controlling_process(%__MODULE__{} = conn, new_pid) when is_pid(new_pid) do
    with :ok <- conn.transport.controlling_process(conn.socket, new_pid) do
      {:ok, conn}
    end
  end

  @doc """
  See `Mint.HTTP.put_private/3`.
  """
  @impl true
  @spec put_private(t(), atom(), term()) :: t()
  def put_private(%__MODULE__{private: private} = conn, key, value) when is_atom(key) do
    %{conn | private: Map.put(private, key, value)}
  end

  @doc """
  See `Mint.HTTP.get_private/3`.
  """
  @impl true
  @spec get_private(t(), atom(), term()) :: term()
  def get_private(%__MODULE__{private: private} = _conn, key, default \\ nil) when is_atom(key) do
    Map.get(private, key, default)
  end

  @doc """
  See `Mint.HTTP.delete_private/2`.
  """
  @impl true
  @spec delete_private(t(), atom()) :: t()
  def delete_private(%__MODULE__{private: private} = conn, key) when is_atom(key) do
    %{conn | private: Map.delete(private, key)}
  end

  @doc """
  See `Mint.HTTP.put_log/2`.
  """
  @doc since: "1.5.0"
  @impl true
  @spec put_log(t(), boolean()) :: t()
  def put_log(%__MODULE__{} = conn, log?) when is_boolean(log?) do
    %{conn | log: log?}
  end

  # http://httpwg.org/specs/rfc7540.html#rfc.section.6.5
  # SETTINGS parameters are not negotiated. We keep client settings and server settings separate.
  @doc false
  @impl true
  @spec initiate(
          Types.scheme(),
          Types.socket(),
          String.t(),
          :inet.port_number(),
          keyword()
        ) :: {:ok, t()} | {:error, Types.error()}
  def initiate(scheme, socket, hostname, port, opts) do
    transport = Util.scheme_to_transport(scheme)
    scheme_string = Atom.to_string(scheme)
    mode = Keyword.get(opts, :mode, :active)
    log? = Keyword.get(opts, :log, false)
    stream_window_refill = Keyword.get(opts, :stream_window_refill, :auto)

    connection_window_size =
      Keyword.get(opts, :connection_window_size, @default_connection_window_size)

    receive_window_update_threshold =
      Keyword.get(
        opts,
        :receive_window_update_threshold,
        @default_receive_window_update_threshold
      )

    client_settings_params = Keyword.get(opts, :client_settings, [])

    try do
      validate_window_size!(:connection_window_size, connection_window_size)
      validate_receive_window_update_threshold!(receive_window_update_threshold)
      validate_client_settings!(client_settings_params)
    rescue
      error in ArgumentError ->
        _ = transport.close(socket)
        reraise error, __STACKTRACE__
    end

    client_settings_params =
      client_settings_params
      |> Keyword.put_new(:initial_window_size, @default_stream_window_size)
      |> Keyword.put_new(:max_header_list_size, @default_max_header_list_size)

    # If the port is the default for the scheme, don't add it to the :authority pseudo-header
    uri_host = Util.uri_host(hostname)

    authority =
      if URI.default_port(scheme_string) == port do
        uri_host
      else
        "#{uri_host}:#{port}"
      end

    unless mode in [:active, :passive] do
      _ = transport.close(socket)

      raise ArgumentError,
            "the :mode option must be either :active or :passive, got: #{inspect(mode)}"
    end

    unless is_boolean(log?) do
      _ = transport.close(socket)

      raise ArgumentError,
            "the :log option must be a boolean, got: #{inspect(log?)}"
    end

    unless stream_window_refill in [:auto, :manual] do
      _ = transport.close(socket)

      raise ArgumentError,
            "the :stream_window_refill option must be either :auto or :manual, got: " <>
              inspect(stream_window_refill)
    end

    conn = %__MODULE__{
      hostname: hostname,
      port: port,
      authority: authority,
      transport: Util.scheme_to_transport(scheme),
      socket: socket,
      mode: mode,
      scheme: scheme_string,
      state: :handshaking,
      log: log?,
      receive_window_size: connection_window_size,
      receive_window_remaining: connection_window_size,
      receive_window_update_threshold: receive_window_update_threshold,
      stream_window_refill: stream_window_refill
    }

    # Mirror the advertised client settings into `conn.client_settings` up
    # front. Streams opened before the server's SETTINGS ACK arrives read
    # their initial receive window from this map; without this, they would
    # track the library default instead of the value we actually sent in
    # the SETTINGS frame, and stream-level WINDOW_UPDATEs would never fire
    # when the advertised window is smaller than the default.
    conn =
      update_in(conn.client_settings, fn settings ->
        Enum.into(client_settings_params, settings)
      end)

    preface = build_preface(client_settings_params, connection_window_size)

    with :ok <- Util.inet_opts(transport, socket),
         :ok <- transport.send(socket, preface),
         conn = update_in(conn.client_settings_queue, &:queue.in(client_settings_params, &1)),
         conn = put_in(conn.socket, socket),
         :ok <- if(mode == :active, do: transport.setopts(socket, active: :once), else: :ok) do
      {:ok, conn}
    else
      error ->
        transport.close(socket)
        error
    end
  end

  defp build_preface(client_settings_params, connection_window_size) do
    settings_frame = Frame.encode(settings(stream_id: 0, params: client_settings_params))

    if connection_window_size > @default_window_size do
      increment = connection_window_size - @default_window_size
      update_frame = Frame.encode(window_update(stream_id: 0, window_size_increment: increment))
      [@connection_preface, settings_frame, update_frame]
    else
      [@connection_preface, settings_frame]
    end
  end

  defp validate_window_size!(name, value) do
    unless is_integer(value) and value >= @default_window_size and value <= @max_window_size do
      raise ArgumentError,
            "the :#{name} option must be an integer in " <>
              "#{@default_window_size}..#{@max_window_size}, got: #{inspect(value)}"
    end
  end

  defp validate_receive_window_update_threshold!(value) do
    unless is_integer(value) and value >= 1 and value <= @max_window_size do
      raise ArgumentError,
            "the :receive_window_update_threshold option must be a positive integer no larger than " <>
              "#{@max_window_size}, got: #{inspect(value)}"
    end
  end

  @doc """
  See `Mint.HTTP.get_socket/1`.
  """
  @impl true
  @spec get_socket(t()) :: Mint.Types.socket()
  def get_socket(%__MODULE__{socket: socket} = _conn) do
    socket
  end

  @doc """
  See `Mint.HTTP.get_proxy_headers/1`.
  """
  @doc since: "1.4.0"
  @impl true
  @spec get_proxy_headers(t()) :: Mint.Types.headers()
  def get_proxy_headers(%__MODULE__{proxy_headers: proxy_headers} = _conn), do: proxy_headers

  # Made public since the %Mint.HTTP2{} struct is opaque.
  @doc false
  @impl true
  def put_proxy_headers(%__MODULE__{} = conn, headers) when is_list(headers) do
    %{conn | proxy_headers: headers}
  end

  @doc """
  See `Mint.HTTP.request_body_window/2`.
  """
  @doc since: "1.8.0"
  @impl true
  def request_body_window(%__MODULE__{} = conn, ref) do
    # A send window is negative when the server lowers SETTINGS_INITIAL_WINDOW_SIZE
    # by more than the credit the stream has left (RFC 9113 6.9.2).
    max(min(get_window_size(conn, :connection), get_window_size(conn, {:request, ref})), 0)
  end

  ## Helpers

  defp keep_closed_state(conn, %__MODULE__{state: :closed} = failed_conn) do
    %{conn | state: :closed, closed_reason: failed_conn.closed_reason}
  end

  defp keep_closed_state(conn, _failed_conn) do
    conn
  end

  defp handle_closed(conn) do
    _ = conn.transport.close(conn.socket)
    conn = %{conn | state: :closed, closed_reason: conn.closed_reason || :remote_closed}

    if conn.open_client_stream_count > 0 or conn.open_server_stream_count > 0 do
      error = conn.transport.wrap_error(:closed)
      {:error, conn, error, _responses = []}
    else
      {:ok, conn, _responses = []}
    end
  end

  defp negotiate(address, port, :http, transport_opts) do
    # We don't support protocol negotiation for TCP connections
    # so currently we just assume the HTTP/2 protocol
    transport = Util.scheme_to_transport(:http)
    transport.connect(address, port, transport_opts)
  end

  defp negotiate(address, port, :https, transport_opts) do
    transport = Util.scheme_to_transport(:https)

    with {:ok, socket} <- transport.connect(address, port, transport_opts),
         {:ok, protocol} <- transport.negotiated_protocol(socket) do
      if protocol == "h2" do
        {:ok, socket}
      else
        {:error, transport.wrap_error({:bad_alpn_protocol, protocol})}
      end
    end
  end

  defp check_negotiated_protocol(:http, _socket), do: :ok

  defp check_negotiated_protocol(:https, socket) do
    transport = Util.scheme_to_transport(:https)

    case transport.negotiated_protocol(socket) do
      {:ok, "h2"} ->
        :ok

      {:ok, protocol} ->
        _ = transport.close(socket)
        {:error, transport.wrap_error({:bad_alpn_protocol, protocol})}

      {:error, reason} ->
        _ = transport.close(socket)
        {:error, reason}
    end
  end

  defp open_stream(conn, method) do
    max_concurrent_streams = conn.server_settings.max_concurrent_streams

    if conn.open_client_stream_count >= max_concurrent_streams do
      throw({:mint, conn, wrap_error(:too_many_concurrent_requests)})
    end

    stream = %{
      id: conn.next_stream_id,
      ref: make_ref(),
      state: :idle,
      # Client send window — decremented as we send body bytes, refilled
      # by incoming WINDOW_UPDATE frames from the server. Bounded initially
      # by the server's SETTINGS_INITIAL_WINDOW_SIZE.
      send_window_size: conn.server_settings.initial_window_size,
      # Client receive window — the peak we've advertised to the server
      # for this stream. Starts at whatever we told the server via our
      # SETTINGS_INITIAL_WINDOW_SIZE; can be bumped per-stream with
      # `set_window_size/3`.
      receive_window_size: conn.client_settings.initial_window_size,
      # Current remaining receive window for this stream, tracked
      # independently from the peak so that refills can be batched.
      receive_window_remaining: conn.client_settings.initial_window_size,
      # Response body bytes received but not yet released with
      # `refill_window/3`. Always 0 unless `stream_window_refill` is `:manual`.
      receive_window_unreleased: 0,
      received_first_headers?: false,
      method: method,
      content_length: nil,
      body_size: 0
    }

    conn = put_in(conn.streams[stream.id], stream)
    conn = put_in(conn.ref_to_stream_id[stream.ref], stream.id)
    conn = update_in(conn.next_stream_id, &(&1 + 2))
    {conn, stream.id, stream.ref}
  end

  defp encode_stream_body_request_payload(conn, stream_id, :eof) do
    encode_data(conn, stream_id, "", [:end_stream])
  end

  defp encode_stream_body_request_payload(conn, stream_id, {:eof, trailers}) do
    stream = fetch_stream!(conn, stream_id)

    if stream.state != :open do
      error = wrap_error(:request_is_not_streaming)
      throw({:mint, conn, error})
    end

    trailers = Headers.from_raw(trailers)

    if unallowed_trailer_header = Headers.find_unallowed_trailer(trailers) do
      error = wrap_error({:unallowed_trailing_header, unallowed_trailer_header})
      throw({:mint, conn, error})
    end

    trailer_headers = Headers.to_raw(trailers, _case_sensitive = false)
    validate_request_trailers!(conn, trailer_headers)
    enabled_flags = [:end_headers, :end_stream]
    {conn, payload} = encode_header_block(conn, stream_id, trailer_headers, enabled_flags)
    conn = put_in(conn.streams[stream_id].state, :half_closed_local)
    {conn, payload}
  end

  defp encode_stream_body_request_payload(conn, stream_id, iodata) do
    encode_data(conn, stream_id, iodata, [])
  end

  defp encode_request_payload(conn, stream_id, headers, :stream) do
    encode_headers(conn, stream_id, headers, [:end_headers])
  end

  defp encode_request_payload(conn, stream_id, headers, nil) do
    encode_headers(conn, stream_id, headers, [:end_stream, :end_headers])
  end

  defp encode_request_payload(conn, stream_id, headers, iodata) do
    {conn, headers_payload} = encode_headers(conn, stream_id, headers, [:end_headers])
    {conn, data_payload} = encode_data(conn, stream_id, iodata, [:end_stream])
    {conn, [headers_payload, data_payload]}
  end

  defp encode_headers(conn, stream_id, headers, enabled_flags) do
    {conn, payload} = encode_header_block(conn, stream_id, headers, enabled_flags)

    stream_state = if :end_stream in enabled_flags, do: :half_closed_local, else: :open

    conn = put_in(conn.streams[stream_id].state, stream_state)
    conn = update_in(conn.open_client_stream_count, &(&1 + 1))

    {conn, payload}
  end

  defp encode_header_block(conn, stream_id, headers, enabled_flags) do
    assert_headers_smaller_than_max_header_list_size(conn, headers)

    headers = Enum.map(headers, fn {name, value} -> {:store_name, name, value} end)
    {hbf, conn} = get_and_update_in(conn.encode_table, &HPAX.encode(headers, &1))

    {conn, headers_to_encoded_frames(conn, stream_id, hbf, enabled_flags)}
  end

  defp assert_headers_smaller_than_max_header_list_size(
         %{server_settings: %{max_header_list_size: :infinity}},
         _headers
       ) do
    :ok
  end

  defp assert_headers_smaller_than_max_header_list_size(conn, headers) do
    # The value is based on the uncompressed size of header fields, including the length
    # of the name and value in octets plus an overhead of 32 octets for each header field.
    total_size =
      Enum.reduce(headers, 0, fn {name, value}, acc ->
        acc + byte_size(name) + byte_size(value) + 32
      end)

    max_header_list_size = conn.server_settings.max_header_list_size

    if total_size <= max_header_list_size do
      :ok
    else
      error = wrap_error({:max_header_list_size_exceeded, total_size, max_header_list_size})
      throw({:mint, conn, error})
    end
  end

  defp headers_to_encoded_frames(conn, stream_id, hbf, enabled_flags) do
    if IO.iodata_length(hbf) > conn.server_settings.max_frame_size do
      hbf
      |> split_payload_in_chunks(conn.server_settings.max_frame_size)
      |> split_hbf_to_encoded_frames(stream_id, enabled_flags)
    else
      Frame.encode(
        headers(stream_id: stream_id, hbf: hbf, flags: set_flags(:headers, enabled_flags))
      )
    end
  end

  defp split_hbf_to_encoded_frames({[first_chunk | chunks], last_chunk}, stream_id, enabled_flags) do
    flags = set_flags(:headers, enabled_flags -- [:end_headers])
    first_frame = Frame.encode(headers(stream_id: stream_id, hbf: first_chunk, flags: flags))

    middle_frames =
      Enum.map(chunks, fn chunk ->
        Frame.encode(continuation(stream_id: stream_id, hbf: chunk))
      end)

    flags =
      if :end_headers in enabled_flags do
        set_flags(:continuation, [:end_headers])
      else
        set_flags(:continuation, [])
      end

    last_frame = Frame.encode(continuation(stream_id: stream_id, hbf: last_chunk, flags: flags))

    [first_frame, middle_frames, last_frame]
  end

  defp encode_data(conn, stream_id, data, enabled_flags) do
    stream = fetch_stream!(conn, stream_id)

    if stream.state != :open do
      error = wrap_error(:request_is_not_streaming)
      throw({:mint, conn, error})
    end

    data_size = IO.iodata_length(data)

    cond do
      # An empty DATA frame with END_STREAM can be sent without flow-control
      # credit (RFC 9113 6.9.1), and a send window can be negative after the
      # server lowers SETTINGS_INITIAL_WINDOW_SIZE (RFC 9113 6.9.2).
      data_size == 0 and :end_stream in enabled_flags ->
        encode_data_chunk(conn, stream_id, data, enabled_flags)

      data_size > stream.send_window_size ->
        throw(
          {:mint, conn, wrap_error({:exceeds_window_size, :request, stream.send_window_size})}
        )

      data_size > conn.send_window_size ->
        throw(
          {:mint, conn, wrap_error({:exceeds_window_size, :connection, conn.send_window_size})}
        )

      # If the data size is greater than the max frame size, we chunk automatically based
      # on the max frame size.
      data_size > conn.server_settings.max_frame_size ->
        {chunks, last_chunk} =
          split_payload_in_chunks(data, conn.server_settings.max_frame_size)

        {encoded_chunks, conn} =
          Enum.map_reduce(chunks, conn, fn chunk, acc ->
            {acc, encoded} = encode_data_chunk(acc, stream_id, chunk, [])
            {encoded, acc}
          end)

        {conn, encoded_last_chunk} = encode_data_chunk(conn, stream_id, last_chunk, enabled_flags)
        {conn, [encoded_chunks, encoded_last_chunk]}

      true ->
        encode_data_chunk(conn, stream_id, data, enabled_flags)
    end
  end

  defp encode_data_chunk(%__MODULE__{} = conn, stream_id, chunk, enabled_flags)
       when is_integer(stream_id) and is_list(enabled_flags) do
    chunk_size = IO.iodata_length(chunk)
    frame = data(stream_id: stream_id, flags: set_flags(:data, enabled_flags), data: chunk)
    conn = update_in(conn.streams[stream_id].send_window_size, &(&1 - chunk_size))
    conn = update_in(conn.send_window_size, &(&1 - chunk_size))

    conn =
      if :end_stream in enabled_flags do
        put_in(conn.streams[stream_id].state, :half_closed_local)
      else
        conn
      end

    {conn, Frame.encode(frame)}
  end

  # Splits iodata into chunks of exactly chunk_size bytes plus a non-empty last
  # chunk. While the head of the list is a binary, we split it into sub-binaries
  # to avoid copying the payload. Anything else is converted to an iovec.
  defp split_payload_in_chunks(iodata, chunk_size),
    do: split_payload_in_chunks(iodata, chunk_size, chunk_size, [], [])

  defp split_payload_in_chunks([], _size, _left, chunk, chunks),
    do: {Enum.reverse(chunks), Enum.reverse(chunk)}

  defp split_payload_in_chunks([binary | rest], size, left, chunk, chunks)
       when byte_size(binary) <= left do
    split_payload_in_chunks(rest, size, left - byte_size(binary), [binary | chunk], chunks)
  end

  # The current chunk is full and there is more data, so we start a new one.
  defp split_payload_in_chunks([binary | _] = iodata, size, 0, chunk, chunks)
       when is_binary(binary) do
    split_payload_in_chunks(iodata, size, size, [], [Enum.reverse(chunk) | chunks])
  end

  defp split_payload_in_chunks([binary | rest], size, left, chunk, chunks)
       when is_binary(binary) do
    {part, binary} = :erlang.split_binary(binary, left)
    split_payload_in_chunks([binary | rest], size, 0, [part | chunk], chunks)
  end

  defp split_payload_in_chunks(iodata, size, left, chunk, chunks),
    do: split_payload_in_chunks(:erlang.iolist_to_iovec(iodata), size, left, chunk, chunks)

  defp send_ping(conn, payload) do
    frame = Frame.ping(stream_id: 0, opaque_data: payload)
    conn = send!(conn, Frame.encode(frame))
    ref = make_ref()
    conn = update_in(conn.ping_queue, &:queue.in({ref, payload}, &1))
    {conn, ref}
  end

  defp send_settings(conn, settings) do
    validate_client_settings!(settings)
    frame = settings(stream_id: 0, params: settings)
    conn = send!(conn, Frame.encode(frame))
    conn = update_in(conn.client_settings_queue, &:queue.in(settings, &1))
    conn
  end

  defp validate_client_settings!(settings) do
    unless Keyword.keyword?(settings) do
      raise ArgumentError, "settings must be a keyword list"
    end

    Enum.each(settings, fn
      {:header_table_size, value} ->
        unless is_integer(value) do
          raise ArgumentError, ":header_table_size must be an integer, got: #{inspect(value)}"
        end

      {:enable_push, value} ->
        unless is_boolean(value) do
          raise ArgumentError, ":enable_push must be a boolean, got: #{inspect(value)}"
        end

      {:max_concurrent_streams, value} ->
        unless is_integer(value) do
          raise ArgumentError,
                ":max_concurrent_streams must be an integer, got: #{inspect(value)}"
        end

      {:initial_window_size, value} ->
        unless is_integer(value) and value <= @max_window_size do
          raise ArgumentError,
                ":initial_window_size must be an integer < #{@max_window_size}, " <>
                  "got: #{inspect(value)}"
        end

      {:max_frame_size, value} ->
        unless is_integer(value) and value in @valid_max_frame_size_range do
          raise ArgumentError,
                ":max_frame_size must be an integer in #{inspect(@valid_max_frame_size_range)}, " <>
                  "got: #{inspect(value)}"
        end

      {:max_header_list_size, value} ->
        unless is_integer(value) do
          raise ArgumentError, ":max_header_list_size must be an integer, got: #{inspect(value)}"
        end

      {:enable_connect_protocol, _value} ->
        raise ArgumentError, ":enable_connect_protocol is only valid for server settings"

      {name, _value} ->
        raise ArgumentError, "unknown setting parameter #{inspect(name)}"
    end)
  end

  defp add_default_headers(headers, body) do
    headers
    |> Util.put_new_header("user-agent", @user_agent)
    |> add_default_content_length_header(body)
  end

  defp add_default_content_length_header(headers, body) when body in [nil, :stream] do
    headers
  end

  defp add_default_content_length_header(headers, body) do
    Util.put_new_header_lazy(headers, "content-length", fn ->
      body |> IO.iodata_length() |> Integer.to_string()
    end)
  end

  defp add_pseudo_headers(headers, conn, method, path) do
    if same_method?(method, "CONNECT") do
      # In extended CONNECT (RFC 8441) the caller passes :scheme, :path, and
      # :protocol explicitly and :authority is the origin, as in a normal
      # request. In plain CONNECT (RFC 9113, section 8.5) the request target
      # is the host and port of the tunnel destination, which request/5
      # receives as its "path" argument.
      authority =
        if List.keymember?(headers, ":protocol", 0) do
          conn.authority
        else
          path
        end

      [
        {":method", method},
        {":authority", authority}
        | headers
      ]
    else
      [
        {":method", method},
        {":path", path},
        {":scheme", conn.scheme},
        {":authority", conn.authority}
        | headers
      ]
    end
  end

  # same_method?/2 is pretty optimized, so bench before changing.

  # Same binary, which is a common case.
  defp same_method?(bin, bin), do: true

  # Get out early if the size is different, these can't be the same.
  defp same_method?(bin1, bin2) when byte_size(bin1) != byte_size(bin2), do: false

  defp same_method?(<<ch, rest1::binary>>, <<ch, rest2::binary>>), do: same_method?(rest1, rest2)

  defp same_method?(<<lower, rest1::binary>>, <<char, rest2::binary>>) when lower - 32 == char,
    do: same_method?(rest1, rest2)

  defp same_method?(_method1, _method2), do: false

  defp sort_pseudo_headers_to_front(headers) do
    Enum.sort_by(headers, fn {key, _value} ->
      not String.starts_with?(key, ":")
    end)
  end

  # RFC 9113 8.2.1 and 8.3: a request whose field names or values contain characters
  # outside the allowed set is malformed, and a sender must not generate it. The
  # headers are validated after lowercasing and adding the pseudo-headers, so the
  # method, the request target and caller-provided pseudo-headers are covered too.
  # HTTP/2 framing isn't confused by these bytes, but an intermediary that forwards
  # the request over HTTP/1.1 could be.
  defp validate_request_headers!(conn, headers) do
    Enum.each(headers, fn
      {":method", value} ->
        unless valid_method?(value) do
          throw({:mint, conn, wrap_error({:invalid_request_method, value})})
        end

      {pseudo_header, value} when pseudo_header in [":path", ":authority"] ->
        unless valid_request_target?(value) do
          throw({:mint, conn, wrap_error({:invalid_request_target, value})})
        end

      {":" <> name = pseudo_header, value} ->
        unless valid_field_name?(name) do
          throw({:mint, conn, wrap_error({:invalid_header_name, pseudo_header})})
        end

        unless valid_field_value?(value) do
          throw({:mint, conn, wrap_error({:invalid_header_value, pseudo_header, value})})
        end

      {name, value} ->
        validate_request_field!(conn, name, value)
    end)
  end

  # RFC 9113 8.1: trailers must not include pseudo-header fields, and the field
  # character rules apply to them as to any other field.
  defp validate_request_trailers!(conn, trailers) do
    Enum.each(trailers, fn {name, value} -> validate_request_field!(conn, name, value) end)
  end

  # RFC 9110 5.1: field-name = token.
  defp validate_request_field!(conn, name, value) do
    cond do
      not valid_field_name?(name) or not token_chars?(name) ->
        throw({:mint, conn, wrap_error({:invalid_header_name, name})})

      not valid_field_value?(value) ->
        throw({:mint, conn, wrap_error({:invalid_header_value, name, value})})

      true ->
        :ok
    end
  end

  # RFC 9110 9.1: method = token.
  defp valid_method?(<<>>), do: false
  defp valid_method?(method), do: token_chars?(method)

  defp token_chars?(<<char, rest::binary>>)
       when char in ?0..?9 or char in ?a..?z or char in ?A..?Z or char in ~c"!#$%&'*+-.^_`|~",
       do: token_chars?(rest)

  defp token_chars?(<<_char, _rest::binary>>), do: false
  defp token_chars?(<<>>), do: true

  # RFC 9113 8.3.1: :path must not be empty for http and https URIs, and :authority
  # carries the target of a CONNECT request. Both are field values, so RFC 9113 8.2.1
  # forbids NUL, CR and LF in them and leading or trailing whitespace.
  defp valid_request_target?(<<>>), do: false
  defp valid_request_target?(target), do: valid_field_value?(target)

  ## Frame handling

  defp maybe_concat_and_handle_new_data(conn, data) do
    data = Util.maybe_concat(conn.buffer, data)
    {conn, responses} = handle_new_data(conn, data, [])
    {:ok, conn, Enum.reverse(responses)}
  end

  defp handle_new_data(%__MODULE__{} = conn, data, responses) do
    case Frame.decode_next(data, conn.client_settings.max_frame_size) do
      {:ok, frame, rest} ->
        log(conn, :debug, "Received frame: #{Frame.inspect(frame)}")
        conn = validate_frame(conn, frame)
        {conn, responses} = handle_frame(conn, frame, responses)
        handle_new_data(conn, rest, responses)

      :more ->
        conn = put_in(conn.buffer, data)
        handle_consumed_all_frames(conn, responses)

      {:error, :payload_too_big} ->
        debug_data = "frame payload exceeds connection's max frame size"
        send_connection_error!(conn, :frame_size_error, debug_data)

      {:error, {:frame_size_error, frame}} ->
        debug_data = "error with size of frame: #{inspect(frame)}"
        send_connection_error!(conn, :frame_size_error, debug_data)

      {:error, {:protocol_error, info}} ->
        debug_data = "error when decoding frame: #{inspect(info)}"
        send_connection_error!(conn, :protocol_error, debug_data)
    end
  catch
    :throw, {:mint, conn, error} -> throw({:mint, conn, error, responses})
    :throw, {:mint, _conn, _error, _responses} = thrown -> throw(thrown)
  end

  defp handle_consumed_all_frames(%{state: state} = conn, responses) do
    case state do
      {:goaway, :no_error, _debug_data} ->
        {conn, responses}

      {:goaway, error_code, debug_data} ->
        error = wrap_error({:server_closed_connection, error_code, debug_data})
        throw({:mint, conn, error, responses})

      _ ->
        {conn, responses}
    end
  end

  defp validate_frame(conn, unknown()) do
    # Unknown frames MUST be ignored:
    # https://datatracker.ietf.org/doc/html/rfc7540#section-4.1
    # RFC 9113 5.5: unless they appear in the middle of a header block.
    # RFC 9113 3.4: the server's first frame must be SETTINGS, whatever the type of
    # the frame it sends instead.
    if conn.state == :handshaking do
      debug_data = "received invalid frame unknown during handshake"
      send_connection_error!(conn, :protocol_error, debug_data)
    end

    if conn.headers_being_processed do
      debug_data =
        "headers are streaming but got an extension frame instead of a CONTINUATION frame"

      send_connection_error!(conn, :protocol_error, debug_data)
    end

    conn
  end

  defp validate_frame(conn, frame) do
    type = elem(frame, 0)
    stream_id = elem(frame, 1)

    # The SETTINGS frame MUST be the first frame that the server sends.
    # https://www.rfc-editor.org/rfc/rfc7540#section-3.5
    # > The server connection preface consists of a potentially empty SETTINGS frame
    # > that MUST be the first frame the server sends in the HTTP/2 connection.
    conn =
      cond do
        conn.state == :handshaking and type == :goaway ->
          goaway(error_code: error_code, debug_data: debug_data) = frame
          error = wrap_error({:server_closed_connection, error_code, debug_data})
          _ = conn.transport.close(conn.socket)
          throw({:mint, %{conn | state: :closed, closed_reason: :goaway}, error, []})

        conn.state == :handshaking and type != :settings ->
          debug_data = "received invalid frame #{type} during handshake"
          send_connection_error!(conn, :protocol_error, debug_data)

        conn.state == :handshaking ->
          %{conn | state: :open}

        true ->
          conn
      end

    assert_frame_on_right_level(conn, type, stream_id)
    assert_stream_id_is_allowed(conn, type, stream_id)
    assert_frame_doesnt_interrupt_header_streaming(conn, frame)
    conn
  end

  # http://httpwg.org/specs/rfc7540.html#HttpSequence
  defp assert_frame_doesnt_interrupt_header_streaming(conn, frame) do
    case {conn.headers_being_processed, frame} do
      {nil, continuation()} ->
        debug_data = "CONTINUATION received outside of headers streaming"
        send_connection_error!(conn, :protocol_error, debug_data)

      {nil, _frame} ->
        :ok

      {{stream_id, _, _, _}, continuation(stream_id: stream_id)} ->
        :ok

      _other ->
        debug_data =
          "headers are streaming but got a #{inspect(elem(frame, 0))} frame instead " <>
            "of a CONTINUATION frame"

        send_connection_error!(conn, :protocol_error, debug_data)
    end
  end

  stream_level_frames = [:data, :headers, :priority, :rst_stream, :push_promise, :continuation]
  connection_level_frames = [:settings, :ping, :goaway]

  defp assert_frame_on_right_level(conn, frame, _stream_id = 0)
       when frame in unquote(stream_level_frames) do
    debug_data = "frame #{inspect(frame)} not allowed at the connection level (stream_id = 0)"
    send_connection_error!(conn, :protocol_error, debug_data)
  end

  defp assert_frame_on_right_level(conn, frame, stream_id)
       when frame in unquote(connection_level_frames) and stream_id != 0 do
    debug_data = "frame #{inspect(frame)} only allowed at the connection level"
    send_connection_error!(conn, :protocol_error, debug_data)
  end

  defp assert_frame_on_right_level(_conn, _frame, _stream_id) do
    :ok
  end

  # RFC 9113 5.1: PRIORITY frames are allowed on idle streams. Client streams are
  # opened in order, so odd stream IDs from next_stream_id on are idle and the server
  # can't send other frames on them. Server streams are only opened through
  # PUSH_PROMISE (RFC 9113 8.4 and 5.1.1), so even stream IDs above the last promised
  # one are idle too.
  defp assert_stream_id_is_allowed(_conn, :priority, _stream_id), do: :ok

  defp assert_stream_id_is_allowed(conn, _frame, stream_id) do
    idle? =
      cond do
        stream_id == 0 -> false
        Integer.is_odd(stream_id) -> stream_id >= conn.next_stream_id
        true -> stream_id > conn.last_promised_stream_id
      end

    if idle? do
      debug_data = "frame with stream ID #{inspect(stream_id)} has not been opened yet"
      send_connection_error!(conn, :protocol_error, debug_data)
    else
      :ok
    end
  end

  for frame_name <- stream_level_frames ++ connection_level_frames ++ [:window_update, :unknown] do
    function_name = :"handle_#{frame_name}"

    defp handle_frame(conn, Frame.unquote(frame_name)() = frame, responses) do
      unquote(function_name)(conn, frame, responses)
    end
  end

  defp handle_unknown(conn, _frame, responses) do
    # Implementations MUST ignore and discard any frame that has a type that is unknown.
    # see: https://datatracker.ietf.org/doc/html/rfc7540#section-4.1

    {conn, responses}
  end

  # DATA

  defp handle_data(conn, frame, responses) do
    data(stream_id: stream_id, flags: flags, data: data, padding: padding) = frame

    # Regardless of whether we have the stream or not, we need to abide by flow
    # control rules so we still refill the client window for the stream_id we got.
    # RFC 9113 6.1: the whole payload is flow controlled, including the Pad Length
    # byte and the padding.
    window_size_increment = byte_size(data) + padding_size(padding)

    # In manual mode the caller releases the data bytes with `refill_window/3`.
    # The caller never sees the padding, so it's refilled right away.
    unreleased_size =
      case conn.stream_window_refill do
        :auto -> 0
        :manual -> byte_size(data)
      end

    # RFC 9113 6.9 lets a receiver treat DATA past the receive window it
    # advertised as a FLOW_CONTROL_ERROR. A stream error still counts the frame
    # against the connection window, so that one is checked first. A stream
    # window can be negative after we lower SETTINGS_INITIAL_WINDOW_SIZE
    # (RFC 9113 6.9.2), and DATA without payload doesn't count against it.
    if window_size_increment > conn.receive_window_remaining do
      debug_data = "DATA frame exceeds the connection receive window"
      send_connection_error!(conn, :flow_control_error, debug_data)
    end

    {conn, responses} =
      case Map.fetch(conn.streams, stream_id) do
        {:ok, stream}
        when window_size_increment > 0 and
               window_size_increment > stream.receive_window_remaining ->
          assert_stream_in_state(conn, stream, [:open, :half_closed_local])
          conn = close_stream!(conn, stream.id, :flow_control_error)

          error =
            wrap_error({:flow_control_error, "DATA frame exceeds the stream receive window"})

          {conn, [{:error, stream.ref, error} | responses]}

        _other ->
          {conn, responses}
      end

    conn =
      if window_size_increment > 0 do
        refill_client_windows(conn, stream_id, window_size_increment, unreleased_size)
      else
        conn
      end

    case Map.fetch(conn.streams, stream_id) do
      {:ok, stream} ->
        assert_stream_in_state(conn, stream, [:open, :half_closed_local])
        body_size = stream.body_size + byte_size(data)

        cond do
          # RFC 9113 8.1: a response starts with a HEADERS frame, so DATA before
          # the final response headers is a malformed response.
          not stream.received_first_headers? ->
            conn = close_stream!(conn, stream.id, :protocol_error)
            debug_data = "DATA frame received before the response HEADERS frame"
            {conn, [{:error, stream.ref, wrap_error({:protocol_error, debug_data})} | responses]}

          stream.content_length && body_size > stream.content_length ->
            conn = close_stream!(conn, stream.id, :protocol_error)

            debug_data =
              if stream.content_length == 0 do
                "received DATA for a response that must not have content"
              else
                "the response body exceeds the content-length header value of " <>
                  "#{stream.content_length}"
              end

            {conn, [{:error, stream.ref, wrap_error({:protocol_error, debug_data})} | responses]}

          true ->
            conn = put_in(conn.streams[stream.id].body_size, body_size)
            responses = [{:data, stream.ref, data} | responses]

            if flag_set?(flags, :data, :end_stream) do
              end_remote_stream(conn, stream, responses)
            else
              {conn, responses}
            end
        end

      :error ->
        log(conn, :debug, "Received DATA frame on closed stream ID #{stream_id}")
        {conn, responses}
    end
  end

  defp padding_size(nil), do: 0
  defp padding_size(padding), do: byte_size(padding) + 1

  # Accounts for `data_size` bytes arriving on the connection and on
  # `stream_id`. Sends a WINDOW_UPDATE for either window only once its
  # remaining receive credit drops to `conn.receive_window_update_threshold`;
  # previously we sent one per DATA frame, so an adversarial server
  # emitting many small frames could amplify its inbound bytes into a
  # WINDOW_UPDATE flood of outbound frames. Batching caps that ratio at
  # roughly one update per `(receive_window_size - threshold)` bytes
  # consumed.
  #
  # `unreleased_size` of those bytes are held back from the stream refill
  # until the caller releases them with `refill_window/3`.
  defp refill_client_windows(conn, stream_id, data_size, unreleased_size) do
    conn = update_in(conn.receive_window_remaining, &(&1 - data_size))

    conn =
      case Map.fetch(conn.streams, stream_id) do
        {:ok, stream} ->
          stream = %{
            stream
            | receive_window_remaining: stream.receive_window_remaining - data_size,
              receive_window_unreleased: stream.receive_window_unreleased + unreleased_size
          }

          put_in(conn.streams[stream_id], stream)

        :error ->
          conn
      end

    frames =
      []
      |> maybe_refill_stream(conn, stream_id)
      |> maybe_refill_conn(conn)

    send_refills(conn, frames)
  end

  defp send_refills(conn, frames, send \\ &send_while_reading!/2) do
    if frames != [] and open?(conn, :read) do
      conn = send.(conn, Enum.map(frames, &Frame.encode/1))
      apply_refills(conn, frames)
    else
      conn
    end
  end

  defp maybe_refill_conn(frames, conn) do
    increment = conn.receive_window_size - conn.receive_window_remaining

    if conn.receive_window_remaining <= conn.receive_window_update_threshold and increment > 0 do
      [window_update(stream_id: 0, window_size_increment: increment) | frames]
    else
      frames
    end
  end

  defp maybe_refill_stream(frames, conn, stream_id) do
    case Map.fetch(conn.streams, stream_id) do
      {:ok, stream} ->
        increment =
          stream.receive_window_size - stream.receive_window_remaining -
            stream.receive_window_unreleased

        if stream.receive_window_remaining <= conn.receive_window_update_threshold and
             increment > 0 do
          [
            window_update(stream_id: stream_id, window_size_increment: increment) | frames
          ]
        else
          frames
        end

      :error ->
        frames
    end
  end

  defp apply_refills(conn, frames) do
    Enum.reduce(frames, conn, fn
      window_update(stream_id: 0, window_size_increment: increment), conn ->
        update_in(conn.receive_window_remaining, &(&1 + increment))

      window_update(stream_id: stream_id, window_size_increment: increment), conn ->
        update_in(conn.streams[stream_id].receive_window_remaining, &(&1 + increment))
    end)
  end

  # HEADERS

  defp handle_headers(conn, frame, responses) do
    headers(stream_id: stream_id, flags: flags, hbf: hbf) = frame

    stream = Map.get(conn.streams, stream_id)
    end_stream? = flag_set?(flags, :headers, :end_stream)

    if stream do
      assert_stream_in_state(conn, stream, [:open, :half_closed_local, :reserved_remote])
    end

    if flag_set?(flags, :headers, :end_headers) do
      decode_hbf_and_add_responses(conn, responses, hbf, stream, end_stream?)
    else
      callback = &decode_hbf_and_add_responses(&1, &2, &3, &4, end_stream?)
      conn = start_headers_being_processed(conn, stream_id, hbf, callback)
      {conn, responses}
    end
  end

  # Here, "stream" can be nil in case the stream was closed. In that case, we
  # still need to process the hbf so that the HPACK table is updated, but then
  # we don't add any responses.
  defp decode_hbf_and_add_responses(conn, responses, hbf, stream, end_stream?) do
    {conn, headers} = decode_hbf(conn, hbf)

    cond do
      is_nil(stream) ->
        log(conn, :debug, "Received HEADERS frame on closed stream ID")
        {conn, responses}

      error = header_list_size_error(conn, headers) ->
        conn = close_stream!(conn, stream.id, :protocol_error)
        {conn, [{:error, stream.ref, wrap_error(error)} | responses]}

      true ->
        handle_decoded_headers_for_stream(conn, responses, stream, headers, end_stream?)
    end
  end

  defp handle_decoded_headers_for_stream(conn, responses, stream, headers, end_stream?) do
    %{ref: ref, received_first_headers?: received_first_headers?} = stream

    case validate_response_headers(headers, _trailers? = received_first_headers?) do
      :ok ->
        handle_valid_headers_for_stream(conn, responses, stream, headers, end_stream?)

      {:error, reason} ->
        conn = close_stream!(conn, stream.id, :protocol_error)
        {conn, [{:error, ref, wrap_error(reason)} | responses]}
    end
  end

  defp handle_valid_headers_for_stream(conn, responses, stream, headers, end_stream?) do
    %{ref: ref, received_first_headers?: received_first_headers?} = stream

    case headers do
      # Interim response (1xx), which is made of only one HEADERS plus zero or more CONTINUATIONs.
      # There can be zero or more interim responses before a "proper" response.
      # https://httpwg.org/specs/rfc9113.html#HttpFraming
      [{":status", <<?1, _, _>> = status} | headers] ->
        cond do
          # RFC 9113 8.6: HTTP/2 does not support the 101 status code.
          status == "101" ->
            conn = close_stream!(conn, stream.id, :protocol_error)
            debug_data = "the 101 (Switching Protocols) status code is not supported in HTTP/2"
            error = wrap_error({:protocol_error, debug_data})
            {conn, [{:error, stream.ref, error} | responses]}

          end_stream? ->
            conn = close_stream!(conn, stream.id, :protocol_error)
            debug_data = "informational response (1xx) must not have the END_STREAM flag set"
            error = wrap_error({:protocol_error, debug_data})
            responses = [{:error, stream.ref, error} | responses]
            {conn, responses}

          true ->
            case open_promised_stream(conn, stream) do
              {:ok, conn} ->
                status = String.to_integer(status)
                headers = join_cookie_headers(headers)
                new_responses = [{:headers, ref, headers}, {:status, ref, status} | responses]
                {conn, new_responses}

              {:refused, conn} ->
                error = wrap_error(:too_many_concurrent_requests)
                {conn, [{:error, ref, error} | responses]}
            end
        end

      [{":status", status} | headers] when not received_first_headers? ->
        status = String.to_integer(status)
        headers = join_cookie_headers(headers)

        with {:ok, content_length} <- response_content_length(stream, status, headers),
             {:ok, conn} <- open_promised_stream(conn, stream) do
          conn =
            update_in(
              conn.streams[stream.id],
              &%{&1 | received_first_headers?: true, content_length: content_length}
            )

          new_responses = [{:headers, ref, headers}, {:status, ref, status} | responses]

          if end_stream? do
            end_remote_stream(conn, stream, new_responses)
          else
            {conn, new_responses}
          end
        else
          {:refused, conn} ->
            error = wrap_error(:too_many_concurrent_requests)
            {conn, [{:error, ref, error} | responses]}

          {:error, reason} ->
            conn = close_stream!(conn, stream.id, :protocol_error)
            {conn, [{:error, ref, wrap_error(reason)} | responses]}
        end

      # Trailer headers. We don't care about the :status header here.
      headers when received_first_headers? ->
        if end_stream? do
          headers = headers |> Headers.remove_unallowed_trailer() |> join_cookie_headers()
          end_remote_stream(conn, stream, [{:headers, ref, headers} | responses])
        else
          # Trailer headers must set the END_STREAM flag because they're
          # the last thing allowed on the stream (other than RST_STREAM and
          # the usual frames).
          conn = close_stream!(conn, stream.id, :protocol_error)
          debug_data = "trailer headers didn't set the END_STREAM flag"
          error = wrap_error({:protocol_error, debug_data})
          responses = [{:error, stream.ref, error} | responses]
          {conn, responses}
        end

      # Non-trailer headers need to have a :status header, otherwise
      # it's a protocol error.
      _headers ->
        conn = close_stream!(conn, stream.id, :protocol_error)
        error = wrap_error(:missing_status_header)
        responses = [{:error, stream.ref, error} | responses]
        {conn, responses}
    end
  end

  # RFC 9113 6.5.2: the header list size is the sum of the name and value sizes plus
  # 32 bytes per field. The compressed block is bounded while it is accumulated,
  # but indexed fields decode to far more bytes than they take on the wire.
  defp header_list_size_error(conn, headers) do
    max_size = conn.client_settings.max_header_list_size

    # TODO: replace with Enum.sum_by when we depend on 1.18+
    size =
      Enum.reduce(headers, 0, fn {name, value}, acc ->
        acc + byte_size(name) + byte_size(value) + 32
      end)

    if size > max_size, do: {:max_header_list_size_exceeded, size, max_size}
  end

  # RFC 9113 5.1: HEADERS frames move a stream reserved by a PUSH_PROMISE to the
  # half-closed (local) state, where it counts against the client's concurrency
  # limit. Streams that don't fit within the limit are refused.
  defp open_promised_stream(conn, %{state: :reserved_remote} = stream) do
    if conn.open_server_stream_count >= conn.client_settings.max_concurrent_streams do
      {:refused, close_stream!(conn, stream.id, :refused_stream)}
    else
      conn = update_in(conn.open_server_stream_count, &(&1 + 1))
      conn = update_in(conn.reserved_server_stream_count, &(&1 - 1))
      {:ok, put_in(conn.streams[stream.id].state, :half_closed_local)}
    end
  end

  defp open_promised_stream(conn, _stream), do: {:ok, conn}

  defp decode_hbf(conn, hbf) do
    case HPAX.decode(hbf, conn.decode_table) do
      {:ok, headers, decode_table} ->
        conn = put_in(conn.decode_table, decode_table)
        {conn, headers}

      {:error, reason} ->
        debug_data = "unable to decode headers: #{inspect(reason)}"
        send_connection_error!(conn, :compression_error, debug_data)
    end
  end

  # RFC 9113 8.2.1 and 8.3: pseudo-header fields come before regular fields, only
  # :status is defined for responses and it appears exactly once, trailers carry
  # no pseudo-header fields, and field names and values are limited to the
  # characters allowed by the RFC.
  defp validate_response_headers(headers, trailers?) do
    validate_response_headers(headers, trailers?, _status? = false, _regular? = false)
  end

  defp validate_response_headers([], _trailers?, _status?, _regular?), do: :ok

  defp validate_response_headers([{":" <> _ = name, value} | rest], trailers?, status?, regular?) do
    cond do
      trailers? ->
        {:error, {:protocol_error, "pseudo-header #{inspect(name)} is not allowed in trailers"}}

      regular? ->
        {:error,
         {:protocol_error,
          "pseudo-header #{inspect(name)} must appear before regular header fields"}}

      name != ":status" ->
        {:error, {:protocol_error, "undefined pseudo-header #{inspect(name)} in response"}}

      status? ->
        {:error, {:protocol_error, "the :status pseudo-header appears more than once"}}

      not valid_status?(value) ->
        {:error, {:invalid_status_header, value}}

      true ->
        validate_response_headers(rest, trailers?, true, regular?)
    end
  end

  defp validate_response_headers([{name, value} | rest], trailers?, status?, _regular?) do
    cond do
      not valid_field_name?(name) -> {:error, {:invalid_header_name, name}}
      not valid_field_value?(value) -> {:error, {:invalid_header_value, name, value}}
      connection_specific?(name) -> {:error, connection_specific_error(name)}
      true -> validate_response_headers(rest, trailers?, status?, true)
    end
  end

  # RFC 9110 15: status-code = 3DIGIT, with values in the range 100-999.
  defp valid_status?(<<a, b, c>>) when a in ?1..?9 and b in ?0..?9 and c in ?0..?9, do: true
  defp valid_status?(_other), do: false

  # RFC 9113 8.2.2: a message with connection-specific header fields is malformed.
  # "te" is only allowed in requests, with the "trailers" value.
  @connection_specific_headers [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade"
  ]

  defp connection_specific?(name), do: name in @connection_specific_headers

  defp connection_specific_error(name) do
    {:protocol_error, "connection-specific header #{inspect(name)} is not allowed in HTTP/2"}
  end

  # RFC 9113 8.2.1: a field name must not contain characters in 0x00-0x20, 0x41-0x5A
  # (uppercase letters) or 0x7F-0xFF, and only a pseudo-header field can contain a colon.
  defp valid_field_name?(<<>>), do: false
  defp valid_field_name?(name), do: field_name_chars?(name)

  defp field_name_chars?(<<char, _rest::binary>>)
       when char in 0x00..0x20 or char in ?A..?Z or char in 0x7F..0xFF or char == ?:,
       do: false

  defp field_name_chars?(<<_char, rest::binary>>), do: field_name_chars?(rest)
  defp field_name_chars?(<<>>), do: true

  # RFC 9113 8.2.1: a field value must not contain NUL, LF or CR and must not start or
  # end with SP or HTAB.
  defp valid_field_value?(<<char, _rest::binary>>) when char in [?\s, ?\t], do: false

  defp valid_field_value?(value) do
    byte_size(value) == 0 or
      (:binary.last(value) not in [?\s, ?\t] and field_value_chars?(value))
  end

  defp field_value_chars?(<<char, _rest::binary>>) when char in [0, ?\n, ?\r], do: false
  defp field_value_chars?(<<_char, rest::binary>>), do: field_value_chars?(rest)
  defp field_value_chars?(<<>>), do: true

  # RFC 9113 8.1.1: a response with content is malformed if the sum of the DATA
  # frame payload lengths doesn't equal the content-length header value. Responses
  # to HEAD and 204 and 304 responses must not have content, whatever their
  # content-length header says. Any 2xx response to CONNECT, including 204,
  # establishes a tunnel (RFC 9110 9.3.6, RFC 9113 8.5) and carries tunnel data.
  defp response_content_length(%{method: method}, status, headers) do
    cond do
      method == "HEAD" -> {:ok, 0}
      method == "CONNECT" and status in 200..299 -> {:ok, nil}
      status in [204, 304] -> {:ok, 0}
      true -> content_length(headers)
    end
  end

  defp content_length(headers) do
    case for {"content-length", value} <- headers, do: value do
      [] ->
        {:ok, nil}

      [value | rest] ->
        cond do
          Enum.any?(rest, &(&1 != value)) ->
            {:error, :disagreeing_content_length_headers}

          not ParsingTools.only_digits?(value) ->
            {:error, {:invalid_content_length_header, value}}

          true ->
            {:ok, String.to_integer(value)}
        end
    end
  end

  defp end_remote_stream(conn, stream, responses) do
    stream = conn.streams[stream.id]

    if stream.content_length in [nil, stream.body_size] do
      conn = close_stream!(conn, stream.id, :remote_end_stream)
      {conn, [{:done, stream.ref} | responses]}
    else
      conn = close_stream!(conn, stream.id, :protocol_error)

      debug_data =
        "the response body is #{stream.body_size} bytes, which doesn't match the " <>
          "content-length header"

      {conn, [{:error, stream.ref, wrap_error({:protocol_error, debug_data})} | responses]}
    end
  end

  defp join_cookie_headers(headers) do
    # If we have 0 or 1 Cookie headers, we just use the old list of headers.
    case Enum.split_with(headers, fn {name, _value} -> name == "cookie" end) do
      {[], _headers} ->
        headers

      {[_], _headers} ->
        headers

      {cookies, headers} ->
        cookie = Enum.map_join(cookies, "; ", fn {_name, value} -> value end)
        [{"cookie", cookie} | headers]
    end
  end

  # PRIORITY

  # For now we ignore all PRIORITY frames. This shouldn't cause practical trouble.
  defp handle_priority(conn, frame, responses) do
    log(conn, :warning, "Ignoring PRIORITY frame: #{inspect(frame)}")
    {conn, responses}
  end

  # RST_STREAM

  defp handle_rst_stream(conn, frame, responses) do
    rst_stream(stream_id: stream_id, error_code: error_code) = frame

    # If we receive RST_STREAM on a closed stream, we ignore it.
    case Map.fetch(conn.streams, stream_id) do
      {:ok, stream} ->
        # If we receive RST_STREAM then the stream is definitely closed.
        # We won't send anything else on the stream so we can simply delete
        # it, so that if we get things like DATA on that stream we error out.
        # Streams are removed as soon as the server ends them, so a RST_STREAM on a
        # stream we still track means the response is incomplete, whatever the code.
        conn = delete_stream(conn, stream)
        error = wrap_error({:server_closed_request, error_code})
        {conn, [{:error, stream.ref, error} | responses]}

      :error ->
        {conn, responses}
    end
  end

  # SETTINGS

  defp handle_settings(conn, frame, responses) do
    settings(flags: flags, params: params) = frame

    if flag_set?(flags, :settings, :ack) do
      conn = apply_client_settings(conn)
      {conn, responses}
    else
      conn = apply_server_settings(conn, params)
      frame = settings(flags: set_flags(:settings, [:ack]), params: [])
      conn = send_while_reading!(conn, Frame.encode(frame))
      {conn, responses}
    end
  end

  defp apply_server_settings(conn, server_settings) do
    Enum.reduce(server_settings, conn, fn
      # RFC 7541 4.2: the encoder can use less than the size the server allows.
      {:header_table_size, header_table_size}, conn ->
        conn = update_in(conn.encode_table, &HPAX.resize(&1, min(header_table_size, 4096)))
        put_in(conn.server_settings.header_table_size, header_table_size)

      # RFC 9113 6.5.2: a server must not set SETTINGS_ENABLE_PUSH to 1.
      {:enable_push, true}, conn ->
        debug_data = "SETTINGS_ENABLE_PUSH set to 1 by the server"
        send_connection_error!(conn, :protocol_error, debug_data)

      {:enable_push, enable_push?}, conn ->
        put_in(conn.server_settings.enable_push, enable_push?)

      {:max_concurrent_streams, max_concurrent_streams}, conn ->
        put_in(conn.server_settings.max_concurrent_streams, max_concurrent_streams)

      {:initial_window_size, initial_window_size}, conn ->
        if initial_window_size > @max_window_size do
          debug_data = "INITIAL_WINDOW_SIZE setting of #{initial_window_size} is too big"
          send_connection_error!(conn, :flow_control_error, debug_data)
        end

        update_server_initial_window_size(conn, initial_window_size)

      {:max_frame_size, max_frame_size}, conn ->
        if max_frame_size not in @valid_max_frame_size_range do
          debug_data = "MAX_FRAME_SIZE setting parameter outside of allowed range"
          send_connection_error!(conn, :protocol_error, debug_data)
        end

        put_in(conn.server_settings.max_frame_size, max_frame_size)

      {:max_header_list_size, max_header_list_size}, conn ->
        put_in(conn.server_settings.max_header_list_size, max_header_list_size)

      {:enable_connect_protocol, enable_connect_protocol?}, conn ->
        put_in(conn.server_settings.enable_connect_protocol, enable_connect_protocol?)
    end)
  end

  defp apply_client_settings(conn) do
    case get_and_update_in(conn.client_settings_queue, &:queue.out/1) do
      {{:value, params}, conn} ->
        apply_client_settings(conn, params)

      {:empty, conn} ->
        log(
          conn,
          :warning,
          "Received SETTINGS ACK but client is not waiting for ACKs; ignoring it"
        )

        conn
    end
  end

  valid_client_settings_without_iws =
    @valid_client_settings -- [:initial_window_size, :header_table_size]

  defp apply_client_settings(conn, client_settings) do
    old_iws = conn.client_settings.initial_window_size

    conn =
      Enum.reduce(client_settings, conn, fn
        {:initial_window_size, initial_window_size}, conn ->
          update_client_initial_window_size(conn, initial_window_size)

        {:header_table_size, header_table_size}, conn ->
          conn = update_in(conn.decode_table, &HPAX.protocol_resize(&1, header_table_size))
          put_in(conn.client_settings.header_table_size, header_table_size)

        {setting, value}, conn when setting in unquote(valid_client_settings_without_iws) ->
          update_in(conn.client_settings, &%{&1 | setting => value})

        {setting, _value}, _conn ->
          raise "received ack from server for invalid client setting: #{inspect(setting)}}"
      end)

    # A smaller window can leave a stream at or below the refill threshold
    # without more DATA arriving to trigger the refill.
    if conn.client_settings.initial_window_size < old_iws do
      frames =
        for {stream_id, stream} <- conn.streams,
            stream.state in [:open, :half_closed_local],
            reduce: [],
            do: (frames -> maybe_refill_stream(frames, conn, stream_id))

      send_refills(conn, frames)
    else
      conn
    end
  end

  defp update_server_initial_window_size(conn, new_iws) do
    diff = new_iws - conn.server_settings.initial_window_size

    conn =
      update_in(conn.streams, fn streams ->
        for {stream_id, stream} <- streams,
            stream.state in [:open, :half_closed_remote],
            into: streams do
          send_window_size = stream.send_window_size + diff

          if send_window_size > @max_window_size do
            debug_data =
              "INITIAL_WINDOW_SIZE parameter of #{send_window_size} makes some window sizes too big"

            send_connection_error!(conn, :flow_control_error, debug_data)
          end

          {stream_id, %{stream | send_window_size: send_window_size}}
        end
      end)

    put_in(conn.server_settings.initial_window_size, new_iws)
  end

  defp update_client_initial_window_size(conn, new_iws) do
    diff = new_iws - conn.client_settings.initial_window_size

    conn =
      update_in(conn.streams, fn streams ->
        for {stream_id, stream} <- streams,
            stream.state in [:open, :half_closed_local, :reserved_remote],
            into: streams do
          {stream_id,
           %{
             stream
             | receive_window_size: stream.receive_window_size + diff,
               receive_window_remaining: stream.receive_window_remaining + diff
           }}
        end
      end)

    put_in(conn.client_settings.initial_window_size, new_iws)
  end

  # PUSH_PROMISE

  defp handle_push_promise(
         %__MODULE__{client_settings: %{enable_push: false}} = conn,
         push_promise(),
         _responses
       ) do
    debug_data = "received PUSH_PROMISE frame when SETTINGS_ENABLE_PUSH was false"
    send_connection_error!(conn, :protocol_error, debug_data)
  end

  defp handle_push_promise(conn, push_promise() = frame, responses) do
    push_promise(
      stream_id: stream_id,
      flags: flags,
      promised_stream_id: promised_stream_id,
      hbf: hbf
    ) = frame

    assert_valid_push_promise_stream_ids(conn, stream_id, promised_stream_id)
    conn = put_in(conn.last_promised_stream_id, promised_stream_id)

    # RFC 9113 6.6: the stream may already be closed because the client reset it
    # before the server processed the RST_STREAM, so a missing stream is not an
    # error. The header block still has to be decoded to keep the HPACK table in
    # sync and the promised stream has to be reset.
    stream = Map.get(conn.streams, stream_id)

    if stream do
      assert_stream_in_state(conn, stream, [:open, :half_closed_local])
    end

    if flag_set?(flags, :push_promise, :end_headers) do
      decode_push_promise_headers_and_add_response(
        conn,
        responses,
        hbf,
        stream,
        promised_stream_id
      )
    else
      callback = &decode_push_promise_headers_and_add_response(&1, &2, &3, &4, promised_stream_id)
      conn = start_headers_being_processed(conn, stream_id, hbf, callback)
      {conn, responses}
    end
  end

  defp decode_push_promise_headers_and_add_response(
         conn,
         responses,
         hbf,
         stream,
         promised_stream_id
       ) do
    # The header block fragment must always be decoded to keep the HPACK decode
    # table in sync with the server, even when we end up refusing the stream.
    {conn, headers} = decode_hbf(conn, hbf)

    # A reserved stream stays in `conn.streams` until its response HEADERS
    # arrive, so promised streams have to be counted against the concurrency
    # limit at promise time. Otherwise a server can pin an unbounded number of
    # reserved streams by sending PUSH_PROMISE frames and never following up
    # with the HEADERS that would open them.
    server_stream_count = conn.open_server_stream_count + conn.reserved_server_stream_count

    cond do
      is_nil(stream) ->
        log(
          conn,
          :debug,
          "Received PUSH_PROMISE frame on closed stream, resetting the promised stream"
        )

        conn = reset_promised_stream(conn, promised_stream_id, :cancel)
        {conn, responses}

      header_list_size_error(conn, headers) ->
        log(conn, :debug, "Promised request headers exceed the max header list size")
        conn = reset_promised_stream(conn, promised_stream_id, :refused_stream)
        {conn, responses}

      debug_data = promised_headers_error(conn, headers) ->
        log(conn, :debug, "Resetting promised stream #{promised_stream_id}: #{debug_data}")
        conn = reset_promised_stream(conn, promised_stream_id, :protocol_error)
        {conn, responses}

      server_stream_count >= conn.client_settings.max_concurrent_streams ->
        conn = reset_promised_stream(conn, promised_stream_id, :refused_stream)
        {conn, responses}

      true ->
        promised_stream = %{
          id: promised_stream_id,
          ref: make_ref(),
          state: :reserved_remote,
          send_window_size: conn.server_settings.initial_window_size,
          receive_window_size: conn.client_settings.initial_window_size,
          receive_window_remaining: conn.client_settings.initial_window_size,
          receive_window_unreleased: 0,
          received_first_headers?: false,
          method: promised_method(headers),
          content_length: nil,
          body_size: 0
        }

        conn = put_in(conn.streams[promised_stream.id], promised_stream)
        conn = put_in(conn.ref_to_stream_id[promised_stream.ref], promised_stream.id)
        conn = update_in(conn.reserved_server_stream_count, &(&1 + 1))
        new_response = {:push_promise, stream.ref, promised_stream.ref, headers}
        {conn, [new_response | responses]}
    end
  end

  defp promised_method(headers) do
    case List.keyfind(headers, ":method", 0) do
      {":method", method} -> method
      nil -> nil
    end
  end

  defp reset_promised_stream(conn, promised_stream_id, error_code) do
    if open?(conn, :read) do
      rst_stream_frame = rst_stream(stream_id: promised_stream_id, error_code: error_code)
      send_while_reading!(conn, Frame.encode(rst_stream_frame))
    else
      conn
    end
  end

  # RFC 9113 8.4: PUSH_PROMISE frames are only allowed on client-initiated streams.
  # RFC 9113 5.1.1: server-initiated streams have even identifiers, 0 is reserved for
  # the connection, and the identifier of a new stream must be greater than all the
  # streams the server has already opened or reserved.
  defp assert_valid_push_promise_stream_ids(conn, stream_id, promised_stream_id) do
    cond do
      Integer.is_even(stream_id) ->
        debug_data = "PUSH_PROMISE frame on server-initiated stream #{stream_id}"
        send_connection_error!(conn, :protocol_error, debug_data)

      promised_stream_id == 0 or Integer.is_odd(promised_stream_id) ->
        debug_data = "invalid promised stream ID: #{inspect(promised_stream_id)}"
        send_connection_error!(conn, :protocol_error, debug_data)

      promised_stream_id <= conn.last_promised_stream_id ->
        debug_data =
          "promised stream ID #{promised_stream_id} is not greater than the last " <>
            "promised stream ID #{conn.last_promised_stream_id}"

        send_connection_error!(conn, :protocol_error, debug_data)

      true ->
        :ok
    end
  end

  @promised_pseudo_headers [":method", ":scheme", ":authority", ":path"]

  # RFC 9113 8.4.1: a promised request must be cacheable and safe and must not have
  # content, and RFC 9113 8.4 and 8.3.1 require the :method, :scheme, :authority and
  # :path pseudo-headers. Field names and values follow the same rules as response
  # headers, except that "te" is allowed with the "trailers" value (RFC 9113 8.2.2).
  # RFC 9113 8.4.1 also requires the client to check that the server is authoritative
  # for the promised request. Mint only accepts the connection's own origin.
  defp promised_headers_error(conn, headers) do
    case validate_promised_fields(headers, _pseudo = %{}, _regular? = false) do
      {:error, debug_data} ->
        debug_data

      {:ok, pseudo} ->
        cond do
          not Map.has_key?(pseudo, ":method") ->
            "missing :method pseudo-header in promised request"

          pseudo[":scheme"] in [nil, ""] ->
            "missing or empty :scheme pseudo-header in promised request"

          pseudo[":authority"] in [nil, ""] ->
            "missing or empty :authority pseudo-header in promised request"

          not String.starts_with?(pseudo[":path"] || "", "/") ->
            "missing or invalid :path pseudo-header in promised request"

          pseudo[":method"] not in ["GET", "HEAD"] ->
            "promised request method #{inspect(pseudo[":method"])} is not safe and cacheable"

          true ->
            case content_length(headers) do
              {:ok, content_length} when content_length in [nil, 0] ->
                promised_origin_error(conn, pseudo)

              {:ok, _content_length} ->
                "promised request must not have content"

              {:error, _reason} ->
                "invalid content-length header in promised request"
            end
        end
    end
  end

  defp promised_origin_error(conn, pseudo) do
    cond do
      String.downcase(pseudo[":scheme"], :ascii) != conn.scheme ->
        "promised request scheme #{inspect(pseudo[":scheme"])} is not the connection's " <>
          "scheme #{inspect(conn.scheme)}"

      normalize_authority(pseudo[":authority"], conn) !=
          normalize_authority(conn.authority, conn) ->
        "promised request authority #{inspect(pseudo[":authority"])} is not the " <>
          "connection's authority #{inspect(conn.authority)}"

      true ->
        nil
    end
  end

  # Hosts are case-insensitive and an explicit default port names the same origin as
  # no port (RFC 3986 6.2.2.1 and 6.2.3). The connection's authority has no port when
  # the connection is on the scheme's default port, and only then is the default port
  # removed from the end of the authority.
  defp normalize_authority(authority, conn) do
    authority = String.downcase(authority, :ascii)
    default_port = URI.default_port(conn.scheme)

    if conn.port == default_port do
      String.replace_suffix(authority, ":#{default_port}", "")
    else
      authority
    end
  end

  defp validate_promised_fields([], pseudo, _regular?), do: {:ok, pseudo}

  defp validate_promised_fields([{":" <> _ = name, value} | rest], pseudo, regular?) do
    cond do
      regular? ->
        {:error, "pseudo-header #{inspect(name)} must appear before regular header fields"}

      name not in @promised_pseudo_headers ->
        {:error, "undefined pseudo-header #{inspect(name)} in promised request"}

      Map.has_key?(pseudo, name) ->
        {:error, "the #{name} pseudo-header appears more than once"}

      not valid_field_value?(value) ->
        {:error, "invalid value for pseudo-header #{inspect(name)}"}

      true ->
        validate_promised_fields(rest, Map.put(pseudo, name, value), regular?)
    end
  end

  defp validate_promised_fields([{name, value} | rest], pseudo, _regular?) do
    cond do
      not valid_field_name?(name) ->
        {:error, "invalid header name #{inspect(name)}"}

      not valid_field_value?(value) ->
        {:error, "invalid value for header #{inspect(name)}"}

      name == "te" and String.downcase(value, :ascii) == "trailers" ->
        validate_promised_fields(rest, pseudo, true)

      connection_specific?(name) ->
        {:error, elem(connection_specific_error(name), 1)}

      true ->
        validate_promised_fields(rest, pseudo, true)
    end
  end

  # PING

  defp handle_ping(conn, Frame.ping() = frame, responses) do
    Frame.ping(flags: flags, opaque_data: opaque_data) = frame

    if flag_set?(flags, :ping, :ack) do
      handle_ping_ack(conn, opaque_data, responses)
    else
      ack = Frame.ping(stream_id: 0, flags: set_flags(:ping, [:ack]), opaque_data: opaque_data)
      conn = send_while_reading!(conn, Frame.encode(ack))
      {conn, responses}
    end
  end

  defp handle_ping_ack(conn, opaque_data, responses) do
    case :queue.peek(conn.ping_queue) do
      {:value, {ref, ^opaque_data}} ->
        conn = update_in(conn.ping_queue, &:queue.drop/1)
        {conn, [{:pong, ref} | responses]}

      {:value, _} ->
        log(conn, :warning, "Received PING ack that doesn't match next PING request in the queue")
        {conn, responses}

      :empty ->
        log(conn, :warning, "Received PING ack but no PING requests are pending")
        {conn, responses}
    end
  end

  # GOAWAY

  defp handle_goaway(conn, frame, responses) do
    goaway(
      last_stream_id: last_stream_id,
      error_code: error_code,
      debug_data: debug_data
    ) = frame

    # We gather all the unprocessed requests and form {:error, _, _} tuples for each one.
    # At the same time, we delete all the unprocessed requests from the stream set.
    # RFC 9113 6.8: the last stream ID only covers streams initiated by the client, so
    # server-initiated (even) streams are never unprocessed.
    {unprocessed_request_responses, conn} =
      Enum.flat_map_reduce(conn.streams, conn, fn
        {stream_id, _stream}, conn_acc
        when Integer.is_even(stream_id) or stream_id <= last_stream_id ->
          {[], conn_acc}

        {_stream_id, stream}, conn_acc ->
          conn_acc = delete_stream(conn_acc, stream)
          {[{:error, stream.ref, wrap_error(:unprocessed)}], conn_acc}
      end)

    message =
      case error_code do
        :no_error -> "Server closed connection normally"
        _other -> "Server closed connection with error #{inspect(error_code)}"
      end

    log(conn, :debug, "#{message} (with debug data: #{inspect(debug_data)})")

    conn = put_in(conn.state, {:goaway, error_code, debug_data})
    {conn, unprocessed_request_responses ++ responses}
  end

  # WINDOW_UPDATE

  defp handle_window_update(
         conn,
         window_update(stream_id: 0, window_size_increment: wsi),
         responses
       ) do
    new_window_size = conn.send_window_size + wsi

    if new_window_size > @max_window_size do
      send_connection_error!(conn, :flow_control_error, "window size too big")
    else
      conn = put_in(conn.send_window_size, new_window_size)
      {conn, responses}
    end
  end

  defp handle_window_update(
         conn,
         window_update(stream_id: stream_id, window_size_increment: wsi),
         responses
       ) do
    case Map.fetch(conn.streams, stream_id) do
      {:ok, stream} ->
        new_window_size = stream.send_window_size + wsi

        if new_window_size > @max_window_size do
          conn = close_stream!(conn, stream_id, :flow_control_error)
          error = wrap_error({:flow_control_error, "window size too big"})
          {conn, [{:error, stream.ref, error} | responses]}
        else
          conn = put_in(conn.streams[stream_id].send_window_size, new_window_size)
          {conn, responses}
        end

      # RFC 9113 5.1: a WINDOW_UPDATE can arrive on a stream shortly after it was
      # closed, for example after the client reset it, and must be ignored.
      :error ->
        log(conn, :debug, "Received WINDOW_UPDATE frame on closed stream ID #{stream_id}")
        {conn, responses}
    end
  end

  # CONTINUATION

  defp handle_continuation(conn, frame, responses) do
    continuation(stream_id: stream_id, flags: flags, hbf: hbf_chunk) = frame
    stream = Map.get(conn.streams, stream_id)

    if stream do
      assert_stream_in_state(conn, stream, [:open, :half_closed_local, :reserved_remote])
    end

    {^stream_id, hbf_acc, callback, acc_size} = conn.headers_being_processed

    if flag_set?(flags, :continuation, :end_headers) do
      hbf = hbf_acc <> hbf_chunk
      conn = put_in(conn.headers_being_processed, nil)
      callback.(conn, responses, hbf, stream)
    else
      if byte_size(hbf_chunk) == 0 do
        # An empty fragment adds no header-block bytes, so the accumulator is
        # kept as is.
        {conn, responses}
      else
        new_size = acc_size + byte_size(hbf_chunk)
        conn = assert_header_block_within_max_size(conn, new_size)

        # Appending copies the fragment into a single binary, so the pending block
        # takes about the memory the limit counts, however small the fragments.
        conn =
          put_in(
            conn.headers_being_processed,
            {stream_id, hbf_acc <> hbf_chunk, callback, new_size}
          )

        {conn, responses}
      end
    end
  end

  defp start_headers_being_processed(conn, stream_id, hbf, callback) do
    hbf_size = byte_size(hbf)
    conn = assert_header_block_within_max_size(conn, hbf_size)
    # The fragment is a sub-binary of the socket read it arrived in, so storing it
    # uncopied would keep the whole read alive while only its bytes count against
    # the limit.
    put_in(conn.headers_being_processed, {stream_id, :binary.copy(hbf), callback, hbf_size})
  end

  # The header block accumulated from a HEADERS frame and its trailing
  # CONTINUATION frames is buffered (in compressed form) until END_HEADERS
  # arrives. A server can withhold END_HEADERS and stream CONTINUATION frames
  # indefinitely, so the buffered fragments are bounded by the largest encoding
  # of a header list within the locally advertised SETTINGS_MAX_HEADER_LIST_SIZE,
  # which is enforced on the decoded list. The fragment that carries END_HEADERS
  # isn't buffered or counted. Empty fragments are not retained in the
  # accumulator.
  #
  # The bound assumes minimal integer representations (RFC 7541 5.1) and at most
  # two dynamic table size updates (RFC 7541 4.2). HPACK decoders also accept
  # redundant zero continuation bytes in integers and any number of size updates,
  # which no finite bound covers. A Huffman-coded octet takes at most 30 bits
  # (RFC 7541 Appendix B), and a field's representation byte, integers (at most 6
  # bytes each below 2^32) and Huffman padding take less than 15 bytes, so a
  # field encodes to less than the (name + value + 32) * 30 / 8 bytes that its
  # decoded size (RFC 9113 6.5.2) allows. A size update takes at most 6 bytes,
  # since SETTINGS values are 32-bit (RFC 9113 6.5.1).
  @max_dynamic_table_size_updates_size 2 * 6

  defp assert_header_block_within_max_size(conn, size) do
    max_size = conn.client_settings.max_header_list_size
    max_block_size = div(max_size * 30, 8) + @max_dynamic_table_size_updates_size

    if size > max_block_size do
      debug_data =
        "header block fragments exceed #{max_block_size} bytes, the bound for " <>
          "SETTINGS_MAX_HEADER_LIST_SIZE of #{max_size} bytes"

      send_connection_error!(conn, :protocol_error, debug_data, :limit_exceeded)
    else
      conn
    end
  end

  ## General helpers

  @spec send_connection_error!(t(), atom(), String.t()) :: no_return()
  defp send_connection_error!(conn, error_code, debug_data) do
    send_connection_error!(conn, error_code, debug_data, :protocol_violation)
  end

  defp send_connection_error!(conn, error_code, debug_data, closed_reason) do
    frame =
      goaway(
        stream_id: 0,
        last_stream_id: conn.last_promised_stream_id,
        error_code: error_code,
        debug_data: debug_data
      )

    # Try to send the GOAWAY frame and close connection.
    # If the frame fails to send, we still want to set the close
    # the socket, set the connection state to :closed, and return an error.
    _ = conn.transport.send(conn.socket, Frame.encode(frame))
    _ = conn.transport.close(conn.socket)

    conn = %{conn | state: :closed, closed_reason: closed_reason}
    throw({:mint, conn, wrap_error({error_code, debug_data})})
  end

  # Reason is either an error code or `remote_end_stream`
  defp close_stream!(conn, stream_id, reason, send \\ &send_while_reading!/2) do
    stream = Map.fetch!(conn.streams, stream_id)

    conn =
      cond do
        # If the stream is ended on both sides, it is already deemed closed and
        # there's no need to send a RST_STREAM frame
        reason == :remote_end_stream and stream.state == :half_closed_local ->
          conn

        # We send a RST_STREAM with the given error code so that we move the
        # stream to the :closed state (that is, we remove it).
        open?(conn, :read) ->
          error_code = if reason == :remote_end_stream, do: :no_error, else: reason
          rst_stream_frame = rst_stream(stream_id: stream_id, error_code: error_code)
          send.(conn, Frame.encode(rst_stream_frame))

        # If the connection is already closed, no-op
        true ->
          conn
      end

    delete_stream(conn, stream)
  end

  defp delete_stream(conn, stream) do
    conn = update_in(conn.streams, &Map.delete(&1, stream.id))
    conn = update_in(conn.ref_to_stream_id, &Map.delete(&1, stream.ref))

    stream_open? = stream.state in [:open, :half_closed_local, :half_closed_remote]

    conn =
      cond do
        # Stream initiated by the client.
        stream_open? and Integer.is_odd(stream.id) ->
          update_in(conn.open_client_stream_count, &(&1 - 1))

        # Stream initiated by the server.
        stream_open? and Integer.is_even(stream.id) ->
          update_in(conn.open_server_stream_count, &(&1 - 1))

        # Stream reserved by the server through a PUSH_PROMISE, but whose
        # response HEADERS never arrived to open it.
        stream.state == :reserved_remote ->
          update_in(conn.reserved_server_stream_count, &(&1 - 1))

        true ->
          conn
      end

    conn
  end

  defp fetch_stream!(conn, stream_id) do
    case Map.fetch(conn.streams, stream_id) do
      {:ok, stream} -> stream
      :error -> throw({:mint, conn, wrap_error({:stream_not_found, stream_id})})
    end
  end

  defp assert_stream_in_state(conn, %{state: state}, expected_states) do
    if state not in expected_states do
      debug_data =
        "stream was in state #{inspect(state)} and not in one of the expected states: " <>
          Enum.map_join(expected_states, ", ", &inspect/1)

      send_connection_error!(conn, :protocol_error, debug_data)
    end
  end

  defp send!(%__MODULE__{transport: transport, socket: socket} = conn, bytes) do
    case transport.send(socket, bytes) do
      :ok ->
        conn

      {:error, %TransportError{reason: :closed} = error} ->
        _ = transport.close(socket)
        throw({:mint, %{conn | state: :closed, closed_reason: :remote_closed}, error})

      {:error, %TransportError{reason: :timeout} = error} ->
        _ = transport.close(socket)
        throw({:mint, %{conn | state: :closed, closed_reason: :send_timeout}, error})

      {:error, reason} ->
        throw({:mint, conn, reason})
    end
  end

  # Sends a reply to frames received from the server. The server can close the
  # socket right after its last frames, so the reply can fail to send while the
  # frames received with it are still to be returned. A failed send on a closed
  # socket is ignored then: the remaining frames are handled, and the closed
  # socket is reported when it's read.
  defp send_while_reading!(conn, bytes) do
    case conn.transport.send(conn.socket, bytes) do
      :ok ->
        conn

      {:error, %TransportError{reason: :closed}} ->
        conn

      {:error, %TransportError{reason: :timeout} = error} ->
        _ = conn.transport.close(conn.socket)
        throw({:mint, %{conn | state: :closed, closed_reason: :send_timeout}, error})

      {:error, reason} ->
        throw({:mint, conn, reason})
    end
  end

  defp wrap_error(reason) do
    %HTTPError{reason: reason, module: __MODULE__}
  end

  @doc false
  def format_error(reason)

  def format_error(:closed) do
    "the connection is closed"
  end

  def format_error(:closed_for_writing) do
    "the connection is closed for writing, which means that you cannot issue any more " <>
      "requests on the connection but you can expect responses to still be delivered for " <>
      "part of the requests that are in flight. If a connection is closed for writing, " <>
      "it usually means that you got a :server_closed_request error already."
  end

  def format_error(:too_many_concurrent_requests) do
    "the maximum number of concurrent HTTP/2 streams has been reached. For requests, use " <>
      "Mint.HTTP2.get_server_setting/2 with the :max_concurrent_streams setting name to find " <>
      "out the limit supported by the server. For pushed responses, the limit is the " <>
      ":max_concurrent_streams client setting."
  end

  def format_error({:max_header_list_size_exceeded, size, max_size}) do
    "the given header list (of size #{size}) goes over the max header list size of " <>
      "#{max_size}. In HTTP/2, the header list size is calculated " <>
      "by summing up the size in bytes of each header name, value, plus 32 for each header."
  end

  def format_error({:exceeds_window_size, what, window_size}) do
    what =
      case what do
        :request -> "request"
        :connection -> "connection"
      end

    "the given data exceeds the #{what} window size, which is #{window_size}. " <>
      "The server will refill the window size of the #{what} when ready. This will be " <>
      "handled transparently by stream/2."
  end

  def format_error({:stream_not_found, stream_id}) do
    "request not found (with stream_id #{inspect(stream_id)})"
  end

  def format_error(:unknown_request_to_stream) do
    "can't stream chunk of data because the request is unknown"
  end

  def format_error({:unknown_request_to_stream, ref}) do
    "request with reference #{inspect(ref)} was not found"
  end

  def format_error({:window_size_too_small, current, new_size}) do
    "set_window_size/3 can only grow a window; new size #{new_size} is " <>
      "smaller than the current size #{current}"
  end

  def format_error({:refill_exceeds_received, unreleased, size}) do
    "refill_window/3 can't release #{size} bytes, only #{unreleased} bytes of the " <>
      "response body were received and not released yet"
  end

  def format_error(:request_is_not_streaming) do
    "can't send more data on this request since it's not streaming"
  end

  def format_error({:unallowed_trailing_header, name}) do
    "header #{inspect(name)} is not allowed as a trailer header"
  end

  def format_error(:missing_status_header) do
    "the :status pseudo-header (which is required in HTTP/2) is missing from the response"
  end

  def format_error({:invalid_status_header, value}) do
    "invalid :status pseudo-header in the response: #{inspect(value)}"
  end

  def format_error({:invalid_request_method, method}) do
    "invalid request method: #{inspect(method)}"
  end

  def format_error({:invalid_request_target, target}) do
    "invalid request target: #{inspect(target)}"
  end

  def format_error({:invalid_header_name, name}) do
    "invalid header name: #{inspect(name)}"
  end

  def format_error({:invalid_header_value, name, value}) do
    "invalid value for header #{inspect(name)}: #{inspect(value)}"
  end

  def format_error({:invalid_content_length_header, value}) do
    "invalid content-length header in the response: #{inspect(value)}"
  end

  def format_error(:disagreeing_content_length_headers) do
    "the response contains content-length headers with different values"
  end

  def format_error({:server_closed_request, error_code}) do
    "server closed request with error code #{inspect(error_code)}"
  end

  def format_error({:server_closed_connection, error, debug_data}) do
    "server closed connection with error code #{inspect(error)} and debug data: " <> debug_data
  end

  def format_error(:unprocessed) do
    "request was not processed by the server, which means that it's safe to retry on a " <>
      "different or new connection"
  end

  def format_error({:frame_size_error, frame}) do
    "frame size error for #{inspect(frame)} frame"
  end

  def format_error({:protocol_error, debug_data}) do
    "protocol error: " <> debug_data
  end

  def format_error({:compression_error, debug_data}) do
    "compression error: " <> debug_data
  end

  def format_error({:flow_control_error, debug_data}) do
    "flow control error: " <> debug_data
  end
end
