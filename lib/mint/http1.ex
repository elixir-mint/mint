defmodule Mint.HTTP1 do
  @moduledoc """
  Process-less HTTP/1.1 client connection.

  This module provides a data structure that represents an HTTP/1 or HTTP/1.1 connection to
  a given server. The connection is represented as an opaque struct `%Mint.HTTP1{}`.
  The connection is a data structure and is not backed by a process, and all the
  connection handling happens in the process that creates the struct.

  This module and data structure work exactly like the ones described in the `Mint`
  module, with the exception that `Mint.HTTP1` specifically deals with HTTP/1 and HTTP/1.1 while
  `Mint` deals seamlessly with HTTP/1, HTTP/1.1, and HTTP/2. For more information on
  how to use the data structure and client architecture, see `Mint`.
  """

  alias Mint.Core.{Headers, Util}

  alias Mint.HTTP1.{Parse, Request, Response}
  alias Mint.{HTTPError, TransportError, Types}

  require Logger

  @behaviour Mint.Core.Conn

  @typedoc """
  A Mint HTTP/1 connection struct.

  The struct's fields are private.
  """
  @opaque t() :: %__MODULE__{}

  @user_agent "mint/" <> Mix.Project.config()[:version]
  @default_max_header_list_size 256 * 1024

  @typedoc """
  An HTTP/1-specific error reason.

  The values can be:

    * `:closed` - when you try to make a request or stream a body chunk but the connection
      is closed. The `:closed_reason` field of the `Mint.HTTPError` tells why the
      connection was closed.

    * `:request_body_is_streaming` - when you call `request/5` to send a new
      request but another request is already streaming.

    * `:request_is_not_streaming` - when you call `stream_request_body/3` for a
      request whose body is not being streamed, for example after sending `:eof`.

    * `:unknown_request_to_stream` - when you call `stream_request_body/3` with a
      request reference that doesn't belong to this connection.

    * `:unprocessed` - when a pipelined request gets no response because the server
      answered a previous request with a `connection: close` header. The server didn't
      process the request, so it can be retried on a new connection. Requests pipelined
      behind a response that closes the connection in other ways get a
      `Mint.TransportError` with reason `:closed` instead, since the server might have
      processed them.

    * `:connection_upgraded` - when a pipelined request gets no response because the
      server answered a previous request with a `101` response. The connection then
      uses another protocol, and the server might have received the request as part
      of it.

    * `{:unexpected_data, data}` - when unexpected data is received from the server.

    * `:invalid_status_line` - when the HTTP/1 status line is invalid.

    * `{:response_line_too_long, size, max_size}` - when a response status line or
      chunk-size line (including chunk extensions) exceeds the configured size limit.
      `size` is the number of bytes received and `max_size` is the configured maximum.

    * `{:invalid_request_target, target}` - when the request target is invalid.

    * `{:invalid_request_method, method}` - when the request method is invalid.

    * `:invalid_header` - when headers can't be parsed correctly.

    * `{:max_header_list_size_exceeded, size, max_size}` - when a response header section
      or chunked trailer section exceeds the configured size limit. `size` is the number of
      bytes received and `max_size` is the configured maximum.

    * `{:invalid_header_name, name}` - when a header name is invalid.

    * `{:invalid_header_value, name, value}` - when a header value is invalid. `name`
      is the name of the header and `value` is the invalid value.

    * `:invalid_chunk_size` - when the chunk size is invalid.

    * `:missing_crlf_after_chunk` - when the CRLF after a chunk is missing.

    * `:invalid_trailer_header` - when trailer headers can't be parsed.

    * `:more_than_one_content_length_header` - when more than one `content-length`
      headers are in the response.

    * `:transfer_encoding_and_content_length` - when both the `content-length` as well
      as the `transfer-encoding` headers are in the response.

    * `{:invalid_content_length_header, value}` - when the value of the `content-length`
      header is invalid, that is, is not a non-negative integer up to 64 bits
      (`0xFFFFFFFFFFFFFFFF`, at most 20 digits).

    * `:empty_token_list` - when a header that is supposed to contain a list of tokens
      (such as the `connection` header) doesn't contain any.

    * `{:invalid_token_list, string}` - when a header that is supposed to contain a list
      of tokens (such as the `connection` header) contains a malformed list of tokens.

    * `:trailing_headers_but_not_chunked_encoding` - when you try to send trailer
      headers through `stream_request_body/3` but the transfer encoding of the request
      was not `chunked`.

  """
  @type error_reason() :: term()

  @optional_responses_opts [:status_reason]

  defstruct [
    :host,
    :port,
    :request,
    :streaming_request,
    :socket,
    :transport,
    :mode,
    :scheme_as_string,
    :case_sensitive_headers,
    :skip_target_validation,
    :max_header_list_size,
    :stream_headers,
    # Why the connection was closed, see Mint.HTTPError.closed_reason().
    :closed_reason,
    requests: :queue.new(),
    state: :closed,
    buffer: "",
    pending_line: nil,
    proxy_headers: [],
    private: %{},
    log: false,
    optional_responses: []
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

  @doc """
  Same as `Mint.HTTP.connect/4`, but forces an HTTP/1 or HTTP/1.1 connection.

  This function doesn't support proxying.

  ## Additional Options

    * `:case_sensitive_headers` - (boolean) if set to `true` the case of the supplied
       headers in requests will be preserved. The default is to lowercase the headers
       because HTTP/1.1 header names are case-insensitive. *Available since v1.6.0*.
    * `:skip_target_validation` - (boolean) if set to `true` the target of a request
       will not be validated, except that a target containing CR or LF is rejected. You
       might want this if you deal with non standard-conforming URIs but need to preserve
       them. The default is to validate the request target. *Available since v1.7.0*.
    * `:optional_responses` - (list of atoms) a list of optional responses to return.
      Defaults to `[]`. The allowed values in the list are:
       * `:status_reason`: includes the
          [reason-phrase](https://datatracker.ietf.org/doc/html/rfc9112#name-status-line)
          for the status code if it is returned by the server in the status-line.
          This is only available for HTTP/1.1 connections. *Available since v1.8.0*.

    * `:max_header_list_size` - (`t:pos_integer/0` or `:infinity`) the maximum number of
      bytes allowed in a response status line, chunk-size line (including chunk
      extensions), header section, or chunked trailer section. This includes header names, values,
      and line delimiters. Defaults to 256 KiB. *Available since 1.9.2*.

    * `:stream_headers` - (`t:boolean/0`) if set to `true`, response headers and trailer headers
      will be emitted as they are parsed, rather than buffered until the complete header section
      is received. When enabled, you may receive multiple `{:headers, ref, headers}` responses
      for a single request. A folded continuation line (obsolete line folding) is unfolded
      when it arrives in the same message as its header, and rejected with an
      `:invalid_header` error when it arrives after its header was emitted. Defaults to
      `false`. *Available since v1.10.0*.

  """
  @spec connect(Types.scheme(), Types.address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:error, Types.error()}
  def connect(scheme, address, port, opts \\ []) do
    # TODO: Also ALPN negotiate HTTP1?

    hostname = Mint.Core.Util.hostname(opts, address)
    transport = Util.scheme_to_transport(scheme)

    transport_opts =
      Keyword.get(opts, :transport_opts, [])
      |> Keyword.put(:hostname, hostname)

    with {:ok, socket} <- transport.connect(address, port, transport_opts) do
      initiate(scheme, socket, hostname, port, opts)
    end
  end

  @doc false
  @spec upgrade(
          Types.scheme(),
          Types.socket(),
          Types.scheme(),
          String.t(),
          :inet.port_number(),
          keyword()
        ) :: {:ok, t()} | {:error, Types.error()}
  def upgrade(old_scheme, socket, new_scheme, hostname, port, opts) do
    # TODO: Also ALPN negotiate HTTP1?

    transport = Util.scheme_to_transport(new_scheme)

    transport_opts =
      Keyword.get(opts, :transport_opts, [])
      |> Keyword.put(:hostname, hostname)

    with {:ok, socket} <- transport.upgrade(socket, old_scheme, hostname, port, transport_opts) do
      initiate(new_scheme, socket, hostname, port, opts)
    end
  end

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
    mode = Keyword.get(opts, :mode, :active)
    log? = Keyword.get(opts, :log, false)

    max_header_list_size =
      Keyword.get(opts, :max_header_list_size, @default_max_header_list_size)

    unless mode in [:active, :passive] do
      raise ArgumentError,
            "the :mode option must be either :active or :passive, got: #{inspect(mode)}"
    end

    unless is_boolean(log?) do
      raise ArgumentError,
            "the :log option must be a boolean, got: #{inspect(log?)}"
    end

    unless max_header_list_size == :infinity or
             (is_integer(max_header_list_size) and max_header_list_size > 0) do
      raise ArgumentError,
            ":max_header_list_size must be a positive integer or :infinity, got: #{inspect(max_header_list_size)}"
    end

    with :ok <- Util.inet_opts(transport, socket),
         :ok <- if(mode == :active, do: transport.setopts(socket, active: :once), else: :ok) do
      conn = %__MODULE__{
        transport: transport,
        socket: socket,
        mode: mode,
        host: hostname,
        port: port,
        scheme_as_string: Atom.to_string(scheme),
        state: :open,
        log: log?,
        case_sensitive_headers: Keyword.get(opts, :case_sensitive_headers, false),
        skip_target_validation: Keyword.get(opts, :skip_target_validation, false),
        max_header_list_size: max_header_list_size,
        stream_headers: Keyword.get(opts, :stream_headers, false),
        optional_responses: validate_optional_response_values(opts)
      }

      {:ok, conn}
    else
      {:error, reason} ->
        :ok = transport.close(socket)
        {:error, reason}
    end
  rescue
    error ->
      _ = Util.scheme_to_transport(scheme).close(socket)
      reraise error, __STACKTRACE__
  end

  defp validate_optional_response_values(opts) do
    opts
    |> Keyword.get(:optional_responses, [])
    |> Enum.map(fn opt ->
      if opt not in @optional_responses_opts do
        raise ArgumentError, """
        invalid :optional_responses value #{inspect(opt)}, the allowed values are: \
        #{inspect(@optional_responses_opts)}\
        """
      end

      opt
    end)
  end

  @doc """
  See `Mint.HTTP.close/1`.
  """
  @impl true
  @spec close(t()) :: {:ok, t()}
  def close(conn)

  def close(%__MODULE__{state: :open} = conn) do
    conn = internal_close(conn, :client_closed)
    {:ok, conn}
  end

  def close(%__MODULE__{state: :closed} = conn) do
    {:ok, conn}
  end

  @doc """
  See `Mint.HTTP.open?/1`.
  """
  @impl true
  @spec open?(t(), :read | :write) :: boolean()
  def open?(conn, type \\ :write)

  # TODO: hard-deprecate :read_write in 1.7.
  def open?(%__MODULE__{state: state}, type) when type in [:read, :write, :read_write] do
    state == :open
  end

  @doc """
  See `Mint.HTTP.request/5`.

  In HTTP/1 and HTTP/1.1, you can't open a new request if you're streaming the body of
  another request. If you try, an error will be returned.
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

  def request(%__MODULE__{streaming_request: %{}} = conn, _method, _path, _headers, _body) do
    {:error, conn, wrap_error(:request_body_is_streaming)}
  end

  def request(%__MODULE__{} = conn, method, path, headers, body)
      when is_binary(method) and is_binary(path) and is_list(headers) do
    %__MODULE__{transport: transport, socket: socket} = conn

    headers =
      headers
      |> Headers.from_raw()
      |> add_default_headers(conn)

    with {:ok, headers, encoding} <- add_content_length_or_transfer_encoding(headers, body),
         :ok <- validate_request_target(path, conn.skip_target_validation),
         {:ok, iodata} <-
           Request.encode(
             method,
             path,
             Headers.to_raw(headers, conn.case_sensitive_headers),
             body
           ),
         :ok <- transport.send(socket, iodata) do
      request_ref = make_ref()
      conn = enqueue_request(conn, new_request(request_ref, method))

      # The request is enqueued right away so that a response the server
      # sends before the body is complete (such as 100 Continue or an early
      # 413) is parsed rather than treated as unexpected data.
      conn =
        if body == :stream do
          %{conn | streaming_request: %{ref: request_ref, encoding: encoding}}
        else
          conn
        end

      {:ok, conn, request_ref}
    else
      {:error, %TransportError{reason: :closed} = error} ->
        conn = internal_close(conn, :remote_closed)
        {:error, conn, error}

      {:error, %TransportError{reason: :timeout} = error} ->
        conn = internal_close(conn, :send_timeout)
        {:error, conn, error}

      {:error, %error_module{} = error} when error_module in [HTTPError, TransportError] ->
        {:error, conn, error}

      {:error, reason} ->
        {:error, conn, wrap_error(reason)}
    end
  end

  @doc """
  See `Mint.HTTP.stream_request_body/3`.

  In HTTP/1, sending an empty chunk is a no-op.

  ## Transfer encoding and content length

  When streaming the request body, Mint cannot send a precalculated `content-length`
  request header because it doesn't know the body that you'll stream. However, Mint
  will transparently handle the presence of a `content-length` header using this logic:

    * if you specifically set a `content-length` header, then transfer encoding and
      making sure the content length is correct for what you'll stream is up to you.

    * if you specifically set the transfer encoding (`transfer-encoding` header)
      to `chunked`, then it's up to you to
      [properly encode chunks](https://en.wikipedia.org/wiki/Chunked_transfer_encoding).

    * if you don't set the transfer encoding to `chunked` and don't provide a
      `content-length` header, Mint will do implicit `chunked` transfer encoding
      (setting the `transfer-encoding` header appropriately) and will take care
      of properly encoding the chunks.

  """
  @impl true
  @spec stream_request_body(
          t(),
          Types.request_ref(),
          iodata() | :eof | {:eof, trailer_headers :: Types.headers()}
        ) ::
          {:ok, t()} | {:error, t(), Types.error()}
  def stream_request_body(%__MODULE__{state: :closed} = conn, _request_ref, _chunk) do
    {:error, conn, %HTTPError{wrap_error(:closed) | closed_reason: conn.closed_reason}}
  end

  def stream_request_body(
        %__MODULE__{streaming_request: %{encoding: :identity, ref: ref}} = conn,
        ref,
        :eof
      ) do
    {:ok, %{conn | streaming_request: nil}}
  end

  def stream_request_body(
        %__MODULE__{streaming_request: %{encoding: :identity, ref: ref}} = conn,
        ref,
        {:eof, _trailer_headers}
      ) do
    {:error, conn, wrap_error(:trailing_headers_but_not_chunked_encoding)}
  end

  def stream_request_body(
        %__MODULE__{streaming_request: %{encoding: :identity, ref: ref}} = conn,
        ref,
        body
      ) do
    case conn.transport.send(conn.socket, body) do
      :ok ->
        {:ok, conn}

      {:error, %TransportError{reason: :closed} = error} ->
        conn = internal_close(conn, :remote_closed)
        {:error, conn, error}

      {:error, %TransportError{reason: :timeout} = error} ->
        conn = internal_close(conn, :send_timeout)
        {:error, conn, error}

      {:error, error} ->
        {:error, conn, error}
    end
  end

  def stream_request_body(
        %__MODULE__{streaming_request: %{encoding: :chunked, ref: ref}} = conn,
        ref,
        chunk
      ) do
    with {:ok, chunk} <- validate_chunk(conn, chunk),
         :ok <- conn.transport.send(conn.socket, Request.encode_chunk(chunk)) do
      case chunk do
        :eof -> {:ok, %{conn | streaming_request: nil}}
        {:eof, _trailer_headers} -> {:ok, %{conn | streaming_request: nil}}
        _other -> {:ok, conn}
      end
    else
      :empty_chunk ->
        {:ok, conn}

      {:error, %TransportError{reason: :closed} = error} ->
        conn = internal_close(conn, :remote_closed)
        {:error, conn, error}

      {:error, %TransportError{reason: :timeout} = error} ->
        conn = internal_close(conn, :send_timeout)
        {:error, conn, error}

      {:error, error} ->
        {:error, conn, error}
    end
  catch
    {:mint, reason} -> {:error, conn, wrap_error(reason)}
  end

  def stream_request_body(%__MODULE__{} = conn, request_ref, _chunk)
      when is_reference(request_ref) do
    known? =
      (conn.request != nil and conn.request.ref == request_ref) or
        Enum.any?(:queue.to_list(conn.requests), &(&1.ref == request_ref))

    if known? do
      {:error, conn, wrap_error(:request_is_not_streaming)}
    else
      {:error, conn, wrap_error(:unknown_request_to_stream)}
    end
  end

  defp validate_chunk(conn, {:eof, trailers}) do
    trailers = Headers.from_raw(trailers)

    if unallowed_header = Headers.find_unallowed_trailer(trailers) do
      {:error, wrap_error({:unallowed_trailing_header, unallowed_header})}
    else
      {:ok, {:eof, Headers.to_raw(trailers, conn.case_sensitive_headers)}}
    end
  end

  defp validate_chunk(_conn, :eof) do
    {:ok, :eof}
  end

  defp validate_chunk(_conn, chunk) do
    if IO.iodata_length(chunk) == 0 do
      :empty_chunk
    else
      {:ok, chunk}
    end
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

  def stream(%__MODULE__{transport: transport, socket: socket} = conn, {tag, socket, data})
      when tag in [:tcp, :ssl] do
    case handle_data(conn, data) do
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
  end

  def stream(%__MODULE__{socket: socket} = conn, {tag, socket})
      when tag in [:tcp_closed, :ssl_closed] do
    handle_close(conn)
  end

  def stream(%__MODULE__{socket: socket} = conn, {tag, socket, reason})
      when tag in [:tcp_error, :ssl_error] do
    handle_transport_error(conn, conn.transport.wrap_error(reason))
  end

  def stream(%__MODULE__{}, _message) do
    :unknown
  end

  defp handle_data(%__MODULE__{request: nil} = conn, data) do
    conn = internal_close(conn, :protocol_violation)
    {:error, conn, wrap_error({:unexpected_data, data}), []}
  end

  # A line can only be completed by data that contains its LF, so data without one
  # is appended to the partial line in the buffer without parsing the line again.
  # Parsing it again on every delivery would make a line that arrives a few bytes
  # at a time cost quadratic time in its length.
  defp handle_data(%__MODULE__{pending_line: kind} = conn, data) when kind != nil do
    if :binary.match(data, "\n") == :nomatch and not status_line_prefix_incomplete?(conn) do
      buffer = conn.buffer <> data

      case check_pending_line_size(conn, kind, byte_size(buffer)) do
        :ok ->
          {:ok, %{conn | buffer: buffer}, []}

        {:error, reason} ->
          error = wrap_error(reason)
          conn = internal_close(conn, decode_error_closed_reason(error))
          {:error, conn, error, []}
      end
    else
      decode_data(%{conn | pending_line: nil}, data)
    end
  end

  defp handle_data(%__MODULE__{} = conn, data) do
    decode_data(conn, data)
  end

  # A status line is parsed again until its fixed-size start ("HTTP/1.1 200 ") has
  # arrived, so that an invalid version or status code is reported on the read
  # that carries it. Only a buffer shorter than that is parsed again.
  defp status_line_prefix_incomplete?(%__MODULE__{request: %{state: :status}} = conn),
    do: byte_size(conn.buffer) < byte_size("HTTP/1.1 200 ")

  defp status_line_prefix_incomplete?(%__MODULE__{}), do: false

  defp decode_data(%__MODULE__{request: request} = conn, data) do
    data = Util.maybe_concat(conn.buffer, data)

    case decode(request.state, conn, data, []) do
      {:ok, conn, responses} ->
        {:ok, conn, Enum.reverse(responses)}

      {:error, conn, reason, responses} ->
        conn = internal_close(conn, decode_error_closed_reason(reason))
        {:error, conn, reason, Enum.reverse(responses)}
    end
  end

  defp decode_error_closed_reason(%HTTPError{reason: {:max_header_list_size_exceeded, _, _}}),
    do: :limit_exceeded

  defp decode_error_closed_reason(%HTTPError{reason: {:response_line_too_long, _, _}}),
    do: :limit_exceeded

  defp decode_error_closed_reason(_error), do: :protocol_violation

  defp handle_close(%__MODULE__{request: %{body: :until_closed} = request} = conn) do
    conn = pop_request(conn)
    responses = [{:done, request.ref}]
    error = queued_request_error(conn, request)
    {conn, responses} = close_after_response(conn, responses, error, :remote_closed)
    {:ok, conn, Enum.reverse(responses)}
  end

  defp handle_close(conn) do
    conn = conn |> internal_close(:remote_closed) |> pop_request()
    {:error, conn, conn.transport.wrap_error(:closed), []}
  end

  defp handle_transport_error(conn, error) do
    # The socket *should* be closed in this case, but it might not be, so let's still
    # close it to make sure.
    _ = conn.transport.close(conn.socket)

    conn = %{conn | state: :closed, closed_reason: conn.closed_reason || :recv_failed}
    {:error, conn, error, []}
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
      {:ok, data} -> handle_data(conn, data)
      {:error, %Mint.TransportError{reason: :closed}} -> handle_close(conn)
      {:error, %Mint.TransportError{reason: :timeout} = error} -> {:error, conn, error, []}
      {:error, error} -> handle_transport_error(conn, error)
    end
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
  See `Mint.HTTP.open_request_count/1`.

  In HTTP/1, the number of open requests is the number of pipelined requests.
  """
  @impl true
  @spec open_request_count(t()) :: non_neg_integer()
  def open_request_count(%__MODULE__{} = conn) do
    case conn do
      %{request: nil} -> 0
      _ -> 1 + :queue.len(conn.requests)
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
  See `Mint.HTTP.get_socket/1`.
  """
  @impl true
  @spec get_socket(t()) :: Mint.Types.socket()
  def get_socket(%__MODULE__{socket: socket} = _conn) do
    socket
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

  @doc """
  See `Mint.HTTP.get_proxy_headers/1`.
  """
  @doc since: "1.4.0"
  @impl true
  @spec get_proxy_headers(t()) :: Mint.Types.headers()
  def get_proxy_headers(%__MODULE__{proxy_headers: proxy_headers}), do: proxy_headers

  # Made public since the %Mint.HTTP1{} struct is opaque.
  @doc false
  @impl true
  @spec put_proxy_headers(t(), Mint.Types.headers()) :: t()
  def put_proxy_headers(%__MODULE__{} = conn, headers) when is_list(headers) do
    %{conn | proxy_headers: headers}
  end

  @doc """
  See `Mint.HTTP.request_body_window/2`.
  """
  @doc since: "1.8.0"
  @impl true
  def request_body_window(%__MODULE__{streaming_request: %{ref: ref}}, ref), do: :infinity

  def request_body_window(%__MODULE__{}, ref) do
    raise ArgumentError,
          "request with request reference #{inspect(ref)} was not found or is not streaming a body"
  end

  ## Helpers

  defp decode(:status, %{request: request} = conn, data, responses) do
    case Response.decode_status_line(data) do
      {:ok, {version, status, status_reason}, rest} ->
        with :ok <- check_response_line_size(conn, byte_size(data) - byte_size(rest)) do
          request = %{request | version: version, status: status, state: :headers}
          conn = %{conn | request: request}
          responses = [{:status, request.ref, status} | responses]

          responses =
            if :status_reason in conn.optional_responses do
              [{:status_reason, request.ref, status_reason} | responses]
            else
              responses
            end

          decode(:headers, conn, rest, responses)
        else
          {:error, reason} -> {:error, conn, wrap_error(reason), responses}
        end

      :more ->
        buffer_response_line(conn, data, responses)

      :error ->
        {:error, conn, wrap_error(:invalid_status_line), responses}
    end
  end

  defp decode(:headers, %{request: request} = conn, data, responses) do
    decode_headers(conn, request, data, responses, request.headers_buffer)
  end

  defp decode(:body, conn, data, responses) do
    case message_body(conn.request) do
      {:ok, body} ->
        conn = put_in(conn.request.body, body)
        decode_body(body, conn, data, conn.request.ref, responses)

      {:error, reason} ->
        {:error, conn, wrap_error(reason), responses}
    end
  end

  defp decode_headers(conn, request, data, responses, headers) do
    case decode_header(data, request.partial_header, conn.stream_headers) do
      {:ok, {name, value}, rest} ->
        headers = [{name, value} | headers]
        request = %{request | partial_header: nil}

        with {:ok, request} <- add_header_bytes(conn, request, byte_size(data) - byte_size(rest)),
             {:ok, request} <- store_header(request, name, value) do
          decode_headers(conn, request, rest, responses, headers)
        else
          {:error, reason} -> {:error, conn, wrap_error(reason), responses}
        end

      {:ok, :eof, rest} ->
        case add_header_bytes(conn, request, byte_size(data) - byte_size(rest)) do
          {:ok, request} ->
            responses =
              if conn.stream_headers and headers == [] do
                responses
              else
                [{:headers, request.ref, Enum.reverse(headers)} | responses]
              end

            request = %{request | state: :body, headers_buffer: [], headers_size: 0}
            conn = %{conn | buffer: "", request: request}
            decode(:body, conn, rest, responses)

          {:error, reason} ->
            {:error, conn, wrap_error(reason), responses}
        end

      :more ->
        buffer_header_line(conn, request, data, responses, headers)

      {:more, partial_header, rest} ->
        request = put_partial_header(request, partial_header, data, rest)
        buffer_header_line(conn, request, rest, responses, headers)

      :error ->
        {:error, conn, wrap_error(:invalid_header), responses}
    end
  end

  defp buffer_header_line(conn, request, data, responses, headers) do
    case check_header_section_size(conn, request.headers_size + byte_size(data)) do
      :ok ->
        {responses, headers_buffer} =
          cond do
            not conn.stream_headers ->
              {responses, headers}

            headers != [] ->
              {[{:headers, request.ref, Enum.reverse(headers)} | responses], []}

            true ->
              {responses, []}
          end

        request = %{request | headers_buffer: headers_buffer}
        conn = %{conn | buffer: data, request: request, pending_line: :header_line}
        {:ok, conn, responses}

      {:error, reason} ->
        {:error, conn, wrap_error(reason), responses}
    end
  end

  # A successful CONNECT switches the connection to tunnel mode, so bytes after
  # the header section belong to the tunnel rather than to another response.
  defp decode_body(
         :none,
         %{request: %{method: "CONNECT", status: status}} = conn,
         data,
         _request_ref,
         responses
       )
       when status in 200..299 do
    {conn, responses} = request_done(conn, responses)
    {:ok, %{conn | buffer: data}, responses}
  end

  defp decode_body(:none, conn, data, _request_ref, responses) do
    {conn, responses} = request_done(conn, responses)
    next_request(conn, data, responses)
  end

  # RFC 9112 6.1: the framing of an HTTP/1.0 message with Transfer-Encoding is
  # treated as faulty, so the connection is closed after it without processing the
  # final response, and the current request fails along with the queued ones.
  defp decode_body(:informational, %{request: request} = conn, _data, _request_ref, responses)
       when request.version < {1, 1} and request.transfer_encoding != nil do
    error = conn.transport.wrap_error(:closed)
    {conn, responses} = close_after_response(conn, responses, error, :protocol_violation)
    {:ok, conn, responses}
  end

  # Informational (1xx) responses have no body and must not finalize the
  # request; the final response follows on the same request ref. Reset the
  # request's response-side fields and continue parsing without popping it.
  # A "close" option is kept, so the connection is closed after the final
  # response (RFC 9112 9.6).
  defp decode_body(:informational, conn, data, _request_ref, responses) do
    request = %{
      conn.request
      | state: :status,
        version: nil,
        status: nil,
        headers_buffer: [],
        headers_size: 0,
        data_buffer: [],
        content_length: nil,
        connection: if("close" in conn.request.connection, do: ["close"], else: []),
        transfer_encoding: nil,
        body: nil
    }

    conn = %{conn | request: request, buffer: ""}
    decode(:status, conn, data, responses)
  end

  # A 101 response switches the connection to another protocol (RFC 9110
  # 15.2.2), so the bytes after it belong to that protocol.
  defp decode_body(:single, conn, data, _request_ref, responses) do
    {conn, responses} = add_body(conn, data, responses)
    {conn, responses} = request_done(conn, responses)
    {conn, responses} = fail_requests(conn, responses, wrap_error(:connection_upgraded))
    {:ok, conn, responses}
  end

  defp decode_body(:until_closed, conn, data, _request_ref, responses) do
    {conn, responses} = add_body(conn, data, responses)
    {:ok, conn, responses}
  end

  defp decode_body({:content_length, length}, conn, data, _request_ref, responses) do
    cond do
      length > byte_size(data) ->
        conn = put_in(conn.request.body, {:content_length, length - byte_size(data)})
        {conn, responses} = add_body(conn, data, responses)
        {:ok, conn, responses}

      length <= byte_size(data) ->
        {body, rest} = :erlang.split_binary(data, length)
        {conn, responses} = add_body(conn, body, responses)
        {conn, responses} = request_done(conn, responses)
        next_request(conn, rest, responses)
    end
  end

  defp decode_body({:chunked, nil}, conn, "", _request_ref, responses) do
    conn = put_in(conn.buffer, "")
    conn = put_in(conn.request.body, {:chunked, nil})
    {:ok, conn, responses}
  end

  defp decode_body({:chunked, nil}, conn, data, request_ref, responses) do
    with {:ok, size, rest} <- Parse.chunk_size(data),
         {:ok, rest} <- Parse.chunk_extensions(rest),
         :ok <- check_response_line_size(conn, byte_size(data) - byte_size(rest)) do
      if size == 0 do
        # Manually collapse the body buffer since we're done with the body
        {conn, responses} = collapse_body_buffer(conn, responses)
        decode_body({:chunked, :trailer}, conn, rest, request_ref, responses)
      else
        decode_body({:chunked, size}, conn, rest, request_ref, responses)
      end
    else
      :more -> buffer_response_line(conn, data, responses, {:chunked, nil})
      :error -> {:error, conn, wrap_error(:invalid_chunk_size), responses}
      {:error, reason} -> {:error, conn, wrap_error(reason), responses}
    end
  end

  defp decode_body({:chunked, :trailer}, conn, data, _request_ref, responses) do
    decode_trailer_headers(conn, data, responses, conn.request.headers_buffer)
  end

  defp decode_body({:chunked, :crlf}, conn, data, request_ref, responses) do
    case data do
      <<"\r\n", rest::binary>> ->
        conn = put_in(conn.request.body, {:chunked, nil})
        decode_body({:chunked, nil}, conn, rest, request_ref, responses)

      _other when byte_size(data) < 2 ->
        conn = put_in(conn.buffer, data)
        {:ok, conn, responses}

      _other ->
        {:error, conn, wrap_error(:missing_crlf_after_chunk), responses}
    end
  end

  defp decode_body({:chunked, length}, conn, data, request_ref, responses) do
    cond do
      length > byte_size(data) ->
        conn = put_in(conn.buffer, "")
        conn = put_in(conn.request.body, {:chunked, length - byte_size(data)})
        # Emit the partial chunk data right away instead of buffering it until
        # the whole chunk arrives. Buffering would let a server that announces a
        # huge chunk and then dribbles bytes force us to accumulate the entire
        # (never-completed) chunk in memory (CVE-2026-56810).
        {conn, responses} = add_body(conn, data, responses)
        {:ok, conn, responses}

      length <= byte_size(data) ->
        {body, rest} = :erlang.split_binary(data, length)
        {conn, responses} = add_body(conn, body, responses)
        conn = put_in(conn.request.body, {:chunked, :crlf})
        decode_body({:chunked, :crlf}, conn, rest, request_ref, responses)
    end
  end

  defp decode_trailer_headers(conn, data, responses, headers) do
    case decode_header(data, conn.request.partial_header, conn.stream_headers) do
      {:ok, {name, value}, rest} ->
        case add_header_bytes(conn, conn.request, byte_size(data) - byte_size(rest)) do
          {:ok, request} ->
            conn = %{conn | request: %{request | partial_header: nil}}
            headers = [{name, value} | headers]
            decode_trailer_headers(conn, rest, responses, headers)

          {:error, reason} ->
            {:error, conn, wrap_error(reason), responses}
        end

      {:ok, :eof, rest} ->
        case add_header_bytes(conn, conn.request, byte_size(data) - byte_size(rest)) do
          {:ok, _request} ->
            headers = Headers.remove_unallowed_trailer(headers)

            responses = add_trailer_headers(headers, conn.request.ref, responses)
            {conn, responses} = request_done(conn, responses)
            next_request(conn, rest, responses)

          {:error, reason} ->
            {:error, conn, wrap_error(reason), responses}
        end

      :more ->
        buffer_trailer_line(conn, data, responses, headers)

      {:more, partial_header, rest} ->
        conn = %{conn | request: put_partial_header(conn.request, partial_header, data, rest)}
        buffer_trailer_line(conn, rest, responses, headers)

      :error ->
        {:error, conn, wrap_error(:invalid_trailer_header), responses}
    end
  end

  defp buffer_trailer_line(conn, data, responses, headers) do
    case check_header_section_size(conn, conn.request.headers_size + byte_size(data)) do
      :ok ->
        {responses, headers_buffer} =
          cond do
            not conn.stream_headers ->
              {responses, headers}

            headers != [] ->
              responses =
                headers
                |> Headers.remove_unallowed_trailer()
                |> add_trailer_headers(conn.request.ref, responses)

              {responses, []}

            true ->
              {responses, []}
          end

        request = %{conn.request | body: {:chunked, :trailer}, headers_buffer: headers_buffer}
        conn = %{conn | buffer: data, request: request, pending_line: :header_line}
        {:ok, conn, responses}

      {:error, reason} ->
        {:error, conn, wrap_error(reason), responses}
    end
  end

  # With :stream_headers a header is emitted as soon as its line ends, before the
  # next line is seen, so a folded continuation line that arrives later can't be
  # joined to it and is rejected as an invalid header line.
  defp decode_header(data, nil, stream_headers?),
    do: Response.decode_header(data, stream_headers?)

  # A folded header keeps the lines decoded so far, so that each continuation
  # line is decoded once instead of the whole header being decoded again.
  defp decode_header(data, partial_header, stream_headers?),
    do: Response.decode_folded_header(data, partial_header, stream_headers?)

  # The bytes of the complete lines of a folded header count towards the header
  # section size when they're decoded, since they're no longer in the buffer.
  defp put_partial_header(request, partial_header, data, rest) do
    headers_size = request.headers_size + byte_size(data) - byte_size(rest)
    %{request | partial_header: partial_header, headers_size: headers_size}
  end

  # A response that closes the connection is the last one the server sends on
  # it, so anything after it can't be a response to a queued request.
  defp next_request(%{state: :closed} = conn, _data, responses) do
    {:ok, %{conn | buffer: ""}, responses}
  end

  defp next_request(%{request: nil} = conn, "", responses) do
    {:ok, %{conn | buffer: ""}, responses}
  end

  # Bytes left over after the last in-flight response would otherwise be
  # delivered as the response to whichever request is issued next.
  defp next_request(%{request: nil} = conn, data, responses) do
    {:error, conn, wrap_error({:unexpected_data, data}), responses}
  end

  defp next_request(conn, data, responses) do
    decode(:status, conn, data, responses)
  end

  defp add_trailer_headers([], _request_ref, responses), do: responses

  defp add_trailer_headers(headers, request_ref, responses),
    do: [{:headers, request_ref, Enum.reverse(headers)} | responses]

  defp add_header_bytes(conn, request, bytes) do
    size = request.headers_size + bytes

    with :ok <- check_header_section_size(conn, size) do
      {:ok, %{request | headers_size: size}}
    end
  end

  defp check_header_section_size(%{max_header_list_size: :infinity}, _size), do: :ok

  defp check_header_section_size(%{max_header_list_size: max_size}, size)
       when size <= max_size,
       do: :ok

  defp check_header_section_size(%{max_header_list_size: max_size}, size),
    do: {:error, {:max_header_list_size_exceeded, size, max_size}}

  # The body buffer is iodata built as an improper list, which dialyzer warns about.
  @dialyzer {:nowarn_function, add_body: 3}
  defp add_body(conn, data, responses) do
    conn = update_in(conn.request.data_buffer, &[&1 | data])
    collapse_body_buffer(conn, responses)
  end

  defp collapse_body_buffer(conn, responses) do
    case IO.iodata_to_binary(conn.request.data_buffer) do
      "" ->
        {conn, responses}

      data ->
        conn = put_in(conn.request.data_buffer, [])
        {conn, [{:data, conn.request.ref, data} | responses]}
    end
  end

  defp buffer_response_line(conn, data, responses, body_state \\ nil) do
    case check_response_line_size(conn, byte_size(data)) do
      :ok ->
        conn = put_in(conn.buffer, data)

        conn =
          if body_state == nil do
            conn
          else
            put_in(conn.request.body, body_state)
          end

        {:ok, %{conn | pending_line: :response_line}, responses}

      {:error, reason} ->
        {:error, conn, wrap_error(reason), responses}
    end
  end

  defp check_pending_line_size(conn, :response_line, size),
    do: check_response_line_size(conn, size)

  defp check_pending_line_size(conn, :header_line, size),
    do: check_header_section_size(conn, conn.request.headers_size + size)

  defp check_response_line_size(%{max_header_list_size: :infinity}, _size), do: :ok

  defp check_response_line_size(%{max_header_list_size: max_size}, size)
       when size <= max_size,
       do: :ok

  defp check_response_line_size(%{max_header_list_size: max_size}, size),
    do: {:error, {:response_line_too_long, size, max_size}}

  defp store_header(%{content_length: nil} = request, "content-length", value) do
    with {:ok, content_length} <- Parse.content_length_header(value),
         do: {:ok, %{request | content_length: content_length}}
  end

  defp store_header(%{connection: connection} = request, "connection", value) do
    with {:ok, connection_header} <- Parse.connection_header(value),
         do: {:ok, %{request | connection: connection_header ++ connection}}
  end

  # Transfer-Encoding values are kept unparsed and in reverse order, nil meaning
  # there's no such field. They're only parsed when they decide the framing of the
  # body, so they don't fail responses that have no body.
  defp store_header(%{transfer_encoding: transfer_encoding} = request, "transfer-encoding", value) do
    {:ok, %{request | transfer_encoding: [value | List.wrap(transfer_encoding)]}}
  end

  defp store_header(_request, "content-length", _value) do
    {:error, :more_than_one_content_length_header}
  end

  defp store_header(request, _name, _value) do
    {:ok, request}
  end

  # A successful CONNECT switches the connection to tunnel mode, so the
  # response's HTTP version and Connection headers no longer determine the
  # lifetime of the underlying socket. In particular, HTTP/1.0 responses are
  # otherwise treated as non-persistent and would close the newly-established
  # tunnel before the caller can use it.
  defp request_done(%{request: %{method: "CONNECT", status: status} = request} = conn, responses)
       when status in 200..299 do
    {pop_request(conn), [{:done, request.ref} | responses]}
  end

  defp request_done(%{request: request} = conn, responses) do
    conn = pop_request(conn)
    responses = [{:done, request.ref} | responses]

    cond do
      "close" in request.connection ->
        error = queued_request_error(conn, request)
        close_after_response(conn, responses, error, :server_requested_close)

      request.version >= {1, 1} ->
        {conn, responses}

      # RFC 9112 6.1: the framing of an HTTP/1.0 message with Transfer-Encoding is
      # treated as faulty, so the connection is closed after it even if kept alive.
      "keep-alive" in request.connection and request.transfer_encoding == nil ->
        {conn, responses}

      request.transfer_encoding != nil ->
        error = queued_request_error(conn, request)
        close_after_response(conn, responses, error, :protocol_violation)

      true ->
        error = queued_request_error(conn, request)
        close_after_response(conn, responses, error, :server_requested_close)
    end
  end

  # The server doesn't process any requests after one it answers with
  # "Connection: close" (RFC 9112 section 9.6), so the queued requests can be
  # retried. Otherwise the server might have processed them before closing.
  # After a 101 response the server might have processed them as part of the
  # protocol it switched to.
  defp queued_request_error(_conn, %{status: 101}) do
    wrap_error(:connection_upgraded)
  end

  defp queued_request_error(conn, request) do
    if "close" in request.connection do
      wrap_error(:unprocessed)
    else
      conn.transport.wrap_error(:closed)
    end
  end

  # Requests pipelined behind a response that closes the connection never get a
  # response of their own.
  defp close_after_response(conn, responses, error, closed_reason) do
    {conn, responses} = fail_requests(conn, responses, error)
    {internal_close(conn, closed_reason), responses}
  end

  # Returns an error response with the given error for the current request and
  # every queued one, and removes them from the connection. If one of them is
  # streaming its body, the streaming state is cleared so the rest of the body
  # can't be sent.
  defp fail_requests(conn, responses, error) do
    requests = if conn.request, do: [conn.request | :queue.to_list(conn.requests)], else: []

    responses =
      Enum.reduce(requests, responses, fn request, responses ->
        [{:error, request.ref, error} | responses]
      end)

    # No request can be made while one is streaming its body, so a streaming
    # request is the last one and it's among the failed ones unless it's done.
    streaming_request = if requests == [], do: conn.streaming_request

    conn = %{conn | request: nil, requests: :queue.new(), streaming_request: streaming_request}
    {conn, responses}
  end

  defp pop_request(conn) do
    case :queue.out(conn.requests) do
      {{:value, request}, requests} ->
        %{conn | request: request, requests: requests}

      {:empty, requests} ->
        %{conn | request: nil, requests: requests}
    end
  end

  defp enqueue_request(%{request: nil} = conn, request) do
    %{conn | request: request}
  end

  defp enqueue_request(conn, request) do
    requests = :queue.in(request, conn.requests)
    %{conn | requests: requests}
  end

  defp internal_close(conn, closed_reason) do
    if conn.buffer != "" do
      log(conn, :debug, ["Connection closed with data left in the buffer: ", inspect(conn.buffer)])
    end

    _ = conn.transport.close(conn.socket)
    %{conn | state: :closed, closed_reason: conn.closed_reason || closed_reason}
  end

  # Determines the length of a response body following RFC 9112 6.3. A response
  # to HEAD, a 1xx, 204 or 304 response and a 2xx response to CONNECT have no
  # body, and the bytes after a 101 response belong to the new protocol. For
  # other responses, Transfer-Encoding together with Content-Length ought to be
  # handled as an error, and a response with neither is read until the
  # connection closes.
  defp message_body(%{body: nil, method: method, status: status} = request) do
    cond do
      status == 101 ->
        {:ok, :single}

      status in 100..199 ->
        {:ok, :informational}

      method == "HEAD" or status in [204, 304] ->
        {:ok, :none}

      # RFC9110 9.3.6:
      # > A server MUST NOT send any Transfer-Encoding or Content-Length header
      # > fields in a 2xx (Successful) response to CONNECT. A client MUST ignore
      # > any Content-Length or Transfer-Encoding header fields received in a
      # > successful response to CONNECT.
      method == "CONNECT" and status in 200..299 ->
        {:ok, :none}

      request.transfer_encoding != nil && request.content_length ->
        {:error, :transfer_encoding_and_content_length}

      # RFC 9112 6.3: with chunked as the final transfer coding the body is
      # chunked. With another final coding, or a Transfer-Encoding field with no
      # codings, it's read until the server closes the connection.
      request.transfer_encoding != nil ->
        with {:ok, codings} <- transfer_codings(Enum.reverse(request.transfer_encoding)) do
          if List.last(codings) == "chunked" do
            {:ok, {:chunked, nil}}
          else
            {:ok, :until_closed}
          end
        end

      request.content_length ->
        {:ok, {:content_length, request.content_length}}

      true ->
        {:ok, :until_closed}
    end
  end

  defp message_body(%{body: body}) do
    {:ok, body}
  end

  defp validate_request_target(target, skip_validation?)
  defp validate_request_target(target, false), do: validate_target(target)

  defp validate_request_target(target, true) do
    if String.contains?(target, ["\r", "\n"]) do
      {:error, {:invalid_request_target, target}}
    else
      :ok
    end
  end

  # Percent-encoding is not case sensitive so we have to account for lowercase and uppercase.
  @hex_characters ~c"0123456789abcdefABCDEF"

  defp validate_target(<<>> = empty_target), do: {:error, {:invalid_request_target, empty_target}}
  defp validate_target(target), do: validate_target(target, target)

  defp validate_target(<<?%, char1, char2, rest::binary>>, original_target)
       when char1 in @hex_characters and char2 in @hex_characters do
    validate_target(rest, original_target)
  end

  defp validate_target(<<char, rest::binary>>, original_target) do
    if URI.char_unescaped?(char) do
      validate_target(rest, original_target)
    else
      {:error, {:invalid_request_target, original_target}}
    end
  end

  defp validate_target(<<>>, _original_target) do
    :ok
  end

  defp new_request(ref, method) do
    %{
      ref: ref,
      state: :status,
      method: method,
      version: nil,
      status: nil,
      headers_buffer: [],
      headers_size: 0,
      partial_header: nil,
      data_buffer: [],
      content_length: nil,
      connection: [],
      transfer_encoding: nil,
      body: nil
    }
  end

  defp add_default_headers(headers, conn) do
    headers
    |> Headers.put_new("User-Agent", "user-agent", @user_agent)
    |> Headers.put_new("Host", "host", default_host_header(conn))
  end

  # If the port is the default for the scheme, don't add it to the host header
  defp default_host_header(%__MODULE__{scheme_as_string: scheme, host: host, port: port}) do
    host = Util.uri_host(host)

    if URI.default_port(scheme) == port do
      host
    else
      "#{host}:#{port}"
    end
  end

  defp add_content_length_or_transfer_encoding(headers, :stream) do
    cond do
      Headers.has?(headers, "content-length") ->
        {:ok, headers, :identity}

      Headers.has?(headers, "transfer-encoding") ->
        values = for {_name, "transfer-encoding", value} <- headers, do: value

        with {:ok, codings} <- transfer_codings(values) do
          if "chunked" in codings or "identity" in codings do
            {:ok, headers, :identity}
          else
            {:ok, append_chunked_coding(headers), :chunked}
          end
        end

      # If no content-length or transfer-encoding are present, assume
      # chunked transfer-encoding and handle the encoding ourselves.
      true ->
        headers =
          Headers.put_new(headers, "Transfer-Encoding", "transfer-encoding", "chunked")

        {:ok, headers, :chunked}
    end
  end

  defp add_content_length_or_transfer_encoding(headers, nil) do
    {:ok, headers, :identity}
  end

  # RFC 9112 6.2: a sender must not send Content-Length with Transfer-Encoding,
  # so a body whose caller's transfer codings end in chunked is taken as already
  # chunked. Any other body gets Content-Length so that it stays framed.
  defp add_content_length_or_transfer_encoding(headers, body) do
    values = for {_name, "transfer-encoding", value} <- headers, do: value

    with {:ok, codings} <- transfer_codings(values),
         "chunked" <- List.last(codings) do
      {:ok, headers, :identity}
    else
      _other ->
        length_fun = fn -> body |> IO.iodata_length() |> Integer.to_string() end

        {:ok, Headers.put_new_lazy(headers, "Content-Length", "content-length", length_fun),
         :identity}
    end
  end

  # Adds chunked as the final transfer coding, after the codings of the last
  # Transfer-Encoding field. A last field with no codings is replaced.
  defp append_chunked_coding(headers) do
    headers = Enum.reverse(headers)
    {name, "transfer-encoding", value} = List.keyfind(headers, "transfer-encoding", 1)

    value =
      if Parse.transfer_encoding_header(value) == {:ok, []},
        do: "chunked",
        else: value <> ",chunked"

    headers
    |> Headers.replace(name, "transfer-encoding", value)
    |> Enum.reverse()
  end

  # RFC 9110 5.3: the field lines are combined with ", " into one field value,
  # so a quoted string can span two of them.
  defp transfer_codings(values) do
    values
    |> Enum.join(", ")
    |> Parse.transfer_encoding_header()
  end

  defp wrap_error(reason) do
    %HTTPError{reason: reason, module: __MODULE__}
  end

  @doc false
  def format_error(reason)

  def format_error(:closed) do
    "the connection is closed"
  end

  def format_error(:unprocessed) do
    "request was not processed because the server answered a previous request with " <>
      "\"connection: close\", so it's safe to retry on a new connection"
  end

  def format_error(:connection_upgraded) do
    "request got no response because the server switched the connection to another " <>
      "protocol in response to a previous request"
  end

  def format_error(:request_body_is_streaming) do
    "a request body is currently streaming, so no new requests can be issued"
  end

  def format_error(:request_is_not_streaming) do
    "can't send more data on a request that is not streaming its body"
  end

  def format_error(:unknown_request_to_stream) do
    "can't stream the request body because the request is not known to this connection"
  end

  def format_error({:unexpected_data, data}) do
    "received unexpected data: " <> inspect(data)
  end

  def format_error(:invalid_status_line) do
    "invalid status line"
  end

  def format_error({:response_line_too_long, size, max_size}) do
    "the response line (#{size} bytes) exceeds the maximum allowed size of #{max_size} bytes"
  end

  def format_error(:invalid_header) do
    "invalid header"
  end

  def format_error({:max_header_list_size_exceeded, size, max_size}) do
    "the response header or trailer section (#{size} bytes) exceeds the maximum allowed size of " <>
      "#{max_size} bytes"
  end

  def format_error({:invalid_request_target, target}) do
    "invalid request target: #{inspect(target)}"
  end

  def format_error({:invalid_request_method, method}) do
    "invalid request method: #{inspect(method)}"
  end

  def format_error({:invalid_header_name, name}) do
    "invalid header name: #{inspect(name)}"
  end

  def format_error({:invalid_header_value, name, value}) do
    "invalid value for header (control characters other than horizontal tab are not allowed) " <>
      "#{inspect(name)}: #{inspect(value)}"
  end

  def format_error(:invalid_chunk_size) do
    "invalid chunk size"
  end

  def format_error(:missing_crlf_after_chunk) do
    "missing CRLF after chunk"
  end

  def format_error(:invalid_trailer_header) do
    "invalid trailer header"
  end

  def format_error(:more_than_one_content_length_header) do
    "the response contains two or more Content-Length headers"
  end

  def format_error(:transfer_encoding_and_content_length) do
    "the response contained both a Transfer-Encoding header as well as a Content-Length header"
  end

  def format_error({:invalid_content_length_header, value}) do
    "invalid Content-Length header: #{inspect(value)}"
  end

  def format_error(:empty_token_list) do
    "header should contain a list of values, but it doesn't"
  end

  def format_error({:invalid_token_list, string}) do
    "header contains invalid tokens: #{inspect(string)}"
  end

  def format_error(:trailing_headers_but_not_chunked_encoding) do
    "trailer headers can only be sent when using chunked transfer-encoding"
  end

  def format_error({:unallowed_trailing_header, {name, value}}) do
    "header #{inspect(name)} (with value #{inspect(value)}) is not allowed as a trailer header"
  end
end
