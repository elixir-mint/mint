defmodule Mint.TunnelProxy do
  @moduledoc false

  alias Mint.{HTTP, HTTP1, HTTPError, Negotiate, TransportError}

  @tunnel_timeout 30_000

  @spec connect(tuple(), tuple()) :: {:ok, Mint.HTTP.t()} | {:error, term()}
  def connect(proxy, host) do
    case establish_proxy(proxy, host) do
      {:ok, conn} -> upgrade_connection(conn, proxy, host)
      {:error, reason} -> {:error, reason}
    end
  end

  defp establish_proxy(proxy, host) do
    {proxy_scheme, proxy_address, proxy_port, proxy_opts} = proxy
    {_scheme, address, port, opts} = host

    authority = connect_authority(address, port, opts)

    with :ok <- validate_authority(authority, port),
         {:ok, conn} <- HTTP1.connect(proxy_scheme, proxy_address, proxy_port, proxy_opts),
         timeout_deadline = timeout_deadline(proxy_opts),
         headers = connect_headers(opts, authority),
         {:ok, conn, ref} <- HTTP1.request(conn, "CONNECT", authority, headers, nil),
         {:ok, proxy_headers} <- receive_response(conn, ref, timeout_deadline) do
      {:ok, HTTP1.put_proxy_headers(conn, proxy_headers)}
    else
      {:error, reason} ->
        {:error, wrap_in_proxy_error(reason)}

      {:error, conn, reason} ->
        {:ok, _conn} = HTTP1.close(conn)
        {:error, wrap_in_proxy_error(reason)}
    end
  end

  defp upgrade_connection(
         conn,
         {proxy_scheme, _proxy_address, _proxy_port, _proxy_opts} = _proxy,
         {scheme, address, port, opts} = _host
       ) do
    hostname = Mint.Core.Util.hostname(opts, address)
    proxy_headers = HTTP1.get_proxy_headers(conn)
    socket = HTTP1.get_socket(conn)

    # Note that we may leak messages if the server sent data after the CONNECT response
    case Negotiate.upgrade(proxy_scheme, socket, scheme, hostname, port, opts) do
      {:ok, conn} ->
        {:ok, HTTP.put_proxy_headers(conn, proxy_headers)}

      {:error, reason} ->
        _ = Mint.Core.Util.scheme_to_transport(proxy_scheme).close(socket)
        {:error, wrap_in_proxy_error(reason)}
    end
  end

  defp receive_response(conn, ref, timeout_deadline) do
    timeout = max(timeout_deadline - System.monotonic_time(:millisecond), 0)
    socket = HTTP1.get_socket(conn)

    receive do
      {tag, ^socket, _data} = msg when tag in [:tcp, :ssl] ->
        stream(conn, ref, timeout_deadline, msg)

      {tag, ^socket} = msg when tag in [:tcp_closed, :ssl_closed] ->
        stream(conn, ref, timeout_deadline, msg)

      {tag, ^socket, _reason} = msg when tag in [:tcp_error, :ssl_error] ->
        stream(conn, ref, timeout_deadline, msg)
    after
      timeout ->
        {:error, conn, wrap_error({:proxy, :tunnel_timeout})}
    end
  end

  defp stream(conn, ref, timeout_deadline, msg) do
    case HTTP1.stream(conn, msg) do
      {:ok, conn, responses} ->
        case handle_responses(ref, timeout_deadline, responses) do
          {:done, proxy_headers} -> {:ok, proxy_headers}
          :more -> receive_response(conn, ref, timeout_deadline)
          {:error, reason} -> {:error, conn, reason}
        end

      {:error, conn, reason, _responses} ->
        {:error, conn, wrap_in_proxy_error(reason)}
    end
  end

  defp handle_responses(ref, timeout_deadline, [response | responses]) do
    case response do
      {:status, ^ref, status} when status in 200..299 ->
        handle_responses(ref, timeout_deadline, responses)

      {:status, ^ref, status} ->
        {:error, wrap_error({:proxy, {:unexpected_status, status}})}

      {:headers, ^ref, headers} when responses == [] or responses == [{:done, ref}] ->
        {:done, headers}

      {:headers, ^ref, _headers} ->
        {:error, wrap_error({:proxy, {:unexpected_trailing_responses, responses}})}

      {:error, ^ref, reason} ->
        {:error, wrap_in_proxy_error(reason)}
    end
  end

  defp handle_responses(_ref, _timeout_deadline, []) do
    :more
  end

  # The CONNECT request targets the connection address (the host the proxy
  # should dial), not the :hostname identity.
  defp connect_authority(address, port, opts) do
    "#{Mint.Core.Util.uri_host(format_address(address, opts))}:#{port}"
  end

  # A URI delimiter in the host, or a ":" outside a bracketed IPv6 literal,
  # would make the proxy parse the authority as a different host or port than
  # the one given.
  defp validate_authority(authority, port) do
    host = String.replace_suffix(authority, ":#{port}", "")

    if String.contains?(host, ["/", "?", "#", "@"]) or
         (String.contains?(host, ":") and not ipv6_literal?(host)) do
      {:error, wrap_error({:proxy, {:invalid_request_target, authority}})}
    else
      :ok
    end
  end

  defp ipv6_literal?("[" <> rest) do
    case String.split_at(rest, -1) do
      {address, "]"} ->
        match?({:ok, _}, :inet.parse_ipv6strict_address(String.to_charlist(address)))

      _other ->
        false
    end
  end

  defp ipv6_literal?(_host), do: false

  defp format_address(address, _opts) when is_binary(address), do: address

  defp format_address(address, _opts) when tuple_size(address) in [4, 8],
    do: address |> :inet.ntoa() |> List.to_string()

  defp format_address(address, opts), do: Mint.Core.Util.hostname(opts, address)

  # The Host header of a CONNECT request must be identical to the
  # authority-form request target (RFC 9112, section 3.2.3). Mint.HTTP1 would
  # otherwise default it to the proxy's own host and port.
  defp connect_headers(opts, authority) do
    headers = Keyword.get(opts, :proxy_headers, [])

    if Enum.any?(headers, fn {name, _value} -> Mint.Core.Headers.lower_raw(name) == "host" end) do
      headers
    else
      [{"Host", authority} | headers]
    end
  end

  defp timeout_deadline(opts) do
    timeout = Keyword.get(opts, :tunnel_timeout, @tunnel_timeout)
    System.monotonic_time(:millisecond) + timeout
  end

  defp wrap_error(reason) do
    %HTTPError{module: __MODULE__, reason: reason}
  end

  defp wrap_in_proxy_error(%HTTPError{reason: {:proxy, _}} = error) do
    error
  end

  defp wrap_in_proxy_error(%HTTPError{reason: reason}) do
    %HTTPError{module: __MODULE__, reason: {:proxy, reason}}
  end

  defp wrap_in_proxy_error(%TransportError{} = error) do
    error
  end

  @doc false
  def format_error({:proxy, reason}) do
    case reason do
      :tunnel_timeout ->
        "proxy tunnel timeout"

      {:unexpected_status, status} ->
        "expected tunnel proxy to return a status between 200 and 299, got: #{inspect(status)}"

      {:unexpected_trailing_responses, responses} ->
        "tunnel proxy returned unexpected trailer responses: #{inspect(responses)}"

      http_reason ->
        "error when establishing the tunnel proxy connection: " <>
          HTTP1.format_error(http_reason)
    end
  end
end
