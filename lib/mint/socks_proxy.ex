defmodule Mint.SOCKSProxy do
  @moduledoc false

  # A SOCKS5 client (RFC 1928) with username/password authentication
  # (RFC 1929). The handshake runs on a passive TCP socket to the proxy, which
  # is then handed to Mint.Negotiate as an already-connected transport.

  alias Mint.{HTTPError, Negotiate, TransportError}
  alias Mint.Core.Transport.TCP
  alias Mint.Core.Util

  @tunnel_timeout 30_000

  @version 0x05
  @auth_version 0x01
  @method_no_auth 0x00
  @method_username_password 0x02
  @method_no_acceptable 0xFF
  @command_connect 0x01
  @reserved 0x00
  @atyp_ipv4 0x01
  @atyp_domain 0x03
  @atyp_ipv6 0x04

  @spec connect(tuple(), tuple()) :: {:ok, Mint.HTTP.t()} | {:error, Mint.Types.error()}
  def connect({:socks5, proxy_address, proxy_port, proxy_opts}, {scheme, address, port, opts}) do
    hostname = Util.hostname(opts, address)
    credentials = credentials(proxy_opts)
    transport_opts = Keyword.get(proxy_opts, :transport_opts, [])

    with {:ok, request} <- connect_request(address, port),
         {:ok, socket} <- TCP.connect(proxy_address, proxy_port, transport_opts) do
      try do
        deadline = timeout_deadline(proxy_opts)

        with :ok <- authenticate(socket, credentials, deadline),
             :ok <- request_connect(socket, request, deadline) do
          Negotiate.upgrade(:http, socket, scheme, hostname, port, opts)
        end
      rescue
        error ->
          _ = TCP.close(socket)
          reraise error, __STACKTRACE__
      else
        {:ok, conn} ->
          {:ok, conn}

        {:error, reason} ->
          _ = TCP.close(socket)
          {:error, reason}
      end
    end
  end

  defp credentials(proxy_opts) do
    case {Keyword.fetch(proxy_opts, :username), Keyword.fetch(proxy_opts, :password)} do
      {:error, :error} ->
        nil

      {{:ok, username}, {:ok, password}} ->
        {validate_credential!(:username, username), validate_credential!(:password, password)}

      _other ->
        raise ArgumentError,
              "the :username and :password options of a SOCKS5 proxy must be given together"
    end
  end

  defp validate_credential!(_name, value)
       when is_binary(value) and byte_size(value) in 1..255,
       do: value

  defp validate_credential!(name, _value) do
    raise ArgumentError,
          "the #{inspect(name)} option of a SOCKS5 proxy must be a string of 1 to 255 bytes"
  end

  defp authenticate(socket, credentials, deadline) do
    methods =
      if credentials,
        do: [@method_no_auth, @method_username_password],
        else: [@method_no_auth]

    with :ok <- TCP.send(socket, [@version, length(methods) | methods]) do
      case recv(socket, 2, deadline) do
        {:ok, <<@version, @method_no_auth>>} ->
          :ok

        {:ok, <<@version, @method_username_password>>} when credentials != nil ->
          authenticate_username_password(socket, credentials, deadline)

        {:ok, <<@version, @method_no_acceptable>>} ->
          {:error, socks_error(:no_acceptable_auth_method)}

        {:ok, data} ->
          {:error, socks_error({:unexpected_response, data})}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp authenticate_username_password(socket, {username, password}, deadline) do
    request = [
      @auth_version,
      byte_size(username),
      username,
      byte_size(password),
      password
    ]

    with :ok <- TCP.send(socket, request) do
      case recv(socket, 2, deadline) do
        {:ok, <<@auth_version, 0x00>>} -> :ok
        {:ok, <<@auth_version, _status>>} -> {:error, socks_error(:auth_failed)}
        {:ok, data} -> {:error, socks_error({:unexpected_response, data})}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  defp connect_request(address, port) when port in 0..65535 do
    with {:ok, encoded_address} <- encode_address(address) do
      {:ok, [@version, @command_connect, @reserved, encoded_address, <<port::16>>]}
    end
  end

  defp request_connect(socket, request, deadline) do
    with :ok <- TCP.send(socket, request) do
      case recv(socket, 4, deadline) do
        {:ok, <<@version, 0x00, @reserved, _atyp>> = header} ->
          skip_bound_address(socket, header, deadline)

        {:ok, <<@version, reply, @reserved, _atyp>>} ->
          {:error, socks_error(reply_reason(reply))}

        {:ok, data} ->
          {:error, socks_error({:unexpected_response, data})}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  # A hostname is sent unresolved so that the proxy does the DNS lookup.
  # Tuple elements are validated here: an out-of-range IPv6 segment would
  # otherwise be silently truncated by the 16-bit encoding below, and an
  # out-of-range IPv4 octet would only fail when the request is sent, after
  # the proxy connection has been opened.
  defp encode_address(address) when tuple_size(address) == 4 do
    if Enum.all?(Tuple.to_list(address), &(&1 in 0..255)) do
      {:ok, [@atyp_ipv4 | Tuple.to_list(address)]}
    else
      {:error, socks_error({:invalid_address, address})}
    end
  end

  defp encode_address(address) when tuple_size(address) == 8 do
    if Enum.all?(Tuple.to_list(address), &(&1 in 0..65_535)) do
      {:ok, [@atyp_ipv6 | Enum.map(Tuple.to_list(address), &<<&1::16>>)]}
    else
      {:error, socks_error({:invalid_address, address})}
    end
  end

  defp encode_address(:loopback) do
    encode_address({127, 0, 0, 1})
  end

  defp encode_address(address) when is_binary(address) and byte_size(address) > 255 do
    {:error, socks_error(:hostname_too_long)}
  end

  defp encode_address(address) when is_binary(address) do
    case :inet.parse_strict_address(String.to_charlist(address)) do
      {:ok, ip} -> encode_address(ip)
      {:error, _reason} -> {:ok, [@atyp_domain, byte_size(address), address]}
    end
  end

  # The reply ends with the address the proxy bound for the connection. It's
  # read and discarded so that it doesn't end up in the stream to the host.
  defp skip_bound_address(socket, <<_::3-bytes, atyp>> = header, deadline) do
    case atyp do
      @atyp_ipv4 ->
        discard(socket, 4 + 2, deadline)

      @atyp_ipv6 ->
        discard(socket, 16 + 2, deadline)

      @atyp_domain ->
        with {:ok, <<length>>} <- recv(socket, 1, deadline) do
          discard(socket, length + 2, deadline)
        end

      _other ->
        {:error, socks_error({:unexpected_response, header})}
    end
  end

  defp discard(socket, bytes, deadline) do
    with {:ok, _data} <- recv(socket, bytes, deadline), do: :ok
  end

  defp recv(socket, bytes, deadline) do
    timeout = max(deadline - System.monotonic_time(:millisecond), 0)

    case TCP.recv(socket, bytes, timeout) do
      {:ok, data} -> {:ok, data}
      {:error, %TransportError{reason: :timeout}} -> {:error, proxy_error(:tunnel_timeout)}
      {:error, reason} -> {:error, reason}
    end
  end

  defp timeout_deadline(opts) do
    timeout = Keyword.get(opts, :tunnel_timeout, @tunnel_timeout)
    System.monotonic_time(:millisecond) + timeout
  end

  defp reply_reason(0x01), do: :general_failure
  defp reply_reason(0x02), do: :connection_not_allowed
  defp reply_reason(0x03), do: :network_unreachable
  defp reply_reason(0x04), do: :host_unreachable
  defp reply_reason(0x05), do: :connection_refused
  defp reply_reason(0x06), do: :ttl_expired
  defp reply_reason(0x07), do: :command_not_supported
  defp reply_reason(0x08), do: :address_type_not_supported
  defp reply_reason(reply), do: {:unknown_reply, reply}

  defp socks_error(reason), do: proxy_error({:socks5, reason})

  defp proxy_error(reason), do: %HTTPError{module: __MODULE__, reason: {:proxy, reason}}

  @doc false
  def format_error({:proxy, :tunnel_timeout}) do
    "proxy tunnel timeout"
  end

  def format_error({:proxy, {:socks5, reason}}) do
    "SOCKS5 proxy error: " <> format_socks5_error(reason)
  end

  defp format_socks5_error(:no_acceptable_auth_method),
    do: "the proxy accepts none of the offered authentication methods"

  defp format_socks5_error(:auth_failed), do: "the proxy rejected the username and password"
  defp format_socks5_error(:hostname_too_long), do: "the hostname is longer than 255 bytes"

  defp format_socks5_error({:invalid_address, address}),
    do: "invalid IP address: #{inspect(address)}"

  defp format_socks5_error(:general_failure), do: "general SOCKS server failure"
  defp format_socks5_error(:connection_not_allowed), do: "connection not allowed by ruleset"
  defp format_socks5_error(:network_unreachable), do: "network unreachable"
  defp format_socks5_error(:host_unreachable), do: "host unreachable"
  defp format_socks5_error(:connection_refused), do: "connection refused"
  defp format_socks5_error(:ttl_expired), do: "TTL expired"
  defp format_socks5_error(:command_not_supported), do: "command not supported"
  defp format_socks5_error(:address_type_not_supported), do: "address type not supported"
  defp format_socks5_error({:unknown_reply, reply}), do: "unknown reply code #{reply}"

  defp format_socks5_error({:unexpected_response, data}),
    do: "unexpected response: #{inspect(data)}"
end
