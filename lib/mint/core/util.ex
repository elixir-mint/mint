defmodule Mint.Core.Util do
  @moduledoc false

  alias Mint.Types

  # Returns the address family of an IP literal, or :hostname when the
  # address needs a lookup. Connecting to a literal with the wrong family
  # makes :gen_tcp resolve it as a name, which fails with :nxdomain.
  @spec address_family(Types.address() | charlist()) :: :inet | :inet6 | :hostname
  def address_family(address) when tuple_size(address) == 4, do: :inet
  def address_family(address) when tuple_size(address) == 8, do: :inet6

  def address_family(address) when is_list(address) do
    case :inet.parse_strict_address(address) do
      {:ok, ip} when tuple_size(ip) == 4 -> :inet
      {:ok, ip} when tuple_size(ip) == 8 -> :inet6
      {:error, _reason} -> :hostname
    end
  end

  def address_family(_address), do: :hostname

  # :gen_tcp requires :inet_backend to be the first option, so the address
  # family goes after it.
  @spec put_address_family(keyword(), :inet | :inet6) :: list()
  def put_address_family(opts, family) do
    case List.keytake(opts, :inet_backend, 0) do
      {backend, opts} -> [backend, family | opts]
      nil -> [family | opts]
    end
  end

  @spec hostname(keyword(), Types.address()) :: String.t()
  def hostname(opts, address) when is_list(opts) do
    case Keyword.fetch(opts, :hostname) do
      {:ok, hostname} ->
        hostname

      :error when is_binary(address) ->
        address

      :error ->
        raise ArgumentError, "the :hostname option is required when address is not a binary"
    end
  end

  # RFC 9112 3.2.2 and RFC 3986 3.2.2: an IPv6 literal in the Host header, the
  # :authority pseudo-header or a request target must be enclosed in square
  # brackets.
  @spec uri_host(String.t()) :: String.t()
  def uri_host(hostname) do
    case without_zone_id(hostname) do
      {:ipv6, address} -> "[" <> address <> "]"
      :other -> hostname
    end
  end

  # The RFC 3986 IP-literal has no zone ID ("fe80::1%eth0"), so it's left out of
  # IPv6 literals sent to the server.
  @spec uri_host_without_brackets(String.t()) :: String.t()
  def uri_host_without_brackets(hostname) do
    case without_zone_id(hostname) do
      {:ipv6, address} -> address
      :other -> hostname
    end
  end

  defp without_zone_id(hostname) do
    [address | _zone_id] = String.split(hostname, "%", parts: 2)

    case :inet.parse_ipv6strict_address(String.to_charlist(address)) do
      {:ok, _address} -> {:ipv6, address}
      {:error, :einval} -> :other
    end
  end

  @spec inet_opts(:gen_tcp | :ssl, :gen_tcp.socket() | :ssl.sslsocket()) :: :ok | {:error, term()}
  def inet_opts(transport, socket) do
    with {:ok, opts} <- transport.getopts(socket, [:sndbuf, :recbuf, :buffer]),
         buffer = calculate_buffer(opts),
         :ok <- transport.setopts(socket, buffer: buffer) do
      :ok
    end
  end

  @spec scheme_to_transport(atom()) :: module()
  def scheme_to_transport(:http), do: Mint.Core.Transport.TCP
  def scheme_to_transport(:https), do: Mint.Core.Transport.SSL
  def scheme_to_transport(module) when is_atom(module), do: module

  defp calculate_buffer(opts) do
    Keyword.fetch!(opts, :buffer)
    |> max(Keyword.fetch!(opts, :sndbuf))
    |> max(Keyword.fetch!(opts, :recbuf))
  end

  # Adds a header to the list of headers unless it's nil or it's already there.
  @spec put_new_header(Types.headers(), String.t(), String.t() | nil) :: Types.headers()
  def put_new_header(headers, name, value)

  def put_new_header(headers, _name, nil) do
    headers
  end

  def put_new_header(headers, name, value) do
    if List.keymember?(headers, name, 0) do
      headers
    else
      [{name, value} | headers]
    end
  end

  @spec put_new_header_lazy(Types.headers(), String.t(), (-> String.t())) :: Types.headers()
  def put_new_header_lazy(headers, name, fun) do
    if List.keymember?(headers, name, 0) do
      headers
    else
      [{name, fun.()} | headers]
    end
  end

  # If the buffer is empty, reusing the incoming data saves
  # a potentially large allocation of memory.
  # This should be fixed in a subsequent OTP release.
  @spec maybe_concat(binary(), binary()) :: binary()
  def maybe_concat(<<>>, data), do: data
  def maybe_concat(buffer, data) when is_binary(buffer), do: buffer <> data
end
