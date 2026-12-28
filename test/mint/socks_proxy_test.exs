defmodule Mint.SOCKSProxyTest do
  use ExUnit.Case, async: true

  import Mint.HTTP1.TestHelpers

  alias Mint.{HTTP, HttpBin}

  test "HTTP request through the proxy, with the hostname resolved by the proxy" do
    {origin_port, origin_ref} = start_http_origin()
    {proxy_port, proxy_ref} = start_socks_proxy()

    assert {:ok, conn} =
             HTTP.connect(:http, "localhost", origin_port,
               proxy: {:socks5, "localhost", proxy_port, []}
             )

    assert %Mint.HTTP1{} = conn
    assert_receive {^proxy_ref, :methods, [0x00]}
    assert_receive {^proxy_ref, :connect, {"localhost", ^origin_port}}

    assert {:ok, conn, request} = HTTP.request(conn, "GET", "/", [], nil)
    assert_receive {^origin_ref, :request, head}, 2000
    assert head =~ "GET / HTTP/1.1\r\n"

    assert {:ok, _conn, responses} = receive_stream(conn)
    assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
    assert merge_body(rest, request) == "hello"
  end

  test "HTTPS request through the proxy verifies the certificate against :hostname" do
    %{server_config: server_config, client_config: client_config} =
      Mint.TestCertificates.pkix_test_chain()

    {origin_port, origin_ref} = start_tls_origin(server_config)
    {proxy_port, proxy_ref} = start_socks_proxy()

    assert {:ok, conn} =
             HTTP.connect(:https, "127.0.0.1", origin_port,
               hostname: "localhost",
               proxy: {:socks5, "localhost", proxy_port, []},
               transport_opts: [cacerts: client_config[:cacerts]]
             )

    assert_receive {^proxy_ref, :connect, {{127, 0, 0, 1}, ^origin_port}}

    assert {:ok, conn, request} = HTTP.request(conn, "GET", "/", [], nil)
    assert_receive {^origin_ref, :request, head}, 2000
    assert head =~ "host: localhost:#{origin_port}\r\n"

    assert {:ok, _conn, responses} = receive_stream(conn)
    assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
    assert merge_body(rest, request) == "hello"
  end

  @tag :capture_log
  test "HTTPS certificate verification fails when :hostname doesn't match" do
    %{server_config: server_config, client_config: client_config} =
      Mint.TestCertificates.pkix_test_chain()

    {origin_port, _origin_ref} = start_tls_origin(server_config)
    {proxy_port, _proxy_ref} = start_socks_proxy()

    assert {:error, %Mint.TransportError{}} =
             HTTP.connect(:https, "127.0.0.1", origin_port,
               hostname: "wrong.example",
               proxy: {:socks5, "localhost", proxy_port, []},
               transport_opts: [cacerts: client_config[:cacerts]]
             )
  end

  test "HTTPS with only HTTP/2 fails without a request when the host negotiates no protocol" do
    %{server_config: server_config, client_config: client_config} =
      Mint.TestCertificates.pkix_test_chain()

    test_pid = self()
    ref = make_ref()
    socket_opts = [mode: :binary, packet: :raw, active: false, reuseaddr: true]
    {:ok, listen_socket} = :ssl.listen(0, socket_opts ++ server_config)
    {:ok, {_address, origin_port}} = :ssl.sockname(listen_socket)

    spawn_link(fn ->
      {:ok, socket} = :ssl.transport_accept(listen_socket)
      {:ok, socket} = :ssl.handshake(socket, 10_000)
      send(test_pid, {ref, :received, :ssl.recv(socket, 0, 2000)})
    end)

    {proxy_port, _proxy_ref} = start_socks_proxy()

    assert {:error, %Mint.TransportError{reason: :protocol_not_negotiated}} =
             HTTP.connect(:https, "localhost", origin_port,
               protocols: [:http2],
               proxy: {:socks5, "localhost", proxy_port, []},
               transport_opts: [cacerts: client_config[:cacerts]]
             )

    assert_receive {^ref, :received, {:error, :closed}}, 2000
  end

  test "username/password authentication" do
    {origin_port, _origin_ref} = start_http_origin()
    {proxy_port, proxy_ref} = start_socks_proxy(method: 0x02)

    assert {:ok, conn} =
             HTTP.connect(:http, "localhost", origin_port,
               proxy: {:socks5, "localhost", proxy_port, username: "user", password: "pass"}
             )

    assert_receive {^proxy_ref, :methods, [0x00, 0x02]}
    assert_receive {^proxy_ref, :credentials, {"user", "pass"}}

    assert {:ok, conn, request} = HTTP.request(conn, "GET", "/", [], nil)
    assert {:ok, _conn, responses} = receive_stream(conn)
    assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
    assert merge_body(rest, request) == "hello"
  end

  test "rejected username and password" do
    {proxy_port, _proxy_ref} = start_socks_proxy(method: 0x02, auth_status: 0x01)

    assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, :auth_failed}}} = error} =
             HTTP.connect(:http, "localhost", 80,
               proxy: {:socks5, "localhost", proxy_port, username: "user", password: "wrong"}
             )

    assert Exception.message(error) ==
             "SOCKS5 proxy error: the proxy rejected the username and password"
  end

  test "proxy that accepts none of the offered authentication methods" do
    {proxy_port, _proxy_ref} = start_socks_proxy(method: 0xFF)

    assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, :no_acceptable_auth_method}}}} =
             HTTP.connect(:http, "localhost", 80, proxy: {:socks5, "localhost", proxy_port, []})
  end

  test "proxy that picks an authentication method that wasn't offered" do
    {proxy_port, _proxy_ref} = start_socks_proxy(method: 0x02)

    assert {:error,
            %Mint.HTTPError{reason: {:proxy, {:socks5, {:unexpected_response, <<5, 2>>}}}}} =
             HTTP.connect(:http, "localhost", 80, proxy: {:socks5, "localhost", proxy_port, []})
  end

  test "IPv6 addresses are sent as IPv6 addresses" do
    {proxy_port, proxy_ref} = start_socks_proxy(reply: 0x04)

    assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, :host_unreachable}}}} =
             HTTP.connect(:http, "::1", 80, proxy: {:socks5, "localhost", proxy_port, []})

    assert_receive {^proxy_ref, :connect, {{0, 0, 0, 0, 0, 0, 0, 1}, 80}}

    {proxy_port, proxy_ref} = start_socks_proxy(reply: 0x04)

    assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, :host_unreachable}}}} =
             HTTP.connect(:http, {0, 0, 0, 0, 0, 0, 0, 1}, 80,
               hostname: "localhost",
               proxy: {:socks5, "localhost", proxy_port, []}
             )

    assert_receive {^proxy_ref, :connect, {{0, 0, 0, 0, 0, 0, 0, 1}, 80}}
  end

  test "the :loopback address is sent as the IPv4 loopback address" do
    {proxy_port, proxy_ref} = start_socks_proxy(reply: 0x05)

    assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, :connection_refused}}}} =
             HTTP.connect(:http, :loopback, 80,
               hostname: "localhost",
               proxy: {:socks5, "localhost", proxy_port, []}
             )

    assert_receive {^proxy_ref, :connect, {{127, 0, 0, 1}, 80}}
  end

  test "error replies from the proxy" do
    for {reply, reason} <- [
          {0x01, :general_failure},
          {0x02, :connection_not_allowed},
          {0x03, :network_unreachable},
          {0x04, :host_unreachable},
          {0x05, :connection_refused},
          {0x06, :ttl_expired},
          {0x07, :command_not_supported},
          {0x08, :address_type_not_supported},
          {0x09, {:unknown_reply, 0x09}}
        ] do
      {proxy_port, _proxy_ref} = start_socks_proxy(reply: reply)

      assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, ^reason}}} = error} =
               HTTP.connect(:http, "localhost", 80, proxy: {:socks5, "localhost", proxy_port, []})

      assert Exception.message(error) =~ "SOCKS5 proxy error: "
    end
  end

  test "a bound address sent as a domain name is read in full" do
    {origin_port, _origin_ref} = start_http_origin()
    bound_address = <<0x03, byte_size("proxy.example")>> <> "proxy.example" <> <<1080::16>>
    {proxy_port, _proxy_ref} = start_socks_proxy(bound_address: bound_address)

    assert {:ok, conn} =
             HTTP.connect(:http, "localhost", origin_port,
               proxy: {:socks5, "localhost", proxy_port, []}
             )

    assert {:ok, conn, request} = HTTP.request(conn, "GET", "/", [], nil)
    assert {:ok, _conn, responses} = receive_stream(conn)
    assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
    assert merge_body(rest, request) == "hello"
  end

  test "hostnames longer than 255 bytes don't open a proxy connection" do
    {listen_socket, proxy_port} = listen()
    hostname = String.duplicate("a", 256)

    assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, :hostname_too_long}}}} =
             HTTP.connect(:http, hostname, 80, proxy: {:socks5, "localhost", proxy_port, []})

    # The length is checked before the hostname is converted to a charlist,
    # which would raise on invalid UTF-8.
    hostname = <<0xFF>> <> String.duplicate("a", 255)

    assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, :hostname_too_long}}}} =
             HTTP.connect(:http, hostname, 80, proxy: {:socks5, "localhost", proxy_port, []})

    assert :gen_tcp.accept(listen_socket, 100) == {:error, :timeout}
  end

  test "hostnames that aren't valid UTF-8 raise without opening a proxy connection" do
    {listen_socket, proxy_port} = listen()

    assert_raise UnicodeConversionError, fn ->
      HTTP.connect(:http, <<0xFF>>, 80, proxy: {:socks5, "localhost", proxy_port, []})
    end

    assert :gen_tcp.accept(listen_socket, 100) == {:error, :timeout}
  end

  test "ports outside 0..65535 raise without opening a proxy connection" do
    {listen_socket, proxy_port} = listen()

    for port <- [-1, 65536, 71915] do
      assert_raise FunctionClauseError, fn ->
        HTTP.connect(:http, "localhost", port, proxy: {:socks5, "localhost", proxy_port, []})
      end
    end

    assert :gen_tcp.accept(listen_socket, 100) == {:error, :timeout}
  end

  test "invalid IP address tuples don't open a proxy connection" do
    {listen_socket, proxy_port} = listen()

    # An out-of-range IPv6 segment would otherwise be truncated by the
    # 16-bit encoding (65536 becomes 0), silently connecting to a different
    # address than the one given.
    for address <- [{127, 0, 0, 256}, {127, 0, 0, -1}, {0, 0, 0, 0, 0, 0, 0, 65_536}] do
      assert {:error,
              %Mint.HTTPError{reason: {:proxy, {:socks5, {:invalid_address, ^address}}}} =
                error} =
               HTTP.connect(:http, address, 80,
                 hostname: "localhost",
                 proxy: {:socks5, "localhost", proxy_port, []}
               )

      assert Mint.HTTPError.message(error) =~ "invalid IP address"
    end

    assert :gen_tcp.accept(listen_socket, 100) == {:error, :timeout}
  end

  test "closes the tunnel when setting up the origin connection raises" do
    {listener, origin_port} = listen()

    for {error, opts} <- [
          {CaseClauseError, [protocols: []]},
          {File.Error, [transport_opts: [cacertfile: "missing-ca.pem"]]}
        ] do
      {proxy_port, _ref} = start_socks_proxy()

      assert_raise error, fn ->
        HTTP.connect(
          :https,
          "localhost",
          origin_port,
          [proxy: {:socks5, "localhost", proxy_port, []}] ++ opts
        )
      end

      assert {:ok, socket} = :gen_tcp.accept(listener, 1000)
      assert {:error, :closed} = :gen_tcp.recv(socket, 0, 1000)
    end
  end

  test "a proxy that stalls the handshake yields a tunnel timeout error" do
    proxy_port = start_silent_proxy()

    assert {:error, %Mint.HTTPError{reason: {:proxy, :tunnel_timeout}} = error} =
             HTTP.connect(:http, "localhost", 80,
               proxy: {:socks5, "localhost", proxy_port, [tunnel_timeout: 50]}
             )

    assert Exception.message(error) == "proxy tunnel timeout"
  end

  test "invalid credentials options" do
    assert_raise ArgumentError, ~r/must be given together/, fn ->
      HTTP.connect(:http, "localhost", 80, proxy: {:socks5, "localhost", 1080, username: "user"})
    end

    password = String.duplicate("secret", 50)

    error =
      assert_raise ArgumentError, ~r/:password option of a SOCKS5 proxy must be a string/, fn ->
        HTTP.connect(:http, "localhost", 80,
          proxy: {:socks5, "localhost", 1080, username: "user", password: password}
        )
      end

    refute Exception.message(error) =~ "secret"
  end

  describe "against a Dante SOCKS5 server" do
    @describetag :proxy

    test "HTTP request" do
      assert {:ok, conn} =
               HTTP.connect(:http, HttpBin.proxy_host(), HttpBin.http_port(),
                 proxy: {:socks5, "localhost", HttpBin.socks5_proxy_port(), []}
               )

      assert {:ok, conn, request} = HTTP.request(conn, "GET", "/user-agent", [], nil)
      assert {:ok, _conn, responses} = receive_stream(conn)
      assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
      assert merge_body(rest, request) =~ "mint/"
    end

    test "HTTPS request with HTTP/2 and username/password authentication" do
      assert {:ok, conn} =
               HTTP.connect(:https, HttpBin.proxy_host(), HttpBin.https_port(),
                 proxy:
                   {:socks5, "localhost", HttpBin.socks5_proxy_port(),
                    username: "mint", password: "secret"},
                 transport_opts: HttpBin.https_transport_opts()
               )

      assert HTTP.protocol(conn) == :http2

      assert {:ok, conn, request} = HTTP.request(conn, "GET", "/user-agent", [], nil)
      assert {:ok, _conn, responses} = receive_stream(conn)
      assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
      assert merge_body(rest, request) =~ "mint/"
    end

    test "rejected password" do
      assert {:error, %Mint.HTTPError{reason: {:proxy, {:socks5, :auth_failed}}}} =
               HTTP.connect(:http, HttpBin.proxy_host(), HttpBin.http_port(),
                 proxy:
                   {:socks5, "localhost", HttpBin.socks5_proxy_port(),
                    username: "mint", password: "wrong"}
               )
    end
  end

  # Starts a one-shot SOCKS5 proxy that reports what the client sends to the
  # test process and replies as configured by opts:
  #
  #   * :method - the authentication method it picks. Defaults to 0x00.
  #   * :auth_status - its username/password authentication status. Defaults to 0x00.
  #   * :reply - its reply code to the CONNECT request. Defaults to 0x00.
  #   * :bound_address - the address and port in a successful reply.
  #
  # After a successful reply, it relays bytes to the requested host.
  defp start_socks_proxy(opts \\ []) do
    test_pid = self()
    ref = make_ref()

    {:ok, listen_socket} =
      :gen_tcp.listen(0, mode: :binary, packet: :raw, active: false, reuseaddr: true)

    {:ok, port} = :inet.port(listen_socket)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listen_socket)
      serve_socks(socket, test_pid, ref, opts)
    end)

    {port, ref}
  end

  defp serve_socks(socket, test_pid, ref, opts) do
    method = Keyword.get(opts, :method, 0x00)

    with {:ok, <<5, count>>} <- :gen_tcp.recv(socket, 2, 2000),
         {:ok, methods} <- :gen_tcp.recv(socket, count, 2000),
         _ = send(test_pid, {ref, :methods, :binary.bin_to_list(methods)}),
         :ok <- :gen_tcp.send(socket, <<5, method>>),
         :ok <- serve_auth(socket, test_pid, ref, method, opts),
         {:ok, target} <- recv_connect_request(socket) do
      send(test_pid, {ref, :connect, target})
      reply = Keyword.get(opts, :reply, 0x00)
      bound_address = Keyword.get(opts, :bound_address, <<0x01, 0, 0, 0, 0, 0::16>>)
      :ok = :gen_tcp.send(socket, <<5, reply, 0>> <> bound_address)

      if reply == 0x00 do
        {address, port} = target
        address = if is_binary(address), do: String.to_charlist(address), else: address
        {:ok, origin_socket} = :gen_tcp.connect(address, port, mode: :binary, active: true)
        :ok = :inet.setopts(socket, active: true)
        relay(socket, origin_socket)
      end
    end
  end

  defp serve_auth(_socket, _test_pid, _ref, 0x00, _opts), do: :ok

  defp serve_auth(socket, test_pid, ref, 0x02, opts) do
    with {:ok, <<1, username_length>>} <- :gen_tcp.recv(socket, 2, 2000),
         {:ok, username} <- :gen_tcp.recv(socket, username_length, 2000),
         {:ok, <<password_length>>} <- :gen_tcp.recv(socket, 1, 2000),
         {:ok, password} <- :gen_tcp.recv(socket, password_length, 2000) do
      send(test_pid, {ref, :credentials, {username, password}})
      status = Keyword.get(opts, :auth_status, 0x00)
      :ok = :gen_tcp.send(socket, <<1, status>>)
      if status == 0x00, do: :ok, else: :rejected
    end
  end

  defp serve_auth(_socket, _test_pid, _ref, _method, _opts), do: :rejected

  defp recv_connect_request(socket) do
    with {:ok, <<5, 1, 0, atyp>>} <- :gen_tcp.recv(socket, 4, 2000),
         {:ok, address} <- recv_address(socket, atyp),
         {:ok, <<port::16>>} <- :gen_tcp.recv(socket, 2, 2000) do
      {:ok, {address, port}}
    end
  end

  defp recv_address(socket, 0x01) do
    with {:ok, <<a, b, c, d>>} <- :gen_tcp.recv(socket, 4, 2000), do: {:ok, {a, b, c, d}}
  end

  defp recv_address(socket, 0x03) do
    with {:ok, <<length>>} <- :gen_tcp.recv(socket, 1, 2000) do
      :gen_tcp.recv(socket, length, 2000)
    end
  end

  defp recv_address(socket, 0x04) do
    with {:ok, data} <- :gen_tcp.recv(socket, 16, 2000) do
      {:ok, List.to_tuple(for <<segment::16 <- data>>, do: segment)}
    end
  end

  defp listen do
    {:ok, listen_socket} =
      :gen_tcp.listen(0, mode: :binary, packet: :raw, active: false, reuseaddr: true)

    {:ok, port} = :inet.port(listen_socket)
    {listen_socket, port}
  end

  # Starts a one-shot proxy that accepts a single connection and never
  # responds.
  defp start_silent_proxy do
    {:ok, listen_socket} =
      :gen_tcp.listen(0, mode: :binary, packet: :raw, active: false, reuseaddr: true)

    {:ok, port} = :inet.port(listen_socket)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listen_socket)

      receive do
        :stop -> :gen_tcp.close(socket)
      end
    end)

    port
  end

  defp start_http_origin do
    test_pid = self()
    ref = make_ref()

    {:ok, listen_socket} =
      :gen_tcp.listen(0, mode: :binary, packet: :raw, active: false, reuseaddr: true)

    {:ok, port} = :inet.port(listen_socket)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listen_socket)
      send(test_pid, {ref, :request, recv_request_head(:gen_tcp, socket)})
      :ok = :gen_tcp.send(socket, "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello")

      receive do
        :stop -> :ok
      end
    end)

    {port, ref}
  end

  defp start_tls_origin(ssl_opts) do
    test_pid = self()
    ref = make_ref()
    socket_opts = [mode: :binary, packet: :raw, active: false, reuseaddr: true]
    {:ok, listen_socket} = :ssl.listen(0, socket_opts ++ ssl_opts)
    {:ok, {_address, port}} = :ssl.sockname(listen_socket)

    spawn_link(fn ->
      {:ok, socket} = :ssl.transport_accept(listen_socket)

      case :ssl.handshake(socket, 10_000) do
        {:ok, socket} ->
          send(test_pid, {ref, :request, recv_request_head(:ssl, socket)})
          :ok = :ssl.send(socket, "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello")

          receive do
            :stop -> :ok
          end

        {:error, _reason} ->
          :ok
      end
    end)

    {port, ref}
  end

  defp recv_request_head(module, socket, buffer \\ "") do
    if String.contains?(buffer, "\r\n\r\n") do
      buffer
    else
      {:ok, data} = module.recv(socket, 0, 2000)
      recv_request_head(module, socket, buffer <> data)
    end
  end

  defp relay(client_socket, origin_socket) do
    receive do
      {:tcp, ^client_socket, data} ->
        _ = :gen_tcp.send(origin_socket, data)
        relay(client_socket, origin_socket)

      {:tcp, ^origin_socket, data} ->
        _ = :gen_tcp.send(client_socket, data)
        relay(client_socket, origin_socket)

      {:tcp_closed, ^client_socket} ->
        :gen_tcp.close(origin_socket)

      {:tcp_closed, ^origin_socket} ->
        :gen_tcp.close(client_socket)

      {:tcp_error, ^client_socket, _reason} ->
        :gen_tcp.close(origin_socket)

      {:tcp_error, ^origin_socket, _reason} ->
        :gen_tcp.close(client_socket)
    end
  end
end
