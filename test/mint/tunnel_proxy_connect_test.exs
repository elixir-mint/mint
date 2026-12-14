defmodule Mint.TunnelProxyConnectTest do
  use ExUnit.Case, async: true

  import Mint.HTTP1.TestHelpers

  alias Mint.HTTP

  # Offline tests for the CONNECT request TunnelProxy uses to establish a
  # tunnel. They use a local TCP server as the proxy and inspect the raw bytes
  # it receives, so they need no live proxy or internet connection. They live
  # in their own module (rather than in tunnel_proxy_test.exs) so they run in
  # the default suite instead of being excluded by that module's `:proxy` tag.

  @cert_opts [
    certfile: Path.absname("../support/mint/certificate.pem", __DIR__),
    keyfile: Path.absname("../support/mint/key.pem", __DIR__)
  ]

  test "tunnels through a proxy that sends content-length: 0 in the CONNECT response" do
    {origin_port, _origin_ref} = start_tls_origin()

    {proxy_port, proxy_ref} =
      start_connect_proxy("HTTP/1.1 200 Connection established\r\ncontent-length: 0\r\n\r\n")

    assert {:ok, conn} =
             HTTP.connect(:https, "localhost", origin_port,
               proxy: {:http, "localhost", proxy_port, []},
               transport_opts: [verify: :verify_none]
             )

    assert_receive {^proxy_ref, :connect, head}, 2000
    assert head =~ "CONNECT localhost:#{origin_port} HTTP/1.1\r\n"

    assert {:ok, conn, request} = HTTP.request(conn, "GET", "/", [], nil)
    assert {:ok, _conn, responses} = receive_stream(conn)
    assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
    assert merge_body(rest, request) == "hello"
  end

  test "tunnels through a proxy that sends an HTTP/1.0 CONNECT response" do
    {origin_port, _origin_ref} = start_tls_origin()

    {proxy_port, _proxy_ref} =
      start_connect_proxy(
        "HTTP/1.0 200 Connection established\r\nProxy-agent: tinyproxy/1.11.1\r\n\r\n"
      )

    assert {:ok, conn} =
             HTTP.connect(:https, "localhost", origin_port,
               proxy: {:http, "localhost", proxy_port, []},
               transport_opts: [verify: :verify_none]
             )

    assert {:ok, conn, request} = HTTP.request(conn, "GET", "/", [], nil)
    assert {:ok, _conn, responses} = receive_stream(conn)
    assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
    assert merge_body(rest, request) == "hello"
  end

  test "CONNECT accepts a headerless response with optional or streamed responses enabled" do
    for opts <- [[optional_responses: [:status_reason]], [stream_headers: true]] do
      {origin_port, _ref} = start_tls_origin()
      {proxy_port, _ref} = start_connect_proxy("HTTP/1.1 200 Connection established\r\n\r\n")

      assert {:ok, conn} =
               HTTP.connect(:https, "localhost", origin_port,
                 proxy: {:http, "localhost", proxy_port, opts},
                 transport_opts: [verify: :verify_none]
               )

      assert {:ok, conn, _ref} = HTTP.request(conn, "GET", "/", [], nil)
      assert {:ok, conn, _responses} = receive_stream(conn)
      HTTP.close(conn)
    end
  end

  test "invalid optional responses raise and close the proxy socket" do
    {:ok, listener} = :gen_tcp.listen(0, active: false)
    {:ok, port} = :inet.port(listener)

    assert_raise ArgumentError, ~r/invalid :optional_responses/, fn ->
      HTTP.connect(:https, "localhost", 443,
        proxy: {:http, "localhost", port, [optional_responses: [:invalid], tunnel_timeout: 100]}
      )
    end

    assert {:ok, socket} = :gen_tcp.accept(listener, 1000)
    assert {:error, :closed} = :gen_tcp.recv(socket, 0, 1000)
  end

  test "closes the tunnel when setting up the origin connection raises" do
    {:ok, listener} = :gen_tcp.listen(0, active: false)
    {:ok, origin_port} = :inet.port(listener)

    for {error, address, opts} <- [
          {ArgumentError, {127, 0, 0, 1}, []},
          {CaseClauseError, "localhost", [protocols: []]},
          {File.Error, "localhost", [transport_opts: [cacertfile: "missing-ca.pem"]]}
        ] do
      {proxy_port, _ref} = start_connect_proxy("HTTP/1.1 200 OK\r\n\r\n")

      assert_raise error, fn ->
        HTTP.connect(
          :https,
          address,
          origin_port,
          [proxy: {:http, "localhost", proxy_port, []}] ++ opts
        )
      end

      assert {:ok, socket} = :gen_tcp.accept(listener, 1000)
      assert {:error, :closed} = :gen_tcp.recv(socket, 0, 1000)
    end
  end

  test "a proxy that stalls the CONNECT response yields a tunnel timeout error" do
    proxy_port = start_silent_proxy()

    assert {:error, %Mint.HTTPError{reason: {:proxy, :tunnel_timeout}}} =
             HTTP.connect(:https, "localhost", 443,
               proxy: {:http, "localhost", proxy_port, [tunnel_timeout: 50]}
             )
  end

  test "an already-elapsed tunnel deadline yields a tunnel timeout error instead of crashing" do
    proxy_port = start_silent_proxy()

    assert {:error, %Mint.HTTPError{reason: {:proxy, :tunnel_timeout}}} =
             HTTP.connect(:https, "localhost", 443,
               proxy: {:http, "localhost", proxy_port, [tunnel_timeout: -1]}
             )
  end

  test "IPv6 address targets produce a bracketed CONNECT authority" do
    {proxy_port, proxy_ref} = start_capturing_proxy()

    assert {:error, _reason} =
             HTTP.connect(:https, "::1", 443, proxy: {:http, "localhost", proxy_port, []})

    assert_receive {^proxy_ref, :connect, head}, 2000
    assert head =~ "CONNECT [::1]:443 HTTP/1.1\r\n"
  end

  test "the zone ID of an IPv6 address target is left out of the CONNECT authority" do
    for address <- ["fe80::1%eth0", "fe80::1%25eth0"] do
      {proxy_port, proxy_ref} = start_capturing_proxy()

      assert {:error, _reason} =
               HTTP.connect(:https, address, 443, proxy: {:http, "localhost", proxy_port, []})

      assert_receive {^proxy_ref, :connect, head}, 2000
      assert head =~ "CONNECT [fe80::1]:443 HTTP/1.1\r\n"
      assert host_header(head) == "host: [fe80::1]:443"
    end
  end

  test "the CONNECT authority and Host header use the address, not the :hostname identity" do
    {proxy_port, proxy_ref} = start_capturing_proxy()

    assert {:error, _reason} =
             HTTP.connect(:https, "93.184.216.34", 443,
               hostname: "example.com",
               proxy: {:http, "localhost", proxy_port, []}
             )

    assert_receive {^proxy_ref, :connect, head}, 2000
    assert head =~ "CONNECT 93.184.216.34:443 HTTP/1.1\r\n"
    assert host_header(head) == "host: 93.184.216.34:443"
    refute head =~ "example.com"
  end

  test "a caller-supplied host header in :proxy_headers is not overridden" do
    {proxy_port, proxy_ref} = start_capturing_proxy()

    assert {:error, _reason} =
             HTTP.connect(:https, "example.com", 443,
               proxy: {:http, "localhost", proxy_port, []},
               proxy_headers: [{"host", "other.example"}]
             )

    assert_receive {^proxy_ref, :connect, head}, 2000
    assert host_header(head) == "host: other.example"
  end

  test ":inet tuple addresses are formatted in the CONNECT authority" do
    {proxy_port, proxy_ref} = start_capturing_proxy()

    assert {:error, _reason} =
             HTTP.connect(:https, {127, 0, 0, 1}, 443,
               hostname: "localhost",
               proxy: {:http, "localhost", proxy_port, []}
             )

    assert_receive {^proxy_ref, :connect, head}, 2000
    assert head =~ "CONNECT 127.0.0.1:443 HTTP/1.1\r\n"
  end

  test "IPv6 tuple addresses produce a bracketed CONNECT authority" do
    {proxy_port, proxy_ref} = start_capturing_proxy()

    assert {:error, _reason} =
             HTTP.connect(:https, {0, 0, 0, 0, 0, 0, 0, 1}, 443,
               hostname: "localhost",
               proxy: {:http, "localhost", proxy_port, []}
             )

    assert_receive {^proxy_ref, :connect, head}, 2000
    assert head =~ "CONNECT [::1]:443 HTTP/1.1\r\n"
  end

  test "a host containing a URI delimiter is rejected without connecting to the proxy" do
    {:ok, listen_socket} =
      :gen_tcp.listen(0, mode: :binary, packet: :raw, active: false, reuseaddr: true)

    {:ok, proxy_port} = :inet.port(listen_socket)

    for host <- [
          "internal.test#.allowed.test",
          "internal.test:22/.allowed.test",
          "user@internal.test",
          "internal.test?.allowed.test",
          "httpbin:80.allowed.test"
        ] do
      assert {:error, %Mint.HTTPError{reason: {:proxy, {:invalid_request_target, authority}}}} =
               HTTP.connect(:https, host, 443, proxy: {:http, "localhost", proxy_port, []})

      assert authority == "#{host}:443"
    end

    assert {:error, :timeout} = :gen_tcp.accept(listen_socket, 100)
  end

  test "the tunnel TLS session verifies the certificate against the :hostname identity" do
    %{server_config: server_config, client_config: client_config} =
      Mint.TestCertificates.pkix_test_chain()

    {origin_port, origin_ref} = start_tls_origin(server_config)
    {proxy_port, proxy_ref} = start_connect_proxy("HTTP/1.1 200 OK\r\n\r\n")

    assert {:ok, conn} =
             HTTP.connect(:https, "127.0.0.1", origin_port,
               hostname: "localhost",
               proxy: {:http, "localhost", proxy_port, []},
               transport_opts: [cacerts: client_config[:cacerts]]
             )

    assert_receive {^proxy_ref, :connect, head}, 2000
    assert head =~ "CONNECT 127.0.0.1:#{origin_port} HTTP/1.1\r\n"

    assert {:ok, conn, request} = HTTP.request(conn, "GET", "/", [], nil)

    assert_receive {^origin_ref, :request, origin_head}, 2000
    assert host_header(origin_head) == "host: localhost:#{origin_port}"

    assert {:ok, _conn, responses} = receive_stream(conn)
    assert [{:status, ^request, 200}, {:headers, ^request, _headers} | rest] = responses
    assert merge_body(rest, request) == "hello"
  end

  @tag :capture_log
  test "certificate verification fails when the :hostname identity does not match" do
    %{server_config: server_config, client_config: client_config} =
      Mint.TestCertificates.pkix_test_chain()

    {origin_port, _origin_ref} = start_tls_origin(server_config)
    {proxy_port, _proxy_ref} = start_connect_proxy("HTTP/1.1 200 OK\r\n\r\n")

    assert {:error, %Mint.TransportError{}} =
             HTTP.connect(:https, "127.0.0.1", origin_port,
               hostname: "wrong.example",
               proxy: {:http, "localhost", proxy_port, []},
               transport_opts: [cacerts: client_config[:cacerts]]
             )
  end

  # Starts a one-shot CONNECT proxy that accepts a single connection, reports
  # the raw CONNECT request head to the test process, replies with the given
  # response, and then blindly relays bytes to the requested host.
  defp start_connect_proxy(connect_response) do
    test_pid = self()
    ref = make_ref()

    {:ok, listen_socket} =
      :gen_tcp.listen(0, mode: :binary, packet: :raw, active: false, reuseaddr: true)

    {:ok, port} = :inet.port(listen_socket)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listen_socket)
      head = recv_request_head(socket)
      send(test_pid, {ref, :connect, head})

      [request_line, _rest] = String.split(head, "\r\n", parts: 2)
      ["CONNECT", authority, _version] = String.split(request_line, " ")
      [host, origin_port] = String.split(authority, ":")

      {:ok, origin_socket} =
        :gen_tcp.connect(String.to_charlist(host), String.to_integer(origin_port),
          mode: :binary,
          active: true
        )

      :ok = :gen_tcp.send(socket, connect_response)
      :ok = :inet.setopts(socket, active: true)
      relay(socket, origin_socket)
    end)

    {port, ref}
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

  # Starts a one-shot server that accepts a single connection, reports the raw
  # request head to the test process, and closes the connection.
  defp start_capturing_proxy do
    test_pid = self()
    ref = make_ref()

    {:ok, listen_socket} =
      :gen_tcp.listen(0, mode: :binary, packet: :raw, active: false, reuseaddr: true)

    {:ok, port} = :inet.port(listen_socket)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listen_socket)
      send(test_pid, {ref, :connect, recv_request_head(socket)})
      :gen_tcp.close(socket)
      :gen_tcp.close(listen_socket)
    end)

    {port, ref}
  end

  defp start_tls_origin(ssl_opts \\ @cert_opts) do
    test_pid = self()
    ref = make_ref()
    socket_opts = [mode: :binary, packet: :raw, active: false, reuseaddr: true]
    {:ok, listen_socket} = :ssl.listen(0, socket_opts ++ ssl_opts)
    {:ok, {_address, port}} = :ssl.sockname(listen_socket)

    spawn_link(fn ->
      {:ok, socket} = :ssl.transport_accept(listen_socket)

      case :ssl.handshake(socket, 10_000) do
        {:ok, socket} ->
          send(test_pid, {ref, :request, recv_ssl_request_head(socket)})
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

  defp recv_request_head(socket, buffer \\ "") do
    if String.contains?(buffer, "\r\n\r\n") do
      buffer
    else
      {:ok, data} = :gen_tcp.recv(socket, 0, 2000)
      recv_request_head(socket, buffer <> data)
    end
  end

  defp recv_ssl_request_head(socket, buffer \\ "") do
    if String.contains?(buffer, "\r\n\r\n") do
      buffer
    else
      {:ok, data} = :ssl.recv(socket, 0, 2000)
      recv_ssl_request_head(socket, buffer <> data)
    end
  end

  defp host_header(head) do
    head
    |> String.split("\r\n")
    |> Enum.find(&(&1 |> String.downcase() |> String.starts_with?("host:")))
    |> String.downcase()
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
