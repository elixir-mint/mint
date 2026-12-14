defmodule Mint.HTTPTest do
  use ExUnit.Case, async: true
  doctest Mint.HTTP

  alias Mint.{HTTP, HTTP1.TestServer}

  setup do
    {:ok, port, server_ref} = TestServer.start()
    assert {:ok, conn} = HTTP.connect(:http, "localhost", port)
    assert_receive {^server_ref, server_socket}

    [conn: conn, server_socket: server_socket]
  end

  test "initiate/5 closes the socket on protocol selection errors", %{server_socket: socket} do
    for {result, reason} <- [
          {{:ok, "other"}, {:bad_alpn_protocol, "other"}},
          {{:error, %Mint.TransportError{reason: :closed}}, :closed}
        ] do
      TransportMock
      |> Mox.expect(:negotiated_protocol, fn ^socket -> result end)
      |> Mox.expect(:close, fn ^socket -> :ok end)

      assert {:error, %Mint.TransportError{reason: ^reason}} =
               HTTP.initiate(TransportMock, socket, "localhost", 443, [])

      Mox.verify!(TransportMock)
    end
  end

  describe "request_body_window/2" do
    test "returns :infinity for an HTTP/1 streaming request", %{conn: conn} do
      {:ok, conn, ref} = HTTP.request(conn, "GET", "/", [], :stream)
      assert HTTP.request_body_window(conn, ref) == :infinity
    end

    test "raises ArgumentError for an unknown request ref", %{conn: conn} do
      assert_raise ArgumentError, fn ->
        HTTP.request_body_window(conn, make_ref())
      end
    end
  end
end
