defmodule Mint.HTTP2Test do
  use ExUnit.Case, async: true

  import Mint.HTTP2.Frame, except: [inspect: 1]
  import ExUnit.CaptureLog
  import Mox

  alias Mint.{
    Core.Transport,
    HTTPError,
    HTTP2,
    HTTP2.Frame,
    HTTP2.TestServer,
    TransportError
  }

  require Mint.HTTP

  @moduletag :capture_log

  @recv_timeout 300
  @server_pdict_key {__MODULE__, :http2_test_server}

  setup :start_server_async
  setup :maybe_change_default_scheme_port
  setup :start_connection
  setup :maybe_set_transport_mock

  defmacrop assert_recv_frames([]) do
    quote do
      receive do
        {:ssl, _socket, data} ->
          result = Mint.HTTP2.Frame.decode_next(data)
          flunk("Expected no frames, but got data that decodes to: #{inspect(result)}")
      after
        100 -> :ok
      end
    end
  end

  defmacrop assert_recv_frames(frames) when is_list(frames) do
    quote do: unquote(frames) = recv_next_frames(unquote(length(frames)))
  end

  defmacrop assert_http2_error(error, expected_reason) do
    quote do
      error = unquote(error)

      assert %HTTPError{reason: unquote(expected_reason)} = error

      message = Exception.message(error)
      refute message =~ "got FunctionClauseError"
      assert message != inspect(error.reason)
    end
  end

  defmacrop assert_transport_error(error, expected_reason) do
    quote do
      error = unquote(error)

      assert %TransportError{reason: unquote(expected_reason)} = error

      message = Exception.message(error)
      refute message =~ "got FunctionClauseError"
      assert message != inspect(error.reason)
    end
  end

  describe "Mint.HTTP.is_connection_message/2" do
    test "the guard works with HTTP2 connections", %{conn: conn} do
      import Mint.HTTP, only: [is_connection_message: 2]

      assert is_connection_message(conn, {:tcp, conn.socket, "foo"}) == true
      assert is_connection_message(conn, {:tcp_closed, conn.socket}) == true
      assert is_connection_message(conn, {:tcp_error, conn.socket, :nxdomain}) == true

      assert is_connection_message(conn, {:tcp, :not_a_socket, "foo"}) == false
      assert is_connection_message(conn, {:tcp_closed, :not_a_socket}) == false

      assert is_connection_message(_conn = %HTTP2{}, {:tcp, conn.socket, "foo"}) == false

      # If the first argument is not a connection struct, we return false.
      assert is_connection_message(%{socket: conn.socket}, {:tcp, conn.socket, "foo"}) == false
      assert is_connection_message(%URI{}, {:tcp, conn.socket, "foo"}) == false
    end
  end

  describe "performing the initial handshake" do
    @tag :no_connection
    test "client deals with server sending GOAWAY as the first frame",
         %{server_port: port, server_socket_task: server_socket_task} do
      assert {:ok, %HTTP2{} = conn} =
               HTTP2.connect(:https, "localhost", port,
                 transport_opts: [verify: :verify_none],
                 mode: :passive
               )

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert :ok = TestServer.perform_http2_handshake(server_socket)
      # :ok = :ssl.setopts(server_socket, active: true)

      frame = goaway(last_stream_id: 0, error_code: :internal_error, debug_data: "Some error")
      :ok = :ssl.send(server_socket, [Frame.encode(frame)])

      # :ping ->
      #   frame = ping(opaque_data: :binary.copy(<<0>>, 8))
      #   :ok = :ssl.send(server_socket, [Frame.encode(frame)])
      #   conn

      assert {:error, conn, error, _responses = []} = HTTP2.recv(conn, 0, 1000)
      assert_http2_error error, {:server_closed_connection, :internal_error, "Some error"}
      refute HTTP2.open?(conn)

      assert {:ok, conn, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})

      assert {:error, _conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :goaway
    end

    @tag :no_connection
    test "client closes the socket when the server sends GOAWAY as the first frame",
         %{server_port: port, server_socket_task: server_socket_task} do
      assert {:ok, %HTTP2{} = conn} =
               HTTP2.connect(:https, "localhost", port,
                 transport_opts: [verify: :verify_none],
                 mode: :passive
               )

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert :ok = TestServer.perform_http2_handshake(server_socket)

      frame = goaway(last_stream_id: 0, error_code: :no_error, debug_data: "")
      :ok = :ssl.send(server_socket, [Frame.encode(frame)])

      assert {:error, conn, error, []} = HTTP2.recv(conn, 0, 1000)
      assert_http2_error error, {:server_closed_connection, :no_error, ""}

      assert {:error, :closed} = conn |> HTTP2.get_socket() |> :ssl.connection_information()
    end

    @tag :no_connection
    test "client deals with server sending PING as the first frame",
         %{server_port: port, server_socket_task: server_socket_task} do
      assert {:ok, %HTTP2{} = conn} =
               HTTP2.connect(:https, "localhost", port,
                 transport_opts: [verify: :verify_none],
                 mode: :passive
               )

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert :ok = TestServer.perform_http2_handshake(server_socket)

      frame = ping(opaque_data: :binary.copy(<<0>>, 8))
      :ok = :ssl.send(server_socket, [Frame.encode(frame)])

      assert {:error, conn, error, _responses = []} = HTTP2.recv(conn, 0, 1000)
      assert_http2_error error, {:protocol_error, "received invalid frame ping during handshake"}
      refute HTTP2.open?(conn)
    end

    @tag :no_connection
    test "client deals with server sending a frame of unknown type as the first frame",
         %{server_port: port, server_socket_task: server_socket_task} do
      assert {:ok, %HTTP2{} = conn} =
               HTTP2.connect(:https, "localhost", port,
                 transport_opts: [verify: :verify_none],
                 mode: :passive
               )

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert :ok = TestServer.perform_http2_handshake(server_socket)

      :ok = :ssl.send(server_socket, HTTP2.Frame.encode_raw(0x0C, 0, 0, <<0, 3, "foo">>))

      assert {:error, conn, error, _responses = []} = HTTP2.recv(conn, 0, 1000)

      assert_http2_error error,
                         {:protocol_error, "received invalid frame unknown during handshake"}

      refute HTTP2.open?(conn)
    end

    @tag :no_connection
    test "handshaking?/1 is true until the server's SETTINGS frame arrives",
         %{server_port: port, server_socket_task: server_socket_task} do
      assert {:ok, %HTTP2{} = conn} =
               HTTP2.connect(:https, "localhost", port,
                 transport_opts: [verify: :verify_none],
                 mode: :passive
               )

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert :ok = TestServer.perform_http2_handshake(server_socket)
      assert HTTP2.handshaking?(conn)

      :ok = :ssl.send(server_socket, Frame.encode(settings(params: [])))

      assert {:ok, %HTTP2{} = conn, []} = HTTP2.recv(conn, 0, 1000)
      refute HTTP2.handshaking?(conn)
      assert HTTP2.open?(conn)
    end
  end

  describe "oversized frames" do
    for mode <- [:active, :passive] do
      @tag connect_options: [mode: mode]
      test "rejects a split header without a payload in #{mode} mode", %{conn: conn} do
        receive_data = fn conn, data ->
          case conn.mode do
            :active ->
              HTTP2.stream(conn, {:ssl, conn.socket, data})

            :passive ->
              :ok = :ssl.send(server_get_socket(), data)
              HTTP2.recv(conn, 0, @recv_timeout)
          end
        end

        <<first::binary-size(8), last::binary>> = <<16_777_215::24, 0, 0, 0::1, 1::31>>

        assert {:ok, conn, []} = receive_data.(conn, first)
        assert conn.buffer == first

        assert {:error, conn, error, []} = receive_data.(conn, last)
        debug_data = "frame payload exceeds connection's max frame size"
        assert_http2_error error, {:frame_size_error, ^debug_data}
        refute HTTP2.open?(conn)

        assert_recv_frames [goaway(error_code: :frame_size_error, debug_data: ^debug_data)]
      end
    end
  end

  describe "set_window_size/3" do
    @describetag connect_options: [connection_window_size: 65_535]

    test "bumps the connection-level receive window by sending WINDOW_UPDATE on stream 0",
         %{conn: conn} do
      assert HTTP2.get_window_size(conn, :connection) == 65_535
      assert conn.receive_window_size == 65_535
      assert conn.receive_window_remaining == 65_535

      assert {:ok, conn} = HTTP2.set_window_size(conn, :connection, 1_000_000)

      assert conn.receive_window_size == 1_000_000
      assert conn.receive_window_remaining == 1_000_000

      assert_recv_frames [
        window_update(stream_id: 0, window_size_increment: 934_465)
      ]
    end

    test "bumps a per-stream receive window by sending WINDOW_UPDATE on that stream",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      current = conn.streams[stream_id].receive_window_size
      assert conn.streams[stream_id].receive_window_remaining == current

      assert {:ok, conn} = HTTP2.set_window_size(conn, {:request, ref}, current + 10_000)

      assert conn.streams[stream_id].receive_window_size == current + 10_000
      assert conn.streams[stream_id].receive_window_remaining == current + 10_000

      assert_recv_frames [
        window_update(stream_id: ^stream_id, window_size_increment: 10_000)
      ]
    end

    test "uses acknowledged client initial_window_size when bumping an open stream",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, conn} = HTTP2.put_settings(conn, initial_window_size: 1_000)
      assert_recv_frames [settings(params: [initial_window_size: 1_000])]

      assert {:ok, conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      assert conn.streams[stream_id].receive_window_size == 1_000

      assert {:ok, conn} = HTTP2.set_window_size(conn, {:request, ref}, 10_000)

      assert conn.streams[stream_id].receive_window_size == 10_000

      assert_recv_frames [
        window_update(stream_id: ^stream_id, window_size_increment: 9_000)
      ]
    end

    test "is a no-op when the new size equals the current size", %{conn: conn} do
      assert {:ok, ^conn} = HTTP2.set_window_size(conn, :connection, 65_535)

      # Nothing should have gone out on the wire.
      assert_recv_frames []
    end

    test "returns an error when attempting to shrink the connection window", %{conn: conn} do
      {:ok, conn} = HTTP2.set_window_size(conn, :connection, 1_000_000)
      assert_recv_frames [window_update(stream_id: 0)]

      assert {:error, ^conn, error} = HTTP2.set_window_size(conn, :connection, 500_000)

      assert_http2_error error, {:window_size_too_small, 1_000_000, 500_000}

      # No WINDOW_UPDATE was sent for the invalid call.
      assert_recv_frames []
    end

    test "returns an error when attempting to shrink a stream window", %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      current = conn.streams[stream_id].receive_window_size
      after_grow = current + 10_000
      shrink_target = current + 5_000

      {:ok, conn} = HTTP2.set_window_size(conn, {:request, ref}, after_grow)
      assert_recv_frames [window_update(stream_id: ^stream_id)]

      assert {:error, ^conn, error} =
               HTTP2.set_window_size(conn, {:request, ref}, shrink_target)

      assert_http2_error error, {:window_size_too_small, ^after_grow, ^shrink_target}
    end

    test "returns an error for an unknown request ref", %{conn: conn} do
      fake_ref = make_ref()

      assert {:error, ^conn, error} = HTTP2.set_window_size(conn, {:request, fake_ref}, 1_000_000)

      assert_http2_error error, {:unknown_request_to_stream, ^fake_ref}
    end

    test "raises on out-of-range new_size", %{conn: conn} do
      assert_raise ArgumentError, ~r/1\.\.2147483647/, fn ->
        HTTP2.set_window_size(conn, :connection, 0)
      end

      assert_raise ArgumentError, ~r/1\.\.2147483647/, fn ->
        HTTP2.set_window_size(conn, :connection, 3_000_000_000)
      end

      assert_raise ArgumentError, ~r/1\.\.2147483647/, fn ->
        HTTP2.set_window_size(conn, :connection, :nope)
      end
    end
  end

  describe "open?/1" do
    test "returns true if the state is :open or :handshaking", %{conn: conn} do
      assert HTTP2.open?(%{conn | state: :open})
      assert HTTP2.open?(%{conn | state: :handshaking})
    end
  end

  describe "connect/4" do
    @describetag :no_connection

    test "raises an error if the :log option is not a boolean and closes the socket",
         %{server_port: port, server_socket_task: server_socket_task} do
      message = "the :log option must be a boolean, got: \"not a boolean\""

      assert_raise ArgumentError, message, fn ->
        HTTP2.connect(:https, "localhost", port,
          log: "not a boolean",
          transport_opts: [verify: :verify_none]
        )
      end

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert {:error, :closed} = :ssl.recv(server_socket, 0, 1000)
    end

    test "raises an error if the :mode option is not :active or :passive and closes the socket",
         %{server_port: port, server_socket_task: server_socket_task} do
      message = "the :mode option must be either :active or :passive, got: :invalid"

      assert_raise ArgumentError, message, fn ->
        HTTP2.connect(:https, "localhost", port,
          mode: :invalid,
          transport_opts: [verify: :verify_none]
        )
      end

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert {:error, :closed} = :ssl.recv(server_socket, 0, 1000)
    end

    test "raises an error if the client :max_header_list_size setting is :infinity " <>
           "and closes the socket",
         %{server_port: port, server_socket_task: server_socket_task} do
      message = ":max_header_list_size must be an integer, got: :infinity"

      assert_raise ArgumentError, message, fn ->
        HTTP2.connect(:https, "localhost", port,
          client_settings: [max_header_list_size: :infinity],
          transport_opts: [verify: :verify_none]
        )
      end

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert {:error, :closed} = :ssl.recv(server_socket, 0, 1000)
    end

    test "raises an error if the client settings aren't a keyword list and closes the socket",
         %{server_port: port, server_socket_task: server_socket_task} do
      assert_raise ArgumentError, "settings must be a keyword list", fn ->
        HTTP2.connect(:https, "localhost", port,
          client_settings: %{initial_window_size: 100_000},
          transport_opts: [verify: :verify_none]
        )
      end

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert {:error, :closed} = :ssl.recv(server_socket, 0, 1000)
    end

    test "closes the transport socket if anything goes wrong during the setup",
         %{server_port: port} do
      {:ok, socket} = :ssl.connect(~c"localhost", port, verify: :verify_none)

      TransportMock
      |> expect(:getopts, fn ^socket, _opts -> {:error, Transport.SSL.wrap_error(:einval)} end)
      |> expect(:close, fn ^socket -> :ok end)

      assert {:error, error} = HTTP2.initiate(TransportMock, socket, "localhost", port, [])
      assert_transport_error error, :einval
    end

    test "bubbles up errors returned by negotiate/4" do
      assert {:error, error} = HTTP2.connect(:http, "localhost", 65_535)
      assert_transport_error error, :econnrefused
    end
  end

  describe "handling unknown frames from the server" do
    test "handle origin frame from the server", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      origin_payload =
        Base.decode16!("001c68747470733a2f2f6472616e642e636c6f7564666c6172652e636f6d",
          case: :lower
        )

      frame = HTTP2.Frame.encode_raw(12, 0, 0, origin_payload)

      {:ok, conn, responses} =
        HTTP2.stream(
          conn,
          {:ssl, conn.socket, IO.iodata_to_binary(frame)}
        )

      assert responses == []

      hbf = server_encode_headers([{":status", "200"}])

      assert {:ok, %HTTP2{} = _conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, []},
               {:done, ref}
             ]

      assert HTTP2.open?(conn)
    end
  end

  describe "stream/2 with unknown messages or error messages" do
    test "unknown message", %{conn: conn} do
      assert HTTP2.stream(conn, :unknown_message) == :unknown
    end

    test "socket error messages are treated as errors", %{conn: conn} do
      message = {:ssl_error, conn.socket, :etimeout}

      assert {:error, %HTTP2{} = conn, %TransportError{reason: :etimeout}, []} =
               HTTP2.stream(conn, message)

      refute HTTP2.open?(conn)
    end
  end

  describe "closed streams" do
    for phase <- [:before_the_headers, :during_the_body] do
      test "RST_STREAM with NO_ERROR #{phase} is an error", %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        conn =
          if unquote(phase) == :during_the_body do
            assert {:ok, %HTTP2{} = conn,
                    [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "x"}]} =
                     stream_frames(conn, [
                       {:headers, stream_id, [{":status", "200"}, {"content-length", "5"}],
                        [:end_headers]},
                       data(stream_id: stream_id, data: "x")
                     ])

            conn
          else
            conn
          end

        assert {:ok, %HTTP2{} = conn, [{:error, ^ref, error}]} =
                 stream_frames(conn, [rst_stream(stream_id: stream_id, error_code: :no_error)])

        assert_http2_error error, {:server_closed_request, :no_error}
        refute Map.has_key?(conn.streams, stream_id)
        assert HTTP2.open?(conn)
      end
    end

    test "server closes a stream with RST_STREAM", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 rst_stream(stream_id: stream_id, error_code: :protocol_error)
               ])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, {:server_closed_request, :protocol_error}

      assert HTTP2.open?(conn)
    end

    test "when server sends frames after sending RST_STREAM, they are ignored",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 rst_stream(stream_id: stream_id, error_code: :cancel),
                 {:headers, stream_id, [{":status", "200"}], [:end_headers, :end_stream]}
               ])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, {:server_closed_request, :cancel}

      assert HTTP2.open?(conn)
    end

    test "client closes a stream with cancel_request/2", %{conn: conn} do
      {conn, ref} = open_request(conn)
      {:ok, conn} = HTTP2.cancel_request(conn, ref)

      assert_recv_frames [
        headers(stream_id: stream_id),
        rst_stream(stream_id: stream_id, error_code: :cancel)
      ]

      # If the server replies next, we ignore the replies.
      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: "hello", flags: set_flags(:data, [:end_stream]))
               ])

      assert HTTP2.open?(conn)
    end

    @tag :with_transport_mock
    test "cancel_request/2 bubbles up errors", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref} = open_request(conn)

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:einval)}
      end)

      assert {:error, %HTTP2{} = conn, error} = HTTP2.cancel_request(conn, ref)
      assert_transport_error error, :einval
      assert HTTP2.open?(conn)
    end

    test "client closes a non-existent request with cancel_request/2", %{conn: conn} do
      assert {:ok, ^conn} = HTTP2.cancel_request(conn, make_ref())
    end

    test "receiving a RST_STREAM on a closed stream is ignored", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:done, ^ref}] = responses

      assert Enum.empty?(conn.streams)

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 rst_stream(stream_id: stream_id, error_code: :no_error),
                 rst_stream(stream_id: stream_id, error_code: :no_error)
               ])

      assert HTTP2.open?(conn)
    end

    test "doesn't send RST_STREAM when stream is declared ended in both sides", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert conn.streams[stream_id].state == :half_closed_local

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:done, ^ref}] = responses

      assert_recv_frames([])
      assert is_nil(conn.streams[stream_id])
      assert HTTP2.open?(conn)
    end
  end

  describe "stream state transitions" do
    test "if client receives HEADERS after receiving a END_STREAM flag, it ignores it",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers, :end_stream]},
                 {:headers, stream_id, [{":status", "200"}], [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:done, ^ref}] = responses

      assert HTTP2.open?(conn)
    end

    test "if client receives DATA after receiving a END_STREAM flag, it ignores it",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers, :end_stream]},
                 data(stream_id: stream_id, data: "hello", flags: set_flags(:data, [:end_stream]))
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:done, ^ref}] = responses

      assert HTTP2.open?(conn)
    end
  end

  describe "server closes the connection" do
    test "with GOAWAY with :protocol_error", %{conn: conn} do
      {conn, _ref} = open_request(conn)
      {conn, ref1} = open_request(conn)
      {conn, ref2} = open_request(conn)

      assert_recv_frames [headers(stream_id: first_stream_id), headers(), headers()]

      assert {:error, %HTTP2{} = conn, error, responses} =
               stream_frames(conn, [
                 goaway(
                   last_stream_id: first_stream_id,
                   error_code: :protocol_error,
                   debug_data: "debug data"
                 )
               ])

      assert_http2_error error, {
        :server_closed_connection,
        :protocol_error,
        "debug data"
      }

      assert [{:error, server_ref1, error1}, {:error, server_ref2, error2}] = responses
      assert MapSet.new([server_ref1, server_ref2]) == MapSet.new([ref1, ref2])

      assert_http2_error error1, :unprocessed
      assert_http2_error error2, :unprocessed

      assert HTTP2.open_request_count(conn) == 1

      refute HTTP2.open?(conn, :write)
      assert HTTP2.open?(conn, :read)
    end

    test "responses before a GOAWAY error are returned in order", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:error, %HTTP2{}, error, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: server_encode_headers([{":status", "200"}]),
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "hello", flags: set_flags(:data, [])),
                 goaway(last_stream_id: stream_id, error_code: :protocol_error, debug_data: "")
               ])

      assert_http2_error error, {:server_closed_connection, :protocol_error, ""}

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:data, ^ref, "hello"}] = responses
    end

    test "with GOAWAY with :no_error and responses after the GOAWAY frame", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 goaway(last_stream_id: stream_id, error_code: :no_error, debug_data: ""),
                 headers(
                   stream_id: stream_id,
                   hbf: server_encode_headers([{":status", "200"}]),
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "hello", flags: set_flags(:data, [:end_stream]))
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:data, ^ref, "hello"}, {:done, ^ref}] =
               responses

      # The body leaves the receive windows above the refill threshold and the
      # stream is closed on both sides, so there's nothing to send.
      assert_recv_frames []

      assert HTTP2.open_request_count(conn) == 0

      refute HTTP2.open?(conn, :write)
      assert HTTP2.open?(conn, :read)
    end

    @tag connect_options: [
           connection_window_size: 100_000,
           receive_window_update_threshold: 40_000,
           client_settings: [initial_window_size: 100_000]
         ]
    test "with GOAWAY with :no_error the client keeps refilling the receive windows",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..6, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 goaway(last_stream_id: stream_id, error_code: :no_error, debug_data: ""),
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []} | _data] = responses

      assert_recv_frames [
        window_update(stream_id: 0, window_size_increment: 60_000),
        window_update(stream_id: ^stream_id, window_size_increment: 60_000)
      ]

      assert {:ok, %HTTP2{} = conn, [{:data, ^ref, ^chunk}, {:done, ^ref}]} =
               stream_frames(conn, [
                 data(stream_id: stream_id, data: chunk, flags: set_flags(:data, [:end_stream]))
               ])

      assert HTTP2.open_request_count(conn) == 0
    end

    test "with GOAWAY with :no_error the client still resets streams", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 goaway(last_stream_id: stream_id, error_code: :no_error, debug_data: ""),
                 {:headers, stream_id, [{":status", "200"}, {"content-length", "1"}],
                  [:end_headers]},
                 data(stream_id: stream_id, data: "hi", flags: set_flags(:data, []))
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, _debug_data}

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open_request_count(conn) == 0
    end

    @tag :with_transport_mock
    @tag connect_options: [
           connection_window_size: 100_000,
           receive_window_update_threshold: 40_000,
           client_settings: [initial_window_size: 100_000]
         ]
    test "with GOAWAY with :no_error a WINDOW_UPDATE that fails to send keeps the response",
         %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..5, do: data(stream_id: stream_id, data: chunk)
      last_frame = data(stream_id: stream_id, data: chunk, flags: set_flags(:data, [:end_stream]))

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(
                 conn,
                 [
                   goaway(last_stream_id: stream_id, error_code: :no_error, debug_data: ""),
                   {:headers, stream_id, [{":status", "200"}], [:end_headers]}
                 ] ++ frames ++ [last_frame]
               )

      assert [{:status, ^ref, 200}, {:headers, ^ref, []} | rest] = responses
      assert rest == List.duplicate({:data, ref, chunk}, 6) ++ [{:done, ref}]

      assert HTTP2.open?(conn, :read)
      assert HTTP2.open_request_count(conn) == 0
    end

    @tag :with_transport_mock
    test "with GOAWAY with :no_error a RST_STREAM that fails to send keeps the response",
         %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 goaway(last_stream_id: stream_id, error_code: :no_error, debug_data: ""),
                 {:headers, stream_id, [{":status", "200"}, {"content-length", "1"}],
                  [:end_headers]},
                 data(stream_id: stream_id, data: "hi", flags: set_flags(:data, []))
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, _debug_data}

      assert HTTP2.open?(conn, :read)
      assert HTTP2.open_request_count(conn) == 0
    end

    @tag :with_transport_mock
    @tag connect_options: [
           connection_window_size: 100_000,
           receive_window_update_threshold: 40_000,
           client_settings: [initial_window_size: 100_000]
         ]
    test "with GOAWAY with an error code a WINDOW_UPDATE that fails to send still returns the error",
         %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..6, do: data(stream_id: stream_id, data: chunk)

      assert {:error, %HTTP2{} = conn, error, responses} =
               stream_frames(
                 conn,
                 [
                   goaway(
                     last_stream_id: stream_id,
                     error_code: :internal_error,
                     debug_data: "x"
                   ),
                   {:headers, stream_id, [{":status", "200"}], [:end_headers]}
                 ] ++ frames
               )

      assert_http2_error error, {:server_closed_connection, :internal_error, "x"}
      assert [{:status, ^ref, 200}, {:headers, ^ref, []} | rest] = responses
      assert rest == List.duplicate({:data, ref, chunk}, 6)

      assert HTTP2.open_request_count(conn) == 1
    end

    @tag :with_transport_mock
    @tag connect_options: [
           connection_window_size: 100_000,
           receive_window_update_threshold: 40_000,
           client_settings: [initial_window_size: 100_000]
         ]
    test "with GOAWAY with :no_error and a WINDOW_UPDATE that fails to send, the closed socket " <>
           "is reported for the streams still open",
         %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref1} = open_request(conn)
      {conn, _ref2} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id1), headers(stream_id: stream_id2)]

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..5, do: data(stream_id: stream_id1, data: chunk)

      last_frame =
        data(stream_id: stream_id1, data: chunk, flags: set_flags(:data, [:end_stream]))

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(
                 conn,
                 [
                   goaway(last_stream_id: stream_id2, error_code: :no_error, debug_data: ""),
                   {:headers, stream_id1, [{":status", "200"}], [:end_headers]}
                 ] ++ frames ++ [last_frame]
               )

      assert [{:status, ^ref1, 200}, {:headers, ^ref1, []} | rest] = responses
      assert rest == List.duplicate({:data, ref1, chunk}, 6) ++ [{:done, ref1}]
      assert HTTP2.open_request_count(conn) == 1

      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})
      assert_transport_error error, :closed
      refute HTTP2.open?(conn, :read)
    end

    @tag :with_transport_mock
    test "a PING ACK that fails to send keeps the response received after it", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref1} = open_request(conn)
      {conn, _ref2} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id1), headers()]

      assert {:ok, %HTTP2{} = conn, [{:status, ^ref1, 200}, {:headers, ^ref1, []}]} =
               stream_frames(conn, [{:headers, stream_id1, [{":status", "200"}], [:end_headers]}])

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 ping(opaque_data: <<0::64>>),
                 data(
                   stream_id: stream_id1,
                   data: "hello",
                   flags: set_flags(:data, [:end_stream])
                 )
               ])

      assert responses == [{:data, ref1, "hello"}, {:done, ref1}]
      assert HTTP2.open_request_count(conn) == 1

      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})
      assert_transport_error error, :closed
      refute HTTP2.open?(conn, :read)
    end

    @tag :with_transport_mock
    test "a SETTINGS ACK that fails to send keeps the response received after it",
         %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref1} = open_request(conn)
      {conn, _ref2} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id1), headers()]

      assert {:ok, %HTTP2{} = conn, [{:status, ^ref1, 200}, {:headers, ^ref1, []}]} =
               stream_frames(conn, [{:headers, stream_id1, [{":status", "200"}], [:end_headers]}])

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 settings(params: []),
                 data(
                   stream_id: stream_id1,
                   data: "hello",
                   flags: set_flags(:data, [:end_stream])
                 )
               ])

      assert responses == [{:data, ref1, "hello"}, {:done, ref1}]
      assert HTTP2.open_request_count(conn) == 1

      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})
      assert_transport_error error, :closed
      refute HTTP2.open?(conn, :read)
    end

    @tag :with_transport_mock
    @tag connect_options: [
           connection_window_size: 100_000,
           receive_window_update_threshold: 40_000,
           client_settings: [initial_window_size: 100_000]
         ]
    test "a WINDOW_UPDATE that fails to send keeps the response", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref1} = open_request(conn)
      {conn, _ref2} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id1), headers()]

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..5, do: data(stream_id: stream_id1, data: chunk)

      last_frame =
        data(stream_id: stream_id1, data: chunk, flags: set_flags(:data, [:end_stream]))

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(
                 conn,
                 [{:headers, stream_id1, [{":status", "200"}], [:end_headers]}] ++
                   frames ++ [last_frame]
               )

      assert [{:status, ^ref1, 200}, {:headers, ^ref1, []} | rest] = responses
      assert rest == List.duplicate({:data, ref1, chunk}, 6) ++ [{:done, ref1}]
      assert HTTP2.open_request_count(conn) == 1

      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})
      assert_transport_error error, :closed
      refute HTTP2.open?(conn, :read)
    end

    test "with GOAWAY followed by another GOAWAY then the error reason is from the last GOAWAY",
         %{conn: conn} do
      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 goaway(last_stream_id: 1, error_code: :no_error, debug_data: "1"),
                 goaway(last_stream_id: 1, error_code: :flow_control_error, debug_data: "2"),
                 goaway(last_stream_id: 1, error_code: :protocol_error, debug_data: "3")
               ])

      assert_http2_error error, {:server_closed_connection, :protocol_error, "3"}

      refute HTTP2.open?(conn, :write)
      assert HTTP2.open?(conn, :read)
    end

    test "with direct socket close and no in-flight requests", %{conn: conn} do
      assert {:ok, %HTTP2{} = conn, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})
      refute HTTP2.open?(conn)
    end

    test "with direct socket close and in-flight requests", %{conn: conn} do
      {conn, _ref} = open_request(conn)
      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})
      assert %TransportError{reason: :closed} = error
      refute HTTP2.open?(conn)
    end
  end

  describe "closed connection" do
    test "client closes the connection with close/1", %{conn: conn} do
      assert {:ok, conn} = HTTP2.close(conn)

      assert_recv_frames [goaway(error_code: :no_error)]

      refute HTTP2.open?(conn)

      # We can close the connection again and it's a no-op.
      assert {:ok, ^conn} = HTTP2.close(conn)
      refute HTTP2.open?(conn)
    end

    test "close/1 an already closed connection with default inet_backend does not cause error",
         %{conn: conn} do
      assert HTTP2.open?(conn)
      # ignore the returned conn, otherwise transport.close/1 will not be called
      assert {:ok, _conn} = HTTP2.close(conn)
      assert {:ok, conn} = HTTP2.close(conn)
      refute HTTP2.open?(conn)
    end

    @tag :with_transport_mock
    test "close/1 still succeeds if the transport returns an error when sending the GOAWAY frame",
         %{conn: conn} do
      TransportMock
      |> expect(:send, fn _socket, _data -> {:error, Transport.SSL.wrap_error(:timeout)} end)
      |> expect(:close, fn _socket -> :ok end)

      assert {:ok, conn} = HTTP2.close(conn)
      refute HTTP2.open?(conn)
    end

    test "request/5 returns error if the connection is closed",
         %{conn: conn} do
      assert {:error, %HTTP2{} = conn, _error, []} =
               stream_frames(conn, [
                 goaway(
                   stream_id: 0,
                   last_stream_id: 3,
                   error_code: :protocol_error,
                   debug_data: "debug data"
                 )
               ])

      expected_window_size = HTTP2.get_window_size(conn, :connection)
      test_bodies = [nil, :stream, "XX"]

      conn =
        Enum.reduce(test_bodies, conn, fn body, conn ->
          assert {:error, %HTTP2{} = conn, error} = HTTP2.request(conn, "GET", "/", [], body)
          assert_http2_error error, :closed_for_writing
          assert HTTP2.open_request_count(conn) == 0
          assert HTTP2.get_window_size(conn, :connection) == expected_window_size
          conn
        end)

      assert {:ok, conn} = HTTP2.close(conn)

      Enum.reduce(test_bodies, conn, fn body, conn ->
        assert {:error, %HTTP2{} = conn, error} = HTTP2.request(conn, "GET", "/", [], body)
        assert_http2_error error, :closed
        assert HTTP2.open_request_count(conn) == 0
        assert HTTP2.get_window_size(conn, :connection) == expected_window_size
        conn
      end)
    end

    test "the :closed error says the client closed the connection", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)
      assert {:ok, conn} = HTTP2.close(conn)

      assert {:error, conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :client_closed
      assert Exception.message(error) == "the connection is closed (closed with close/1)"

      assert {:error, _conn, error} = HTTP2.stream_request_body(conn, ref, :eof)
      assert_http2_error error, :closed
      assert error.closed_reason == :client_closed
    end

    test "the :closed error says the server closed the socket", %{conn: conn} do
      assert {:ok, conn, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})

      assert {:error, _conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :remote_closed

      assert Exception.message(error) ==
               "the connection is closed (the server closed the socket)"
    end

    test "the :closed error says receiving data failed", %{conn: conn} do
      assert {:error, conn, _error, []} =
               HTTP2.stream(conn, {:ssl_error, conn.socket, :etimedout})

      assert {:ok, conn, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})

      assert {:error, _conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :recv_failed
    end

    @tag :with_transport_mock
    test "the :closed error says the server closed the socket when sending fails", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      assert {:error, conn, error} = HTTP2.ping(conn)
      assert_transport_error error, :closed

      assert {:ok, conn, []} = HTTP2.stream(conn, {:ssl_closed, conn.socket})

      assert {:error, _conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :remote_closed
    end

    @tag :with_transport_mock
    test "the socket is closed when a PING finds it closed", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      assert {:error, %HTTP2{} = conn, error} = HTTP2.ping(conn)
      assert_transport_error error, :closed

      refute HTTP2.open?(conn)
      assert {:error, :closed} = conn |> HTTP2.get_socket() |> :ssl.connection_information()
    end

    @tag :with_transport_mock
    test "the :closed error says sending data timed out", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:timeout)}
      end)

      assert {:error, conn, error} = HTTP2.ping(conn)
      assert_transport_error error, :timeout
      refute HTTP2.open?(conn)

      assert {:error, _conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :send_timeout
      assert Exception.message(error) == "the connection is closed (sending data timed out)"
    end

    test "the :closed error says the server violated the protocol", %{conn: conn} do
      max_window_increment = 2_147_483_647

      assert {:error, conn, _error, []} =
               stream_frames(conn, [
                 window_update(stream_id: 0, window_size_increment: max_window_increment)
               ])

      assert_recv_frames [goaway(error_code: :flow_control_error)]

      assert {:error, _conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :protocol_violation
    end

    test "close/1 properly closes socket on active connection", %{conn: conn} do
      # Check socket status, before close it should be opened
      assert {:ok, _info} = conn |> HTTP2.get_socket() |> :ssl.connection_information()

      # Closed successfully
      assert {:ok, conn} = HTTP2.close(conn)
      refute HTTP2.open?(conn)

      # Check socket status again, after close it should be closed
      assert {:error, :closed} = conn |> HTTP2.get_socket() |> :ssl.connection_information()
    end

    test "close/1 properly closes socket on erroneous connection", %{conn: conn} do
      # Check socket status, before close it should be opened
      assert {:ok, _info} = conn |> HTTP2.get_socket() |> :ssl.connection_information()

      # Closed successfully
      assert {:ok, conn} = HTTP2.close(conn)
      refute HTTP2.open?(conn)

      # Check socket status again, after close it should be closed
      assert {:error, :closed} = conn |> HTTP2.get_socket() |> :ssl.connection_information()
    end

    @tag :no_connection
    test "close/1 can close the connection right after starting",
         %{server_port: port, server_socket_task: server_socket_task} do
      assert {:ok, %HTTP2{} = conn} =
               HTTP2.connect(:https, "localhost", port,
                 transport_opts: [verify: :verify_none],
                 mode: :passive
               )

      assert {:ok, server_socket} = Task.await(server_socket_task)
      :ok = :ssl.setopts(server_socket, active: true)

      assert {:ok, %HTTP2{} = conn} = HTTP2.close(conn)
      refute HTTP2.open?(conn)

      assert_receive {:ssl_closed, ^server_socket}
    end

    @tag :with_transport_mock
    test "close/1 works just fine if sending the GOAWAY errors out", %{conn: conn} do
      TransportMock
      |> expect(:send, fn _socket, _data -> {:error, Transport.SSL.wrap_error(:closed)} end)
      |> expect(:close, fn _socket -> :ok end)

      assert {:ok, %HTTP2{} = conn} = HTTP2.close(conn)
      refute HTTP2.open?(conn)
    end
  end

  describe "client errors" do
    @tag server_settings: [max_concurrent_streams: 1]
    test "when the client tries to open too many concurrent requests", %{conn: conn} do
      {conn, _ref} = open_request(conn)
      assert HTTP2.open_request_count(conn) == 1
      expected_window_size = HTTP2.get_window_size(conn, :connection)

      Enum.reduce([nil, :stream, "XX"], conn, fn body, conn ->
        assert {:error, %HTTP2{} = conn, error} = HTTP2.request(conn, "GET", "/", [], body)
        assert_http2_error error, :too_many_concurrent_requests

        assert HTTP2.open_request_count(conn) == 1
        assert HTTP2.open?(conn)
        assert HTTP2.get_window_size(conn, :connection) == expected_window_size
        conn
      end)
    end

    for body <- [nil, :stream, "XX"] do
      @tag :with_transport_mock
      test "when an SSL timeout is triggered on request with body #{inspect(body)}",
           %{conn: conn} do
        stub_with(TransportMock, Transport.SSL)

        expected_window_size = HTTP2.get_window_size(conn, :connection)

        expect(TransportMock, :send, fn _socket, data ->
          assert :ok = Transport.SSL.send(conn.socket, data)
          {:error, Transport.SSL.wrap_error(:timeout)}
        end)

        assert {:error, %HTTP2{} = conn, error} =
                 HTTP2.request(conn, "GET", "/", [], unquote(body))

        assert_transport_error error, :timeout

        assert HTTP2.open_request_count(conn) == 0
        refute HTTP2.open?(conn)
        assert HTTP2.get_window_size(conn, :connection) == expected_window_size
      end
    end

    @tag :with_transport_mock
    test "when an SSL timeout is triggered on stream request body", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      # Open a streaming request.
      {conn, ref} = open_request(conn, :stream)

      assert_recv_frames [headers()]

      expected_window_size = HTTP2.get_window_size(conn, :connection)

      expect(TransportMock, :send, fn _socket, data ->
        assert :ok = Mint.Core.Transport.SSL.send(conn.socket, data)
        {:error, Transport.SSL.wrap_error(:timeout)}
      end)

      data = :binary.copy(<<0>>, HTTP2.get_window_size(conn, {:request, ref}))
      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, ref, data)
      assert_transport_error error, :timeout

      assert HTTP2.open_request_count(conn) == 1
      refute HTTP2.open?(conn)
      assert HTTP2.get_window_size(conn, :connection) == expected_window_size
    end

    @tag :with_transport_mock
    test "when the socket is closed on request", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      expected_window_size = HTTP2.get_window_size(conn, :connection)

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      assert {:error, %HTTP2{} = conn, error} = HTTP2.request(conn, "GET", "/", [], "XX")
      assert_transport_error error, :closed

      refute HTTP2.open?(conn)
      assert {:error, :closed} = conn |> HTTP2.get_socket() |> :ssl.connection_information()
      assert HTTP2.open_request_count(conn) == 0
      assert HTTP2.get_window_size(conn, :connection) == expected_window_size

      assert {:error, _conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :remote_closed
    end

    @tag :with_transport_mock
    test "when the socket is closed on stream request body", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref} = open_request(conn, :stream)

      assert_recv_frames [headers()]

      expected_window_size = HTTP2.get_window_size(conn, :connection)

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:closed)}
      end)

      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, ref, "XX")
      assert_transport_error error, :closed

      refute HTTP2.open?(conn)
      assert {:error, :closed} = conn |> HTTP2.get_socket() |> :ssl.connection_information()
      assert HTTP2.get_window_size(conn, :connection) == expected_window_size

      assert {:error, _conn, error} = HTTP2.stream_request_body(conn, ref, "XX")
      assert_http2_error error, :closed
      assert error.closed_reason == :remote_closed
    end
  end

  describe "headers and continuation" do
    test "server splits headers into multiple CONTINUATION frames", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      <<hbf1::1-bytes, hbf2::1-bytes, hbf3::binary>> =
        server_encode_headers([{":status", "200"}, {"foo", "bar"}, {"baz", "bong"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: hbf1, flags: set_flags(:headers, [])),
                 continuation(
                   stream_id: stream_id,
                   hbf: hbf2,
                   flags: set_flags(:continuation, [])
                 ),
                 continuation(
                   stream_id: stream_id,
                   hbf: hbf3,
                   flags: set_flags(:continuation, [:end_headers])
                 )
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, headers}] = responses
      assert headers == [{"foo", "bar"}, {"baz", "bong"}]

      assert HTTP2.open?(conn)
    end

    test "server sends a badly encoded header block fragment", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: "not a good hbf",
                   flags: set_flags(:headers, [:end_headers])
                 )
               ])

      assert_http2_error error, {:compression_error, debug_data}
      assert debug_data =~ "unable to decode headers: :bad_binary_encoding"

      assert_recv_frames [goaway(error_code: :compression_error)]

      refute HTTP2.open?(conn)
    end

    test "server sends a CONTINUATION frame outside of headers streaming",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [continuation(stream_id: stream_id, hbf: "hbf")])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "CONTINUATION received outside of headers streaming"

      assert_recv_frames [goaway(error_code: :protocol_error)]

      refute HTTP2.open?(conn)
    end

    test "server sends a non-CONTINUATION frame while streaming headers",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: "hbf", flags: set_flags(:headers, [])),
                 data(stream_id: stream_id, data: "hello")
               ])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "headers are streaming but got a :data frame"

      assert_recv_frames [goaway(error_code: :protocol_error)]

      refute HTTP2.open?(conn)
    end

    test "server sends HEADERS with END_STREAM but no END_HEADERS and then sends CONTINUATIONs",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      <<hbf1::1-bytes, hbf2::1-bytes, hbf3::binary>> =
        server_encode_headers([{":status", "200"}, {"foo", "bar"}, {"baz", "bong"}])

      assert_recv_frames [headers(stream_id: stream_id)]

      {:ok, %HTTP2{} = conn, responses} =
        stream_frames(conn, [
          headers(stream_id: stream_id, hbf: hbf1, flags: set_flags(:headers, [:end_stream])),
          continuation(stream_id: stream_id, hbf: hbf2, flags: set_flags(:continuation, [])),
          continuation(
            stream_id: stream_id,
            hbf: hbf3,
            flags: set_flags(:continuation, [:end_headers])
          )
        ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, _headers}, {:done, ^ref}] = responses

      assert Enum.empty?(conn.streams)
      assert HTTP2.open?(conn)
    end

    test "server sends a response without a :status header", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{"foo", "bar"}, {"baz", "bong"}],
                  [:end_headers, :end_stream]}
               ])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, :missing_status_header

      assert_recv_frames [rst_stream(error_code: :protocol_error)]

      assert HTTP2.open?(conn)
    end

    test "client has to split headers because of max frame size", %{conn: conn} do
      # This is an empirical number of headers so that the minimum max frame size (~16kb) fits
      # between 2 and 3 times (so that we can test the behaviour above).
      headers = for i <- 1..400, do: {"a#{i}", String.duplicate("a", 100)}
      assert {:ok, conn, _ref} = HTTP2.request(conn, "GET", "/", headers, nil)

      assert_recv_frames [
        headers(stream_id: stream_id, hbf: hbf1, flags: flags1),
        continuation(stream_id: stream_id, hbf: hbf2, flags: flags2),
        continuation(stream_id: stream_id, hbf: hbf3, flags: flags3)
      ]

      assert flag_set?(flags1, :headers, :end_stream)
      refute flag_set?(flags1, :headers, :end_headers)
      refute flag_set?(flags2, :continuation, :end_headers)
      assert flag_set?(flags3, :continuation, :end_headers)

      headers = server_decode_headers(hbf1 <> hbf2 <> hbf3)
      assert [{":method", "GET"}, {":path", "/"}, {":scheme", "https"} | _] = headers

      assert HTTP2.open?(conn)
    end

    @tag server_settings: [max_header_list_size: 20]
    test "an error is returned if client exceeds SETTINGS_MAX_HEADER_LIST_SIZE", %{conn: conn} do
      # With such a low max_header_list_size, even the default :special headers (such as
      # :method or :path) exceed the size.
      expected_window_size = HTTP2.get_window_size(conn, :connection)

      Enum.reduce([nil, :stream, "XX"], conn, fn body, conn ->
        assert {:error, %HTTP2{} = conn, error} = HTTP2.request(conn, "GET", "/", [], body)
        assert_http2_error error, {:max_header_list_size_exceeded, _, 20}

        assert HTTP2.open_request_count(conn) == 0
        assert HTTP2.open?(conn)
        assert HTTP2.get_window_size(conn, :connection) == expected_window_size
        conn
      end)
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "a flood of CONTINUATION frames past max_header_list_size is a connection error",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # Each CONTINUATION is individually under the limit, but together they
      # accumulate past the upper bound on the encoded size of a header list
      # within the advertised SETTINGS_MAX_HEADER_LIST_SIZE (1_000 * 30 / 8 + 12
      # bytes). The client must refuse to buffer the header block without bound
      # rather than growing `headers_being_processed` until it runs out of memory.
      chunk = :binary.copy(<<0>>, 1_300)

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: "", flags: set_flags(:headers, [])),
                 continuation(
                   stream_id: stream_id,
                   hbf: chunk,
                   flags: set_flags(:continuation, [])
                 ),
                 continuation(
                   stream_id: stream_id,
                   hbf: chunk,
                   flags: set_flags(:continuation, [])
                 ),
                 continuation(
                   stream_id: stream_id,
                   hbf: chunk,
                   flags: set_flags(:continuation, [])
                 )
               ])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "SETTINGS_MAX_HEADER_LIST_SIZE"

      assert_recv_frames [goaway(error_code: :protocol_error)]

      refute HTTP2.open?(conn)

      assert {:error, _conn, error} = HTTP2.request(conn, "GET", "/", [], nil)
      assert_http2_error error, :closed
      assert error.closed_reason == :limit_exceeded
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "header block fragments buffered up to the encoded size bound are accepted",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # 1_000 * 30 / 8 + 12 = 3_762 bytes.
      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: :binary.copy(<<0>>, 1_001),
                   flags: set_flags(:headers, [])
                 ),
                 continuation(
                   stream_id: stream_id,
                   hbf: :binary.copy(<<0>>, 2_761),
                   flags: set_flags(:continuation, [])
                 )
               ])

      assert {^stream_id, _hbf, _callback, 3_762} = conn.headers_being_processed
      assert HTTP2.open?(conn)

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 continuation(
                   stream_id: stream_id,
                   hbf: <<0>>,
                   flags: set_flags(:continuation, [])
                 )
               ])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "fragments exceed 3762 bytes"
      refute HTTP2.open?(conn)
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "the fragment that ends a header block is not counted against the buffered size",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # 4_000 dynamic table size updates to 0 followed by the indexed :status 200
      # field are 4_001 bytes that decode to a 42-byte header list.
      hbf = :binary.copy(<<0x20>>, 4_000) <> <<0x88>>
      {hbf1, hbf2} = :erlang.split_binary(hbf, 1_000)

      assert {:ok, %HTTP2{} = conn, [{:status, ^ref, 200}, {:headers, ^ref, []}, {:done, ^ref}]} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf1,
                   flags: set_flags(:headers, [:end_stream])
                 ),
                 continuation(
                   stream_id: stream_id,
                   hbf: hbf2,
                   flags: set_flags(:continuation, [:end_headers])
                 )
               ])

      assert HTTP2.open?(conn)
    end

    # Regression for GitHub Security Advisory GHSA-8pf6-g464-h6h9.
    test "empty CONTINUATION frames do not grow the header block accumulator", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      empty_continuations =
        List.duplicate(
          continuation(stream_id: stream_id, hbf: "", flags: set_flags(:continuation, [])),
          10_000
        )

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: "", flags: set_flags(:headers, []))
                 | empty_continuations
               ])

      assert {^stream_id, "", _callback, 0} = conn.headers_being_processed
      assert HTTP2.open?(conn)
    end

    # Regression for GitHub Security Advisory GHSA-3c5g-5rm7-34j5.
    test "a pending header block doesn't keep the socket reads its fragments arrived in",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      fragment = :binary.copy(<<0>>, 65)
      empty = continuation(stream_id: stream_id, hbf: "", flags: set_flags(:continuation, []))

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: fragment, flags: set_flags(:headers, [])),
                 continuation(
                   stream_id: stream_id,
                   hbf: fragment,
                   flags: set_flags(:continuation, [])
                 )
                 | List.duplicate(empty, 20_000)
               ])

      assert {^stream_id, hbf_acc, _callback, 130} = conn.headers_being_processed
      assert referenced_size(hbf_acc) <= 4 * 130
    end

    test "a pending header block of one-byte fragments holds about its size in memory",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      fragment =
        continuation(stream_id: stream_id, hbf: <<0>>, flags: set_flags(:continuation, []))

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: <<0>>, flags: set_flags(:headers, []))
                 | List.duplicate(fragment, 1_000)
               ])

      assert {^stream_id, hbf_acc, _callback, 1_001} = conn.headers_being_processed
      assert held_size(hbf_acc) <= 4 * 1_001
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "a decoded header list past max_header_list_size is a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # Each field counts 32 bytes on top of its name and value, so 40 small fields
      # decode to more than 40 * 32 bytes, over the limit, while the encoded block
      # stays under it.
      headers = [{":status", "200"} | for(i <- 1..40, do: {"h#{i}", "v"})]

      assert {:ok, %HTTP2{} = conn, [{:error, ^ref, error}]} =
               stream_frames(conn, [{:headers, stream_id, headers, [:end_headers, :end_stream]}])

      assert_http2_error error, {:max_header_list_size_exceeded, size, 1_000}
      assert size > 1_000

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)

      # The block was decoded, so the HPACK table is still in sync.
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{},
              [{:status, ^ref, 200}, {:headers, ^ref, [{"h1", "v"}]}, {:done, ^ref}]} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"h1", "v"}],
                  [:end_headers, :end_stream]}
               ])
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "cookie fields are measured before they're joined", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # The two fields decode to 2 * (6 + 450 + 32) bytes plus :status, over the
      # limit, while the joined cookie would be one field under it.
      cookie = String.duplicate("c", 450)
      headers = [{":status", "200"}, {"cookie", cookie}, {"cookie", cookie}]

      assert {:ok, %HTTP2{} = conn, [{:error, ^ref, error}]} =
               stream_frames(conn, [{:headers, stream_id, headers, [:end_headers, :end_stream]}])

      assert_http2_error error, {:max_header_list_size_exceeded, 1_018, 1_000}

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "indexed fields are measured by their decoded size", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # The first response stores the cookie in the dynamic table at index 62.
      cookie = String.duplicate("c", 400)
      server = Process.get(@server_pdict_key)

      {hbf, encode_table} =
        HPAX.encode(
          [{:no_store, ":status", "200"}, {:store, "cookie", cookie}],
          server.encode_table
        )

      Process.put(@server_pdict_key, %{server | encode_table: encode_table})

      assert {:ok, %HTTP2{} = conn, [{:status, ^ref, 200}, {:headers, ^ref, _}, {:done, ^ref}]} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: IO.iodata_to_binary(hbf),
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # :status 200 from the static table and three references to the stored cookie
      # are four bytes on the wire and 42 + 3 * (6 + 400 + 32) bytes decoded.
      assert {:ok, %HTTP2{} = conn, [{:error, ^ref, error}]} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: <<0x88, 0xBE, 0xBE, 0xBE>>,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert_http2_error error, {:max_header_list_size_exceeded, 1_356, 1_000}

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "a decoded informational header list past max_header_list_size is a stream error",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      headers = [{":status", "103"} | for(i <- 1..40, do: {"h#{i}", "v"})]

      assert {:ok, %HTTP2{} = conn, [{:error, ^ref, error}]} =
               stream_frames(conn, [{:headers, stream_id, headers, [:end_headers]}])

      assert_http2_error error, {:max_header_list_size_exceeded, _size, 1_000}

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "a decoded header list split over CONTINUATION frames is measured as a whole",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"} | for(i <- 1..40, do: {"h#{i}", "v"})])
      {hbf1, hbf2} = :erlang.split_binary(hbf, div(byte_size(hbf), 2))

      assert {:ok, %HTTP2{} = conn, [{:error, ^ref, error}]} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: hbf1, flags: set_flags(:headers, [])),
                 continuation(
                   stream_id: stream_id,
                   hbf: hbf2,
                   flags: set_flags(:continuation, [:end_headers])
                 )
               ])

      assert_http2_error error, {:max_header_list_size_exceeded, _size, 1_000}

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    # RFC 7541 5.2: Huffman coding can make a string longer than its octets, so an
    # encoded block can be larger than the header list it decodes to.
    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "a Huffman-coded header list under max_header_list_size is accepted when split " <>
           "over CONTINUATION frames",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # A 475-byte header list that encodes to 1_307 bytes.
      value = :binary.copy(<<255>>, 400)
      hbf = huffman_encode_headers([{":status", "200"}, {"x", value}])
      assert byte_size(hbf) == 1_307
      {hbf1, hbf2} = :erlang.split_binary(hbf, 1_001)

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf1,
                   flags: set_flags(:headers, [:end_stream])
                 ),
                 continuation(
                   stream_id: stream_id,
                   hbf: hbf2,
                   flags: set_flags(:continuation, [:end_headers])
                 )
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, [{"x", ^value}]}, {:done, ^ref}] = responses
      assert HTTP2.open?(conn)
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "a decoded trailer list past max_header_list_size is a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      trailers = for i <- 1..40, do: {"h#{i}", "v"}

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 {:headers, stream_id, trailers, [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:max_header_list_size_exceeded, _size, 1_000}

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "a promised header list past max_header_list_size refuses the promised stream",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers(promised_headers(conn) ++ for(i <- 1..40, do: {"h#{i}", "v"}))

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: hbf,
                   promised_stream_id: 2,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      assert_recv_frames [rst_stream(stream_id: 2, error_code: :refused_stream)]
      assert HTTP2.open?(conn)
      refute Map.has_key?(conn.streams, 2)
    end

    @tag connect_options: [client_settings: [max_header_list_size: 1_000]]
    test "a single oversized HEADERS fragment past max_header_list_size is a connection error",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      oversized_hbf = :binary.copy(<<0>>, 3_763)

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: oversized_hbf, flags: set_flags(:headers, []))
               ])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "SETTINGS_MAX_HEADER_LIST_SIZE"

      assert_recv_frames [goaway(error_code: :protocol_error)]

      refute HTTP2.open?(conn)
    end

    test "client advertises a default SETTINGS_MAX_HEADER_LIST_SIZE", %{conn: conn} do
      assert HTTP2.get_client_setting(conn, :max_header_list_size) == 256 * 1024
    end

    test ":authority pseudo-header includes port", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(hbf: hbf)]

      assert {":authority", authority} =
               hbf
               |> server_decode_headers()
               |> List.keyfind(":authority", 0)

      assert authority == "#{conn.hostname}:#{conn.port}"

      assert HTTP2.open?(conn)
    end

    @tag connect_options: [hostname: "::1"]
    test ":authority pseudo-header brackets IPv6 literal hostnames", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(hbf: hbf)]

      assert {":authority", authority} =
               hbf
               |> server_decode_headers()
               |> List.keyfind(":authority", 0)

      assert authority == "[::1]:#{conn.port}"
    end

    @tag :with_overridden_default_port
    test ":authority pseudo-header does not include port if it is the scheme's default",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(hbf: hbf)]

      assert {":authority", authority} =
               hbf
               |> server_decode_headers()
               |> List.keyfind(":authority", 0)

      assert authority == conn.hostname

      assert HTTP2.open?(conn)
    end

    test "when there's a request body, the content-length header is passed if not present",
         %{conn: conn} do
      {conn, _ref} = open_request(conn, "hello")

      assert_recv_frames [headers(hbf: hbf), data()]

      assert hbf
             |> server_decode_headers()
             |> List.keyfind("content-length", 0) == {"content-length", "5"}

      # Let's check that content-length is not overridden if already present.

      headers = [{"content-length", "10"}]
      assert {:ok, conn, _ref} = HTTP2.request(conn, "GET", "/", headers, "XX")

      assert_recv_frames [headers(hbf: hbf), data()]

      assert hbf
             |> server_decode_headers()
             |> List.keyfind("content-length", 0) == {"content-length", "10"}

      # Let's make sure content-length isn't added if the body is nil or :stream.

      {conn, _ref} = open_request(conn, nil)

      assert_recv_frames [headers(hbf: hbf)]

      refute hbf
             |> server_decode_headers()
             |> List.keymember?("content-length", 0)

      assert HTTP2.open?(conn)
    end

    test "the Cookie header is joined into a single value if present multiple times",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf =
        server_encode_headers([
          {":status", "200"},
          {"accept", "text/plain"},
          {"cookie", "a=b"},
          {"cookie", "c=d; e=f"},
          {"content-type", "application/json"},
          {"cookie", "g=h"},
          {"x-header", "value"}
        ])

      assert {:ok, %HTTP2{} = _conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 )
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, headers}] = responses

      assert [{"cookie", cookie}, {"accept", _}, {"content-type", _}, {"x-header", _}] = headers

      assert cookie == "a=b; c=d; e=f; g=h"
    end

    test "a CONNECT request uses path as :authority and omits :scheme and :path", %{conn: conn} do
      assert {:ok, conn, _ref} = HTTP2.request(conn, "CONNECT", "example.com:443", [], :stream)

      assert_recv_frames [headers(hbf: hbf) = frame]

      assert [
               {":method", "CONNECT"},
               {":authority", "example.com:443"},
               {"user-agent", _}
             ] = server_decode_headers(hbf)

      refute flag_set?(headers(frame, :flags), :headers, :end_stream)

      assert HTTP2.open?(conn)
    end

    test "explicitly passed pseudo-headers are sorted to the front of the headers list", %{
      conn: conn
    } do
      headers = [
        {":scheme", conn.scheme},
        {":path", "/ws"},
        {":protocol", "websocket"}
      ]

      assert {:ok, conn, _ref} = HTTP2.request(conn, "CONNECT", "/ws", headers, :stream)

      assert_recv_frames [headers(hbf: hbf)]

      connection_authority = conn.authority

      assert [
               {":method", "CONNECT"},
               {":authority", ^connection_authority},
               {":scheme", _},
               {":path", "/ws"},
               {":protocol", "websocket"},
               {"user-agent", _}
             ] = server_decode_headers(hbf)

      assert HTTP2.open?(conn)
    end

    # https://github.com/elixir-mint/mint/issues/171
    test "request header names are lowercased before HPACK encoding", %{conn: conn} do
      headers = [{"If-Modified-Since", "Wed, 26 May 2019 07:43:40 GMT"}]
      assert {:ok, conn, _ref} = HTTP2.request(conn, "GET", "/", headers, nil)

      assert_recv_frames [headers(hbf: hbf)]

      decoded_headers = server_decode_headers(hbf)
      assert {"if-modified-since", "Wed, 26 May 2019 07:43:40 GMT"} in decoded_headers
      refute List.keymember?(decoded_headers, "If-Modified-Since", 0)

      assert HTTP2.open?(conn)
    end
  end

  describe "request header validation" do
    for method <- ["", "GET /admin", "GET\t", "G\r\nET", "GET\0"] do
      test "an invalid method #{inspect(method)} returns an error", %{conn: conn} do
        assert {:error, %HTTP2{} = conn, error} =
                 HTTP2.request(conn, unquote(method), "/", [], nil)

        assert_http2_error error, {:invalid_request_method, unquote(method)}
        assert_request_was_not_sent(conn)
      end

      test "an invalid explicitly passed :method #{inspect(method)} returns an error", %{
        conn: conn
      } do
        assert {:error, ^conn, error} =
                 HTTP2.request(conn, "GET", "/", [{":method", unquote(method)}], nil)

        assert_http2_error error, {:invalid_request_method, unquote(method)}
        assert_request_was_not_sent(conn)
      end
    end

    for target <- ["", "/p\r\nath", "/pa\nth", "/pa\0th", " /path", "/path "] do
      test "an invalid request target #{inspect(target)} returns an error", %{conn: conn} do
        assert {:error, %HTTP2{} = conn, error} =
                 HTTP2.request(conn, "GET", unquote(target), [], nil)

        assert_http2_error error, {:invalid_request_target, unquote(target)}
        assert_request_was_not_sent(conn)
      end
    end

    for target <- ["", "example.com:443\r\n", "example.com:443\0"] do
      test "an invalid CONNECT target #{inspect(target)} returns an error", %{conn: conn} do
        assert {:error, %HTTP2{} = conn, error} =
                 HTTP2.request(conn, "CONNECT", unquote(target), [], :stream)

        assert_http2_error error, {:invalid_request_target, unquote(target)}
        assert_request_was_not_sent(conn)
      end
    end

    for name <- [
          "",
          "x-upper case",
          "x\rfoo",
          "x\nfoo",
          "x\0foo",
          "x:foo",
          "x\x7Ffoo",
          "x\xC3\xA4",
          "x/test",
          "x\"foo",
          "x{foo}"
        ] do
      test "an invalid header name #{inspect(name)} returns an error", %{conn: conn} do
        assert {:error, %HTTP2{} = conn, error} =
                 HTTP2.request(conn, "GET", "/", [{unquote(name), "bar"}], nil)

        assert_http2_error error, {:invalid_header_name, unquote(name)}
        assert_request_was_not_sent(conn)
      end
    end

    for value <- ["evil\r\nx-injected: 1", "b\rar", "b\nar", "b\0ar", " bar", "bar ", "bar\t"] do
      test "an invalid header value #{inspect(value)} returns an error", %{conn: conn} do
        assert {:error, %HTTP2{} = conn, error} =
                 HTTP2.request(conn, "GET", "/", [{"foo", unquote(value)}], nil)

        assert_http2_error error, {:invalid_header_value, "foo", unquote(value)}
        assert_request_was_not_sent(conn)
      end
    end

    test "an invalid value in an explicitly passed pseudo-header returns an error",
         %{conn: conn} do
      headers = [{":scheme", "https"}, {":path", "/ws"}, {":protocol", "web\r\nsocket"}]

      assert {:error, %HTTP2{} = conn, error} =
               HTTP2.request(conn, "CONNECT", "/ws", headers, :stream)

      assert_http2_error error, {:invalid_header_value, ":protocol", "web\r\nsocket"}
      assert_request_was_not_sent(conn)
    end

    test "an invalid explicitly passed :path pseudo-header returns an error", %{conn: conn} do
      headers = [{":scheme", "https"}, {":path", "/w\r\ns"}, {":protocol", "websocket"}]

      assert {:error, %HTTP2{} = conn, error} =
               HTTP2.request(conn, "CONNECT", "/ws", headers, :stream)

      assert_http2_error error, {:invalid_request_target, "/w\r\ns"}
      assert_request_was_not_sent(conn)
    end

    test "header values may be empty or contain obs-text and inner whitespace", %{conn: conn} do
      headers = [{"empty", ""}, {"foo", "b\xC3\xA4r \tbaz"}, {"A-b_c.d!", "v"}]

      assert {:ok, %HTTP2{} = conn, _ref} = HTTP2.request(conn, "GET", "/", headers, nil)

      assert_recv_frames [headers(hbf: hbf)]

      assert [
               {":method", "GET"},
               {":path", "/"},
               {":scheme", "https"},
               {":authority", _},
               {"user-agent", _},
               {"empty", ""},
               {"foo", "b\xC3\xA4r \tbaz"},
               {"a-b_c.d!", "v"}
             ] = server_decode_headers(hbf)

      assert HTTP2.open?(conn)
    end

    for {name, value, reason} <- [
          {"x\r\nfoo", "bar", {:invalid_header_name, "x\r\nfoo"}},
          {":status", "200", {:invalid_header_name, ":status"}},
          {"foo", "b\r\nar", {:invalid_header_value, "foo", "b\r\nar"}}
        ] do
      test "an invalid trailer #{inspect({name, value})} returns an error", %{conn: conn} do
        {conn, ref} = open_request(conn, :stream)
        assert_recv_frames [headers(stream_id: _stream_id)]

        assert {:error, %HTTP2{} = conn, error} =
                 HTTP2.stream_request_body(conn, ref, {:eof, [{unquote(name), unquote(value)}]})

        assert_http2_error error, unquote(Macro.escape(reason))

        refute_receive {:ssl, _socket, _data}, 100
        assert HTTP2.open_request_count(conn) == 1
        assert HTTP2.open?(conn)
      end
    end
  end

  describe "response header validation" do
    for status <- ["abc", "", "+200", "2000", "20", "200 ", " 200", "1ab", "000", "099"] do
      test "an invalid :status of #{inspect(status)} is a stream error", %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   {:headers, stream_id, [{":status", unquote(status)}], [:end_headers]}
                 ])

        assert [{:error, ^ref, error}] = responses
        assert_http2_error error, {:invalid_status_header, unquote(status)}

        assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
        assert HTTP2.open?(conn)
      end
    end

    for {name, value} <- [
          {"connection", "close"},
          {"keep-alive", "timeout=5"},
          {"proxy-connection", "keep-alive"},
          {"transfer-encoding", "chunked"},
          {"upgrade", "websocket"},
          {"te", "gzip"},
          {"te", "trailers"}
        ] do
      test "the connection-specific header #{name}: #{value} is a stream error", %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   {:headers, stream_id, [{":status", "200"}, {unquote(name), unquote(value)}],
                    [:end_headers]}
                 ])

        assert [{:error, ^ref, error}] = responses
        assert_http2_error error, {:protocol_error, debug_data}
        assert debug_data =~ "connection-specific header #{inspect(unquote(name))}"

        assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
        assert HTTP2.open?(conn)
      end
    end

    test "a connection-specific header in an informational response is a stream error",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "103"}, {"te", "trailers"}], [:end_headers]}
               ])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "connection-specific header \"te\""

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "a connection-specific header in trailers is a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 {:headers, stream_id, [{"te", "trailers"}], [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "connection-specific header \"te\""

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "a 101 status is a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [{:headers, stream_id, [{":status", "101"}], [:end_headers]}])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "the 101 (Switching Protocols) status code is not supported in HTTP/2"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    for name <- ["Foo", "fo o", "", "foo:bar", "f\x7Fo", "f\xC3\xA4"] do
      test "an invalid header name #{inspect(name)} is a stream error", %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   {:headers, stream_id, [{":status", "200"}, {unquote(name), "bar"}],
                    [:end_headers, :end_stream]}
                 ])

        assert [{:error, ^ref, error}] = responses
        assert_http2_error error, {:invalid_header_name, unquote(name)}

        assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
        assert HTTP2.open?(conn)
      end
    end

    for value <- ["b\0ar", "b\rar", "b\nar", " bar", "bar ", "bar\t"] do
      test "an invalid header value #{inspect(value)} is a stream error", %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   {:headers, stream_id, [{":status", "200"}, {"foo", unquote(value)}],
                    [:end_headers, :end_stream]}
                 ])

        assert [{:error, ^ref, error}] = responses
        assert_http2_error error, {:invalid_header_value, "foo", unquote(value)}

        assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
        assert HTTP2.open?(conn)
      end
    end

    test "header values may be empty or contain obs-text and inner whitespace", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      headers = [
        {":status", "200"},
        {"empty", ""},
        {"foo", "b\xC3\xA4r \tbaz"},
        {"a-b_c.d!", "v"}
      ]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [{:headers, stream_id, headers, [:end_headers, :end_stream]}])

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, tl(headers)},
               {:done, ref}
             ]

      assert HTTP2.open?(conn)
    end

    for {label, headers, debug_data} <- [
          {"a pseudo-header after a regular header", [{"foo", "bar"}, {":status", "200"}],
           "must appear before regular header fields"},
          {"an undefined pseudo-header", [{":status", "200"}, {":path", "/"}],
           "undefined pseudo-header \":path\""},
          {"a duplicate :status pseudo-header", [{":status", "200"}, {":status", "404"}],
           "appears more than once"}
        ] do
      test "#{label} is a stream error", %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   {:headers, stream_id, unquote(headers), [:end_headers, :end_stream]}
                 ])

        assert [{:error, ^ref, error}] = responses
        assert_http2_error error, {:protocol_error, debug_data}
        assert debug_data =~ unquote(debug_data)

        assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
        assert HTTP2.open?(conn)
      end
    end

    test "a pseudo-header in trailers is a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 {:headers, stream_id, [{":status", "500"}, {"x-trailer", "v"}],
                  [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "not allowed in trailers"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "an invalid header name in trailers is a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 {:headers, stream_id, [{"X-Trailer", "v"}], [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:invalid_header_name, "X-Trailer"}

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end
  end

  describe "response content-length" do
    for {method, status} <- [{"HEAD", "200"}, {"GET", "204"}, {"GET", "304"}] do
      test "DATA on a #{method} #{status} response is a stream error", %{conn: conn} do
        assert {:ok, %HTTP2{} = conn, ref} = HTTP2.request(conn, unquote(method), "/", [], nil)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   {:headers, stream_id, [{":status", unquote(status)}, {"content-length", "5"}],
                    [:end_headers]},
                   data(stream_id: stream_id, data: "x", flags: set_flags(:data, [:end_stream]))
                 ])

        assert [{:status, ^ref, _}, {:headers, ^ref, _}, {:error, ^ref, error}] = responses
        assert_http2_error error, {:protocol_error, debug_data}
        assert debug_data =~ "must not have content"

        assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
        assert HTTP2.open?(conn)
      end
    end

    test "a body matching the content-length header completes the request", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"content-length", "5"}],
                  [:end_headers]},
                 data(stream_id: stream_id, data: "hel", flags: set_flags(:data, [])),
                 data(stream_id: stream_id, data: "lo", flags: set_flags(:data, [:end_stream]))
               ])

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, [{"content-length", "5"}]},
               {:data, ref, "hel"},
               {:data, ref, "lo"},
               {:done, ref}
             ]

      assert HTTP2.open?(conn)
    end

    test "a body shorter than the content-length header is a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"content-length", "10"}],
                  [:end_headers]},
                 data(stream_id: stream_id, data: "hi", flags: set_flags(:data, [:end_stream]))
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, _},
               {:data, ^ref, "hi"},
               {:error, ^ref, error}
             ] =
               responses

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "body is 2 bytes, which doesn't match the content-length header"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "a body longer than the content-length header is a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"content-length", "1"}],
                  [:end_headers]},
                 data(stream_id: stream_id, data: "hi", flags: set_flags(:data, []))
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "exceeds the content-length header value of 1"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "END_STREAM on the headers with a non-zero content-length is a stream error",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"content-length", "5"}],
                  [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "body is 0 bytes, which doesn't match the content-length header"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "trailers ending a body shorter than the content-length header are a stream error",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"content-length", "3"}],
                  [:end_headers]},
                 data(stream_id: stream_id, data: "hi", flags: set_flags(:data, [])),
                 {:headers, stream_id, [{"x-trailer", "v"}], [:end_headers, :end_stream]}
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, _},
               {:data, ^ref, "hi"},
               {:headers, ^ref, [{"x-trailer", "v"}]},
               {:error, ^ref, error}
             ] = responses

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "body is 2 bytes, which doesn't match the content-length header"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "trailers ending a body matching the content-length header complete the request",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"content-length", "2"}],
                  [:end_headers]},
                 data(stream_id: stream_id, data: "hi", flags: set_flags(:data, [])),
                 {:headers, stream_id, [{"x-trailer", "v"}], [:end_headers, :end_stream]}
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, _},
               {:data, ^ref, "hi"},
               {:headers, ^ref, _},
               {:done, ^ref}
             ] =
               responses

      assert HTTP2.open?(conn)
    end

    for {method, status} <- [{"HEAD", "200"}, {"GET", "204"}, {"GET", "304"}, {"CONNECT", "200"}] do
      test "a #{status} response to #{method} ignores the content-length header", %{conn: conn} do
        assert {:ok, conn, ref} = HTTP2.request(conn, unquote(method), "/", [], nil)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   {:headers, stream_id, [{":status", unquote(status)}, {"content-length", "5"}],
                    [:end_headers, :end_stream]}
                 ])

        assert [{:status, ^ref, _}, {:headers, ^ref, _}, {:done, ^ref}] = responses
        assert HTTP2.open?(conn)
      end
    end

    test "identical content-length headers are accepted", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      headers = [{":status", "200"}, {"content-length", "2"}, {"content-length", "2"}]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, headers, [:end_headers]},
                 data(stream_id: stream_id, data: "hi", flags: set_flags(:data, [:end_stream]))
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "hi"}, {:done, ^ref}] =
               responses

      assert HTTP2.open?(conn)
    end

    test "different content-length headers are a stream error", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      headers = [{":status", "200"}, {"content-length", "1"}, {"content-length", "2"}]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [{:headers, stream_id, headers, [:end_headers, :end_stream]}])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, :disagreeing_content_length_headers

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "a body shorter than a large valid content-length header is a stream error",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      content_length = Integer.to_string(0xFFFFFFFFFFFFFFFF)

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"content-length", content_length}],
                  [:end_headers]},
                 data(stream_id: stream_id, data: "hi", flags: set_flags(:data, [:end_stream]))
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, _},
               {:data, ^ref, "hi"},
               {:error, ^ref, error}
             ] = responses

      assert_http2_error error, {:protocol_error, debug_data}
      refute debug_data =~ content_length
      assert debug_data =~ "body is 2 bytes, which doesn't match the content-length header"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "a content-length header exceeding the 64-bit limit is a stream error",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      content_length = String.duplicate("1", 30_000)

      hbf = server_encode_headers([{":status", "200"}, {"content-length", content_length}])
      half = div(byte_size(hbf), 2)
      <<hbf1::binary-size(^half), hbf2::binary>> = hbf

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(stream_id: stream_id, hbf: hbf1, flags: set_flags(:headers, [])),
                 continuation(
                   stream_id: stream_id,
                   hbf: hbf2,
                   flags: set_flags(:continuation, [:end_headers])
                 )
               ])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, {:invalid_content_length_header, ^content_length}

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    for value <- [
          "abc",
          "-1",
          "",
          "1a",
          "+1",
          Integer.to_string(0xFFFFFFFFFFFFFFFF + 1),
          "0" <> Integer.to_string(0xFFFFFFFFFFFFFFFF)
        ] do
      test "a content-length header of #{inspect(value)} is a stream error", %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   {:headers, stream_id, [{":status", "200"}, {"content-length", unquote(value)}],
                    [:end_headers, :end_stream]}
                 ])

        assert [{:error, ^ref, error}] = responses
        assert_http2_error error, {:invalid_content_length_header, unquote(value)}

        assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
        assert HTTP2.open?(conn)
      end
    end
  end

  describe "interim responses (1xx)" do
    test "multiple before a single HEADERS", %{conn: conn} do
      # 101 is rejected in HTTP/2 (RFC 9113 §8.6).
      info_statuses = Enum.to_list(100..199) -- [101]
      info_status1 = Enum.random(info_statuses)
      info_status2 = Enum.random(info_statuses)

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      <<info_hbf1_part1::1-bytes, info_hbf1_part2::binary>> =
        server_encode_headers([
          {":status", Integer.to_string(info_status1)},
          {"x-info-header1", "this is an info"}
        ])

      info_hbf2 =
        server_encode_headers([
          {":status", Integer.to_string(info_status2)},
          {"x-info-header2", "this is an info"}
        ])

      hbf =
        server_encode_headers([
          {":status", "200"},
          {"content-type", "application/json"}
        ])

      assert {:ok, %HTTP2{} = _conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: info_hbf1_part1,
                   flags: set_flags(:headers, [])
                 ),
                 continuation(
                   stream_id: stream_id,
                   hbf: info_hbf1_part2,
                   flags: set_flags(:continuation, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: info_hbf2,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert [
               {:status, ^ref, ^info_status1},
               {:headers, ^ref, [{"x-info-header1", "this is an info"}]},
               {:status, ^ref, ^info_status2},
               {:headers, ^ref, [{"x-info-header2", "this is an info"}]},
               {:status, ^ref, 200},
               {:headers, ^ref, [{"content-type", "application/json"}]},
               {:done, ^ref}
             ] = responses

      assert HTTP2.open?(conn)
    end

    test "protocol error if interim response has END_STREAM set", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      info_hbf =
        server_encode_headers([
          {":status", "102"},
          {"x-info-header1", "this is an info"}
        ])

      assert {:ok, %HTTP2{} = _conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: info_hbf,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert [{:error, ^ref, error}] = responses

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "informational response (1xx) must not have the END_STREAM flag set"

      assert HTTP2.open?(conn)
    end

    test "protocol error if interim response HEADERS comes after final HEADERS", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])
      info_hbf = server_encode_headers([{":status", "101"}])

      assert {:ok, %HTTP2{} = _conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: info_hbf,
                   flags: set_flags(:headers, [:end_headers])
                 )
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:error, ^ref, error}] = responses

      assert_http2_error error, {:protocol_error, debug_data}

      assert debug_data =~ "pseudo-header \":status\" is not allowed in trailers"

      assert HTTP2.open?(conn)
    end
  end

  describe "trailer headers" do
    test "sent by the server with a normal response", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])

      <<trailer_hbf1::1-bytes, trailer_hbf2::binary>> =
        server_encode_headers([{"x-trailer", "some value"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "some data", flags: set_flags(:data, [])),
                 headers(
                   stream_id: stream_id,
                   hbf: trailer_hbf1,
                   flags: set_flags(:headers, [:end_stream])
                 ),
                 continuation(
                   stream_id: stream_id,
                   hbf: trailer_hbf2,
                   flags: set_flags(:continuation, [:end_headers])
                 )
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, []},
               {:data, ^ref, "some data"},
               {:headers, ^ref, trailer_headers},
               {:done, ^ref}
             ] = responses

      assert trailer_headers == [{"x-trailer", "some value"}]
      assert HTTP2.open?(conn)
    end

    test "sent by the server directly after the \"opening\" headers (without data in between)",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])
      trailer_hbf = server_encode_headers([{"x-trailer", "some value"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: trailer_hbf,
                   flags: set_flags(:headers, [:end_stream, :end_headers])
                 )
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, []},
               {:headers, ^ref, [{"x-trailer", "some value"}]},
               {:done, ^ref}
             ] = responses

      assert HTTP2.open?(conn)
    end

    test "with a push promise request", %{conn: conn} do
      promised_stream_id = 4

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      promised_hbf = server_encode_headers(promised_headers(conn))
      hbf1 = server_encode_headers([{":status", "200"}])
      hbf2 = server_encode_headers([{":status", "200"}])
      trailer_hbf = server_encode_headers([{"x-trailer", "some value"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: promised_hbf,
                   promised_stream_id: promised_stream_id,
                   flags: set_flags(:push_promise, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: hbf1,
                   flags: set_flags(:headers, [:end_stream, :end_headers])
                 ),
                 # Promised stream with trailer headers.
                 headers(
                   stream_id: promised_stream_id,
                   hbf: hbf2,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 headers(
                   stream_id: promised_stream_id,
                   hbf: trailer_hbf,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert [
               {:push_promise, ^ref, promised_ref, promised_headers},
               {:status, ^ref, 200},
               {:headers, ^ref, []},
               {:done, ^ref},
               {:status, promised_ref, 200},
               {:headers, promised_ref, []},
               {:headers, promised_ref, [{"x-trailer", "some value"}]},
               {:done, promised_ref}
             ] = responses

      assert promised_headers == promised_headers(conn)
      assert HTTP2.open?(conn)
    end

    test "protocol error if trailer headers don't have END_STREAM set", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])
      trailer_hbf = server_encode_headers([{"x-trailer", "some value"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "some data", flags: set_flags(:data, [])),
                 headers(
                   stream_id: stream_id,
                   hbf: trailer_hbf,
                   flags: set_flags(:headers, [:end_headers])
                 )
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, []},
               {:data, ^ref, "some data"},
               {:error, ^ref, error}
             ] = responses

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "trailer headers didn't set the END_STREAM flag"

      assert HTTP2.open?(conn)
    end

    test "unallowed headers are removed", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])

      # Note that headers are lowercase in HTTP/2 responses because the spec
      # says so.
      trailer_hbf = server_encode_headers([{"x-trailer", "value"}, {"host", "example.com"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: trailer_hbf,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, []},
               {:headers, ^ref, trailer_headers},
               {:done, ^ref}
             ] = responses

      assert trailer_headers == [{"x-trailer", "value"}]
      assert HTTP2.open?(conn)
    end
  end

  describe "server pushes" do
    test "interim responses on a promised stream", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, [{:push_promise, ^ref, promised_ref, _}]} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: server_encode_headers(promised_headers(conn)),
                   promised_stream_id: 2,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, 2, [{":status", "103"}, {"link", "</style.css>; rel=preload"}],
                  [:end_headers]},
                 {:headers, 2, [{":status", "200"}], [:end_headers, :end_stream]}
               ])

      assert [
               {:status, ^promised_ref, 103},
               {:headers, ^promised_ref, [{"link", "</style.css>; rel=preload"}]},
               {:status, ^promised_ref, 200},
               {:headers, ^promised_ref, []},
               {:done, ^promised_ref}
             ] = responses

      refute_receive {:ssl, _socket, _data}, 100
      assert HTTP2.open_request_count(conn) == 1
      assert HTTP2.open?(conn)
    end

    test "cancelling a promised request resets the promised stream", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, [{:push_promise, ^ref, promised_ref, _}]} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: server_encode_headers(promised_headers(conn)),
                   promised_stream_id: 2,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      assert {:ok, %HTTP2{} = conn} = HTTP2.cancel_request(conn, promised_ref)
      assert_recv_frames [rst_stream(stream_id: 2, error_code: :cancel)]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 {:headers, 2, [{":status", "200"}], [:end_headers, :end_stream]}
               ])

      assert HTTP2.open?(conn)
      assert HTTP2.open_request_count(conn) == 1
    end

    test "a pushed response ending with its HEADERS frame sends no RST_STREAM", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: server_encode_headers(promised_headers(conn)),
                   promised_stream_id: 2,
                   flags: set_flags(:push_promise, [:end_headers])
                 ),
                 {:headers, 2, [{":status", "304"}], [:end_headers, :end_stream]}
               ])

      assert [
               {:push_promise, ^ref, promised_ref, _},
               {:status, promised_ref, 304},
               {:headers, promised_ref, []},
               {:done, promised_ref}
             ] = responses

      refute_receive {:ssl, _socket, _data}, 100
      assert HTTP2.open_request_count(conn) == 1
    end

    for {variant, fields} <- [
          missing_scheme: [{":method", "GET"}, {":authority", "localhost"}, {":path", "/"}],
          empty_scheme: [
            {":method", "GET"},
            {":scheme", ""},
            {":authority", "localhost"},
            {":path", "/"}
          ],
          missing_authority: [{":method", "GET"}, {":scheme", "https"}, {":path", "/"}],
          empty_authority: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", ""},
            {":path", "/"}
          ],
          empty_path: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", ""}
          ],
          asterisk_path: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "*"}
          ],
          relative_path: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "style.css"}
          ],
          unsafe_method: [
            {":method", "POST"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "/"}
          ],
          duplicate_method: [
            {":method", "GET"},
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "/"}
          ],
          uppercase_name: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "/"},
            {"Foo", "bar"}
          ],
          control_in_value: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "/"},
            {"foo", "a\nb"}
          ],
          connection_header: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "/"},
            {"connection", "keep-alive"}
          ],
          te_other_than_trailers: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "/"},
            {"te", "gzip"}
          ],
          content: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "/"},
            {"content-length", "1"}
          ],
          invalid_content_length: [
            {":method", "GET"},
            {":scheme", "https"},
            {":authority", "localhost"},
            {":path", "/"},
            {"content-length", "zero"}
          ]
        ] do
      test "a PUSH_PROMISE with #{variant} in the promised request resets the promised stream",
           %{conn: conn} do
        {conn, _ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, []} =
                 stream_frames(conn, [
                   push_promise(
                     stream_id: stream_id,
                     hbf: server_encode_headers(unquote(fields)),
                     promised_stream_id: 2,
                     flags: set_flags(:push_promise, [:end_headers])
                   )
                 ])

        assert_recv_frames [rst_stream(stream_id: 2, error_code: :protocol_error)]
        refute Map.has_key?(conn.streams, 2)
        assert HTTP2.open?(conn)
      end
    end

    for {variant, fields} <- [
          te_trailers: [{"te", "trailers"}],
          mixed_case_te_trailers: [{"te", "Trailers"}],
          zero_content_length: [{"content-length", "00"}]
        ] do
      test "a PUSH_PROMISE with #{variant} in the promised request is accepted",
           %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        promised_headers = promised_headers(conn) ++ unquote(fields)

        assert {:ok, %HTTP2{} = conn, [{:push_promise, ^ref, _promised_ref, ^promised_headers}]} =
                 stream_frames(conn, [
                   push_promise(
                     stream_id: stream_id,
                     hbf: server_encode_headers(promised_headers),
                     promised_stream_id: 2,
                     flags: set_flags(:push_promise, [:end_headers])
                   )
                 ])

        refute_receive {:ssl, _socket, _data}, 100
        assert HTTP2.open?(conn)
      end
    end

    test "a PUSH_PROMISE for another origin resets the promised stream", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      other_origins = [
        {"https", "example.com"},
        {"https", "localhost:1"},
        {"http", conn.authority},
        {"https", "#{conn.authority}:443"},
        {"https", <<0xFF>> <> conn.authority}
      ]

      frames =
        for {{scheme, authority}, index} <- Enum.with_index(other_origins, 1) do
          promised_headers =
            [{":method", "GET"}, {":scheme", scheme}, {":authority", authority}, {":path", "/"}]

          push_promise(
            stream_id: stream_id,
            hbf: server_encode_headers(promised_headers),
            promised_stream_id: index * 2,
            flags: set_flags(:push_promise, [:end_headers])
          )
        end

      assert {:ok, %HTTP2{} = conn, []} = stream_frames(conn, frames)

      assert_recv_frames [
        rst_stream(stream_id: 2, error_code: :protocol_error),
        rst_stream(stream_id: 4, error_code: :protocol_error),
        rst_stream(stream_id: 6, error_code: :protocol_error),
        rst_stream(stream_id: 8, error_code: :protocol_error),
        rst_stream(stream_id: 10, error_code: :protocol_error)
      ]

      refute Map.has_key?(conn.streams, 2)
      refute Map.has_key?(conn.streams, 4)
      refute Map.has_key?(conn.streams, 6)
      refute Map.has_key?(conn.streams, 8)
      refute Map.has_key?(conn.streams, 10)
      assert HTTP2.open?(conn)
    end

    test "a PUSH_PROMISE for the connection's origin is accepted regardless of case " <>
           "and an explicit default port",
         %{conn: conn} do
      # The authority of a connection on the scheme's default port has no port.
      conn = %{conn | port: 443, authority: "localhost"}
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      frames =
        for {{scheme, authority}, index} <-
              Enum.with_index([{"https", "LocalHost"}, {"HTTPS", "localhost:443"}], 1) do
          promised_headers =
            [{":method", "GET"}, {":scheme", scheme}, {":authority", authority}, {":path", "/"}]

          push_promise(
            stream_id: stream_id,
            hbf: server_encode_headers(promised_headers),
            promised_stream_id: index * 2,
            flags: set_flags(:push_promise, [:end_headers])
          )
        end

      assert {:ok, %HTTP2{} = conn,
              [
                {:push_promise, ^ref, _, [_, _, {":authority", "LocalHost"}, _]},
                {:push_promise, ^ref, _, [_, _, {":authority", "localhost:443"}, _]}
              ]} = stream_frames(conn, frames)

      refute_receive {:ssl, _socket, _data}, 100
      assert HTTP2.open?(conn)
    end

    for {name, promised_stream_id} <- [
          {"zero", 0},
          {"odd", 3},
          {"not greater than the previous promised ID", 2}
        ] do
      test "a PUSH_PROMISE with a #{name} promised stream ID is a connection error",
           %{conn: conn} do
        {conn, _ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, [{:push_promise, _, _, _}]} =
                 stream_frames(conn, [
                   push_promise(
                     stream_id: stream_id,
                     hbf: server_encode_headers(promised_headers(conn)),
                     promised_stream_id: 4,
                     flags: set_flags(:push_promise, [:end_headers])
                   )
                 ])

        assert {:error, %HTTP2{} = conn, error, []} =
                 stream_frames(conn, [
                   push_promise(
                     stream_id: stream_id,
                     hbf: server_encode_headers(promised_headers(conn)),
                     promised_stream_id: unquote(promised_stream_id),
                     flags: set_flags(:push_promise, [:end_headers])
                   )
                 ])

        assert_http2_error error, {:protocol_error, debug_data}
        assert debug_data =~ "promised stream ID"
        assert_recv_frames [goaway(last_stream_id: 4, error_code: :protocol_error)]
        refute HTTP2.open?(conn)
      end
    end

    test "a PUSH_PROMISE on a server-initiated stream is a connection error", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, [{:push_promise, _, promised_ref, _}]} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: server_encode_headers(promised_headers(conn)),
                   promised_stream_id: 2,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      assert {:ok, %HTTP2{} = conn,
              [{:status, ^promised_ref, 200}, {:headers, ^promised_ref, []}]} =
               stream_frames(conn, [{:headers, 2, [{":status", "200"}], [:end_headers]}])

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: 2,
                   hbf: server_encode_headers(promised_headers(conn)),
                   promised_stream_id: 4,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "PUSH_PROMISE frame on server-initiated stream 2"
      refute HTTP2.open?(conn)
    end

    test "a pushed response in flight is not affected by a GOAWAY", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, [{:push_promise, ^ref, promised_ref, _}]} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: server_encode_headers(promised_headers(conn)),
                   promised_stream_id: 4,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      assert {:ok, %HTTP2{} = conn,
              [{:status, ^promised_ref, 200}, {:headers, ^promised_ref, []}]} =
               stream_frames(conn, [{:headers, 4, [{":status", "200"}], [:end_headers]}])

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 goaway(last_stream_id: stream_id, error_code: :no_error, debug_data: "")
               ])

      assert {:ok, %HTTP2{}, [{:data, ^promised_ref, "body"}, {:done, ^promised_ref}]} =
               stream_frames(conn, [
                 data(stream_id: 4, data: "body", flags: set_flags(:data, [:end_stream]))
               ])
    end

    test "a PUSH_PROMISE on a stream the client cancelled resets the promised stream",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      {:ok, conn} = HTTP2.cancel_request(conn, ref)

      assert_recv_frames [
        headers(stream_id: stream_id),
        rst_stream(stream_id: stream_id, error_code: :cancel)
      ]

      hbf = server_encode_headers([{":method", "GET"}, {"x-promised", "value"}])

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: hbf,
                   promised_stream_id: 2,
                   flags: set_flags(:push_promise, [:end_headers])
                 ),
                 ping(opaque_data: <<0::64>>)
               ])

      assert HTTP2.open?(conn)

      assert_recv_frames [
        rst_stream(stream_id: 2, error_code: :cancel),
        ping(opaque_data: <<0::64>>)
      ]

      # The header block was decoded, so the HPACK table is still in sync.
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{}, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}, {"x-promised", "value"}],
                  [:end_headers, :end_stream]}
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, [{"x-promised", "value"}]}, {:done, ^ref}] =
               responses
    end

    test "a PUSH_PROMISE with CONTINUATIONs on a stream the client cancelled resets the promised stream",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      {:ok, conn} = HTTP2.cancel_request(conn, ref)

      assert_recv_frames [
        headers(stream_id: stream_id),
        rst_stream(stream_id: stream_id, error_code: :cancel)
      ]

      <<hbf1::1-bytes, hbf2::binary>> = server_encode_headers([{":method", "GET"}, {"a", "b"}])

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 push_promise(stream_id: stream_id, hbf: hbf1, promised_stream_id: 2),
                 continuation(
                   stream_id: stream_id,
                   hbf: hbf2,
                   flags: set_flags(:continuation, [:end_headers])
                 )
               ])

      assert HTTP2.open?(conn)
      assert_recv_frames [rst_stream(stream_id: 2, error_code: :cancel)]
    end

    test "a PUSH_PROMISE frame and a few CONTINUATION frames are received",
         %{conn: conn} do
      promised_stream_id = 4

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # Promised headers.
      headers = promised_headers(conn) ++ [{"foo", "bar"}, {"baz", "bong"}]

      <<hbf1::1-bytes, hbf2::1-bytes, hbf3::binary>> = server_encode_headers(headers)

      # Normal headers.
      hbf = server_encode_headers([{":status", "200"}, {"push", "promise"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: hbf1,
                   promised_stream_id: promised_stream_id
                 ),
                 continuation(stream_id: stream_id, hbf: hbf2),
                 continuation(
                   stream_id: stream_id,
                   hbf: hbf3,
                   flags: set_flags(:continuation, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_stream, :end_headers])
                 )
               ])

      assert [
               {:push_promise, ^ref, promised_ref, headers},
               {:status, ^ref, 200},
               {:headers, ^ref, [{"push", "promise"}]},
               {:done, ^ref}
             ] = responses

      assert is_reference(promised_ref)
      assert headers == promised_headers(conn) ++ [{"foo", "bar"}, {"baz", "bong"}]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: promised_stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(
                   stream_id: promised_stream_id,
                   data: "hello",
                   flags: set_flags(:data, [:end_stream])
                 )
               ])

      assert [
               {:status, ^promised_ref, 200},
               {:headers, ^promised_ref, [{"push", "promise"}]},
               {:data, ^promised_ref, "hello"},
               {:done, ^promised_ref}
             ] = responses

      assert HTTP2.open?(conn)
    end

    @tag connect_options: [client_settings: [enable_push: false]]
    test "receiving PUSH_PROMISE frame when SETTINGS_ENABLE_PUSH is false causes an error",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers(promised_headers(conn))

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: hbf,
                   promised_stream_id: 4,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "received PUSH_PROMISE frame when SETTINGS_ENABLE_PUSH was false"

      assert_recv_frames [goaway(error_code: :protocol_error)]
      refute HTTP2.open?(conn)
    end

    test "if the server tries to reserve an already existing stream the connection errors",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      promised_headers_hbf = server_encode_headers(promised_headers(conn))
      normal_headers_hbf = server_encode_headers([{":status", "200"}])

      assert {:error, %HTTP2{} = conn, error, _responses} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: promised_headers_hbf,
                   promised_stream_id: 4,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 push_promise(
                   stream_id: stream_id,
                   hbf: promised_headers_hbf,
                   promised_stream_id: 4,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: normal_headers_hbf,
                   flags: set_flags(:headers, [:end_stream, :end_headers])
                 )
               ])

      assert_http2_error error, {:protocol_error, debug_data}

      assert debug_data =~
               "promised stream ID 4 is not greater than the last promised stream ID 4"

      refute HTTP2.open?(conn)
    end

    @tag connect_options: [client_settings: [max_concurrent_streams: 1]]
    test "promised streams beyond max_concurrent_streams are refused at promise time",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      promised_headers_hbf = server_encode_headers(promised_headers(conn))
      normal_headers_hbf = server_encode_headers([{":status", "200"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: promised_headers_hbf,
                   promised_stream_id: 4,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 push_promise(
                   stream_id: stream_id,
                   hbf: promised_headers_hbf,
                   promised_stream_id: 6,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 headers(
                   stream_id: stream_id,
                   hbf: normal_headers_hbf,
                   flags: set_flags(:headers, [:end_stream, :end_headers])
                 )
               ])

      # Only the first promise is accepted: it fills the single available slot.
      # The second is refused at decode time, before it can be inserted into the
      # streams map, so it never surfaces as a :push_promise response.
      assert [
               {:push_promise, ^ref, _promised_ref1, _},
               {:status, ^ref, 200},
               {:headers, ^ref, []},
               {:done, ^ref}
             ] = responses

      assert_recv_frames [
        rst_stream(stream_id: 6, error_code: :refused_stream)
      ]

      refute Map.has_key?(conn.streams, 6)
      assert HTTP2.open?(conn)
    end

    for {variant, status} <- [final: "200", interim: "103"] do
      test "a promised stream refused at #{variant} HEADERS time returns an error",
           %{conn: conn} do
        {conn, ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: stream_id)]

        assert {:ok, %HTTP2{} = conn, [{:push_promise, ^ref, promised_ref, _}]} =
                 stream_frames(conn, [
                   push_promise(
                     stream_id: stream_id,
                     hbf: server_encode_headers(promised_headers(conn)),
                     promised_stream_id: 2,
                     flags: set_flags(:push_promise, [:end_headers])
                   )
                 ])

        {:ok, conn} = HTTP2.put_settings(conn, max_concurrent_streams: 0)
        assert_recv_frames [settings()]

        assert {:ok, %HTTP2{} = conn, responses} =
                 stream_frames(conn, [
                   settings(flags: set_flags(:settings, [:ack]), params: []),
                   {:headers, 2, [{":status", unquote(status)}], [:end_headers]}
                 ])

        assert [{:error, ^promised_ref, error}] = responses
        assert_http2_error error, :too_many_concurrent_requests
        assert_recv_frames [rst_stream(stream_id: 2, error_code: :refused_stream)]
        refute Map.has_key?(conn.streams, 2)
        assert HTTP2.open?(conn)
      end
    end

    @tag connect_options: [client_settings: [max_concurrent_streams: 5]]
    test "a flood of PUSH_PROMISE frames cannot grow the streams map past max_concurrent_streams",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      promised_headers_hbf = server_encode_headers(promised_headers(conn))

      # The server promises many more streams than the client's limit but never
      # follows up with the response HEADERS for any of them. Each promise must
      # still be HPACK-decoded to keep the decode table in sync, but only the
      # first five may be retained as reserved streams.
      promised_ids = Enum.map(1..100, &(&1 * 2 + 2))

      promise_frames =
        Enum.map(promised_ids, fn promised_stream_id ->
          push_promise(
            stream_id: stream_id,
            hbf: promised_headers_hbf,
            promised_stream_id: promised_stream_id,
            flags: set_flags(:push_promise, [:end_headers])
          )
        end)

      assert {:ok, %HTTP2{} = conn, responses} = stream_frames(conn, promise_frames)

      # Only five promises surface as responses; the rest are refused.
      assert length(responses) == 5

      reserved_ids =
        for {id, %{state: :reserved_remote}} <- conn.streams, do: id

      assert length(reserved_ids) == 5
      assert reserved_ids == Enum.take(promised_ids, 5)

      # Every refused promise gets a RST_STREAM with REFUSED_STREAM.
      refused_ids = Enum.drop(promised_ids, 5)
      rst_frames = recv_next_frames(length(refused_ids))

      for {frame, expected_id} <- Enum.zip(rst_frames, refused_ids) do
        assert rst_stream(stream_id: ^expected_id, error_code: :refused_stream) = frame
      end

      assert HTTP2.open?(conn)
    end
  end

  describe "misbehaving server" do
    test "the GOAWAY sent on a connection error carries the last promised stream ID",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, [{:push_promise, _, _, _}]} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: server_encode_headers(promised_headers(conn)),
                   promised_stream_id: 6,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      data = IO.iodata_to_binary(encode_raw(_ping = 0x06, 0x00, 3, <<0::64>>))
      assert {:error, %HTTP2{}, _error, []} = HTTP2.stream(conn, {:ssl, conn.socket, data})

      assert_recv_frames [goaway(last_stream_id: 6, error_code: :protocol_error)]
    end

    test "an extension frame in the middle of a header block is a connection error",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])

      data =
        IO.iodata_to_binary([
          Frame.encode(headers(stream_id: stream_id, hbf: hbf, flags: 0x00)),
          encode_raw(_extension_type = 0x20, 0x00, stream_id, "extension"),
          Frame.encode(
            continuation(
              stream_id: stream_id,
              hbf: "",
              flags: set_flags(:continuation, [:end_headers])
            )
          )
        ])

      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl, conn.socket, data})

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "got an extension frame instead of a CONTINUATION frame"

      assert_recv_frames [goaway(error_code: :protocol_error)]

      refute HTTP2.open?(conn)
    end

    for {frame_name, frame} <- [
          headers: quote(do: {:headers, 2, [{":status", "200"}], [:end_headers]}),
          data: quote(do: data(stream_id: 2, data: "some data")),
          rst_stream: quote(do: rst_stream(stream_id: 2, error_code: :cancel)),
          window_update: quote(do: window_update(stream_id: 2, window_size_increment: 1))
        ] do
      test "a #{frame_name} frame on a server stream that was never promised is a connection error",
           %{conn: conn} do
        {conn, _ref} = open_request(conn)

        assert_recv_frames [headers(stream_id: _stream_id)]

        assert {:error, %HTTP2{} = conn, error, []} = stream_frames(conn, [unquote(frame)])

        assert_http2_error error, {:protocol_error, debug_data}
        assert debug_data =~ "frame with stream ID 2 has not been opened yet"

        assert_recv_frames [goaway(error_code: :protocol_error)]

        refute HTTP2.open?(conn)
      end
    end

    test "PRIORITY frames on idle streams are ignored", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      priority_frames =
        for idle_stream_id <- [stream_id + 2, 2] do
          priority(
            stream_id: idle_stream_id,
            exclusive?: false,
            stream_dependency: 0,
            weight: 16
          )
        end

      assert {:ok, %HTTP2{} = conn, []} = stream_frames(conn, priority_frames)
      assert HTTP2.open?(conn)
    end

    test "sends DATA before the response HEADERS", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [data(stream_id: stream_id, data: "hello")])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "DATA frame received before the response HEADERS frame"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "sends DATA after an interim response but before the final HEADERS", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "100"}], [:end_headers]},
                 data(stream_id: stream_id, data: "hello")
               ])

      assert [{:status, ^ref, 100}, {:headers, ^ref, []}, {:error, ^ref, error}] = responses
      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "DATA frame received before the response HEADERS frame"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :protocol_error)]
      assert HTTP2.open?(conn)
    end

    test "sends a frame with the wrong stream id", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers()]

      data = IO.iodata_to_binary(encode_raw(_ping = 0x06, 0x00, 3, <<0::64>>))
      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl, conn.socket, data})

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "frame :ping only allowed at the connection level"

      assert_recv_frames [goaway(error_code: :protocol_error)]

      refute HTTP2.open?(conn)
    end

    test "sends a frame with a bad size", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers()]

      # Payload should be 8 bytes long, but is empty here.
      data = IO.iodata_to_binary(encode_raw(_ping = 0x06, 0x00, 3, <<>>))

      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl, conn.socket, data})

      assert_http2_error error, {:frame_size_error, debug_data}
      assert debug_data =~ "error with size of frame: :ping"

      assert_recv_frames [goaway(error_code: :frame_size_error)]
      refute HTTP2.open?(conn)
    end

    test "sends a frame on a stream with a stream ID bigger than client's biggest",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      bad_stream_id = stream_id + 10

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 {:headers, bad_stream_id, [{":status", "200"}], [:end_headers]}
               ])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "frame with stream ID #{bad_stream_id} has not been opened yet"

      assert_recv_frames [goaway(error_code: :protocol_error)]

      refute HTTP2.open?(conn)
    end
  end

  describe "flow control" do
    test "client sends data that goes over window size of a stream/connection when streaming",
         %{conn: conn} do
      # First we decrease the connection size by 5 bytes, so that the connection window
      # size is smaller than the stream window size.
      {conn, _ref} = open_request(conn, "XXXXX")

      assert_recv_frames [headers(), data()]

      # Then we open a streaming request.
      {conn, ref} = open_request(conn, :stream)

      assert_recv_frames [headers()]

      data = :binary.copy(<<0>>, HTTP2.get_window_size(conn, {:request, ref}) + 1)
      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, ref, data)
      assert_http2_error error, {:exceeds_window_size, :request, window_size}
      assert is_integer(window_size) and window_size >= 0

      data = :binary.copy(<<0>>, HTTP2.get_window_size(conn, :connection) + 1)
      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, ref, data)
      assert_http2_error error, {:exceeds_window_size, :connection, window_size}
      assert is_integer(window_size) and window_size >= 0

      assert HTTP2.open?(conn)
    end

    @tag server_settings: [initial_window_size: 1]
    test "if client's request goes over window size, no HEADER frames are sent", %{conn: conn} do
      expected_window_size = HTTP2.get_window_size(conn, :connection)
      assert {:error, %HTTP2{} = conn, error} = HTTP2.request(conn, "GET", "/", [], "XX")
      assert_http2_error error, {:exceeds_window_size, :request, 1}
      assert HTTP2.open?(conn)
      assert HTTP2.open_request_count(conn) == 0
      assert HTTP2.get_window_size(conn, :connection) == expected_window_size
      refute_receive {:ssl, _, _}
    end

    test "server sends a WINDOW_UPDATE with too big of a size on a stream",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 window_update(
                   stream_id: stream_id,
                   window_size_increment: _max_window_size = 2_147_483_647
                 )
               ])

      assert [{:error, ^ref, error}] = responses
      assert_http2_error error, {:flow_control_error, debug_data}
      assert debug_data =~ "window size too big"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :flow_control_error)]

      assert HTTP2.open?(conn)
    end

    test "server sends a WINDOW_UPDATE with too big of a size on the connection level",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: _stream_id)]

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 window_update(
                   stream_id: 0,
                   window_size_increment: _max_window_size = 2_147_483_647
                 )
               ])

      assert_http2_error error, {:flow_control_error, debug_data}
      assert debug_data =~ "window size too big"

      assert_recv_frames [goaway(error_code: :flow_control_error)]

      refute HTTP2.open?(conn)
    end

    @tag connect_options: [
           stream_window_refill: :manual,
           client_settings: [initial_window_size: 20_000]
         ]
    test "server sends DATA past the stream receive window", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # The data of the last frame fits in the 10_000 bytes left in the stream
      # window, but its pad length byte and padding don't.
      chunk = String.duplicate("a", 10_000)

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: chunk),
                 data(
                   stream_id: stream_id,
                   data: String.duplicate("a", 9_900),
                   padding: String.duplicate("p", 100)
                 )
               ])

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, []},
               {:data, ^ref, ^chunk},
               {:error, ^ref, error}
             ] =
               responses

      assert_http2_error error, {:flow_control_error, debug_data}
      assert debug_data =~ "exceeds the stream receive window"

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :flow_control_error)]

      assert HTTP2.open?(conn)
      assert HTTP2.open_request_count(conn) == 0
      assert conn.receive_window_remaining == 16 * 1024 * 1024 - 20_001
    end

    @tag connect_options: [connection_window_size: 65_535, receive_window_update_threshold: 1]
    test "server sends DATA past the connection receive window", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 16_384)
      frames = for _ <- 1..4, do: data(stream_id: stream_id, data: chunk)

      assert {:error, %HTTP2{} = conn, error, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []} | data] = responses
      assert data == List.duplicate({:data, ref, chunk}, 3)

      assert_http2_error error, {:flow_control_error, debug_data}
      assert debug_data =~ "exceeds the connection receive window"

      assert_recv_frames [goaway(error_code: :flow_control_error)]

      refute HTTP2.open?(conn)
    end

    test "server sends invalid WINDOW_UPDATE with 0 window size increment", %{conn: conn} do
      assert {:error, %HTTP2{} = conn, error, _responses = []} =
               stream_frames(conn, [window_update(stream_id: 0, window_size_increment: 0)])

      assert_http2_error error,
                         {:protocol_error,
                          "error when decoding frame: \"bad WINDOW_SIZE increment\""}

      refute HTTP2.open?(conn)
    end

    test "a WINDOW_UPDATE on a stream the server has ended is ignored", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: server_encode_headers([{":status", "200"}]),
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "", flags: set_flags(:data, [:end_stream])),
                 window_update(stream_id: stream_id, window_size_increment: 1000)
               ])

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, []},
               {:data, ref, ""},
               {:done, ref}
             ]

      assert HTTP2.open?(conn)
    end

    test "a WINDOW_UPDATE on a stream the client cancelled is ignored", %{conn: conn} do
      {conn, ref} = open_request(conn)
      {:ok, conn} = HTTP2.cancel_request(conn, ref)

      assert_recv_frames [
        headers(stream_id: stream_id),
        rst_stream(stream_id: stream_id, error_code: :cancel)
      ]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 window_update(stream_id: stream_id, window_size_increment: 1000)
               ])

      assert HTTP2.open?(conn)
    end

    test "server violates client's max frame size", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 data(stream_id: stream_id, data: :binary.copy(<<0>>, 100_000))
               ])

      assert_http2_error error, {:frame_size_error, debug_data}
      assert debug_data =~ "frame payload exceeds connection's max frame size"

      assert_recv_frames [goaway(error_code: :frame_size_error)]

      refute HTTP2.open?(conn)
    end

    test "client splits data automatically based on server's max frame size",
         %{conn: conn} do
      max_frame_size = HTTP2.get_server_setting(conn, :max_frame_size)

      # The nested list is converted to an iovec which is then split across frames.
      body = [:binary.copy(<<0>>, max_frame_size - 1), [<<1>>, <<2>>]]
      {conn, _ref} = open_request(conn, body)

      assert_recv_frames [
        headers(stream_id: stream_id),
        data(stream_id: stream_id, flags: flags1, data: data1),
        data(stream_id: stream_id, flags: flags2, data: data2)
      ]

      assert flags1 == set_flags(:data, [])
      assert data1 == :binary.copy(<<0>>, max_frame_size - 1) <> <<1>>

      assert flags2 == set_flags(:data, [:end_stream])
      assert data2 == <<2>>

      assert HTTP2.open?(conn)
    end

    test "window size of the connection and single requests can be read with get_window_size/2",
         %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)

      initial_conn_window_size = HTTP2.get_window_size(conn, :connection)
      initial_request_window_size = HTTP2.get_window_size(conn, {:request, ref})

      assert is_integer(initial_conn_window_size) and initial_conn_window_size > 0
      assert is_integer(initial_request_window_size) and initial_request_window_size > 0

      body_chunk = "hello"
      {:ok, conn} = HTTP2.stream_request_body(conn, ref, body_chunk)

      new_conn_window_size = HTTP2.get_window_size(conn, :connection)
      new_request_window_size = HTTP2.get_window_size(conn, {:request, ref})

      assert new_conn_window_size == initial_conn_window_size - byte_size(body_chunk)
      assert new_request_window_size == initial_request_window_size - byte_size(body_chunk)
    end

    test "if the server sends an empty DATA frame, we don't send WINDOW_UPDATE back",
         %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = _conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: "", flags: set_flags(:data, [:end_stream]))
               ])

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :no_error)]

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, []},
               {:data, ref, ""},
               {:done, ref}
             ]
    end

    test "get_window_size/2 raises if the request is not found", %{conn: conn} do
      assert_raise ArgumentError, ~r/request with request reference .+ was not found/, fn ->
        HTTP2.get_window_size(conn, {:request, make_ref()})
      end
    end

    test "request_body_window/2 returns the minimum of connection and request window sizes",
         %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)

      send_window = HTTP2.request_body_window(conn, ref)
      conn_window = HTTP2.get_window_size(conn, :connection)
      request_window = HTTP2.get_window_size(conn, {:request, ref})

      assert send_window == min(conn_window, request_window)
    end

    test "request_body_window/2 decreases after streaming body data", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)

      initial_send_window = HTTP2.request_body_window(conn, ref)
      assert initial_send_window > 0

      body_chunk = "hello"
      {:ok, conn} = HTTP2.stream_request_body(conn, ref, body_chunk)

      assert HTTP2.request_body_window(conn, ref) == initial_send_window - byte_size(body_chunk)
    end

    test "request_body_window/2 doesn't go below zero when the server lowers its window",
         %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)
      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, "0123456789")

      assert_recv_frames [headers(), data()]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(params: [initial_window_size: 0])])

      assert_recv_frames [settings()]

      assert HTTP2.get_window_size(conn, {:request, ref}) == -10
      assert HTTP2.request_body_window(conn, ref) == 0
    end

    test "request_body_window/2 raises if the request is not found", %{conn: conn} do
      assert_raise ArgumentError, ~r/request with request reference .+ was not found/, fn ->
        HTTP2.request_body_window(conn, make_ref())
      end
    end

    @tag server_settings: [initial_window_size: 5]
    test "streaming a body larger than the window using request_body_window/2 in a loop",
         %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)

      assert_recv_frames [headers(stream_id: stream_id)]

      body = "0123456789ABCDE"

      # First chunk: window is 5, so we send 5 bytes.
      assert HTTP2.request_body_window(conn, ref) == 5
      <<chunk1::binary-size(5), rest1::binary>> = body
      {:ok, conn} = HTTP2.stream_request_body(conn, ref, chunk1)

      assert HTTP2.request_body_window(conn, ref) == 0

      assert_recv_frames [data(stream_id: ^stream_id, data: ^chunk1, flags: flags1)]
      assert flags1 == set_flags(:data, [])

      # Server replenishes the stream window so we can send more.
      {:ok, conn, []} =
        stream_frames(conn, [window_update(stream_id: stream_id, window_size_increment: 5)])

      assert HTTP2.request_body_window(conn, ref) == 5
      <<chunk2::binary-size(5), rest2::binary>> = rest1
      {:ok, conn} = HTTP2.stream_request_body(conn, ref, chunk2)

      assert_recv_frames [data(stream_id: ^stream_id, data: ^chunk2)]

      # Final replenishment for the remaining bytes plus :eof.
      {:ok, conn, []} =
        stream_frames(conn, [
          window_update(stream_id: stream_id, window_size_increment: byte_size(rest2))
        ])

      assert HTTP2.request_body_window(conn, ref) == byte_size(rest2)
      {:ok, conn} = HTTP2.stream_request_body(conn, ref, rest2)
      {:ok, _conn} = HTTP2.stream_request_body(conn, ref, :eof)

      assert_recv_frames [
        data(stream_id: ^stream_id, data: ^rest2),
        data(stream_id: ^stream_id, data: "", flags: end_flags)
      ]

      assert end_flags == set_flags(:data, [:end_stream])
    end
  end

  describe "default receive windows" do
    test "advertises the configured connection window with a WINDOW_UPDATE in the preface",
         %{conn: conn} do
      # The default :connection_window_size is 16 MB; the preface carries
      # a WINDOW_UPDATE for `16 MB - 65_535` so the server sees the peak
      # from the start.
      assert conn.receive_window_size == 16 * 1024 * 1024
      assert conn.receive_window_remaining == 16 * 1024 * 1024
    end

    test "advertises the configured stream window via SETTINGS", %{conn: conn} do
      # The default :client_settings[:initial_window_size] is 4 MB.
      assert conn.client_settings.initial_window_size == 4 * 1024 * 1024

      {conn, _ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert conn.streams[stream_id].receive_window_size == 4 * 1024 * 1024
      assert conn.streams[stream_id].receive_window_remaining == 4 * 1024 * 1024
    end

    @tag connect_options: [connection_window_size: 1_000_000]
    test "supports a custom :connection_window_size", %{conn: conn} do
      assert conn.receive_window_size == 1_000_000
      assert conn.receive_window_remaining == 1_000_000
    end

    @tag :no_connection
    test "streams opened before the SETTINGS ACK track the advertised window, not the default",
         %{server_port: port, server_socket_task: server_socket_task} do
      # Regression: when the user advertises a stream window smaller than
      # the library default (4 MB), streams opened before the server's
      # SETTINGS ACK must track the advertised value. Otherwise the
      # client holds onto credit the server never granted, never crosses
      # the refill threshold, never sends a stream-level WINDOW_UPDATE,
      # and the connection stalls after the server exhausts its send
      # window.
      assert {:ok, conn} =
               HTTP2.connect(:https, "localhost", port,
                 transport_opts: [verify: :verify_none],
                 client_settings: [initial_window_size: 65_535]
               )

      {:ok, _server_socket} = Task.await(server_socket_task)

      # Open a request *before* the server has ACKed our SETTINGS — this
      # is the pre-ACK window where the struct must already reflect what
      # was advertised, not the library default.
      assert {:ok, conn, ref} = HTTP2.request(conn, "GET", "/", [], nil)

      stream_id = conn.ref_to_stream_id[ref]
      assert conn.streams[stream_id].receive_window_size == 65_535
      assert conn.streams[stream_id].receive_window_remaining == 65_535
    end

    @tag connect_options: [connection_window_size: 65_535]
    test "omits the preface WINDOW_UPDATE when the configured window equals the spec default",
         %{conn: conn} do
      # At 65_535 there's nothing to advertise beyond SETTINGS — the
      # preface should not carry an extra WINDOW_UPDATE.
      assert conn.receive_window_size == 65_535
      assert conn.receive_window_remaining == 65_535
    end

    for {name, option, value} <- [
          {"a :connection_window_size below the spec minimum", :connection_window_size, 1024},
          {"a :connection_window_size above 2^31-1", :connection_window_size, 2_147_483_648},
          {"a non-positive :receive_window_update_threshold", :receive_window_update_threshold, 0}
        ] do
      @tag :no_connection
      test "rejects #{name} and closes the socket",
           %{server_port: port, server_socket_task: server_socket_task} do
        option = unquote(option)

        assert_raise ArgumentError, ~r/#{inspect(option)}/, fn ->
          HTTP2.connect(:https, "localhost", port, [
            {:transport_opts, [verify: :verify_none]},
            {option, unquote(value)}
          ])
        end

        assert {:ok, server_socket} = Task.await(server_socket_task)
        assert {:error, :closed} = :ssl.recv(server_socket, 0, 1000)
      end
    end
  end

  describe "receive window batching" do
    @describetag connect_options: [
                   connection_window_size: 100_000,
                   receive_window_update_threshold: 40_000,
                   client_settings: [initial_window_size: 100_000]
                 ]

    test "lowering the initial window size refills a stream left at the threshold",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      # 50_000 bytes consumed leave 50_000 bytes of the stream window, above the
      # 40_000 threshold. Lowering the window by 50_000 leaves the server none.
      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..5, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames []

      {:ok, conn} = HTTP2.put_settings(conn, initial_window_size: 50_000)
      assert_recv_frames [settings(params: [initial_window_size: 50_000])]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 50_000)]
      assert conn.streams[stream_id].receive_window_remaining == 50_000
    end

    @tag :with_transport_mock
    test "the settings after a lower initial window size are applied before the refill is sent",
         %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, _ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..5, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      {:ok, conn} = HTTP2.put_settings(conn, initial_window_size: 50_000, enable_push: false)
      assert_recv_frames [settings(params: [initial_window_size: 50_000, enable_push: false])]

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:econnreset)}
      end)

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      assert_transport_error error, :econnreset
      assert HTTP2.get_client_setting(conn, :initial_window_size) == 50_000
      assert HTTP2.get_client_setting(conn, :enable_push) == false
    end

    test "padding of DATA frames counts towards the receive windows", %{conn: conn} do
      {conn, _ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      # Each payload is 9_201 bytes: 1 byte of pad length, 9_000 bytes of data
      # and 200 bytes of padding. 7 frames drop both windows to 35_593, below the
      # 40_000 threshold, and the refill has to cover the whole payloads.
      chunk = String.duplicate("a", 9_000)
      padding = String.duplicate("p", 200)

      frames = for _ <- 1..7, do: data(stream_id: stream_id, data: chunk, padding: padding)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames [
        window_update(stream_id: 0, window_size_increment: 64_407),
        window_update(stream_id: ^stream_id, window_size_increment: 64_407)
      ]

      assert conn.receive_window_remaining == 100_000
      assert conn.streams[stream_id].receive_window_remaining == 100_000
    end

    test "a PADDED DATA frame with no data and no padding counts its pad length byte",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: "", padding: "")
               ])

      assert conn.receive_window_remaining == 99_999
      assert conn.streams[stream_id].receive_window_remaining == 99_999
    end

    test "does not send WINDOW_UPDATE until remaining window drops below threshold",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      # 50_000 bytes consumed leaves 50_000 remaining on both windows,
      # above the 40_000 threshold, so no WINDOW_UPDATE should go out.
      chunk = String.duplicate("a", 10_000)

      frames = for _ <- 1..5, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = _conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames []
    end

    test "sends one WINDOW_UPDATE topping both windows back to peak once the threshold is crossed",
         %{conn: conn} do
      {conn, _ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      # 60_000 bytes consumed drops both windows to exactly the 40_000
      # threshold; the 7th frame lands after the refill so there's
      # still just one WINDOW_UPDATE per window.
      chunk = String.duplicate("a", 10_000)

      frames = for _ <- 1..7, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = _conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames [
        window_update(stream_id: 0, window_size_increment: 60_000),
        window_update(stream_id: ^stream_id, window_size_increment: 60_000)
      ]
    end

    test "set_window_size/3 raises the target so subsequent refills top up to the new peak",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      # Raise the connection peak mid-flight. set_window_size sends its own
      # WINDOW_UPDATE for the bump; drain that before proceeding.
      {:ok, conn} = HTTP2.set_window_size(conn, :connection, 500_000)
      assert_recv_frames [window_update(stream_id: 0, window_size_increment: 400_000)]

      # Also raise the stream peak so the stream doesn't bottleneck the
      # connection-level test.
      {:ok, conn} = HTTP2.set_window_size(conn, {:request, ref}, 500_000)
      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 400_000)]

      # Consume enough to drop both windows to the 40_000 threshold;
      # the refill should top up to the raised 500_000 peak, not the
      # original 100_000 configured at connect.
      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..46, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = _conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames [
        window_update(stream_id: 0, window_size_increment: 460_000),
        window_update(stream_id: ^stream_id, window_size_increment: 460_000)
      ]
    end

    test "set_window_size/3 keeps the bytes consumed before the window grew",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..5, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      {:ok, conn} = HTTP2.set_window_size(conn, :connection, 110_000)
      assert_recv_frames [window_update(stream_id: 0, window_size_increment: 10_000)]

      {:ok, conn} = HTTP2.set_window_size(conn, {:request, ref}, 110_000)
      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 10_000)]

      assert conn.receive_window_remaining == 60_000
      assert conn.streams[stream_id].receive_window_remaining == 60_000

      # 20_000 more bytes drop both windows to the 40_000 threshold.
      frames = for _ <- 1..2, do: data(stream_id: stream_id, data: chunk)
      assert {:ok, %HTTP2{} = _conn, _responses} = stream_frames(conn, frames)

      assert_recv_frames [
        window_update(stream_id: 0, window_size_increment: 70_000),
        window_update(stream_id: ^stream_id, window_size_increment: 70_000)
      ]
    end
  end

  describe "manual stream window refill" do
    @describetag connect_options: [
                   connection_window_size: 100_000,
                   receive_window_update_threshold: 40_000,
                   client_settings: [initial_window_size: 100_000],
                   stream_window_refill: :manual
                 ]

    test "lowering the initial window size refills a released stream left at the threshold",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..5, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      # The 50_000 bytes left in the stream window are above the 40_000
      # threshold, so releasing the body sends nothing yet.
      assert {:ok, conn} = HTTP2.refill_window(conn, ref, 50_000)
      assert_recv_frames []

      {:ok, conn} = HTTP2.put_settings(conn, initial_window_size: 50_000)
      assert_recv_frames [settings(params: [initial_window_size: 50_000])]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 50_000)]
      assert conn.streams[stream_id].receive_window_remaining == 50_000
    end

    test "holds back the stream refill until the body is released and refills the connection",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..7, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []} | data_responses] = responses
      assert data_responses == List.duplicate({:data, ref, chunk}, 7)

      # The 6th frame drops the connection window to the 40_000 threshold.
      assert_recv_frames [window_update(stream_id: 0, window_size_increment: 60_000)]

      assert conn.streams[stream_id].receive_window_remaining == 30_000
      assert conn.streams[stream_id].receive_window_unreleased == 70_000

      assert {:ok, conn} = HTTP2.refill_window(conn, ref, 70_000)

      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 70_000)]

      assert conn.streams[stream_id].receive_window_remaining == 100_000
      assert conn.streams[stream_id].receive_window_unreleased == 0
    end

    test "refills only the released part of the body", %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..7, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames [window_update(stream_id: 0)]

      assert {:ok, conn} = HTTP2.refill_window(conn, ref, 20_000)

      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 20_000)]

      assert conn.streams[stream_id].receive_window_remaining == 50_000
      assert conn.streams[stream_id].receive_window_unreleased == 50_000
    end

    test "batches released bytes into the next refill below the threshold", %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..5, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      # 50_000 bytes remain on the stream window, above the threshold.
      assert {:ok, conn} = HTTP2.refill_window(conn, ref, 50_000)
      assert_recv_frames []

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [data(stream_id: stream_id, data: chunk)])

      # The released 50_000 bytes go out once the window drops to the threshold,
      # the 10_000 bytes of the last frame are still held back.
      assert_recv_frames [
        window_update(stream_id: 0, window_size_increment: 60_000),
        window_update(stream_id: ^stream_id, window_size_increment: 50_000)
      ]

      assert conn.streams[stream_id].receive_window_remaining == 90_000
      assert conn.streams[stream_id].receive_window_unreleased == 10_000
    end

    test "refills padding without waiting for the body to be released", %{conn: conn} do
      {conn, _ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      # Each payload is 9_201 bytes: 1 byte of pad length, 9_000 bytes of data
      # and 200 bytes of padding. 7 frames drop both windows below the 40_000
      # threshold and the stream refill covers the 7 * 201 padding bytes.
      chunk = String.duplicate("a", 9_000)
      padding = String.duplicate("p", 200)
      frames = for _ <- 1..7, do: data(stream_id: stream_id, data: chunk, padding: padding)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames [
        window_update(stream_id: 0, window_size_increment: 64_407),
        window_update(stream_id: ^stream_id, window_size_increment: 1_407)
      ]

      assert conn.streams[stream_id].receive_window_remaining == 37_000
      assert conn.streams[stream_id].receive_window_unreleased == 63_000
    end

    test "refills after set_window_size/3 grows a window with unreleased data",
         %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..7, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames [window_update(stream_id: 0)]

      {:ok, conn} = HTTP2.set_window_size(conn, {:request, ref}, 110_000)
      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 10_000)]

      assert conn.streams[stream_id].receive_window_remaining == 40_000

      assert {:ok, conn} = HTTP2.refill_window(conn, ref, 70_000)

      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 70_000)]

      assert conn.streams[stream_id].receive_window_remaining == 110_000
    end

    @tag :with_transport_mock
    test "keeps the bytes unreleased when the WINDOW_UPDATE can't be sent", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)

      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      chunk = String.duplicate("a", 10_000)
      frames = for _ <- 1..7, do: data(stream_id: stream_id, data: chunk)

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]} | frames
               ])

      assert_recv_frames [window_update(stream_id: 0)]

      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:enobufs)}
      end)

      assert {:error, %HTTP2{} = conn, error} = HTTP2.refill_window(conn, ref, 70_000)
      assert_transport_error error, :enobufs
      assert conn.streams[stream_id].receive_window_unreleased == 70_000

      expect(TransportMock, :send, &Transport.SSL.send/2)
      assert {:ok, conn} = HTTP2.refill_window(conn, ref, 70_000)
      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 70_000)]
      assert conn.streams[stream_id].receive_window_remaining == 100_000
    end

    test "returns an error when releasing more than was received", %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: String.duplicate("a", 10_000))
               ])

      assert {:ok, conn} = HTTP2.refill_window(conn, ref, 4_000)

      assert {:error, ^conn, error} = HTTP2.refill_window(conn, ref, 6_001)
      assert_http2_error error, {:refill_exceeds_received, 6_000, 6_001}

      assert_recv_frames []
    end

    test "is a no-op for completed and unknown requests", %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: "hello", flags: set_flags(:data, [:end_stream]))
               ])

      assert {:ok, ^conn} = HTTP2.refill_window(conn, ref, 5)
      assert {:ok, ^conn} = HTTP2.refill_window(conn, make_ref(), 5)

      assert_recv_frames []
    end

    test "accepts the size of an empty DATA frame", %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: "", flags: set_flags(:data, [:end_stream]))
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:data, ^ref, ""}, {:done, ^ref}] =
               responses

      assert {:ok, ^conn} = HTTP2.refill_window(conn, ref, 0)
      assert_recv_frames []
    end

    test "raises on a negative size", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_raise ArgumentError, ~r/size must be a non-negative integer/, fn ->
        HTTP2.refill_window(conn, ref, -1)
      end
    end

    @tag connect_options: []
    test "raises when the connection refills stream windows automatically", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_raise ArgumentError, ~r/stream_window_refill: :manual/, fn ->
        HTTP2.refill_window(conn, ref, 1)
      end
    end

    @tag :no_connection
    test "rejects an invalid :stream_window_refill option and closes the socket",
         %{server_port: port, server_socket_task: server_socket_task} do
      assert_raise ArgumentError, ~r/:stream_window_refill/, fn ->
        HTTP2.connect(:https, "localhost", port,
          transport_opts: [verify: :verify_none],
          stream_window_refill: :sometimes
        )
      end

      assert {:ok, server_socket} = Task.await(server_socket_task)
      assert {:error, :closed} = :ssl.recv(server_socket, 0, 1000)
    end
  end

  describe "settings" do
    test "the header table size setting is applied when the server acknowledges it",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      {:ok, conn} = HTTP2.put_settings(conn, header_table_size: 8192)
      assert_recv_frames [settings(params: [header_table_size: 8192])]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      assert HTTP2.get_client_setting(conn, :header_table_size) == 8192

      # The server can now signal a dynamic table size of 8192 at the start of a block.
      server = Process.get(@server_pdict_key)

      Process.put(
        @server_pdict_key,
        put_in(server.encode_table, HPAX.resize(HPAX.new(8192), 8192))
      )

      assert {:ok, %HTTP2{}, [{:status, ^ref, 200}, {:headers, ^ref, []}, {:done, ^ref}]} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers, :end_stream]}
               ])
    end

    test "a raised header table size leaves the table size to the server", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      # The server picks a 64 byte table and stores ":status: 404" in it, which takes 42 bytes.
      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: <<0x3F, 0x21, 0x48, 3, "404">>,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert [{:status, ^ref, 404}, {:headers, ^ref, []}, {:done, ^ref}] = responses

      {:ok, conn} = HTTP2.put_settings(conn, header_table_size: 8192)
      assert_recv_frames [settings(params: [header_table_size: 8192])]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      # The server didn't ask for more room, so storing ":status: 500" evicts ":status: 404".
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: <<0x48, 3, "500">>,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert [{:status, ^ref, 500}, {:headers, ^ref, []}, {:done, ^ref}] = responses

      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: <<0xBF>>,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert_http2_error error, {:compression_error, debug_data}
      assert debug_data =~ "unable to decode headers: {:index_not_found, 63}"

      assert_recv_frames [goaway(error_code: :compression_error)]

      refute HTTP2.open?(conn)
    end

    test "a lowered header table size has to be signalled by the server", %{conn: conn} do
      conn = fill_server_header_table(conn)

      {:ok, conn} = HTTP2.put_settings(conn, header_table_size: 0)
      assert_recv_frames [settings(params: [header_table_size: 0])]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: <<0x88>>,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert_http2_error error, {:compression_error, debug_data}
      assert debug_data =~ "unable to decode headers: :missing_size_update"

      assert_recv_frames [goaway(error_code: :compression_error)]

      refute HTTP2.open?(conn)
    end

    test "a response that signals the lowered header table size is accepted", %{conn: conn} do
      conn = fill_server_header_table(conn)

      {:ok, conn} = HTTP2.put_settings(conn, header_table_size: 0)
      assert_recv_frames [settings(params: [header_table_size: 0])]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: <<0x20, 0x88>>,
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert [{:status, ^ref, 200}, {:headers, ^ref, []}, {:done, ^ref}] = responses
      assert HTTP2.open?(conn)
    end

    @tag server_settings: [header_table_size: 65_536]
    test "the encode table uses at most 4096 bytes when the server allows more",
         %{conn: conn} do
      server = Process.get(@server_pdict_key)
      Process.put(@server_pdict_key, %{server | decode_table: HPAX.new(65_536)})

      # Each header takes 49 bytes in the table, so the 100 headers take 4_900 bytes.
      headers = for i <- 100..199, do: {"x-header-#{i}", "value"}

      assert {:ok, conn, _ref} = HTTP2.request(conn, "GET", "/", headers, nil)
      assert_recv_frames [headers(hbf: hbf)]

      # The block starts with a dynamic table size update to 4096.
      assert <<0x3F, 0xE1, 0x1F, _rest::binary>> = hbf

      decoded_headers = server_decode_headers(hbf)
      assert Enum.take(decoded_headers, -100) == headers

      server = Process.get(@server_pdict_key)
      assert server.decode_table.max_table_size == 4096
      assert server.decode_table.size <= 4096

      assert HTTP2.get_server_setting(conn, :header_table_size) == 65_536
      assert HTTP2.open?(conn)
    end

    @tag connect_options: [
           receive_window_update_threshold: 8,
           client_settings: [initial_window_size: 16]
         ]
    test "shrinking the initial window size keeps the remaining credit in sync",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: "123456")
               ])

      assert conn.streams[stream_id].receive_window_remaining == 10

      {:ok, conn} = HTTP2.put_settings(conn, initial_window_size: 8)
      assert_recv_frames [settings(params: [initial_window_size: 8])]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      # The 2 bytes of credit left are below the threshold, so the stream is
      # refilled right away.
      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 6)]
      assert conn.streams[stream_id].receive_window_size == 8
      assert conn.streams[stream_id].receive_window_remaining == 8

      assert {:ok, %HTTP2{} = conn, [{:data, ^ref, "12"}]} =
               stream_frames(conn, [data(stream_id: stream_id, data: "12")])

      assert conn.streams[stream_id].receive_window_remaining == 8
      assert_recv_frames [window_update(stream_id: ^stream_id, window_size_increment: 2)]
    end

    @tag connect_options: [
           stream_window_refill: :manual,
           client_settings: [initial_window_size: 16]
         ]
    test "an empty DATA frame is accepted on a stream whose receive window is negative",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers]},
                 data(stream_id: stream_id, data: "1234567890")
               ])

      {:ok, conn} = HTTP2.put_settings(conn, initial_window_size: 4)
      assert_recv_frames [settings(params: [initial_window_size: 4])]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

      assert conn.streams[stream_id].receive_window_remaining == -6

      assert {:ok, %HTTP2{} = conn, [{:data, ^ref, ""}, {:done, ^ref}]} =
               stream_frames(conn, [
                 data(stream_id: stream_id, data: "", flags: set_flags(:data, [:end_stream]))
               ])

      assert HTTP2.open_request_count(conn) == 0
    end

    test "put_settings/2 can be used to send settings to server", %{conn: conn} do
      {:ok, conn} =
        HTTP2.put_settings(conn, max_concurrent_streams: 123, initial_window_size: 1_000)

      assert_recv_frames [settings() = frame]
      assert settings(frame, :params) == [max_concurrent_streams: 123, initial_window_size: 1_000]
      assert settings(frame, :flags) == set_flags(:settings, [])

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [
                 settings(flags: set_flags(:settings, [:ack]), params: [])
               ])

      assert HTTP2.get_client_setting(conn, :initial_window_size) == 1_000
      assert HTTP2.open?(conn)
    end

    test "put_settings/2 raises an error if the argument is not a keyword list", %{conn: conn} do
      assert_raise ArgumentError, "settings must be a keyword list", fn ->
        HTTP2.put_settings(conn, [:setting1, :setting2])
      end
    end

    test "put_settings/2 fails with unknown or invalid settings", %{conn: conn} do
      assert_raise ArgumentError, ":header_table_size must be an integer, got: :oops", fn ->
        HTTP2.put_settings(conn, header_table_size: :oops)
      end

      assert_raise ArgumentError, ~r/:max_header_list_size must be an integer/, fn ->
        HTTP2.put_settings(conn, max_header_list_size: :infinity)
      end

      assert_raise ArgumentError, "unknown setting parameter :oops", fn ->
        HTTP2.put_settings(conn, oops: 1)
      end

      assert_raise ArgumentError, ~r/:enable_connect_protocol is only valid for server/, fn ->
        HTTP2.put_settings(conn, enable_connect_protocol: true)
      end
    end

    @tag :with_transport_mock
    test "put_settings/2 returns an error if sending the SETTINGS frame returns an error",
         %{conn: conn} do
      TransportMock
      |> expect(:send, fn _socket, _data -> {:error, Transport.SSL.wrap_error(:timeout)} end)
      |> expect(:close, fn _socket -> :ok end)

      assert {:error, %HTTP2{} = conn, error} =
               HTTP2.put_settings(conn, max_concurrent_streams: 10)

      assert_transport_error error, :timeout
      refute HTTP2.open?(conn)
    end

    test "get_server_setting/2 can be used to read server settings", %{conn: conn} do
      assert HTTP2.get_server_setting(conn, :max_concurrent_streams) == 100
      assert HTTP2.get_server_setting(conn, :enable_push) == true
      assert HTTP2.get_server_setting(conn, :enable_connect_protocol) == false
    end

    test "get_server_setting/2 fails with unknown settings", %{conn: conn} do
      assert_raise ArgumentError, "unknown HTTP/2 setting: :unknown", fn ->
        HTTP2.get_server_setting(conn, :unknown)
      end
    end

    test "server can update the initial window size and affect open streams",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers()]

      {:ok, %HTTP2{} = conn, []} =
        stream_frames(conn, [settings(params: [initial_window_size: 100])])

      assert HTTP2.get_server_setting(conn, :initial_window_size) == 100

      # This stream is half_closed_local, so there's not point in updating its window size since
      # we won't send anything on it anymore.
      assert HTTP2.get_window_size(conn, {:request, ref}) == 65535

      assert_recv_frames [settings(flags: flags)]
      assert flags == set_flags(:settings, [:ack])
    end

    @tag :no_connection
    test "protocol error when server sends an invalid setting",
         %{server_port: server_port, server_socket_task: server_socket_task} do
      ack_flags = Frame.set_flags(:settings, [:ack])

      assert {:ok, %HTTP2{} = conn} =
               HTTP2.connect(:https, "localhost", server_port,
                 transport_opts: [verify: :verify_none]
               )

      {:ok, server_socket} = Task.await(server_socket_task)
      :ok = TestServer.perform_http2_handshake(server_socket)

      server = TestServer.new(server_socket)
      Process.put(@server_pdict_key, server)

      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [
                 settings(params: [max_frame_size: 1]),
                 settings(flags: ack_flags, params: [])
               ])

      assert %Mint.HTTPError{reason: reason} = error

      assert reason ==
               {:protocol_error, "MAX_FRAME_SIZE setting parameter outside of allowed range"}

      refute HTTP2.open?(conn)
    end

    test "client ignores settings ACKs if client settings queue is empty", %{conn: conn} do
      log =
        capture_log(fn ->
          assert {:ok, %HTTP2{} = conn, []} =
                   stream_frames(conn, [settings(flags: set_flags(:settings, [:ack]), params: [])])

          assert HTTP2.open?(conn)
        end)

      assert log =~ "Received SETTINGS ACK but client is not waiting for ACKs"
    end

    test "server can send the :enable_push setting", %{conn: conn} do
      {:ok, %HTTP2{} = conn, []} = stream_frames(conn, [settings(params: [enable_push: false])])
      assert HTTP2.get_server_setting(conn, :enable_push) == false
    end

    test "if server sets :enable_push to 1, we send a connection error", %{conn: conn} do
      assert {:error, %HTTP2{} = conn, error, []} =
               stream_frames(conn, [settings(params: [enable_push: true])])

      assert_http2_error error, {:protocol_error, debug_data}
      assert debug_data =~ "SETTINGS_ENABLE_PUSH set to 1 by the server"

      assert_recv_frames [goaway(error_code: :protocol_error)]
      refute HTTP2.open?(conn)
    end

    test "if server sends a SETTINGS ACK with a payload, we send a connection error",
         %{conn: conn} do
      data =
        IO.iodata_to_binary(encode_raw(_settings = 0x04, _ack = 0x01, 0, <<0x03::16, 1::32>>))

      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.stream(conn, {:ssl, conn.socket, data})

      assert_http2_error error, {:frame_size_error, debug_data}
      assert debug_data =~ "error with size of frame: :settings"

      assert_recv_frames [goaway(error_code: :frame_size_error)]
      refute HTTP2.open?(conn)
    end

    test "if server sends an invalid :initial_window_size, we send a connection error",
         %{conn: conn} do
      assert {:error, %HTTP2{} = conn, error, responses} =
               stream_frames(conn, [
                 settings(params: [initial_window_size: 1_000_000_000_000_000])
               ])

      assert responses == []
      assert_http2_error error, {:flow_control_error, message}
      assert message =~ ~r/INITIAL_WINDOW_SIZE setting of \d+ is too big/

      refute HTTP2.open?(conn)
    end

    test "if server sends an invalid :max_frame_size, we send a connection error",
         %{conn: conn} do
      assert {:error, %HTTP2{} = conn, error, responses} =
               stream_frames(conn, [settings(params: [max_frame_size: 0])])

      assert responses == []
      assert_http2_error error, {:protocol_error, message}
      assert message == "MAX_FRAME_SIZE setting parameter outside of allowed range"

      refute HTTP2.open?(conn)
    end

    test "get_client_setting/2", %{conn: conn} do
      assert HTTP2.get_client_setting(conn, :max_concurrent_streams) == 100
    end
  end

  describe "CONNECT tunnels" do
    test "tunnels bytes in both directions", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP2.request(conn, "CONNECT", "example.com:80", [], :stream)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])

      assert {:ok, %HTTP2{} = conn, [{:status, ^ref, 200}, {:headers, ^ref, []}]} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 )
               ])

      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, "hello")
      assert_recv_frames [data(stream_id: ^stream_id, data: "hello") = data_frame]
      refute flag_set?(data(data_frame, :flags), :data, :end_stream)

      assert {:ok, %HTTP2{} = conn, [{:data, ^ref, "world"}]} =
               stream_frames(conn, [
                 data(stream_id: stream_id, data: "world", flags: set_flags(:data, []))
               ])

      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, "again")
      assert_recv_frames [data(stream_id: ^stream_id, data: "again")]

      assert HTTP2.open_request_count(conn) == 1
      assert HTTP2.open?(conn)
    end

    test "content-length: 0 on the response does not end the tunnel", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP2.request(conn, "CONNECT", "example.com:443", [], :stream)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}, {"content-length", "0"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "tunneled", flags: set_flags(:data, []))
               ])

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, [{"content-length", "0"}]},
               {:data, ref, "tunneled"}
             ]

      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, "out")
      assert_recv_frames [data(stream_id: ^stream_id, data: "out")]

      assert HTTP2.open_request_count(conn) == 1
      assert HTTP2.open?(conn)
    end

    test "a 204 response establishes the tunnel", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP2.request(conn, "CONNECT", "example.com:443", [], :stream)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "204"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "hello", flags: set_flags(:data, [:end_stream]))
               ])

      assert responses == [
               {:status, ref, 204},
               {:headers, ref, []},
               {:data, ref, "hello"},
               {:done, ref}
             ]

      assert HTTP2.open?(conn)
    end

    test "an END_STREAM from the server closes the whole tunnel", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP2.request(conn, "CONNECT", "example.com:443", [], :stream)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "bye", flags: set_flags(:data, [:end_stream]))
               ])

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, []},
               {:data, ref, "bye"},
               {:done, ref}
             ]

      assert_recv_frames [rst_stream(stream_id: ^stream_id, error_code: :no_error)]

      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, ref, "x")
      assert_http2_error error, :unknown_request_to_stream

      assert HTTP2.open_request_count(conn) == 0
      assert HTTP2.open?(conn)
    end

    test "an :eof from the client half-closes the tunnel and data can still be received",
         %{conn: conn} do
      assert {:ok, conn, ref} = HTTP2.request(conn, "CONNECT", "example.com:443", [], :stream)

      assert_recv_frames [headers(stream_id: stream_id)]

      hbf = server_encode_headers([{":status", "200"}])

      assert {:ok, %HTTP2{} = conn, [{:status, ^ref, 200}, {:headers, ^ref, []}]} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 )
               ])

      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, "last")
      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, :eof)

      assert_recv_frames [
        data(stream_id: ^stream_id, data: "last") = data1,
        data(stream_id: ^stream_id, data: "") = data2
      ]

      refute flag_set?(data(data1, :flags), :data, :end_stream)
      assert flag_set?(data(data2, :flags), :data, :end_stream)

      assert {:ok, %HTTP2{} = conn, [{:data, ^ref, "still coming"}]} =
               stream_frames(conn, [
                 data(stream_id: stream_id, data: "still coming", flags: set_flags(:data, []))
               ])

      assert {:ok, %HTTP2{} = conn, [{:data, ^ref, ""}, {:done, ^ref}]} =
               stream_frames(conn, [
                 data(stream_id: stream_id, data: "", flags: set_flags(:data, [:end_stream]))
               ])

      assert_recv_frames []

      assert HTTP2.open_request_count(conn) == 0
      assert HTTP2.open?(conn)
    end

    test "a CONNECT request with a nil body opens a receive-only tunnel", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP2.request(conn, "CONNECT", "example.com:443", [], nil)

      assert_recv_frames [headers(stream_id: stream_id) = headers_frame]
      assert flag_set?(headers(headers_frame, :flags), :headers, :end_stream)

      hbf = server_encode_headers([{":status", "200"}])

      assert {:ok, %HTTP2{} = conn,
              [{:status, ^ref, 200}, {:headers, ^ref, []}, {:data, ^ref, "in"}]} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id,
                   hbf: hbf,
                   flags: set_flags(:headers, [:end_headers])
                 ),
                 data(stream_id: stream_id, data: "in", flags: set_flags(:data, []))
               ])

      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, ref, "x")
      assert_http2_error error, :request_is_not_streaming

      assert HTTP2.open?(conn)
    end
  end

  describe "stream_request_body/3" do
    test "streaming a request", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)
      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, "foo")
      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, "bar")
      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, :eof)

      assert_recv_frames [
        headers(stream_id: stream_id) = headers,
        data(stream_id: stream_id, data: "foo") = data1,
        data(stream_id: stream_id, data: "bar") = data2,
        data(stream_id: stream_id, data: "") = data3
      ]

      refute flag_set?(headers(headers, :flags), :headers, :end_stream)
      refute flag_set?(data(data1, :flags), :data, :end_stream)
      refute flag_set?(data(data2, :flags), :data, :end_stream)
      assert flag_set?(data(data3, :flags), :data, :end_stream)

      assert HTTP2.open?(conn)
    end

    test "ending a request whose send window is negative", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)
      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, "0123456789")

      assert_recv_frames [
        headers(stream_id: stream_id),
        data(stream_id: stream_id, data: "0123456789")
      ]

      assert {:ok, %HTTP2{} = conn, []} =
               stream_frames(conn, [settings(params: [initial_window_size: 0])])

      assert_recv_frames [settings(flags: flags)]
      assert flags == set_flags(:settings, [:ack])
      assert HTTP2.get_window_size(conn, {:request, ref}) == -10

      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, ref, "")
      assert_http2_error error, {:exceeds_window_size, :request, -10}
      assert_recv_frames []

      assert {:ok, conn} = HTTP2.stream_request_body(conn, ref, :eof)

      assert_recv_frames [data(stream_id: ^stream_id, data: "", flags: flags)]
      assert flag_set?(flags, :data, :end_stream)

      assert HTTP2.open?(conn)
    end

    test "streaming a request on a request that wasn't opened with :stream errors out",
         %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert HTTP2.open_request_count(conn) == 1
      expected_window_size = HTTP2.get_window_size(conn, :connection)

      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, ref, "foo")
      assert_http2_error error, :request_is_not_streaming

      assert HTTP2.get_window_size(conn, :connection) == expected_window_size
      assert HTTP2.open_request_count(conn) == 1

      assert HTTP2.open?(conn)
    end

    test "streaming to an unknown request returns an error", %{conn: conn} do
      assert HTTP2.open_request_count(conn) == 0
      expected_window_size = HTTP2.get_window_size(conn, :connection)

      assert {:error, %HTTP2{} = conn, error} = HTTP2.stream_request_body(conn, make_ref(), "x")
      assert_http2_error error, :unknown_request_to_stream

      assert HTTP2.get_window_size(conn, :connection) == expected_window_size
      assert HTTP2.open_request_count(conn) == 0
      assert HTTP2.open?(conn)
    end

    test "streaming a request with trailer headers", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)

      # Using 1000 headers will go over the default max_frame_size so that the
      # HEADERS frame for the trailer headers will also be split into a HEADERS
      # plus CONTINUATION frames.
      trailer_headers = for index <- 1..1000, do: {"my-trailer-#{index}", "value"}

      assert {:ok, _conn} = HTTP2.stream_request_body(conn, ref, {:eof, trailer_headers})

      assert_recv_frames [
        headers(stream_id: stream_id) = headers,
        headers(stream_id: stream_id, hbf: trailer_hbf1) = trailer_headers1,
        continuation(stream_id: stream_id, hbf: trailer_hbf2) = trailer_headers2
      ]

      assert flag_set?(headers(headers, :flags), :headers, :end_headers)
      refute flag_set?(headers(headers, :flags), :headers, :end_stream)

      refute flag_set?(headers(trailer_headers1, :flags), :headers, :end_headers)
      assert flag_set?(headers(trailer_headers1, :flags), :headers, :end_stream)

      assert flag_set?(continuation(trailer_headers2, :flags), :continuation, :end_headers)

      assert server_decode_headers(trailer_hbf1 <> trailer_hbf2) == trailer_headers
    end

    test "trailers keep the open request count", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn} =
               HTTP2.stream_request_body(conn, ref, {:eof, [{"x-trailer", "value"}]})

      assert_recv_frames [headers(stream_id: ^stream_id)]
      assert HTTP2.open_request_count(conn) == 1

      assert {:ok, %HTTP2{} = conn, [{:status, ^ref, 200}, {:headers, ^ref, []}, {:done, ^ref}]} =
               stream_frames(conn, [
                 {:headers, stream_id, [{":status", "200"}], [:end_headers, :end_stream]}
               ])

      assert HTTP2.open_request_count(conn) == 0
    end

    test "trailers on a request whose body has ended return an error", %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: _stream_id)]

      assert {:error, %HTTP2{} = conn, error} =
               HTTP2.stream_request_body(conn, ref, {:eof, [{"x-trailer", "value"}]})

      assert_http2_error error, :request_is_not_streaming
      refute_receive {:ssl, _socket, _data}, 100
      assert HTTP2.open_request_count(conn) == 1
    end

    test "trailers on a promised request return an error", %{conn: conn} do
      {conn, ref} = open_request(conn)
      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:ok, %HTTP2{} = conn, [{:push_promise, ^ref, promised_ref, _}]} =
               stream_frames(conn, [
                 push_promise(
                   stream_id: stream_id,
                   hbf: server_encode_headers(promised_headers(conn)),
                   promised_stream_id: 2,
                   flags: set_flags(:push_promise, [:end_headers])
                 )
               ])

      assert {:error, %HTTP2{} = conn, error} =
               HTTP2.stream_request_body(conn, promised_ref, {:eof, [{"x-trailer", "value"}]})

      assert_http2_error error, :request_is_not_streaming
      refute_receive {:ssl, _socket, _data}, 100

      assert {conn.open_client_stream_count, conn.open_server_stream_count,
              conn.reserved_server_stream_count} == {1, 0, 1}

      assert conn.streams[2].state == :reserved_remote
    end

    test "unallowed trailer headers cause an error", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)

      assert HTTP2.open_request_count(conn) == 1
      expected_window_size = HTTP2.get_window_size(conn, :connection)

      trailer_headers = [{"x-trailer", "value"}, {"Host", "example.com"}]

      assert {:error, %HTTP2{} = _conn, error} =
               HTTP2.stream_request_body(conn, ref, {:eof, trailer_headers})

      assert_http2_error error, {:unallowed_trailing_header, "Host"}

      assert HTTP2.get_window_size(conn, :connection) == expected_window_size
      assert HTTP2.open_request_count(conn) == 1
    end

    test "streaming to a closed connection returns an error", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)
      {:ok, closed_conn} = HTTP2.close(conn)
      assert {:error, conn, error} = HTTP2.stream_request_body(closed_conn, ref, :eof)
      assert_http2_error error, :closed
      refute HTTP2.open?(conn)
    end

    test "streaming to a connection that got GOAWAY returns an error", %{conn: conn} do
      {conn, ref} = open_request(conn, :stream)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert {:error, conn, _goaway_error, _responses} =
               stream_frames(conn, [
                 goaway(
                   last_stream_id: stream_id,
                   error_code: :protocol_error,
                   debug_data: "debug data"
                 )
               ])

      assert {:error, _conn, error} = HTTP2.stream_request_body(conn, ref, :eof)
      assert_http2_error error, :closed_for_writing
    end
  end

  describe "open_request_count/1" do
    test "returns the number of client-initiated open streams", %{conn: conn} do
      assert HTTP2.open_request_count(conn) == 0

      {conn, _ref} = open_request(conn)
      assert HTTP2.open_request_count(conn) == 1

      {conn, _ref} = open_request(conn)
      assert HTTP2.open_request_count(conn) == 2

      assert_recv_frames [headers(stream_id: stream_id1), headers()]

      assert {:ok, %HTTP2{} = conn, _responses} =
               stream_frames(conn, [
                 headers(
                   stream_id: stream_id1,
                   hbf: server_encode_headers([{":status", "200"}]),
                   flags: set_flags(:headers, [:end_headers, :end_stream])
                 )
               ])

      assert HTTP2.open_request_count(conn) == 1
    end
  end

  describe "connection modes" do
    @tag connect_options: [mode: :passive]
    test "starting a connection with :passive mode and using recv/3", %{conn: conn} do
      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      data =
        server_encode_frames([
          headers(
            stream_id: stream_id,
            hbf: server_encode_headers([{":status", "200"}]),
            flags: set_flags(:headers, [:end_headers, :end_stream])
          )
        ])

      :ok = :ssl.send(server_get_socket(), data)

      assert {:ok, conn, responses} = HTTP2.recv(conn, 0, 100)

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, []},
               {:done, ref}
             ]

      assert HTTP2.open?(conn)
    end

    test "changing the mode of a connection with set_mode/2", %{conn: conn} do
      assert_raise ArgumentError, ~r"^can't use recv/3", fn ->
        HTTP2.recv(conn, 0, 100)
      end

      assert {:ok, %HTTP2{} = conn} = HTTP2.set_mode(conn, :passive)

      {conn, ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      data =
        server_encode_frames([
          headers(
            stream_id: stream_id,
            hbf: server_encode_headers([{":status", "200"}]),
            flags: set_flags(:headers, [:end_headers, :end_stream])
          )
        ])

      :ok = :ssl.send(server_get_socket(), data)

      assert {:ok, conn, responses} = HTTP2.recv(conn, 0, 100)

      assert responses == [
               {:status, ref, 200},
               {:headers, ref, []},
               {:done, ref}
             ]

      assert {:ok, %HTTP2{} = conn} = HTTP2.set_mode(conn, :active)

      assert_raise ArgumentError, ~r"^can't use recv/3", fn ->
        HTTP2.recv(conn, 0, 100)
      end

      assert HTTP2.open?(conn)
    end

    @tag connect_options: [mode: :passive]
    test "closed socket is handled in recv/3", %{conn: conn} do
      :ok = :ssl.shutdown(conn.socket, :read)
      assert {:ok, conn, _responses = []} = HTTP2.recv(conn, 0, 1)
      refute HTTP2.open?(conn)
    end

    @tag connect_options: [mode: :passive]
    @tag :with_transport_mock
    test "recv/3 closes the socket when the server closes the connection", %{conn: conn} do
      stub_with(TransportMock, Transport.SSL)
      expect(TransportMock, :close, fn socket -> Transport.SSL.close(socket) end)

      :ok = :ssl.close(server_get_socket())

      assert {:ok, conn, []} = HTTP2.recv(conn, 0, 1000)
      refute HTTP2.open?(conn)
    end

    @tag connect_options: [mode: :passive]
    test "timeouts are bubbled up in recv/3 and keep the connection open", %{conn: conn} do
      assert {:error, conn, error, _responses = []} = HTTP2.recv(conn, 0, 0)
      assert_transport_error error, :timeout
      assert HTTP2.open?(conn)

      assert {:ok, _conn, _ref} = HTTP2.request(conn, "GET", "/", [], nil)
    end

    @tag connect_options: [mode: :passive]
    @tag :with_transport_mock
    test "socket errors are bubbled up in recv/3", %{conn: conn} do
      expect(TransportMock, :recv, fn _socket, 0, 1000 -> {:error, :econnrefused} end)
      HTTP2.recv(conn, 0, 1000)
    end

    @tag connect_options: [mode: :passive]
    test "protocol errors are bubbled up in recv/3", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers()]

      # Payload should be 8 bytes long, but is empty here.
      data = IO.iodata_to_binary(encode_raw(_ping = 0x06, 0x00, 3, <<>>))
      :ok = :ssl.send(server_get_socket(), data)

      assert {:error, %HTTP2{} = conn, error, []} = HTTP2.recv(conn, 0, 1000)

      assert_http2_error error, {:frame_size_error, debug_data}
      assert debug_data =~ "error with size of frame: :ping"

      assert_recv_frames [goaway(error_code: :frame_size_error)]
      refute HTTP2.open?(conn)
    end
  end

  describe "ping" do
    test "if we send a PING we then get a :pong reply", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP2.ping(conn)

      assert_recv_frames [ping(opaque_data: opaque_data)]

      assert {:ok, %HTTP2{} = conn, responses} =
               stream_frames(conn, [
                 ping(flags: set_flags(:ping, [:ack]), opaque_data: opaque_data)
               ])

      assert responses == [{:pong, ref}]

      assert HTTP2.open?(conn)
    end

    test "if the server sends a PING we reply automatically", %{conn: conn} do
      opaque_data = :binary.copy(<<0>>, 8)
      assert {:ok, %HTTP2{}, []} = stream_frames(conn, [ping(opaque_data: opaque_data)])
      assert_recv_frames [ping(opaque_data: ^opaque_data)]
    end

    @tag connect_options: [
           mode: :passive,
           transport_opts: [verify: :verify_none, send_timeout: 200]
         ]
    test "closes the connection when replying to the server's PINGs times out", %{conn: conn} do
      %TestServer{socket: server_socket} = Process.get(@server_pdict_key)
      :ok = :ssl.setopts(server_socket, active: false)
      ping = IO.iodata_to_binary(Frame.encode(ping(opaque_data: :binary.copy(<<0>>, 8))))
      pings = :binary.copy(ping, 1000)
      spawn_link(fn -> send_until_error(server_socket, pings) end)

      assert {:error, conn, %TransportError{reason: :timeout}, []} = recv_until_error(conn)
      refute HTTP2.open?(conn)
    end

    test "if the server sends a PING ack but no PING requests are pending we emit a warning",
         %{conn: conn} do
      opaque_data = :binary.copy(<<0>>, 8)

      assert capture_log(fn ->
               assert {:ok, %HTTP2{}, []} =
                        stream_frames(conn, [
                          ping(opaque_data: opaque_data, flags: set_flags(:ping, [:ack]))
                        ])
             end) =~ "Received PING ack but no PING requests are pending"
    end

    test "if the server sends a PING ack but no PING requests match we emit a warning",
         %{conn: conn} do
      assert {:ok, conn, _ref} = HTTP2.ping(conn, <<1, 2, 3, 4, 5, 6, 7, 8>>)
      opaque_data = <<1, 2, 3, 4, 5, 6, 7, 0>>

      assert capture_log(fn ->
               assert {:ok, %HTTP2{}, []} =
                        stream_frames(conn, [
                          ping(opaque_data: opaque_data, flags: set_flags(:ping, [:ack]))
                        ])
             end) =~ "Received PING ack that doesn't match next PING request in the queue"
    end

    @tag :with_transport_mock
    test "if the transport returns an error then ping/2 returns that error", %{conn: conn} do
      expect(TransportMock, :send, fn _socket, _data ->
        {:error, Transport.SSL.wrap_error(:econnrefused)}
      end)

      assert {:error, %HTTP2{} = conn, error} = HTTP2.ping(conn)
      assert_transport_error error, :econnrefused
      assert HTTP2.open?(conn)
    end
  end

  describe "stream priority" do
    test "PRIORITY frames are ignored", %{conn: conn} do
      {conn, _ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      assert capture_log(fn ->
               assert {:ok, %HTTP2{} = conn, []} =
                        stream_frames(conn, [
                          priority(
                            stream_id: stream_id,
                            exclusive?: false,
                            stream_dependency: 1,
                            weight: 1
                          )
                        ])

               assert HTTP2.open?(conn)
             end) =~ "Ignoring PRIORITY frame"
    end
  end

  describe "controlling process" do
    test "changing the controlling process with controlling_process/2", %{conn: conn} do
      parent = self()
      ref = make_ref()

      new_pid =
        spawn_link(fn ->
          receive do
            message ->
              send(parent, {ref, message})
              Process.sleep(:infinity)
          end
        end)

      {conn, request_ref} = open_request(conn)

      assert_recv_frames [headers(stream_id: stream_id)]

      data =
        server_encode_frames([
          headers(
            stream_id: stream_id,
            hbf: server_encode_headers([{":status", "200"}]),
            flags: set_flags(:headers, [:end_headers, :end_stream])
          )
        ])

      {:ok, %HTTP2{} = conn} = HTTP2.controlling_process(conn, new_pid)

      :ok = :ssl.send(server_get_socket(), data)

      assert_receive {^ref, message}
      assert {:ok, %HTTP2{} = conn, responses} = HTTP2.stream(conn, message)

      assert responses == [
               {:status, request_ref, 200},
               {:headers, request_ref, []},
               {:done, request_ref}
             ]

      assert HTTP2.open?(conn)
    end
  end

  test "put_private/3, get_private/3, and delete_private/2", %{conn: conn} do
    assert HTTP2.get_private(conn, :my_key) == nil
    assert HTTP2.get_private(conn, :my_key, :default) == :default

    # Setting the key.
    assert %HTTP2{} = conn = HTTP2.put_private(conn, :my_key, :my_value)
    assert HTTP2.get_private(conn, :my_key) == :my_value

    # Overriding the same key.
    assert %HTTP2{} = conn = HTTP2.put_private(conn, :my_key, :my_new_value)
    assert HTTP2.get_private(conn, :my_key) == :my_new_value

    # Deleting the key.
    assert %HTTP2{} = conn = HTTP2.delete_private(conn, :my_key)
    assert HTTP2.get_private(conn, :my_key) == nil
  end

  describe "logging" do
    @describetag capture_log: false

    test "logs debug messages for inbound frames", %{conn: conn} do
      previous_level = Logger.level()
      on_exit(fn -> Logger.configure(level: previous_level) end)

      Logger.configure(level: :debug)

      log =
        capture_log(fn ->
          assert {:ok, %HTTP2{} = _conn, []} =
                   stream_frames(conn, [ping(opaque_data: <<1, 2, 3, 4, 5, 6, 7, 8>>)])
        end)

      assert log =~
               "Received frame: PING[stream_id: 0, flags: 0, opaque_data: <<1, 2, 3, 4, 5, 6, 7, 8>>]"
    end

    test "logs debug messages for inbound frames of unknown type", %{conn: conn} do
      previous_level = Logger.level()
      on_exit(fn -> Logger.configure(level: previous_level) end)

      Logger.configure(level: :debug)

      frame = HTTP2.Frame.encode_raw(0x0C, 0, 0, <<0, 3, "foo">>)

      log =
        capture_log(fn ->
          assert {:ok, %HTTP2{} = conn, []} =
                   HTTP2.stream(conn, {:ssl, conn.socket, IO.iodata_to_binary(frame)})

          assert HTTP2.open?(conn)
        end)

      assert log =~ "Received frame: UNKNOWN"
    end
  end

  defp fill_server_header_table(conn) do
    {conn, ref} = open_request(conn)

    assert_recv_frames [headers(stream_id: stream_id)]

    # ":status: 404" stored with incremental indexing, 42 bytes in the server's table.
    assert {:ok, %HTTP2{} = conn, responses} =
             stream_frames(conn, [
               headers(
                 stream_id: stream_id,
                 hbf: <<0x48, 3, "404">>,
                 flags: set_flags(:headers, [:end_headers, :end_stream])
               )
             ])

    assert [{:status, ^ref, 404}, {:headers, ^ref, []}, {:done, ^ref}] = responses

    conn
  end

  defp start_server_async(_context) do
    {:ok, port, server_socket_task} = TestServer.listen_and_accept()
    %{server_port: port, server_socket_task: server_socket_task}
  end

  defp start_connection(%{no_connection: true} = _context) do
    :ok
  end

  defp start_connection(%{server_port: port, server_socket_task: server_socket_task} = context) do
    ack_flags = Frame.set_flags(:settings, [:ack])

    conn_options =
      [transport_opts: [verify: :verify_none]]
      |> Keyword.merge(context[:connect_options] || [])
      |> Keyword.put_new(:log, true)

    assert {:ok, %HTTP2{} = conn} = HTTP2.connect(:https, "localhost", port, conn_options)
    {:ok, server_socket} = Task.await(server_socket_task)
    assert :ok = TestServer.perform_http2_handshake(server_socket)

    :ok =
      :ssl.send(server_socket, [
        Frame.encode(settings(params: context[:server_settings] || [])),
        Frame.encode(settings(flags: ack_flags, params: []))
      ])

    # We let the client process server settings and the ack here.
    assert {:ok, %HTTP2{} = conn, []} =
             (if conn_options[:mode] == :passive do
                HTTP2.recv(conn, 0, @recv_timeout)
              else
                assert_receive message, @recv_timeout
                HTTP2.stream(conn, message)
              end)

    # Before moving on, we await the SETTINGS ack from the client.
    {:ok, data} = :ssl.recv(server_socket, 0, @recv_timeout)
    assert {:ok, frame, ""} = Frame.decode_next(data)
    assert settings(flags: ^ack_flags, params: []) = frame

    :ok = :ssl.setopts(server_socket, active: true)

    server = TestServer.new(server_socket)
    Process.put(@server_pdict_key, server)

    [conn: conn]
  end

  defp maybe_set_transport_mock(%{conn: conn, with_transport_mock: _}) do
    verify_on_exit!()
    [conn: %{conn | transport: TransportMock}]
  end

  defp maybe_set_transport_mock(_context) do
    %{}
  end

  defp maybe_change_default_scheme_port(%{
         server_port: server_port,
         with_overridden_default_port: _
       }) do
    default_https_port = URI.default_port("https")

    on_exit(fn -> URI.default_port("https", default_https_port) end)

    :ok = URI.default_port("https", server_port)

    %{}
  end

  defp maybe_change_default_scheme_port(_context) do
    %{}
  end

  defp recv_next_frames(n) do
    server = Process.get(@server_pdict_key)
    TestServer.recv_next_frames(server, n)
  end

  defp referenced_size(iodata) when is_list(iodata),
    do: iodata |> Enum.map(&referenced_size/1) |> Enum.sum()

  defp referenced_size(binary) when is_binary(binary), do: :binary.referenced_byte_size(binary)

  defp held_size(term),
    do: :erts_debug.flat_size(term) * :erlang.system_info(:wordsize) + referenced_size(term)

  defp stream_frames(conn, frames) do
    data = server_encode_frames(frames)
    HTTP2.stream(conn, {:ssl, conn.socket, data})
  end

  defp server_get_socket() do
    server = Process.get(@server_pdict_key)
    server.socket
  end

  defp send_until_error(socket, data) do
    case :ssl.send(socket, data) do
      :ok -> send_until_error(socket, data)
      {:error, _reason} -> :ok
    end
  end

  defp recv_until_error(conn) do
    case HTTP2.recv(conn, 0, 1_000) do
      {:ok, conn, _responses} -> recv_until_error(conn)
      error -> error
    end
  end

  defp server_encode_frames(frames) do
    server = Process.get(@server_pdict_key)
    {server, data} = TestServer.encode_frames(server, frames)
    Process.put(@server_pdict_key, server)
    data
  end

  defp server_encode_headers(headers) do
    server = Process.get(@server_pdict_key)
    {server, hbf} = TestServer.encode_headers(server, headers)
    Process.put(@server_pdict_key, server)
    hbf
  end

  # Encodes without touching the dynamic table, so the server's HPAX context stays in sync.
  defp huffman_encode_headers(headers) do
    table = HPAX.new(4096, huffman_encoding: :always)
    {hbf, _table} = HPAX.encode(:no_store, headers, table)
    IO.iodata_to_binary(hbf)
  end

  defp server_decode_headers(hbf) do
    server = Process.get(@server_pdict_key)
    {server, headers} = TestServer.decode_headers(server, hbf)
    Process.put(@server_pdict_key, server)
    headers
  end

  defp promised_headers(conn) do
    [{":method", "GET"}, {":scheme", "https"}, {":authority", conn.authority}, {":path", "/"}]
  end

  defp open_request(conn, body \\ nil) do
    assert {:ok, %HTTP2{} = conn, ref} = HTTP2.request(conn, "GET", "/", [], body)
    assert is_reference(ref)
    {conn, ref}
  end

  # A rejected request must not reach the server or take up a stream.
  defp assert_request_was_not_sent(conn) do
    refute_receive {:ssl, _socket, _data}, 100
    assert HTTP2.open_request_count(conn) == 0
    assert HTTP2.open?(conn)
  end
end
