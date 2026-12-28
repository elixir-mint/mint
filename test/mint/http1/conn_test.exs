defmodule Mint.HTTP1Test do
  use ExUnit.Case, async: true

  alias Mint.{HTTPError, HTTP1, HTTP1.TestServer, TransportError}

  require Mint.HTTP

  setup do
    {:ok, port, server_ref} = TestServer.start()
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port)
    assert_receive {^server_ref, server_socket}

    [conn: conn, port: port, server_ref: server_ref, server_socket: server_socket]
  end

  test "unknown message", %{conn: conn} do
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    assert HTTP1.stream(conn, :unknown_message) == :unknown
  end

  test "Mint.HTTP.is_connection_message/2 guard works with HTTP1 connections", %{conn: conn} do
    import Mint.HTTP, only: [is_connection_message: 2]

    assert is_connection_message(conn, {:tcp, conn.socket, "foo"}) == true
    assert is_connection_message(conn, {:tcp_closed, conn.socket}) == true
    assert is_connection_message(conn, {:tcp_error, conn.socket, :nxdomain}) == true

    assert is_connection_message(conn, {:tcp, :not_a_socket, "foo"}) == false
    assert is_connection_message(conn, {:tcp_closed, :not_a_socket}) == false

    assert is_connection_message(_conn = %HTTP1{}, {:tcp, conn.socket, "foo"}) == false

    # If the first argument is not a connection struct, we return false.
    assert is_connection_message(%{socket: conn.socket}, {:tcp, conn.socket, "foo"}) == false
    assert is_connection_message(%URI{}, {:tcp, conn.socket, "foo"}) == false
  end

  test "status", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, _conn, [{:status, ^ref, 200}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})
  end

  test "partial status", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1"})

    assert {:ok, _conn, [{:status, ^ref, 200}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, " 200 OK\r\n"})
  end

  test "status line with an empty reason phrase", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, _conn, [{:status, ^ref, 204}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 204\r\n"})
  end

  test "invalid status lines", %{port: port} do
    lines = [
      "HTTP/1.1 2000 OK\r\n",
      "HTTP/1.1 99 OK\r\n",
      "HTTP/2.0 200 OK\r\n",
      "HTTP/0.9 200 OK\r\n",
      "HTTP/1.10 200 OK\r\n",
      "HTTP/1.1 200 O\0K\r\n",
      "HTTP/1.1 200 OK\r\r\n",
      "HTTP/1.1 200OK\r\n",
      "HTTP/1.1 0200 OK\r\n",
      "HTTP/01.1 200 OK\r\n",
      "HTTP/1.01 200 OK\r\n"
    ]

    for line <- lines do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port)
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:error, _conn, %HTTPError{reason: :invalid_status_line}, []} =
               HTTP1.stream(conn, {:tcp, conn.socket, line}),
             "expected #{inspect(line)} to be rejected"
    end
  end

  test "invalid status line that arrives in pieces is rejected before its end", %{conn: conn} do
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 "})

    assert {:error, conn, %HTTPError{reason: :invalid_status_line}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "BAD"})

    assert_closed_and_released(conn)
  end

  test "limits an incomplete response status line", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    line = "HTTP/1.1 200 " <> String.duplicate("x", 51)
    assert byte_size(line) == 64
    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, line})

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "x"})
  end

  test "limits a complete response status line", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    line = "HTTP/1.1 200 " <> String.duplicate("x", 50) <> "\r\n"
    assert byte_size(line) == 65

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, line <> "content-length: 0\r\n\r\n"})
  end

  test "allows a complete response status line of exactly the limit", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    line = "HTTP/1.1 200 " <> String.duplicate("x", 49) <> "\r\n"
    assert byte_size(line) == 64

    assert {:ok, _conn, [{:status, ^ref, 200}, {:headers, ^ref, _}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, line <> "content-length: 0\r\n\r\n"})
  end

  test "limits a response status line that is completed by a later read", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    line = "HTTP/1.1 200 " <> String.duplicate("x", 50) <> "\r\n"
    {first, second} = String.split_at(line, 63)
    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, first})

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, second})
  end

  test "limits a response status line after an informational response", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    line = "HTTP/1.1 200 " <> String.duplicate("x", 50) <> "\r\n"
    data = "HTTP/1.1 100 Continue\r\n\r\n" <> line <> "content-length: 0\r\n\r\n"

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}},
            [{:status, ^ref, 100}, {:headers, ^ref, []}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, data})
  end

  test "limits the status line of a pipelined response", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, _ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    line = "HTTP/1.1 200 " <> String.duplicate("x", 50) <> "\r\n"
    data = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n" <> line <> "content-length: 0\r\n\r\n"

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}},
            [{:status, ^ref1, 200}, {:headers, ^ref1, _}, {:done, ^ref1}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, data})
  end

  test "headers", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn, [_status]} = HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

    assert {:ok, _conn, [headers]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "Foo: Bar\r\nBaz: Boz\r\n\r\n"})

    assert {:headers, ^ref, [{"foo", "Bar"}, {"baz", "Boz"}]} = headers
  end

  test "partial headers", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn, [_status]} = HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, "Foo: Bar\r\nB"})

    assert {:ok, _conn, [headers]} = HTTP1.stream(conn, {:tcp, conn.socket, "az: Boz\r\n\r\n"})

    assert {:headers, ^ref, [{"foo", "Bar"}, {"baz", "Boz"}]} = headers
  end

  test "limits the size of a response header section", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 20)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn, [_status]} = HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})
    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, "foo: bar\r\nfoo: bar\r\n"})

    assert {:error, _conn, %HTTPError{reason: {:max_header_list_size_exceeded, 21, 20}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "x"})
  end

  test "limits a response header line that arrives in pieces", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 20)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn, [_status]} = HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})
    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, "foo: "})
    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, String.duplicate("x", 15)})

    assert {:error, _conn, %HTTPError{reason: {:max_header_list_size_exceeded, 21, 20}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "x"})
  end

  test "limits an incomplete response header section", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 19)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    assert {:ok, conn, [_status]} = HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

    assert {:error, _conn, %HTTPError{reason: {:max_header_list_size_exceeded, 20, 19}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "foo: bar\r\nfoo: bar\r\n"})
  end

  for name <- ["connection", "transfer-encoding"] do
    test "repeated #{name} header lines cost about as much as other header lines",
         %{port: port} do
      reductions = fn name ->
        {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: :infinity)
        {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

        response =
          "HTTP/1.1 200 OK\r\n" <> String.duplicate("#{name}: gzip\r\n", 10_000) <> "\r\n"

        {:reductions, before} = Process.info(self(), :reductions)
        assert {:ok, conn, _responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})
        {:reductions, after_stream} = Process.info(self(), :reductions)
        HTTP1.close(conn)
        after_stream - before
      end

      assert reductions.(unquote(name)) < 3 * reductions.("x-nnection")
    end
  end

  test "header values with control characters are rejected", %{port: port} do
    for value <- ["b\rar", "b\0ar", "b\x7Far", "b\x01ar"], stream_headers <- [false, true] do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, stream_headers: stream_headers)
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
      response = "HTTP/1.1 200 OK\r\nfoo: " <> value <> "\r\ncontent-length: 0\r\n\r\n"

      assert {:error, conn, %HTTPError{reason: :invalid_header}, [{:status, ^ref, 200}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert_closed_and_released(conn)
    end
  end

  test "empty header names are rejected", %{port: port} do
    for stream_headers <- [false, true] do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, stream_headers: stream_headers)
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
      response = "HTTP/1.1 200 OK\r\n: bar\r\ncontent-length: 0\r\n\r\n"

      assert {:error, conn, %HTTPError{reason: :invalid_header}, [{:status, ^ref, 200}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert_closed_and_released(conn)
    end
  end

  test "empty trailer names are rejected", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
        "1\r\nX\r\n0\r\n: bar\r\n\r\n"

    assert {:error, conn, %HTTPError{reason: :invalid_trailer_header}, responses} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "X"}] = responses
    assert_closed_and_released(conn)
  end

  test "trailer values with control characters are rejected", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
        "1\r\nX\r\n0\r\nfoo: b\0ar\r\n\r\n"

    assert {:error, conn, %HTTPError{reason: :invalid_trailer_header}, responses} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "X"}] = responses
    assert_closed_and_released(conn)
  end

  test "trailing whitespace in header values is trimmed", %{port: port} do
    for stream_headers <- [false, true] do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, stream_headers: stream_headers)
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      response =
        "HTTP/1.1 200 OK\r\nfoo: bar \t \r\nbaz: \t\r\ntransfer-encoding: chunked \r\n\r\n" <>
          "1\r\nX\r\n0\r\nmy-trailer: value\t\r\n\r\n"

      assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert [
               {:status, ^ref, 200},
               {:headers, ^ref, headers},
               {:data, ^ref, "X"},
               {:headers, ^ref, trailers},
               {:done, ^ref}
             ] = responses

      assert headers == [{"foo", "bar"}, {"baz", ""}, {"transfer-encoding", "chunked"}]
      assert trailers == [{"my-trailer", "value"}]
    end
  end

  test "trailing whitespace in content-length is trimmed", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 1 \t\r\n\r\nX"

    assert {:ok, _conn, [_status, {:headers, ^ref, headers}, {:data, ^ref, "X"}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert headers == [{"content-length", "1"}]
  end

  test "header values with obs-text are accepted", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\nfoo: b\xC3\xA4r\r\ncontent-length: 0\r\n\r\n"

    assert {:ok, _conn, [{:status, ^ref, 200}, {:headers, ^ref, headers}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert headers == [{"foo", "bär"}, {"content-length", "0"}]
  end

  test "obsolete line folding in header values is replaced with a space", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\nFoo: bar\r\n baz\r\nBar: one\r\n\t  two\n three\r\n" <>
        "transfer-encoding: chunked\r\n\r\n0\r\nMy-Trailer: a\r\n b\r\n\r\n"

    assert {:ok, _conn, [status, headers, trailers, done]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert status == {:status, ref, 200}

    assert headers ==
             {:headers, ref,
              [{"foo", "bar baz"}, {"bar", "one two three"}, {"transfer-encoding", "chunked"}]}

    assert trailers == {:headers, ref, [{"my-trailer", "a b"}]}
    assert done == {:done, ref}
  end

  test "status and headers", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, _conn, [status, headers]} =
             HTTP1.stream(
               conn,
               {:tcp, conn.socket, "HTTP/1.1 200 OK\r\nFoo: Bar\r\n\r\n"}
             )

    assert {:status, ^ref, 200} = status
    assert {:headers, ^ref, [{"foo", "Bar"}]} = headers
  end

  test "body without content-length", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn, [_status, _headers, {:data, ^ref, "BODY1"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n\r\nBODY1"})

    assert {:ok, conn, [{:data, ^ref, "BODY2"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "BODY2"})

    assert {:ok, conn, [{:done, ^ref}]} = HTTP1.stream(conn, {:tcp_closed, conn.socket})
    assert_closed_and_released(conn)
  end

  test "body with content-length", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n"

    assert {:ok, conn, [_status, _headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:ok, conn, [{:data, ^ref, "012345678"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "012345678"})

    assert {:ok, conn, [{:data, ^ref, "9"}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "9"})

    assert conn.buffer == ""
    assert HTTP1.open?(conn)
  end

  test "no body with HEAD request", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "HEAD", "/", [], nil)

    assert {:ok, conn, [_status, _headers, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n\r\n"})

    assert conn.buffer == ""
  end

  test "no body in 2xx response to CONNECT request", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "CONNECT", "example.com:443", [], nil)

    assert {:ok, conn, [_status, _headers, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n\r\nXXX"})

    assert conn.buffer == "XXX"
  end

  test "HTTP/1.0 2xx response to CONNECT leaves the tunnel socket open", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "CONNECT", "example.com:443", [], nil)

    assert {:ok, conn, [_status, _headers, {:done, ^ref}]} =
             HTTP1.stream(
               conn,
               {:tcp, conn.socket, "HTTP/1.0 200 Connection established\r\n\r\n"}
             )

    assert HTTP1.open?(conn)
  end

  test "content-length is ignored in 2xx response to CONNECT request", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "CONNECT", "example.com:443", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"

    assert {:ok, conn, [_status, _headers, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert conn.buffer == ""
  end

  test "transfer-encoding and content-length are ignored in 2xx response to CONNECT request",
       %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "CONNECT", "example.com:443", [], nil)
    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-length: 10\r\n\r\n"

    assert {:ok, _conn, [_status, _headers, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})
  end

  test "non-2xx response to CONNECT request has a body", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "CONNECT", "example.com:443", [], nil)
    response = "HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 6\r\n\r\ndenied"

    assert {:ok, _conn, [_status, _headers, {:data, ^ref, "denied"}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})
  end

  test "status, headers, and body", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nX"

    assert {:ok, conn, [_status, _headers, {:data, ^ref, "X"}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:error, conn, %HTTPError{reason: {:unexpected_data, "X"}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "X"})

    assert_closed_and_released(conn)
  end

  test "data after the last in-flight response is an error", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nX"
    extra = "HTTP/1.1 404 Not Found\r\ncontent-length: 1\r\n\r\nY"

    assert {:error, conn, %HTTPError{reason: {:unexpected_data, ^extra}}, responses} =
             HTTP1.stream(conn, {:tcp, conn.socket, response <> extra})

    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "X"}, {:done, ^ref}] =
             responses

    assert_closed_and_released(conn)
  end

  test "data after the last in-flight bodiless response is an error", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "HEAD", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n"

    assert {:error, conn, %HTTPError{reason: {:unexpected_data, "X"}}, responses} =
             HTTP1.stream(conn, {:tcp, conn.socket, response <> "X"})

    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:done, ^ref}] = responses
    assert_closed_and_released(conn)
  end

  test "responses before an error are returned in order", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\nXX"

    assert {:error, conn, %HTTPError{reason: :invalid_chunk_size}, responses} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "hello"}] = responses
    assert_closed_and_released(conn)
  end

  test "connection: close", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 1\r\nconnection: close\r\n\r\nX"

    assert {:ok, conn, [_status, _headers, {:data, ^ref, "X"}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert_closed_and_released(conn)
  end

  test "connection: keep-alive", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.0 200 OK\r\ncontent-length: 1\r\nconnection: keep-alive\r\n\r\nX"

    assert {:ok, conn, [_status, _headers, {:data, ^ref, "X"}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert HTTP1.open?(conn)
  end

  test "implicit connection: close on http/1.0", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.0 200 OK\r\ncontent-length: 1\r\n\r\nX"

    assert {:ok, conn, [_status, _headers, {:data, ^ref, "X"}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert_closed_and_released(conn)
  end

  test "implicit connection: keep-alive on http/1.1", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nX"

    assert {:ok, conn, [_status, _headers, {:data, ^ref, "X"}, {:done, ^ref}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert HTTP1.open?(conn)
  end

  test "error with multiple content-length headers", %{conn: conn} do
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-length: 3\r\n\r\nX"

    assert {:error, conn, %HTTPError{reason: :more_than_one_content_length_header},
            [{:status, _ref, 200}]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert_closed_and_released(conn)
  end

  test "accepts a content-length header at the 64-bit limit", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    max_content_length = Integer.to_string(0xFFFFFFFFFFFFFFFF)
    response = "HTTP/1.1 200 OK\r\ncontent-length: " <> max_content_length <> "\r\n\r\n"

    assert {:ok, conn, [{:status, ^ref, 200}, {:headers, ^ref, headers}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert headers == [{"content-length", max_content_length}]

    assert {:ok, _conn, [{:data, ^ref, "x"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "x"})
  end

  test "rejects a content-length header exceeding the 64-bit limit", %{port: port} do
    for value <- [
          Integer.to_string(0xFFFFFFFFFFFFFFFF + 1),
          "0" <> Integer.to_string(0xFFFFFFFFFFFFFFFF),
          String.duplicate("9", 250_000)
        ] do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port)
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
      response = "HTTP/1.1 200 OK\r\ncontent-length: " <> value <> "\r\n\r\nx"

      assert {:error, conn, %HTTPError{reason: {:invalid_content_length_header, ^value}},
              [{:status, ^ref, 200}]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert_closed_and_released(conn)
    end
  end

  test "rejects a huge content-length header when max_header_list_size is :infinity", %{
    port: port
  } do
    assert {:ok, conn} =
             HTTP1.connect(:http, "localhost", port, max_header_list_size: :infinity)

    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    value = String.duplicate("9", 1_300_000)
    response = "HTTP/1.1 200 OK\r\ncontent-length: " <> value <> "\r\n\r\nx"

    assert {:error, conn, %HTTPError{reason: {:invalid_content_length_header, ^value}},
            [{:status, ^ref, 200}]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert_closed_and_released(conn)
  end

  test "error with invalid status line", %{conn: conn} do
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HELLO 200 OK\r\n"

    assert {:error, conn, %HTTPError{reason: :invalid_status_line}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert_closed_and_released(conn)
  end

  test "raises error connecting with invalid optional_responses params", %{port: port} do
    assert_raise ArgumentError, fn ->
      HTTP1.connect(:http, "localhost", port, optional_responses: [:someting])
    end
  end

  test "pipeline", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref3} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref4} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nXXXXX"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref1, _}, {:headers, ^ref1, _}, {:data, ^ref1, "XXXXX"}, {:done, ^ref1}] =
             responses

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref2, _}, {:headers, ^ref2, _}, {:data, ^ref2, "XXXXX"}, {:done, ^ref2}] =
             responses

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref3, _}, {:headers, ^ref3, _}, {:data, ^ref3, "XXXXX"}, {:done, ^ref3}] =
             responses

    assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref4, _}, {:headers, ^ref4, _}, {:data, ^ref4, "XXXXX"}, {:done, ^ref4}] =
             responses
  end

  test "pipeline with multiple responses in single message", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref3} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref4} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nXXXXX"
    responses = for _ <- 1..4, do: response, into: ""

    assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, responses})

    assert [
             {:status, ^ref1, _},
             {:headers, ^ref1, _},
             {:data, ^ref1, "XXXXX"},
             {:done, ^ref1},
             {:status, ^ref2, _},
             {:headers, ^ref2, _},
             {:data, ^ref2, "XXXXX"},
             {:done, ^ref2},
             {:status, ^ref3, _},
             {:headers, ^ref3, _},
             {:data, ^ref3, "XXXXX"},
             {:done, ^ref3},
             {:status, ^ref4, _},
             {:headers, ^ref4, _},
             {:data, ^ref4, "XXXXX"},
             {:done, ^ref4}
           ] = responses
  end

  test "connection stays open after a response completes with another request in flight",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nXXXXX"

    assert {:ok, conn,
            [{:status, ^ref1, _}, {:headers, ^ref1, _}, {:data, ^ref1, _}, {:done, ^ref1}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert HTTP1.open?(conn)

    assert {:ok, conn,
            [{:status, ^ref2, _}, {:headers, ^ref2, _}, {:data, ^ref2, _}, {:done, ^ref2}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert HTTP1.open?(conn)
    assert {:ok, conn} = HTTP1.close(conn)
    refute HTTP1.open?(conn)
  end

  test "chunked framing applies when chunked is the final transfer coding", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:data, ^ref1, "hello"},
             {:done, ^ref1},
             {:status, ^ref2, 200},
             {:headers, ^ref2, _},
             {:data, ^ref2, "ok"},
             {:done, ^ref2}
           ] = responses
  end

  test "chunked framing applies when chunked is the final of several transfer-encoding headers",
       %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: identity\r\ntransfer-encoding: chunked\r\n\r\n" <>
        "5\r\nhello\r\n0\r\n\r\n"

    assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "hello"}, {:done, ^ref}] =
             responses
  end

  test "body is read until close when chunked is not the final transfer coding", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "5\r\nhello\r\n0\r\n\r\n"}] =
             responses

    assert {:ok, _conn, [{:done, ^ref}]} = HTTP1.stream(conn, {:tcp_closed, conn.socket})
  end

  test "bytes after a response read until close are not a pipelined response", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    body = "5\r\nhello\r\n0\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked, gzip\r\n\r\n" <> body

    assert {:ok, conn, [{:status, ^ref1, 200}, {:headers, ^ref1, _}, {:data, ^ref1, ^body}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:ok, conn, [{:done, ^ref1}, {:error, ^ref2, %TransportError{reason: :closed}}]} =
             HTTP1.stream(conn, {:tcp_closed, conn.socket})

    refute HTTP1.open?(conn)
  end

  for transfer_encoding <- ["chunked", "gzip, chunked"] do
    test "an HTTP/1.0 response with transfer-encoding #{transfer_encoding} closes the connection",
         %{conn: conn} do
      {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
      {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

      response =
        "HTTP/1.0 200 OK\r\nconnection: keep-alive\r\n" <>
          "transfer-encoding: #{unquote(transfer_encoding)}\r\n\r\n5\r\nhello\r\n0\r\n\r\n" <>
          "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert [
               {:status, ^ref1, 200},
               {:headers, ^ref1, _},
               {:data, ^ref1, "hello"},
               {:done, ^ref1},
               {:error, ^ref2, %TransportError{reason: :closed}}
             ] = responses

      refute HTTP1.open?(conn)
    end
  end

  for status <- [100, 103] do
    test "an HTTP/1.0 #{status} response with transfer-encoding closes the connection",
         %{conn: conn} do
      {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
      {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

      final = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

      response =
        "HTTP/1.0 #{unquote(status)} Info\r\ntransfer-encoding: chunked\r\n\r\n" <>
          final <> final

      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert [
               {:status, ^ref1, unquote(status)},
               {:headers, ^ref1, _},
               {:error, ^ref1, %TransportError{reason: :closed}},
               {:error, ^ref2, %TransportError{reason: :closed}}
             ] = responses

      refute HTTP1.open?(conn)
    end
  end

  test "an HTTP/1.0 keep-alive response with content-length keeps the connection open",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ncontent-length: 5\r\n\r\nhello" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:data, ^ref1, "hello"},
             {:done, ^ref1},
             {:status, ^ref2, 200},
             {:headers, ^ref2, _},
             {:data, ^ref2, "ok"},
             {:done, ^ref2}
           ] = responses

    assert HTTP1.open?(conn)
  end

  test "chunked in an earlier transfer-encoding field isn't the final coding", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    body = "5\r\nhello\r\n0\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntransfer-encoding: gzip\r\n\r\n" <> body

    assert {:ok, conn, [{:status, ^ref1, 200}, {:headers, ^ref1, _}, {:data, ^ref1, ^body}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:ok, conn, [{:done, ^ref1}, {:error, ^ref2, %TransportError{reason: :closed}}]} =
             HTTP1.stream(conn, {:tcp_closed, conn.socket})

    refute HTTP1.open?(conn)
  end

  test "pipelined response after a bodiless response in the same message", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "HEAD", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref3} = HTTP1.request(conn, "GET", "/", [], nil)

    responses =
      "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n" <>
        "HTTP/1.1 204 No Content\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nXXXXX"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, responses})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:done, ^ref1},
             {:status, ^ref2, 204},
             {:headers, ^ref2, []},
             {:done, ^ref2},
             {:status, ^ref3, 200},
             {:headers, ^ref3, _},
             {:data, ^ref3, "XXXXX"},
             {:done, ^ref3}
           ] = responses

    assert conn.buffer == ""
  end

  test "body with chunked transfer-encoding", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
        "2\r\n01\r\n2\r\n23\r\n0\r\n\r\n"

    assert {:ok, conn, [status, headers, data1, data2, done]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert status == {:status, ref, 200}
    assert headers == {:headers, ref, [{"transfer-encoding", "chunked"}]}
    assert data1 == {:data, ref, "01"}
    assert data2 == {:data, ref, "23"}
    assert done == {:done, ref}

    assert conn.buffer == ""
  end

  for chunk_size <- ["+5", "+0", "-0"] do
    test "rejects signed chunk size #{chunk_size}", %{conn: conn} do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

      response =
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
          unquote(chunk_size) <> "\r\nHELLO\r\n0\r\n\r\n"

      assert {:error, _conn, %HTTPError{reason: :invalid_chunk_size}, _responses} =
               HTTP1.stream(conn, {:tcp, conn.socket, response})
    end
  end

  for tail <- [
        "ZZZZZ",
        " anything at all",
        "\tfoo",
        " 9",
        "}~!",
        " ",
        ";",
        ";=value",
        ";name=",
        ";name=value extra",
        ";name=\"unterminated",
        ";name=\"value\"extra",
        ";name=\"bad\x00value\"",
        ";name=\"bad\\\nvalue\"",
        "\nignored"
      ],
      size <- ["5", "0"],
      delivery <- [:whole, :bytewise] do
    test "rejects chunk line #{inspect(size <> tail)} with #{delivery} delivery", %{conn: conn} do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

      body =
        case unquote(size) do
          "5" -> "5" <> unquote(tail) <> "\r\nHELLO\r\n0\r\n\r\n"
          "0" -> "5\r\nHELLO\r\n0" <> unquote(tail) <> "\r\n\r\n"
        end

      response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <> body

      result =
        case unquote(delivery) do
          :whole -> HTTP1.stream(conn, {:tcp, conn.socket, response})
          :bytewise -> stream_message_bytewise(response, conn, [])
        end

      assert {:error, conn, %HTTPError{reason: :invalid_chunk_size}, _responses} = result
      assert_closed_and_released(conn)
    end
  end

  for delivery <- [:whole, :bytewise] do
    test "chunk extensions with #{delivery} delivery", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      response =
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
          "5 \t; name \t= \t\"a;\\\"b\\\\c\";flag;empty=\"\";token=value\r\nHELLO\r\n" <>
          "0;last=\"\x80\xFF\"\r\nmy-trailer: value\r\n\r\n"

      result =
        case unquote(delivery) do
          :whole -> HTTP1.stream(conn, {:tcp, conn.socket, response})
          :bytewise -> stream_message_bytewise(response, conn, [])
        end

      assert {:ok, _conn, [{:status, ^ref, 200}, {:headers, ^ref, _} | responses]} = result
      {data, trailers_and_done} = Enum.split_while(responses, &match?({:data, ^ref, _}, &1))
      assert IO.iodata_to_binary(Enum.map(data, fn {:data, ^ref, bytes} -> bytes end)) == "HELLO"
      assert trailers_and_done == [{:headers, ref, [{"my-trailer", "value"}]}, {:done, ref}]
    end
  end

  test "rejects a chunk size longer than 16 digits when streamed bytewise", %{conn: conn} do
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"
    assert {:ok, conn, [_status, _headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    conn =
      Enum.reduce(1..16, conn, fn _index, conn ->
        assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, "0"})
        conn
      end)

    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, "0"})

    assert {:error, _conn, %HTTPError{reason: :invalid_chunk_size}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "\r\n"})
  end

  test "body with chunked transfer-encoding streamed bytewise", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n01\r\n2\r\n23\r\n0\r\n\r\n"

    assert {:ok, _conn, [status, headers | rest]} =
             stream_message_bytewise(response, conn, [])

    assert status == {:status, ref, 200}
    assert headers == {:headers, ref, [{"transfer-encoding", "chunked"}]}

    # When a chunk is streamed one byte at a time, its data is emitted as it
    # arrives rather than buffered until the chunk completes, so the body may be
    # split across several {:data, ...} responses.
    {data_responses, [done]} = Enum.split(rest, -1)
    assert done == {:done, ref}
    assert Enum.all?(data_responses, &match?({:data, ^ref, _}, &1))
    body = data_responses |> Enum.map(fn {:data, ^ref, data} -> data end) |> IO.iodata_to_binary()
    assert body == "0123"
  end

  test "body with chunked transfer-encoding streamed on chunk boundary", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n"
    assert {:ok, conn, [status, headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    response = "01\r\n"
    assert {:ok, conn, [data1]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    response = "2\r\n"
    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    response = "23\r\n"
    assert {:ok, _conn, [data2]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert status == {:status, ref, 200}
    assert headers == {:headers, ref, [{"transfer-encoding", "chunked"}]}
    assert data1 == {:data, ref, "01"}
    assert data2 == {:data, ref, "23"}
  end

  test "chunked transfer-encoding emits partial chunk data before the chunk completes",
       %{conn: conn} do
    # Regression test for GHSA-c59h-fq4p-r36r: a server can announce a huge chunk
    # and dribble bytes. Mint must emit the partial data as it arrives instead of
    # buffering the whole (never-completed) chunk in memory.
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7FFFFFFF\r\n"
    assert {:ok, conn, [_status, _headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    # Bytes belonging to the not-yet-complete chunk are emitted immediately.
    assert {:ok, conn, [{:data, ^ref, "hello"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "hello"})

    assert {:ok, conn, [{:data, ^ref, "world"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "world"})

    # Nothing is retained in the body buffer between calls.
    assert IO.iodata_to_binary(conn.request.data_buffer) == ""
  end

  test "limits an incomplete chunk-size line", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"
    assert {:ok, conn, [_status, _headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})
    conn = %{conn | max_header_list_size: 15}

    assert {:ok, conn, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, String.duplicate("f", 15)})

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 16, 15}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "f"})
  end

  test "limits an incomplete chunk-extension line", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5;"
    assert {:ok, conn, [_status, _headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:ok, conn, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, String.duplicate("x", 62)})

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, "x"})
  end

  test "limits a complete chunk-extension line", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"
    assert {:ok, conn, [_status, _headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    line = "5;" <> String.duplicate("x", 61) <> "\r\n"
    assert byte_size(line) == 65

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, line <> "hello\r\n0\r\n\r\n"})
  end

  test "counts the chunk size in the chunk-extension line limit", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"
    assert {:ok, conn, [_status, _headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    line = "0000000000000005;" <> String.duplicate("x", 46) <> "\r\n"
    assert byte_size(line) == 65
    {first, second} = String.split_at(line, 40)
    assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, first})

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, second <> "hello\r\n0\r\n\r\n"})
  end

  test "limits a complete last-chunk line", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"
    assert {:ok, conn, [_status, _headers]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    line = "0;" <> String.duplicate("x", 61) <> "\r\n"

    assert {:error, _conn, %HTTPError{reason: {:response_line_too_long, 65, 64}},
            [{:data, ^ref, "hello"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "5\r\nhello\r\n" <> line <> "\r\n"})
  end

  test "body with chunked transfer-encoding with metadata and trailers", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
        "2;meta\r\n01\r\n2\r\n23\r\n0;meta\r\nmy-trailer: value\r\n\r\n"

    assert {:ok, conn, [status, headers, data1, data2, trailers, done]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert status == {:status, ref, 200}
    assert headers == {:headers, ref, [{"transfer-encoding", "chunked"}]}
    assert data1 == {:data, ref, "01"}
    assert data2 == {:data, ref, "23"}
    assert trailers == {:headers, ref, [{"my-trailer", "value"}]}
    assert done == {:done, ref}

    assert conn.buffer == ""
  end

  test "limits the size of a chunked trailer section", %{port: port} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 30)
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
        "1\r\nX\r\n0\r\nfoo: " <> String.duplicate("x", 25) <> "\r\n"

    assert {:error, _conn, %HTTPError{reason: {:max_header_list_size_exceeded, 32, 30}},
            [{:status, _, 200}, {:headers, _, _}, {:data, _, "X"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})
  end

  test "100 Continue informational response followed by final response", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [{"expect", "100-continue"}], "hello")

    response =
      "HTTP/1.1 100 Continue\r\n\r\n" <>
        "HTTP/1.1 201 Created\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, conn,
            [
              {:status, ^ref, 100},
              {:headers, ^ref, []},
              {:status, ^ref, 201},
              {:headers, ^ref, [{"content-length", "2"}]},
              {:data, ^ref, "ok"},
              {:done, ^ref}
            ]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert HTTP1.open?(conn)
  end

  test "103 Early Hints informational response followed by final response", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 103 Early Hints\r\nlink: </style.css>; rel=preload\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, _conn,
            [
              {:status, ^ref, 103},
              {:headers, ^ref, [{"link", "</style.css>; rel=preload"}]},
              {:status, ^ref, 200},
              {:headers, ^ref, [{"content-length", "2"}]},
              {:data, ^ref, "ok"},
              {:done, ^ref}
            ]} = HTTP1.stream(conn, {:tcp, conn.socket, response})
  end

  test "multiple informational responses before final response", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [{"expect", "100-continue"}], "x")

    response =
      "HTTP/1.1 100 Continue\r\n\r\n" <>
        "HTTP/1.1 103 Early Hints\r\nlink: </a>; rel=preload\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, _conn,
            [
              {:status, ^ref, 100},
              {:headers, ^ref, []},
              {:status, ^ref, 103},
              {:headers, ^ref, [{"link", "</a>; rel=preload"}]},
              {:status, ^ref, 200},
              {:headers, ^ref, [{"content-length", "2"}]},
              {:data, ^ref, "ok"},
              {:done, ^ref}
            ]} = HTTP1.stream(conn, {:tcp, conn.socket, response})
  end

  test "informational response split across multiple TCP messages", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [{"expect", "100-continue"}], "x")

    assert {:ok, conn, [{:status, ^ref, 100}, {:headers, ^ref, []}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 100 Continue\r\n\r\n"})

    assert {:ok, _conn,
            [
              {:status, ^ref, 201},
              {:headers, ^ref, [{"content-length", "2"}]},
              {:data, ^ref, "ok"},
              {:done, ^ref}
            ]} =
             HTTP1.stream(
               conn,
               {:tcp, conn.socket, "HTTP/1.1 201 Created\r\ncontent-length: 2\r\n\r\nok"}
             )
  end

  for {name, final_response, reason} <- [
        {"a final", "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", :unprocessed},
        {"a 101", "HTTP/1.1 101 Switching Protocols\r\nupgrade: foo\r\n\r\n",
         :connection_upgraded},
        {"an HTTP/1.0 keep-alive", "HTTP/1.0 200 OK\r\nconnection: keep-alive\r\n\r\n",
         :unprocessed}
      ] do
    test "connection: close in an informational response closes after #{name} response",
         %{conn: conn} do
      {:ok, conn, ref1} = HTTP1.request(conn, "HEAD", "/", [], nil)
      {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

      response =
        "HTTP/1.1 103 Early Hints\r\nconnection: close\r\n\r\n" <> unquote(final_response)

      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert [
               {:status, ^ref1, 103},
               {:headers, ^ref1, [{"connection", "close"}]},
               {:status, ^ref1, _},
               {:headers, ^ref1, _},
               {:done, ^ref1},
               {:error, ^ref2, %HTTPError{reason: unquote(reason)}}
             ] = responses

      refute HTTP1.open?(conn)
    end
  end

  test "connection: close in an informational response is ignored after a 2xx response to CONNECT",
       %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "CONNECT", "example.com:443", [], nil)

    response =
      "HTTP/1.1 103 Early Hints\r\nconnection: close\r\n\r\n" <>
        "HTTP/1.1 200 Connection established\r\n\r\n"

    assert {:ok, conn,
            [
              {:status, ^ref, 103},
              {:headers, ^ref, _},
              {:status, ^ref, 200},
              {:headers, ^ref, []},
              {:done, ^ref}
            ]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert HTTP1.open?(conn)
  end

  test "connection: keep-alive in an informational response doesn't apply to the final response",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 103 Early Hints\r\nconnection: keep-alive\r\n\r\n" <>
        "HTTP/1.0 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 103},
             {:headers, ^ref1, _},
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:data, ^ref1, "ok"},
             {:done, ^ref1},
             {:error, ^ref2, %TransportError{reason: :closed}}
           ] = responses

    refute HTTP1.open?(conn)
  end

  test "body following a 101 switching-protocols", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/socket/websocket", [], nil)

    trailing_data = :crypto.strong_rand_bytes(Enum.random(5..20))

    response =
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\n" <>
        "Connection: Upgrade\r\n\r\n" <> trailing_data

    assert {:ok, conn, [status, headers, data, done]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert status == {:status, ref, 101}
    assert headers == {:headers, ref, [{"upgrade", "WebSocket"}, {"connection", "Upgrade"}]}
    assert data == {:data, ref, trailing_data}
    assert done == {:done, ref}

    assert conn.buffer == <<>>
  end

  test "a request pipelined behind a successful CONNECT gets its response from the tunnel",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "CONNECT", "example.com:80", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn, [{:status, ^ref1, 200}, {:headers, ^ref1, []}, {:done, ^ref1}]} =
             HTTP1.stream(
               conn,
               {:tcp, conn.socket, "HTTP/1.1 200 Connection Established\r\n\r\n"}
             )

    response = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, conn,
            [{:status, ^ref2, 200}, {:headers, ^ref2, _}, {:data, ^ref2, "ok"}, {:done, ^ref2}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert HTTP1.open?(conn)
  end

  test "requests pipelined behind a 101 response get no response", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response = "HTTP/1.1 101 Switching Protocols\r\nupgrade: foo\r\nconnection: upgrade\r\n\r\n"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 101},
             {:headers, ^ref1, _},
             {:done, ^ref1},
             {:error, ^ref2, %HTTPError{reason: :connection_upgraded}}
           ] = responses

    assert HTTP1.open?(conn)
    assert HTTP1.open_request_count(conn) == 0

    data = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:error, _conn, %HTTPError{reason: {:unexpected_data, ^data}}, []} =
             HTTP1.stream(conn, {:tcp, conn.socket, data})
  end

  test "requests pipelined behind a 101 response with connection: close get no response",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "POST", "/", [], "order")

    response =
      "HTTP/1.1 101 Switching Protocols\r\nupgrade: foo\r\nconnection: upgrade, close\r\n\r\n"

    assert {:ok, _conn,
            [
              {:status, ^ref1, 101},
              {:headers, ^ref1, _},
              {:done, ^ref1},
              {:error, ^ref2, %HTTPError{reason: :connection_upgraded}}
            ]} = HTTP1.stream(conn, {:tcp, conn.socket, response})
  end

  test "a streaming request pipelined behind a 101 response can't stream its body",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "POST", "/", [], :stream)

    response = "HTTP/1.1 101 Switching Protocols\r\nupgrade: foo\r\nconnection: upgrade\r\n\r\n"

    assert {:ok, conn,
            [
              {:status, ^ref1, 101},
              {:headers, ^ref1, _},
              {:done, ^ref1},
              {:error, ^ref2, %HTTPError{reason: :connection_upgraded}}
            ]} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:error, _conn, %HTTPError{reason: :unknown_request_to_stream}} =
             HTTP1.stream_request_body(conn, ref2, "hello")

    assert_raise ArgumentError, fn -> HTTP1.request_body_window(conn, ref2) end
  end

  test "unallowed trailer headers are removed from the trailer headers", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
        "2;meta\r\n01\r\n2\r\n23\r\n0;meta\r\n" <>
        "my-trailer: value\r\ncontent-type: application/json\r\n\r\n"

    assert {:ok, conn, [status, headers, data1, data2, trailers, done]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert status == {:status, ref, 200}
    assert headers == {:headers, ref, [{"transfer-encoding", "chunked"}]}
    assert data1 == {:data, ref, "01"}
    assert data2 == {:data, ref, "23"}
    assert trailers == {:headers, ref, [{"my-trailer", "value"}]}
    assert done == {:done, ref}

    assert conn.buffer == ""
  end

  test "unchunks when chunked is the final transfer coding after an unknown coding",
       %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: custom, chunked\r\n\r\n" <>
        "2\r\n01\r\n2\r\n23\r\n0\r\n\r\n"

    assert {:ok, _conn, [status, headers, data1, data2, done]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert status == {:status, ref, 200}
    assert headers == {:headers, ref, [{"transfer-encoding", "custom, chunked"}]}
    assert data1 == {:data, ref, "01"}
    assert data2 == {:data, ref, "23"}
    assert done == {:done, ref}
  end

  test "chunked framing applies after a transfer coding with parameters", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: custom; level=1 ;name=\"a, b\", chunked\r\n\r\n" <>
        "5\r\nhello\r\n0\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:data, ^ref1, "hello"},
             {:done, ^ref1},
             {:status, ^ref2, 200},
             {:headers, ^ref2, _},
             {:data, ^ref2, "ok"},
             {:done, ^ref2}
           ] = responses

    assert HTTP1.open?(conn)
  end

  test "the chunked transfer coding with parameters is an error", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked; level=1\r\n\r\n5\r\nhello\r\n0\r\n\r\n"

    assert {:error, conn, %HTTPError{reason: {:invalid_token_list, "chunked; level=1"}},
            [{:status, ^ref, 200}, {:headers, ^ref, _}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    refute HTTP1.open?(conn)
  end

  test "a response with only an empty transfer-encoding is read until close", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response = "HTTP/1.1 200 OK\r\ntransfer-encoding: , \r\n\r\nhello"

    assert {:ok, conn, [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "hello"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:ok, conn, [{:data, ^ref, "more"}]} = HTTP1.stream(conn, {:tcp, conn.socket, "more"})
    assert {:ok, conn, [{:done, ^ref}]} = HTTP1.stream(conn, {:tcp_closed, conn.socket})
    refute HTTP1.open?(conn)
  end

  test "an empty transfer-encoding field adds no transfer coding", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip\r\ntransfer-encoding: ,\r\n" <>
        "transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:data, ^ref, "hello"}, {:done, ^ref}] =
             responses

    assert HTTP1.open?(conn)
  end

  test "an HTTP/1.0 response with an empty transfer-encoding closes the connection",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "HEAD", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ntransfer-encoding:\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:done, ^ref1},
             {:error, ^ref2, %TransportError{reason: :closed}}
           ] = responses

    refute HTTP1.open?(conn)
  end

  test "an HTTP/1.0 1xx response with an empty transfer-encoding closes the connection",
       %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.0 103 Early Hints\r\ntransfer-encoding:\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref, 103},
             {:headers, ^ref, _},
             {:error, ^ref, %TransportError{reason: :closed}}
           ] = responses

    refute HTTP1.open?(conn)
  end

  for {method, status} <- [{"CONNECT", 200}, {"HEAD", 200}, {"GET", 204}, {"GET", 304}] do
    test "an invalid transfer-encoding is ignored in a #{status} response to #{method}",
         %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, unquote(method), "example.com:443", [], nil)
      response = "HTTP/1.1 #{unquote(status)} Status\r\ntransfer-encoding: chunked;a=1\r\n\r\n"

      assert {:ok, conn, [{:status, ^ref, unquote(status)}, {:headers, ^ref, _}, {:done, ^ref}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert HTTP1.open?(conn)
    end
  end

  for value <- ["", "chunked;a=1"] do
    test "transfer-encoding #{inspect(value)} with content-length is an error", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      response =
        "HTTP/1.1 200 OK\r\ntransfer-encoding: #{unquote(value)}\r\ncontent-length: 2\r\n\r\nok"

      assert {:error, conn, %HTTPError{reason: :transfer_encoding_and_content_length},
              [{:status, ^ref, 200}, {:headers, ^ref, _}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, response})

      refute HTTP1.open?(conn)
    end
  end

  test "transfer-encoding fields are combined before they're parsed", %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: custom;p=\"a\r\n" <>
        "transfer-encoding: b\", chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:data, ^ref1, "hello"},
             {:done, ^ref1},
             {:status, ^ref2, 200},
             {:headers, ^ref2, _},
             {:data, ^ref2, "ok"},
             {:done, ^ref2}
           ] = responses

    assert HTTP1.open?(conn)
  end

  test "close/1", %{conn: conn} do
    assert HTTP1.open?(conn)
    assert {:ok, conn} = HTTP1.close(conn)
    assert_closed_and_released(conn)
  end

  test "close/1 an already closed connection with default inet_backend does not cause error", %{
    conn: conn
  } do
    assert HTTP1.open?(conn)
    # ignore the returned conn, otherwise transport.close/1 will not be called
    assert {:ok, _conn} = HTTP1.close(conn)
    assert {:ok, conn} = HTTP1.close(conn)
    assert_closed_and_released(conn)
  end

  if List.to_integer(:erlang.system_info(:otp_release)) < 23 do
    @tag :skip
  end

  test "close/1 an already closed connection with socket inet_backend does not cause error", %{
    port: port
  } do
    assert {:ok, conn} =
             HTTP1.connect(:http, "localhost", port, transport_opts: [inet_backend: :socket])

    assert HTTP1.open?(conn)
    # ignore the returned conn, otherwise transport.close/1 will not be called
    assert {:ok, _conn} = HTTP1.close(conn)
    assert {:ok, conn} = HTTP1.close(conn)
    refute HTTP1.open?(conn)
  end

  test "request/5 returns an error if the connection is closed", %{conn: conn} do
    assert {:ok, conn} = HTTP1.close(conn)
    assert {:error, _conn, %HTTPError{reason: :closed}} = HTTP1.request(conn, "GET", "/", [], nil)
  end

  describe "closed connection" do
    test "the :closed error says the client closed the connection", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [], :stream)
      assert {:ok, conn} = HTTP1.close(conn)

      assert {:error, conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
      assert %HTTPError{reason: :closed, closed_reason: :client_closed} = error
      assert Exception.message(error) == "the connection is closed (closed with close/1)"

      assert {:error, _conn, error} = HTTP1.stream_request_body(conn, ref, :eof)
      assert %HTTPError{reason: :closed, closed_reason: :client_closed} = error
    end

    test "the :closed error says the server closed the socket", %{conn: conn} do
      assert {:error, conn, _error, []} = HTTP1.stream(conn, {:tcp_closed, conn.socket})

      assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
      assert %HTTPError{reason: :closed, closed_reason: :remote_closed} = error

      assert Exception.message(error) ==
               "the connection is closed (the server closed the socket)"
    end

    test "the :closed error says receiving data failed", %{conn: conn} do
      assert {:error, conn, _error, []} =
               HTTP1.stream(conn, {:tcp_error, conn.socket, :etimedout})

      assert {:error, conn, _error, []} = HTTP1.stream(conn, {:tcp_closed, conn.socket})

      assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
      assert %HTTPError{reason: :closed, closed_reason: :recv_failed} = error
    end

    test "the :closed error says the server closed the socket when sending fails", %{conn: conn} do
      :ok = :gen_tcp.close(conn.socket)

      assert {:error, conn, %TransportError{reason: :closed}} =
               HTTP1.request(conn, "GET", "/", [], nil)

      assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
      assert %HTTPError{reason: :closed, closed_reason: :remote_closed} = error
    end

    test "the :closed error says sending data timed out" do
      {:ok, listen_socket} = :gen_tcp.listen(0, [:binary, active: false, recbuf: 4096])
      {:ok, port} = :inet.port(listen_socket)

      {:ok, conn} =
        HTTP1.connect(:http, "localhost", port, transport_opts: [send_timeout: 20, sndbuf: 4096])

      {:ok, _server_socket} = :gen_tcp.accept(listen_socket)

      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [], :stream)
      {:ok, conn} = HTTP1.stream_request_body(conn, ref, :binary.copy("a", 8_388_608))

      assert {:error, conn, %TransportError{reason: :timeout}} =
               HTTP1.stream_request_body(conn, ref, "b")

      refute HTTP1.open?(conn)

      assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
      assert %HTTPError{reason: :closed, closed_reason: :send_timeout} = error
      assert Exception.message(error) == "the connection is closed (sending data timed out)"
    end

    test "the :closed error says the server violated the protocol", %{conn: conn} do
      assert {:error, conn, %HTTPError{reason: {:unexpected_data, "X"}}, []} =
               HTTP1.stream(conn, {:tcp, conn.socket, "X"})

      assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
      assert %HTTPError{reason: :closed, closed_reason: :protocol_violation} = error
    end

    for {name, response} <- [
          {"response line", "HTTP/1.1 200 " <> String.duplicate("x", 50) <> "\r\n"},
          {"header section", "HTTP/1.1 200 OK\r\nx: " <> String.duplicate("x", 60) <> "\r\n"}
        ] do
      test "the :closed error says a #{name} exceeded the limit", %{port: port} do
        assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
        {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

        assert {:error, conn, %HTTPError{}, _responses} =
                 HTTP1.stream(conn, {:tcp, conn.socket, unquote(response)})

        assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
        assert %HTTPError{reason: :closed, closed_reason: :limit_exceeded} = error

        assert Exception.message(error) ==
                 "the connection is closed (a response exceeded the :max_header_list_size option)"
      end
    end

    test "the :closed error says a response line that arrived in pieces exceeded the limit",
         %{port: port} do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, max_header_list_size: 64)
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 "})

      assert {:error, conn, %HTTPError{reason: {:response_line_too_long, 65, 64}}, []} =
               HTTP1.stream(conn, {:tcp, conn.socket, String.duplicate("x", 52)})

      assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
      assert %HTTPError{reason: :closed, closed_reason: :limit_exceeded} = error
    end

    test "the :closed error says the server closed the socket after a body read until close",
         %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status, _headers, {:data, ^ref, "BODY"}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n\r\nBODY"})

      assert {:ok, conn, [{:done, ^ref}]} = HTTP1.stream(conn, {:tcp_closed, conn.socket})

      assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
      assert %HTTPError{reason: :closed, closed_reason: :remote_closed} = error
    end

    for {name, response} <- [
          {"response", "HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ntransfer-encoding:\r\n\r\n"},
          {"1xx response", "HTTP/1.0 103 Early Hints\r\ntransfer-encoding: chunked\r\n\r\n"}
        ] do
      test "the :closed error says the server violated the protocol after an HTTP/1.0 #{name} with transfer-encoding",
           %{conn: conn} do
        {:ok, conn, _ref} = HTTP1.request(conn, "HEAD", "/", [], nil)

        assert {:ok, conn, _responses} =
                 HTTP1.stream(conn, {:tcp, conn.socket, unquote(response)})

        assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
        assert %HTTPError{reason: :closed, closed_reason: :protocol_violation} = error
      end
    end

    for {name, response} <- [
          {"connection: close",
           "HTTP/1.1 200 OK\r\ncontent-length: 1\r\nconnection: close\r\n\r\nX"},
          {"an HTTP/1.0 response", "HTTP/1.0 200 OK\r\ncontent-length: 1\r\n\r\nX"}
        ] do
      test "the :closed error says the server's response closed the connection after #{name}",
           %{conn: conn} do
        {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

        assert {:ok, conn, [_status, _headers, {:data, ^ref, "X"}, {:done, ^ref}]} =
                 HTTP1.stream(conn, {:tcp, conn.socket, unquote(response)})

        assert {:error, _conn, error} = HTTP1.request(conn, "GET", "/", [], nil)
        assert %HTTPError{reason: :closed, closed_reason: :server_requested_close} = error

        assert Exception.message(error) ==
                 "the connection is closed (the server's response didn't keep the connection open)"
      end
    end
  end

  test "no content-length is added to a body sent with the caller's transfer-encoding",
       %{conn: conn, server_socket: server_socket} do
    body = "5\r\nhello\r\n0\r\n\r\n"

    {:ok, _conn, _ref} =
      HTTP1.request(conn, "POST", "/", [{"transfer-encoding", "chunked"}], body)

    assert receive_request_string(server_socket) ==
             request_string("""
             POST / HTTP/1.1
             host: localhost:#{conn.port}
             user-agent: #{mint_user_agent()}
             transfer-encoding: chunked

             \
             """) <> body
  end

  for transfer_encoding <- ["gzip", ""] do
    test "content-length is added to a body sent with transfer-encoding: #{inspect(transfer_encoding)}",
         %{conn: conn, server_socket: server_socket} do
      {:ok, _conn, _ref} =
        HTTP1.request(
          conn,
          "POST",
          "/",
          [{"transfer-encoding", unquote(transfer_encoding)}],
          "hello"
        )

      assert receive_request_string(server_socket) ==
               request_string("""
               POST / HTTP/1.1
               content-length: 5
               host: localhost:#{conn.port}
               user-agent: #{mint_user_agent()}
               transfer-encoding: #{unquote(transfer_encoding)}

               hello\
               """)
    end
  end

  test "IPv6 literal hostnames are bracketed in the host header",
       %{port: port, server_ref: server_ref} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, hostname: "::1")
    assert_receive {^server_ref, server_socket}
    {:ok, _conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert receive_request_string(server_socket) ==
             request_string("""
             GET / HTTP/1.1
             host: [::1]:#{port}
             user-agent: #{mint_user_agent()}

             \
             """)
  end

  test "the zone ID of an IPv6 literal hostname is left out of the host header",
       %{port: port, server_ref: server_ref} do
    for hostname <- ["fe80::1%eth0", "fe80::1%25eth0"] do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, hostname: hostname)
      assert_receive {^server_ref, server_socket}
      {:ok, _conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert receive_request_string(server_socket) =~ "\r\nhost: [fe80::1]:#{port}\r\n"
    end
  end

  test "open_request_count/1", %{conn: conn} do
    assert HTTP1.open_request_count(conn) == 0

    {:ok, conn, _} = HTTP1.request(conn, "GET", "/", [], nil)
    assert HTTP1.open_request_count(conn) == 1

    {:ok, conn, _} = HTTP1.request(conn, "GET", "/", [], nil)
    assert HTTP1.open_request_count(conn) == 2

    response = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nXXXXX"

    assert {:ok, conn, _responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})
    assert HTTP1.open_request_count(conn) == 1

    assert {:ok, conn, _responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})
    assert HTTP1.open_request_count(conn) == 0
  end

  test "connect/4 closes the socket when option validation raises" do
    {:ok, listener} = :gen_tcp.listen(0, active: false)
    {:ok, port} = :inet.port(listener)

    for option <- [
          mode: :invalid,
          log: :invalid,
          max_header_list_size: 0,
          optional_responses: [:invalid]
        ] do
      assert_raise ArgumentError, fn -> HTTP1.connect(:http, "localhost", port, [option]) end
      assert {:ok, socket} = :gen_tcp.accept(listener, 1000)
      assert {:error, :closed} = :gen_tcp.recv(socket, 0, 1000)
    end
  end

  test "connect/4 raises if :mode is not :active/:passive", %{port: port} do
    message = "the :mode option must be either :active or :passive, got: :something_else"

    assert_raise ArgumentError, message, fn ->
      HTTP1.connect(:http, "localhost", port, mode: :something_else)
    end
  end

  test "connect/4 raises if :log is not a boolean", %{port: port} do
    assert_raise ArgumentError, "the :log option must be a boolean, got: :not_a_bool", fn ->
      HTTP1.connect(:http, "localhost", port, log: :not_a_bool)
    end
  end

  test "starting a connection in :passive mode and using recv/3",
       %{port: port, server_ref: server_ref} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, mode: :passive)
    assert_receive {^server_ref, server_socket}

    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    :ok = :gen_tcp.send(server_socket, "HTTP/1.1 200 OK\r\n")

    assert {:ok, _conn, responses} = HTTP1.recv(conn, 0, 100)
    assert responses == [{:status, ref, 200}]
  end

  test "a recv/3 timeout keeps the connection open", %{port: port, server_ref: server_ref} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, mode: :passive)
    assert_receive {^server_ref, server_socket}

    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:error, conn, %TransportError{reason: :timeout}, []} = HTTP1.recv(conn, 0, 0)
    assert HTTP1.open?(conn)

    :ok = :gen_tcp.send(server_socket, "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")

    assert {:ok, _conn, responses} = HTTP1.recv(conn, 0, 100)
    assert [{:status, ^ref, 200}, {:headers, ^ref, _}, {:done, ^ref}] = responses
  end

  test "changing the connection mode with set_mode/2",
       %{conn: conn, server_socket: server_socket} do
    assert_raise ArgumentError, ~r"can't use recv/3", fn ->
      HTTP1.recv(conn, 0, 100)
    end

    assert {:ok, conn} = HTTP1.set_mode(conn, :passive)

    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    :ok = :gen_tcp.send(server_socket, "HTTP/1.1 200 OK\r\n")

    assert {:ok, _conn, responses} = HTTP1.recv(conn, 0, 100)
    assert responses == [{:status, ref, 200}]
  end

  test "receive response until connection is closed using recv/3",
       %{port: port, server_ref: server_ref} do
    assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, mode: :passive)
    assert_receive {^server_ref, server_socket}

    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    :ok = :gen_tcp.send(server_socket, "HTTP/1.0 200 OK\r\n\r\nfoo")

    assert {:ok, conn, responses} = HTTP1.recv(conn, 0, 100)
    assert responses == [{:status, ref, 200}, {:headers, ref, []}, {:data, ref, "foo"}]

    :ok = :gen_tcp.close(server_socket)

    assert {:ok, _conn, responses} = HTTP1.recv(conn, 0, 100)
    assert responses == [{:done, ref}]
  end

  test "controlling_process/2", %{conn: conn, server_socket: server_socket} do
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

    {:ok, conn, request_ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn} = HTTP1.controlling_process(conn, new_pid)

    :ok = :gen_tcp.send(server_socket, "HTTP/1.1 200 OK\r\n")

    assert_receive {^ref, message}, 500
    assert {:ok, _conn, responses} = HTTP1.stream(conn, message)
    assert responses == [{:status, request_ref, 200}]
  end

  test "error after stream", %{conn: conn, server_socket: server_socket} do
    parent = self()
    ref = make_ref()

    {controlling_pid, controlling_ref} =
      spawn_monitor(fn ->
        receive do
          message -> send(parent, {ref, message})
        end
      end)

    {:ok, conn, request_ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert {:ok, conn} = HTTP1.controlling_process(conn, controlling_pid)

    :ok = :gen_tcp.send(server_socket, "HTTP/1.1 200 OK\r\n")

    assert_receive {^ref, message}, 500
    assert_receive {:DOWN, ^controlling_ref, _, _, _}
    assert {:error, _conn, %{reason: :einval}, responses} = HTTP1.stream(conn, message)
    assert responses == [{:status, request_ref, 200}]
  end

  test "host header includes port", %{conn: conn, server_socket: server_socket, port: port} do
    {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

    assert receive_request_string(server_socket) ==
             request_string("""
             GET / HTTP/1.1
             host: localhost:#{port}
             user-agent: #{mint_user_agent()}

             \
             """)

    assert HTTP1.open?(conn)
  end

  test "host header does not include port if it is the scheme's default",
       %{conn: conn, server_socket: server_socket, port: port} do
    default_http_port = URI.default_port("http")

    try do
      # Override default http port for this test
      URI.default_port("http", port)

      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost
               user-agent: #{mint_user_agent()}

               \
               """)

      assert HTTP1.open?(conn)
    after
      URI.default_port("http", default_http_port)
    end
  end

  describe "status reason" do
    setup %{port: port} do
      assert {:ok, conn} =
               HTTP1.connect(:http, "localhost", port, optional_responses: [:status_reason])

      [conn: conn]
    end

    test "returns with 200 OK", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, _conn, [{:status, ^ref, 200}, {:status_reason, ^ref, "OK"}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})
    end

    test "returns with 404 Not Found", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, _conn, [{:status, ^ref, 404}, {:status_reason, ^ref, "Not Found"}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 404 Not Found\r\n"})
    end

    test "returns empty string when reason is not provided", %{conn: conn} do
      assert {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, _conn, [{:status, ^ref, 200}, {:status_reason, ^ref, ""}]} =
               HTTP1.stream(
                 conn,
                 {:tcp, conn.socket, "HTTP/1.1 200\r\n"}
               )
    end
  end

  describe "non-streaming requests" do
    test "content-length header is added if not present",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], "body")

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               content-length: 4
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}

               body\
               """)

      assert HTTP1.open?(conn)
    end

    test "content-length header is not added for empty body",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}

               \
               """)

      assert HTTP1.open?(conn)
    end

    test "overridden content-length header", %{
      conn: conn,
      server_socket: server_socket,
      port: port
    } do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [{"content-length", "10"}], "body")

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               content-length: 10

               body\
               """)

      assert HTTP1.open?(conn)
    end

    test "overridden user-agent header", %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [{"User-Agent", "myapp/1.0"}], "body")

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               content-length: 4
               host: localhost:#{port}
               user-agent: myapp/1.0

               body\
               """)

      assert HTTP1.open?(conn)
    end

    test "non lower case headers", %{port: port, server_ref: server_ref} do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, case_sensitive_headers: true)

      assert_receive {^server_ref, server_socket}
      body = "body"
      content_length = byte_size(body) |> Integer.to_string()

      {:ok, _conn, _ref} =
        HTTP1.request(
          conn,
          "GET",
          "/",
          [
            {"User-Agent", "myapp/1.0"},
            {"Host", "localhost"},
            {"Content-Length", content_length}
          ],
          body
        )

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               User-Agent: myapp/1.0
               Host: localhost
               Content-Length: 4

               body\
               """)
    end

    test "non lower case headers using defaults", %{port: port, server_ref: server_ref} do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, case_sensitive_headers: true)

      assert_receive {^server_ref, server_socket}
      body = "body"

      {:ok, _conn, _ref} =
        HTTP1.request(
          conn,
          "GET",
          "/",
          [
            {"User-Agent", "myapp/1.0"}
          ],
          body
        )

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               Content-Length: 4
               Host: localhost:#{port}
               User-Agent: myapp/1.0

               body\
               """)
    end

    test "non lower case headers identity transfer encoding", %{
      port: port,
      server_ref: server_ref
    } do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, case_sensitive_headers: true)

      assert_receive {^server_ref, server_socket}

      {:ok, _conn, _ref} =
        HTTP1.request(
          conn,
          "GET",
          "/",
          [{"User-Agent", "myapp/1.0"}, {"Host", "localhost"}, {"TRANSFER-ENCODING", "identity"}],
          :stream
        )

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               User-Agent: myapp/1.0
               Host: localhost
               TRANSFER-ENCODING: identity

               """)
    end

    test "non lower case headers gzip encoding", %{port: port, server_ref: server_ref} do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, case_sensitive_headers: true)

      assert_receive {^server_ref, server_socket}

      {:ok, _conn, _ref} =
        HTTP1.request(
          conn,
          "GET",
          "/",
          [{"User-Agent", "myapp/1.0"}, {"Host", "localhost"}, {"TRANSFER-ENCODING", "gzip"}],
          :stream
        )

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               User-Agent: myapp/1.0
               Host: localhost
               TRANSFER-ENCODING: gzip,chunked

               """)
    end

    @invalid_request_targets ["", "/ /", "/%foo", "/foo%x"]
    test "targets are validated by default", %{port: port, server_ref: server_ref} do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port)

      assert_receive {^server_ref, _server_socket}

      for invalid_target <- @invalid_request_targets do
        assert {:error, %Mint.HTTP1{},
                %Mint.HTTPError{reason: {:invalid_request_target, ^invalid_target}}} =
                 HTTP1.request(conn, "GET", invalid_target, [], "")
      end
    end

    test "target validation may be skipped based on connection options", %{
      port: port,
      server_ref: server_ref
    } do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, skip_target_validation: true)

      assert_receive {^server_ref, server_socket}

      for invalid_target <- @invalid_request_targets do
        assert {:ok, _conn, _ref} = HTTP1.request(conn, "GET", invalid_target, [], "body")

        assert receive_request_string(server_socket) ==
                 request_string("""
                 GET #{invalid_target} HTTP/1.1
                 content-length: 4
                 host: localhost:#{port}
                 user-agent: #{mint_user_agent()}

                 body\
                 """)
      end
    end

    test "targets with CR or LF are rejected when target validation is skipped", %{
      port: port,
      server_ref: server_ref
    } do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, skip_target_validation: true)

      assert_receive {^server_ref, server_socket}

      for target <- ["/a HTTP/1.1\r\nhost: internal\r\n\r\nDELETE /admin", "/a\rb", "/a\nb"] do
        assert {:error, %Mint.HTTP1{},
                %Mint.HTTPError{reason: {:invalid_request_target, ^target}}} =
                 HTTP1.request(conn, "GET", target, [], "")
      end

      refute_receive {:tcp, ^server_socket, _data}
    end

    test "RST from the server does not leave an open socket" do
      # we need to test passive because in active mode, the VM kills the port automatically
      {:ok, port, server_ref} = TestServer.start()
      {:ok, conn} = HTTP1.connect(:http, "localhost", port, mode: :passive)
      assert_receive {^server_ref, server_socket}

      # send the RST
      :inet.setopts(server_socket, linger: {true, 0})
      :gen_tcp.close(server_socket)

      # wait until the RST arrives
      assert {:error, _} = :gen_tcp.recv(conn.socket, 0, 1000)

      assert {:error, conn, %TransportError{reason: :closed}} =
               HTTP1.request(conn, "GET", "/", [], nil)

      assert_closed_and_released(conn)
    end
  end

  describe "streaming requests" do
    test "streaming a body for a request that is not streaming returns an error",
         %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:error, conn, %HTTPError{reason: :request_is_not_streaming}} =
               HTTP1.stream_request_body(conn, ref, "hello")

      assert {:error, conn, %HTTPError{reason: :unknown_request_to_stream}} =
               HTTP1.stream_request_body(conn, make_ref(), "hello")

      assert HTTP1.open?(conn)
    end

    test "streaming a body after :eof returns an error", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [], :stream)
      {:ok, conn} = HTTP1.stream_request_body(conn, ref, :eof)

      assert {:error, conn, %HTTPError{reason: :request_is_not_streaming}} =
               HTTP1.stream_request_body(conn, ref, "hello")

      assert HTTP1.open?(conn)
    end

    test "streaming a body on a closed connection returns an error", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [], :stream)
      {:ok, conn} = HTTP1.close(conn)

      assert {:error, _conn, %HTTPError{reason: :closed}} =
               HTTP1.stream_request_body(conn, ref, "hello")
    end

    test "response arriving before the request body is complete",
         %{conn: conn, server_socket: server_socket} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [{"content-length", "10"}], :stream)
      _ = receive_request_string(server_socket)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "hello"

      response = "HTTP/1.1 413 Payload Too Large\r\ncontent-length: 0\r\n\r\n"

      assert {:ok, conn, [{:status, ^ref, 413}, {:headers, ^ref, _}, {:done, ^ref}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert HTTP1.open?(conn)
      assert HTTP1.open_request_count(conn) == 0

      assert {:error, conn, %HTTPError{reason: :request_body_is_streaming}} =
               HTTP1.request(conn, "GET", "/", [], nil)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, :eof)
      assert {:ok, _conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
    end

    test "100 Continue before the request body is streamed",
         %{conn: conn, server_socket: server_socket} do
      headers = [{"expect", "100-continue"}, {"content-length", "5"}]
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", headers, :stream)
      _ = receive_request_string(server_socket)

      assert {:ok, conn, [{:status, ^ref, 100}, {:headers, ^ref, []}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 100 Continue\r\n\r\n"})

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "hello"
      {:ok, conn} = HTTP1.stream_request_body(conn, ref, :eof)

      response = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"

      assert {:ok, _conn, [{:status, ^ref, 200}, {:headers, ^ref, _}, {:done, ^ref}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, response})
    end

    test "transfer-encoding is set to chunked if not set already, and content is chunked",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               transfer-encoding: chunked
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "5\r\nhello\r\n"

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, :eof)
      assert receive_request_string(server_socket) == "0\r\n\r\n"

      assert HTTP1.open?(conn)
    end

    test "if transfer-encoding is already set to chunked, we let the user do the chunking",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, ref} =
        HTTP1.request(conn, "GET", "/", [{"transfer-encoding", "chunked"}], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               transfer-encoding: chunked

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "hello"

      assert HTTP1.open?(conn)
    end

    test "transfer-encoding is set to chunked if present but not chunked/identity",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [{"transfer-encoding", "gzip"}], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               transfer-encoding: gzip,chunked

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "5\r\nhello\r\n"

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, :eof)
      assert receive_request_string(server_socket) == "0\r\n\r\n"

      assert HTTP1.open?(conn)
    end

    test "transfer-encoding is set to chunked if present but empty",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [{"transfer-encoding", ""}], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               transfer-encoding: chunked

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "5\r\nhello\r\n"
    end

    test "chunked is appended to a transfer coding with parameters",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, ref} =
        HTTP1.request(conn, "GET", "/", [{"transfer-encoding", "gzip;q=1"}], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               transfer-encoding: gzip;q=1,chunked

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "5\r\nhello\r\n"
    end

    test "chunked is appended to the last of several transfer-encoding headers",
         %{conn: conn, server_socket: server_socket, port: port} do
      headers = [{"transfer-encoding", "custom;p=1"}, {"transfer-encoding", "gzip"}]
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", headers, :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               transfer-encoding: custom;p=1
               transfer-encoding: gzip,chunked

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "5\r\nhello\r\n"
    end

    test "transfer-encoding headers are combined before they're parsed",
         %{conn: conn, server_socket: server_socket, port: port} do
      headers = [{"transfer-encoding", ~s(custom;p="a)}, {"transfer-encoding", ~s(b", chunked)}]
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", headers, :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               transfer-encoding: custom;p="a
               transfer-encoding: b", chunked

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "hello"
    end

    test "transfer-encoding is not set to chunked if already set to identity",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, ref} =
        HTTP1.request(conn, "GET", "/", [{"transfer-encoding", "identity"}], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               transfer-encoding: identity

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "hello")
      assert receive_request_string(server_socket) == "hello"

      assert HTTP1.open?(conn)
    end

    test "transfer-encoding is not set if content-length is present",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [{"content-length", "5"}], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}
               content-length: 5

               \
               """)

      assert HTTP1.open?(conn)
    end

    test "sending an empty chuunk with chunked transfer-encoding is a no-op",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               GET / HTTP/1.1
               transfer-encoding: chunked
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}

               \
               """)

      {:ok, conn} = HTTP1.stream_request_body(conn, ref, "")
      refute_receive {:tcp, _socket, _data}

      assert HTTP1.open?(conn)
    end

    test "sending trailer headers with implicit chunked transfer-encoding",
         %{conn: conn, server_socket: server_socket, port: port} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [], :stream)

      assert receive_request_string(server_socket) ==
               request_string("""
               POST / HTTP/1.1
               transfer-encoding: chunked
               host: localhost:#{port}
               user-agent: #{mint_user_agent()}

               \
               """)

      # Trailer headers are also downcased.
      trailer_headers = [
        {"my-trailer", "some value"},
        {"My-Other-Trailer", "some other value"}
      ]

      assert {:ok, _conn} = HTTP1.stream_request_body(conn, ref, {:eof, trailer_headers})

      assert receive_request_string(server_socket) ==
               request_string("""
               0
               my-trailer: some value
               my-other-trailer: some other value

               \
               """)
    end

    test "sending trailer headers with non-chunked transfer-encoding is an error", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [{"content-length", "5"}], :stream)

      assert {:error, _conn, %HTTPError{reason: :trailing_headers_but_not_chunked_encoding}} =
               HTTP1.stream_request_body(conn, ref, {:eof, [{"my-trailer", "value"}]})
    end

    test "sending unallowed trailer headers is an error", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [], :stream)

      # The Host is an example of an unallowed header. It should be unallowed
      # regardless of its casing.
      trailer_headers = [{"my-trailer", "value"}, {"Host", "example.com"}]

      assert {:error, _conn, error} =
               HTTP1.stream_request_body(conn, ref, {:eof, trailer_headers})

      assert %HTTPError{reason: {:unallowed_trailing_header, "Host"}} = error
    end

    test "sending invalid trailer headers is an error",
         %{conn: conn, server_socket: server_socket} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [], :stream)
      _request = receive_request_string(server_socket)

      value = "abc\r\nx-injected: 1"

      assert {:error, conn, %HTTPError{reason: {:invalid_header_value, "x-checksum", ^value}}} =
               HTTP1.stream_request_body(conn, ref, {:eof, [{"x-checksum", value}]})

      assert {:error, _conn, %HTTPError{reason: {:invalid_header_name, "x checksum"}}} =
               HTTP1.stream_request_body(conn, ref, {:eof, [{"x checksum", "abc"}]})

      refute_receive {:tcp, ^server_socket, _data}
    end

    test "trailer headers with obs-text are sent as is",
         %{conn: conn, server_socket: server_socket} do
      {:ok, conn, ref} = HTTP1.request(conn, "POST", "/", [], :stream)
      _request = receive_request_string(server_socket)

      assert {:ok, _conn} =
               HTTP1.stream_request_body(conn, ref, {:eof, [{"x-name", "Ren\xC3\xA9"}]})

      assert receive_request_string(server_socket) == "0\r\nx-name: Ren\xC3\xA9\r\n\r\n"
    end

    test "pipeline", %{conn: conn} do
      {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], :stream)
      {:ok, conn} = HTTP1.stream_request_body(conn, ref1, "hello")
      {:ok, conn} = HTTP1.stream_request_body(conn, ref1, :eof)
      {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], :stream)
      {:ok, conn} = HTTP1.stream_request_body(conn, ref2, :eof)
      {:ok, conn, ref3} = HTTP1.request(conn, "GET", "/", [], :stream)
      {:ok, conn} = HTTP1.stream_request_body(conn, ref3, :eof)
      {:ok, conn, ref4} = HTTP1.request(conn, "GET", "/", [], :stream)
      {:ok, conn} = HTTP1.stream_request_body(conn, ref4, "goodbye")
      {:ok, conn} = HTTP1.stream_request_body(conn, ref4, :eof)
      response = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nXXXXX"

      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert [{:status, ^ref1, _}, {:headers, ^ref1, _}, {:data, ^ref1, "XXXXX"}, {:done, ^ref1}] =
               responses

      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert [{:status, ^ref2, _}, {:headers, ^ref2, _}, {:data, ^ref2, "XXXXX"}, {:done, ^ref2}] =
               responses

      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert [{:status, ^ref3, _}, {:headers, ^ref3, _}, {:data, ^ref3, "XXXXX"}, {:done, ^ref3}] =
               responses

      assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

      assert [{:status, ^ref4, _}, {:headers, ^ref4, _}, {:data, ^ref4, "XXXXX"}, {:done, ^ref4}] =
               responses
    end

    test "RST from the server does not leave an open socket" do
      # we need to test passive because in active mode, the VM kills the port automatically
      {:ok, port, server_ref} = TestServer.start()
      {:ok, conn} = HTTP1.connect(:http, "localhost", port, mode: :passive)
      assert_receive {^server_ref, server_socket}

      assert {:ok, conn, ref} =
               HTTP1.request(conn, "GET", "/", [], :stream)

      # send the RST
      :inet.setopts(server_socket, linger: {true, 0})
      :gen_tcp.close(server_socket)

      # wait until the RST arrives
      assert {:error, _} = :gen_tcp.recv(conn.socket, 0, 1000)

      assert {:error, conn, %TransportError{reason: :closed}} =
               HTTP1.stream_request_body(conn, ref, "chunk")

      assert_closed_and_released(conn)
    end
  end

  test "whitespace before an obs-fold is replaced with the fold", %{port: port} do
    for stream_headers <- [false, true] do
      assert {:ok, conn} =
               HTTP1.connect(:http, "localhost", port, stream_headers: stream_headers)

      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, _responses} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\nFoo: one\t \r"})

      assert {:ok, _conn, responses} =
               HTTP1.stream(conn, {:tcp, conn.socket, "\n two\r\nContent-Length: 0\r\n\r\n"})

      assert {"foo", "one two"} in for(
               {:headers, ^ref, headers} <- responses,
               h <- headers,
               do: h
             )
    end
  end

  test "whitespace before an obs-fold in a trailer is replaced with the fold", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" <>
        "0\r\nfoo: one\t\r\n two\r\n\r\n"

    assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})
    assert {:headers, ref, [{"foo", "one two"}]} in responses
  end

  test "an obs-fold at the start of a header value leaves no leading whitespace",
       %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)
    response = "HTTP/1.1 200 OK\r\nFoo:\r\n bar\r\nContent-Length: 0\r\n\r\n"
    assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [{:status, ^ref, 200}, {:headers, ^ref, headers}, {:done, ^ref}] = responses
    assert headers == [{"foo", "bar"}, {"content-length", "0"}]
  end

  test "pipelined requests behind a Connection: close response get an :unprocessed error",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref3} = HTTP1.request(conn, "GET", "/", [], nil)

    response = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi"
    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, [{"connection", "close"}, {"content-length", "2"}]},
             {:data, ^ref1, "hi"},
             {:done, ^ref1},
             {:error, ^ref2, %HTTPError{reason: :unprocessed}},
             {:error, ^ref3, %HTTPError{reason: :unprocessed}}
           ] = responses

    assert HTTP1.open_request_count(conn) == 0
    assert_closed_and_released(conn)
  end

  test "bytes after a bodiless response that closes the connection are not parsed",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "HEAD", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" <>
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, [{"connection", "close"}]},
             {:done, ^ref1},
             {:error, ^ref2, %HTTPError{reason: :unprocessed}}
           ] = responses

    assert conn.buffer == ""
    assert_closed_and_released(conn)
  end

  test "bytes after a response body that closes the connection are not parsed",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi" <>
        "HTTP/1.1 200 OK\r\n"

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:data, ^ref1, "hi"},
             {:done, ^ref1},
             {:error, ^ref2, %HTTPError{reason: :unprocessed}}
           ] = responses

    assert conn.buffer == ""
    assert_closed_and_released(conn)
  end

  test "pipelined requests behind an HTTP/1.0 response get a :closed error",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)

    response = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi"
    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert [
             {:status, ^ref1, 200},
             {:headers, ^ref1, _},
             {:data, ^ref1, "hi"},
             {:done, ^ref1},
             {:error, ^ref2, %TransportError{reason: :closed}}
           ] = responses

    assert_closed_and_released(conn)
  end

  test "pipelined requests behind a close-delimited Connection: close response get an :unprocessed error",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "POST", "/", [], "x")

    response = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhi"

    assert {:ok, conn, [{:status, ^ref1, 200}, {:headers, ^ref1, _}, {:data, ^ref1, "hi"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp_closed, conn.socket})

    assert [{:done, ^ref1}, {:error, ^ref2, %HTTPError{reason: :unprocessed}}] = responses
    assert_closed_and_released(conn)
  end

  test "pipelined requests behind a close-delimited response get a :closed error",
       %{conn: conn} do
    {:ok, conn, ref1} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref2} = HTTP1.request(conn, "GET", "/", [], nil)
    {:ok, conn, ref3} = HTTP1.request(conn, "GET", "/", [], nil)

    response = "HTTP/1.1 200 OK\r\n\r\nhi"

    assert {:ok, conn, [{:status, ^ref1, 200}, {:headers, ^ref1, []}, {:data, ^ref1, "hi"}]} =
             HTTP1.stream(conn, {:tcp, conn.socket, response})

    assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp_closed, conn.socket})

    assert [
             {:done, ^ref1},
             {:error, ^ref2, %TransportError{reason: :closed}},
             {:error, ^ref3, %TransportError{reason: :closed}}
           ] = responses

    assert HTTP1.open_request_count(conn) == 0
    assert_closed_and_released(conn)
  end

  defp request_string(string) do
    String.replace(string, "\n", "\r\n")
  end

  defp receive_request_string(server_socket) do
    assert_receive {:tcp, ^server_socket, data}
    data
  end

  for {kind, prefix} <- [
        {"status line", "HTTP/1.1 200 "},
        {"header line", "HTTP/1.1 200 OK\r\nx-header: "},
        {"folded header line", "HTTP/1.1 200 OK\r\nx-header: a\r\n "},
        {"chunk extension", "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1;"},
        {"trailer line", "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\nx-trailer: "}
      ] do
    test "a #{kind} that arrives a byte at a time takes linear time", %{conn: conn} do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
      assert {:ok, conn, _responses} = HTTP1.stream(conn, {:tcp, conn.socket, unquote(prefix)})

      {conn, first_half} = stream_bytes_counting_reductions(conn, 8192)
      {_conn, second_half} = stream_bytes_counting_reductions(conn, 8192)

      # If the whole line was parsed again for every byte, the second half of the
      # line would cost about three times as much as the first.
      assert second_half < first_half * 2
    end
  end

  for {kind, prefix} <- [
        {"header", "HTTP/1.1 200 OK\r\nx-header: a\r\n"},
        {"trailer", "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\nx-trailer: a\r\n"}
      ] do
    test "a #{kind} folded over many lines takes linear time", %{conn: conn} do
      {:ok, conn, _ref} = HTTP1.request(conn, "GET", "/", [], nil)
      assert {:ok, conn, _responses} = HTTP1.stream(conn, {:tcp, conn.socket, unquote(prefix)})

      {conn, first_half} = stream_bytes_counting_reductions(conn, 2048, " a\r\n")
      {_conn, second_half} = stream_bytes_counting_reductions(conn, 2048, " a\r\n")

      # If the whole header was decoded again for every continuation line, the
      # second half of the lines would cost about three times as much as the first.
      assert second_half < first_half * 2
    end
  end

  test "a folded header that arrives in pieces is decoded", %{conn: conn} do
    {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

    response =
      "HTTP/1.1 200 OK\r\nx-header: a\r\n b\r\n\tc\nx-other: d\r\ncontent-length: 0\r\n\r\n"

    assert {:ok, _conn, [{:status, ^ref, 200}, {:headers, ^ref, headers}, {:done, ^ref}]} =
             stream_message_bytewise(response, conn, [])

    assert headers == [{"x-header", "a b c"}, {"x-other", "d"}, {"content-length", "0"}]
  end

  defp stream_bytes_counting_reductions(conn, count, data \\ "a") do
    {:reductions, reductions_before} = Process.info(self(), :reductions)

    conn =
      Enum.reduce(1..count, conn, fn _index, conn ->
        assert {:ok, conn, []} = HTTP1.stream(conn, {:tcp, conn.socket, data})
        conn
      end)

    {:reductions, reductions_after} = Process.info(self(), :reductions)
    {conn, reductions_after - reductions_before}
  end

  defp stream_message_bytewise(<<byte::binary-1, rest::binary>>, conn, responses) do
    case HTTP1.stream(conn, {:tcp, conn.socket, byte}) do
      {:ok, conn, new_responses} ->
        stream_message_bytewise(rest, conn, responses ++ new_responses)

      other ->
        other
    end
  end

  defp stream_message_bytewise(<<>>, conn, responses) do
    {:ok, conn, responses}
  end

  describe "request_body_window/2" do
    test "returns :infinity for an active streaming request", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], :stream)
      assert HTTP1.request_body_window(conn, ref) == :infinity
    end

    test "raises if no request is currently streaming a body", %{conn: conn} do
      assert_raise ArgumentError, ~r/was not found or is not streaming a body/, fn ->
        HTTP1.request_body_window(conn, make_ref())
      end
    end
  end

  describe "stream_headers option" do
    setup %{port: port} do
      assert {:ok, conn} = HTTP1.connect(:http, "localhost", port, stream_headers: true)
      assert_receive {_server_ref, server_socket}
      [conn: conn, server_socket: server_socket]
    end

    test "emits all complete headers from a chunk at once when stream_headers is true", %{
      conn: conn
    } do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

      # Send two complete headers plus start of third header in one chunk
      # This should emit the two complete headers together
      assert {:ok, conn, [headers1]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "Foo: Bar\r\nBaz: Boz\r\nQux"})

      assert {:headers, ^ref, [{"foo", "Bar"}, {"baz", "Boz"}]} = headers1

      # Complete the third header and end headers section
      assert {:ok, _conn, [headers2]} =
               HTTP1.stream(conn, {:tcp, conn.socket, ": Quux\r\n\r\n"})

      assert {:headers, ^ref, [{"qux", "Quux"}]} = headers2
    end

    test "replaces obsolete line folding received together with its header", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, _conn, [_status, {:headers, ^ref, [{"foo", "bar baz"}]}]} =
               HTTP1.stream(
                 conn,
                 {:tcp, conn.socket, "HTTP/1.1 200 OK\r\nFoo: bar\r\n baz\r\n\r\n"}
               )
    end

    test "rejects a folded continuation line arriving after its header", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status, {:headers, ^ref, [{"foo", "bar"}]}]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\nFoo: bar\r\n"})

      assert {:error, _conn, %HTTPError{reason: :invalid_header}, []} =
               HTTP1.stream(conn, {:tcp, conn.socket, " baz\r\n\r\n"})
    end

    test "emits multiple headers from one packet together", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

      assert {:ok, _conn, responses} =
               HTTP1.stream(conn, {:tcp, conn.socket, "Foo: Bar\r\nBaz: Boz\r\n\r\n"})

      assert [headers] = responses
      assert {:headers, ^ref, [{"foo", "Bar"}, {"baz", "Boz"}]} = headers
    end

    test "handles partial headers with streaming", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

      # Send first header with partial second header
      assert {:ok, conn, [header1]} = HTTP1.stream(conn, {:tcp, conn.socket, "Foo: Bar\r\nB"})
      assert {:headers, ^ref, [{"foo", "Bar"}]} = header1

      # Complete second header and end headers
      assert {:ok, _conn, [header2]} = HTTP1.stream(conn, {:tcp, conn.socket, "az: Boz\r\n\r\n"})
      assert {:headers, ^ref, [{"baz", "Boz"}]} = header2
    end

    test "emits header immediately when packet ends exactly after LF", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

      # Send a complete header ending exactly at packet boundary (no subsequent bytes)
      assert {:ok, conn, responses} =
               HTTP1.stream(
                 conn,
                 {:tcp, conn.socket, "X-Progress: 50\r\nX-Other: value\r\n"}
               )

      assert [{:headers, ^ref, [{"x-progress", "50"}, {"x-other", "value"}]}] = responses

      # Send another complete header ending exactly at packet boundary
      assert {:ok, conn, responses} =
               HTTP1.stream(conn, {:tcp, conn.socket, "X-Progress: 100\r\n"})

      assert [{:headers, ^ref, [{"x-progress", "100"}]}] = responses

      # End the header section
      assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, "\r\n"})
      assert [] = responses
    end

    test "streams trailer headers from same chunk together", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

      assert {:ok, conn, [_headers]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "Transfer-Encoding: chunked\r\n\r\n"})

      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, "5\r\nhello\r\n"})
      assert [{:data, ^ref, "hello"}] = responses

      # Send last chunk and trailer headers in one chunk
      assert {:ok, _conn, responses} =
               HTTP1.stream(
                 conn,
                 {:tcp, conn.socket, "0\r\nX-Trailer-1: value1\r\nX-Trailer-2: value2\r\n\r\n"}
               )

      assert [trailers, done] = responses
      assert {:headers, ^ref, [{"x-trailer-1", "value1"}, {"x-trailer-2", "value2"}]} = trailers
      assert {:done, ^ref} = done
    end

    test "filters unallowed trailer headers when streaming", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

      assert {:ok, conn, [_headers]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "Transfer-Encoding: chunked\r\n\r\n"})

      # Send last chunk with allowed and unallowed trailer headers
      assert {:ok, _conn, responses} =
               HTTP1.stream(
                 conn,
                 {:tcp, conn.socket,
                  "0\r\nContent-Length: 100\r\nX-Custom-Trailer: allowed\r\n\r\n"}
               )

      # Content-Length should be filtered out, only X-Custom-Trailer should appear
      assert [trailer, done] = responses
      assert {:headers, ^ref, [{"x-custom-trailer", "allowed"}]} = trailer
      assert {:done, ^ref} = done
    end

    test "emits trailer header immediately when packet ends exactly after LF", %{conn: conn} do
      {:ok, conn, ref} = HTTP1.request(conn, "GET", "/", [], nil)

      assert {:ok, conn, [_status]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "HTTP/1.1 200 OK\r\n"})

      assert {:ok, conn, [_headers]} =
               HTTP1.stream(conn, {:tcp, conn.socket, "Transfer-Encoding: chunked\r\n\r\n"})

      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, "5\r\nhello\r\n"})
      assert [{:data, ^ref, "hello"}] = responses

      # Send last chunk (ending exactly at boundary)
      assert {:ok, conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, "0\r\n"})
      assert [] = responses

      # Send a complete trailer header ending exactly at packet boundary (no subsequent bytes)
      assert {:ok, conn, responses} =
               HTTP1.stream(conn, {:tcp, conn.socket, "X-Trailer-1: value1\r\n"})

      assert [{:headers, ^ref, [{"x-trailer-1", "value1"}]}] = responses

      # Send another complete trailer header ending exactly at packet boundary
      assert {:ok, conn, responses} =
               HTTP1.stream(conn, {:tcp, conn.socket, "X-Trailer-2: value2\r\n"})

      assert [{:headers, ^ref, [{"x-trailer-2", "value2"}]}] = responses

      # End the trailer section
      assert {:ok, _conn, responses} = HTTP1.stream(conn, {:tcp, conn.socket, "\r\n"})
      assert [{:done, ^ref}] = responses
    end
  end

  @mint_user_agent "mint/#{Mix.Project.config()[:version]}"
  defp mint_user_agent, do: @mint_user_agent

  defp assert_closed_and_released(conn) do
    refute HTTP1.open?(conn)
    assert Port.info(conn.socket) == nil
  end
end
