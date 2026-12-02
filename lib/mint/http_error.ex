defmodule Mint.HTTPError do
  @moduledoc """
  An HTTP error.

  This exception struct is used to represent HTTP errors of all sorts and for
  both HTTP/1 and HTTP/2.

  A `Mint.HTTPError` struct is an exception, so it can be raised as any
  other exception.

  ## Struct

  The `Mint.HTTPError` struct is opaque, that is, not all of its fields are public.
  The list of public fields is:

    * `:reason` - the error reason. Can be one of:

      * a term of type `t:Mint.HTTP1.error_reason/0`. See its documentation for
        more information.

      * a term of type `t:Mint.HTTP2.error_reason/0`. See its documentation for
        more information.

      * `{:proxy, reason}`, which is used when an HTTP error happens when connecting
        to a tunnel proxy. `reason` can be:

        * `:tunnel_timeout` - when the tunnel times out.

        * `{:unexpected_status, status}` - when the proxy returns an unexpected
          status `status`.

        * `{:unexpected_trailing_responses, responses}` - when the proxy returns
          unexpected responses (`responses`).

    * `:closed_reason` - why the connection was closed, when `:reason` is `:closed`
      and the connection knows it. It's `nil` otherwise. Can be one of:

      * `:client_closed` - the connection was closed with `Mint.HTTP.close/1`.

      * `:remote_closed` - the server closed the socket.

      * `:recv_failed` - receiving data from the socket failed.

      * `:send_failed` - sending data to the socket failed because it was closed.

      * `:goaway` - the server sent a GOAWAY frame during the HTTP/2 handshake.

      * `:protocol_violation` - the client closed the connection because the server
        sent data that violates the HTTP protocol.

      * `:server_requested_close` - the client closed the connection after a response
        that doesn't keep the connection open, such as a response with a
        `connection: close` header or an HTTP/1.0 response without keep-alive.
        Only in HTTP/1.

      * `:limit_exceeded` - the client closed the connection because a response
        went over a limit set by `:max_header_list_size`. In HTTP/1, a response line
        or header section exceeded the option. In HTTP/2, buffered header block
        fragments exceeded the bound derived from the client setting.

  ## Message representation

  If you want to convert an error reason to a human-friendly message (for example
  for using in logs), you can use `Exception.message/1`:

      iex> {:error, %Mint.HTTPError{} = error} = Mint.HTTP.connect(:http, "bad-response.com", 80)
      iex> Exception.message(error)
      "the response contains two or more Content-Length headers"

  """

  alias Mint.{HTTP1, HTTP2}

  @type proxy_reason() ::
          {:proxy,
           HTTP1.error_reason()
           | HTTP2.error_reason()
           | :tunnel_timeout
           | {:unexpected_status, non_neg_integer()}
           | {:unexpected_trailing_responses, list()}}

  @typedoc """
  The error reason.
  """
  @typedoc since: "1.8.0"
  @type reason :: HTTP1.error_reason() | HTTP2.error_reason() | proxy_reason() | term()

  @typedoc """
  Why the connection was closed. See the `:closed_reason` field.
  """
  @typedoc since: "1.12.0"
  @type closed_reason() ::
          :client_closed
          | :remote_closed
          | :recv_failed
          | :send_failed
          | :goaway
          | :protocol_violation
          | :server_requested_close
          | :limit_exceeded
          | atom()

  @typedoc """
  Type for the `Mint.HTTPError` exception struct.
  """
  @type t() :: %__MODULE__{reason: reason(), closed_reason: closed_reason() | nil}

  defexception [:reason, :module, :closed_reason]

  @impl true
  def message(%__MODULE__{reason: reason, module: module, closed_reason: nil}) do
    module.format_error(reason)
  end

  def message(%__MODULE__{reason: reason, module: module, closed_reason: closed_reason}) do
    module.format_error(reason) <> " (" <> format_closed_reason(closed_reason) <> ")"
  end

  defp format_closed_reason(:client_closed), do: "closed with close/1"
  defp format_closed_reason(:remote_closed), do: "the server closed the socket"
  defp format_closed_reason(:recv_failed), do: "receiving data failed"
  defp format_closed_reason(:send_failed), do: "sending data failed"
  defp format_closed_reason(:goaway), do: "the server sent a GOAWAY frame during the handshake"

  defp format_closed_reason(:protocol_violation),
    do: "the server sent data that violates the HTTP protocol"

  defp format_closed_reason(:server_requested_close),
    do: "the server's response didn't keep the connection open"

  defp format_closed_reason(:limit_exceeded),
    do: "a response exceeded the :max_header_list_size option"
end
