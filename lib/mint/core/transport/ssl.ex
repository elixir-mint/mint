defmodule Mint.Core.Transport.SSL do
  @moduledoc false

  require Record

  @behaviour Mint.Core.Transport

  # From RFC7540 appendix A
  @blocked_ciphers MapSet.new([
                     {:null, :null, :null},
                     {:rsa, :null, :md5},
                     {:rsa, :null, :sha},
                     {:rsa_export, :rc4_40, :md5},
                     {:rsa, :rc4_128, :md5},
                     {:rsa, :rc4_128, :sha},
                     {:rsa_export, :rc2_cbc_40, :md5},
                     {:rsa, :idea_cbc, :sha},
                     {:rsa_export, :des40_cbc, :sha},
                     {:rsa, :des_cbc, :sha},
                     {:rsa, :"3des_ede_cbc", :sha},
                     {:dh_dss_export, :des40_cbc, :sha},
                     {:dh_dss, :des_cbc, :sha},
                     {:dh_dss, :"3des_ede_cbc", :sha},
                     {:dh_rsa_export, :des40_cbc, :sha},
                     {:dh_rsa, :des_cbc, :sha},
                     {:dh_rsa, :"3des_ede_cbc", :sha},
                     {:dhe_dss_export, :des40_cbc, :sha},
                     {:dhe_dss, :des_cbc, :sha},
                     {:dhe_dss, :"3des_ede_cbc", :sha},
                     {:dhe_rsa_export, :des40_cbc, :sha},
                     {:dhe_rsa, :des_cbc, :sha},
                     {:dhe_rsa, :"3des_ede_cbc", :sha},
                     {:dh_anon_export, :rc4_40, :md5},
                     {:dh_anon, :rc4_128, :md5},
                     {:dh_anon_export, :des40_cbc, :sha},
                     {:dh_anon, :des_cbc, :sha},
                     {:dh_anon, :"3des_ede_cbc", :sha},
                     {:krb5, :des_cbc, :sha},
                     {:krb5, :"3des_ede_cbc", :sha},
                     {:krb5, :rc4_128, :sha},
                     {:krb5, :idea_cbc, :sha},
                     {:krb5, :des_cbc, :md5},
                     {:krb5, :"3des_ede_cbc", :md5},
                     {:krb5, :rc4_128, :md5},
                     {:krb5, :idea_cbc, :md5},
                     {:krb5_export, :des_cbc_40, :sha},
                     {:krb5_export, :rc2_cbc_40, :sha},
                     {:krb5_export, :rc4_40, :sha},
                     {:krb5_export, :des_cbc_40, :md5},
                     {:krb5_export, :rc2_cbc_40, :md5},
                     {:krb5_export, :rc4_40, :md5},
                     {:psk, :null, :sha},
                     {:dhe_psk, :null, :sha},
                     {:rsa_psk, :null, :sha},
                     {:rsa, :aes_128_cbc, :sha},
                     {:dh_dss, :aes_128_cbc, :sha},
                     {:dh_rsa, :aes_128_cbc, :sha},
                     {:dhe_dss, :aes_128_cbc, :sha},
                     {:dhe_rsa, :aes_128_cbc, :sha},
                     {:dh_anon, :aes_128_cbc, :sha},
                     {:rsa, :aes_256_cbc, :sha},
                     {:dh_dss, :aes_256_cbc, :sha},
                     {:dh_rsa, :aes_256_cbc, :sha},
                     {:dhe_dss, :aes_256_cbc, :sha},
                     {:dhe_rsa, :aes_256_cbc, :sha},
                     {:dh_anon, :aes_256_cbc, :sha},
                     {:rsa, :null, :sha256},
                     {:rsa, :aes_128_cbc, :sha256},
                     {:rsa, :aes_256_cbc, :sha256},
                     {:dh_dss, :aes_128_cbc, :sha256},
                     {:dh_rsa, :aes_128_cbc, :sha256},
                     {:dhe_dss, :aes_128_cbc, :sha256},
                     {:rsa, :camellia_128_cbc, :sha},
                     {:dh_dss, :camellia_128_cbc, :sha},
                     {:dh_rsa, :camellia_128_cbc, :sha},
                     {:dhe_dss, :camellia_128_cbc, :sha},
                     {:dhe_rsa, :camellia_128_cbc, :sha},
                     {:dh_anon, :camellia_128_cbc, :sha},
                     {:dhe_rsa, :aes_128_cbc, :sha256},
                     {:dh_dss, :aes_256_cbc, :sha256},
                     {:dh_rsa, :aes_256_cbc, :sha256},
                     {:dhe_dss, :aes_256_cbc, :sha256},
                     {:dhe_rsa, :aes_256_cbc, :sha256},
                     {:dh_anon, :aes_128_cbc, :sha256},
                     {:dh_anon, :aes_256_cbc, :sha256},
                     {:rsa, :camellia_256_cbc, :sha},
                     {:dh_dss, :camellia_256_cbc, :sha},
                     {:dh_rsa, :camellia_256_cbc, :sha},
                     {:dhe_dss, :camellia_256_cbc, :sha},
                     {:dhe_rsa, :camellia_256_cbc, :sha},
                     {:dh_anon, :camellia_256_cbc, :sha},
                     {:psk, :rc4_128, :sha},
                     {:psk, :"3des_ede_cbc", :sha},
                     {:psk, :aes_128_cbc, :sha},
                     {:psk, :aes_256_cbc, :sha},
                     {:dhe_psk, :rc4_128, :sha},
                     {:dhe_psk, :"3des_ede_cbc", :sha},
                     {:dhe_psk, :aes_128_cbc, :sha},
                     {:dhe_psk, :aes_256_cbc, :sha},
                     {:rsa_psk, :rc4_128, :sha},
                     {:rsa_psk, :"3des_ede_cbc", :sha},
                     {:rsa_psk, :aes_128_cbc, :sha},
                     {:rsa_psk, :aes_256_cbc, :sha},
                     {:rsa, :seed_cbc, :sha},
                     {:dh_dss, :seed_cbc, :sha},
                     {:dh_rsa, :seed_cbc, :sha},
                     {:dhe_dss, :seed_cbc, :sha},
                     {:dhe_rsa, :seed_cbc, :sha},
                     {:dh_anon, :seed_cbc, :sha},
                     {:rsa, :aes_128_gcm, :sha256},
                     {:rsa, :aes_256_gcm, :sha384},
                     {:dh_rsa, :aes_128_gcm, :sha256},
                     {:dh_rsa, :aes_256_gcm, :sha384},
                     {:dh_dss, :aes_128_gcm, :sha256},
                     {:dh_dss, :aes_256_gcm, :sha384},
                     {:dh_anon, :aes_128_gcm, :sha256},
                     {:dh_anon, :aes_256_gcm, :sha384},
                     {:psk, :aes_128_gcm, :sha256},
                     {:psk, :aes_256_gcm, :sha384},
                     {:rsa_psk, :aes_128_gcm, :sha256},
                     {:rsa_psk, :aes_256_gcm, :sha384},
                     {:psk, :aes_128_cbc, :sha256},
                     {:psk, :aes_256_cbc, :sha384},
                     {:psk, :null, :sha256},
                     {:psk, :null, :sha384},
                     {:dhe_psk, :aes_128_cbc, :sha256},
                     {:dhe_psk, :aes_256_cbc, :sha384},
                     {:dhe_psk, :null, :sha256},
                     {:dhe_psk, :null, :sha384},
                     {:rsa_psk, :aes_128_cbc, :sha256},
                     {:rsa_psk, :aes_256_cbc, :sha384},
                     {:rsa_psk, :null, :sha256},
                     {:rsa_psk, :null, :sha384},
                     {:rsa, :camellia_128_cbc, :sha256},
                     {:dh_dss, :camellia_128_cbc, :sha256},
                     {:dh_rsa, :camellia_128_cbc, :sha256},
                     {:dhe_dss, :camellia_128_cbc, :sha256},
                     {:dhe_rsa, :camellia_128_cbc, :sha256},
                     {:dh_anon, :camellia_128_cbc, :sha256},
                     {:rsa, :camellia_256_cbc, :sha256},
                     {:dh_dss, :camellia_256_cbc, :sha256},
                     {:dh_rsa, :camellia_256_cbc, :sha256},
                     {:dhe_dss, :camellia_256_cbc, :sha256},
                     {:dhe_rsa, :camellia_256_cbc, :sha256},
                     {:dh_anon, :camellia_256_cbc, :sha256},
                     {:ecdh_ecdsa, :null, :sha},
                     {:ecdh_ecdsa, :rc4_128, :sha},
                     {:ecdh_ecdsa, :"3des_ede_cbc", :sha},
                     {:ecdh_ecdsa, :aes_128_cbc, :sha},
                     {:ecdh_ecdsa, :aes_256_cbc, :sha},
                     {:ecdhe_ecdsa, :null, :sha},
                     {:ecdhe_ecdsa, :rc4_128, :sha},
                     {:ecdhe_ecdsa, :"3des_ede_cbc", :sha},
                     {:ecdhe_ecdsa, :aes_128_cbc, :sha},
                     {:ecdhe_ecdsa, :aes_256_cbc, :sha},
                     {:ecdh_rsa, :null, :sha},
                     {:ecdh_rsa, :rc4_128, :sha},
                     {:ecdh_rsa, :"3des_ede_cbc", :sha},
                     {:ecdh_rsa, :aes_128_cbc, :sha},
                     {:ecdh_rsa, :aes_256_cbc, :sha},
                     {:ecdhe_rsa, :null, :sha},
                     {:ecdhe_rsa, :rc4_128, :sha},
                     {:ecdhe_rsa, :"3des_ede_cbc", :sha},
                     {:ecdhe_rsa, :aes_128_cbc, :sha},
                     {:ecdhe_rsa, :aes_256_cbc, :sha},
                     {:ecdh_anon, :null, :sha},
                     {:ecdh_anon, :rc4_128, :sha},
                     {:ecdh_anon, :"3des_ede_cbc", :sha},
                     {:ecdh_anon, :aes_128_cbc, :sha},
                     {:ecdh_anon, :aes_256_cbc, :sha},
                     {:srp_anon, :"3des_ede_cbc", :sha},
                     {:srp_rsa, :"3des_ede_cbc", :sha},
                     {:srp_dss, :"3des_ede_cbc", :sha},
                     {:srp_anon, :aes_128_cbc, :sha},
                     {:srp_rsa, :aes_128_cbc, :sha},
                     {:srp_dss, :aes_128_cbc, :sha},
                     {:srp_anon, :aes_256_cbc, :sha},
                     {:srp_rsa, :aes_256_cbc, :sha},
                     {:srp_dss, :aes_256_cbc, :sha},
                     {:ecdhe_ecdsa, :aes_128_cbc, :sha256},
                     {:ecdhe_ecdsa, :aes_256_cbc, :sha384},
                     {:ecdh_ecdsa, :aes_128_cbc, :sha256},
                     {:ecdh_ecdsa, :aes_256_cbc, :sha384},
                     {:ecdhe_rsa, :aes_128_cbc, :sha256},
                     {:ecdhe_rsa, :aes_256_cbc, :sha384},
                     {:ecdh_rsa, :aes_128_cbc, :sha256},
                     {:ecdh_rsa, :aes_256_cbc, :sha384},
                     {:ecdh_ecdsa, :aes_128_gcm, :sha256},
                     {:ecdh_ecdsa, :aes_256_gcm, :sha384},
                     {:ecdh_rsa, :aes_128_gcm, :sha256},
                     {:ecdh_rsa, :aes_256_gcm, :sha384},
                     {:ecdhe_psk, :rc4_128, :sha},
                     {:ecdhe_psk, :"3des_ede_cbc", :sha},
                     {:ecdhe_psk, :aes_128_cbc, :sha},
                     {:ecdhe_psk, :aes_256_cbc, :sha},
                     {:ecdhe_psk, :aes_128_cbc, :sha256},
                     {:ecdhe_psk, :aes_256_cbc, :sha384},
                     {:ecdhe_psk, :null, :sha},
                     {:ecdhe_psk, :null, :sha256},
                     {:ecdhe_psk, :null, :sha384},
                     {:rsa, :aria_128_cbc, :sha256},
                     {:rsa, :aria_256_cbc, :sha384},
                     {:dh_dss, :aria_128_cbc, :sha256},
                     {:dh_dss, :aria_256_cbc, :sha384},
                     {:dh_rsa, :aria_128_cbc, :sha256},
                     {:dh_rsa, :aria_256_cbc, :sha384},
                     {:dhe_dss, :aria_128_cbc, :sha256},
                     {:dhe_dss, :aria_256_cbc, :sha384},
                     {:dhe_rsa, :aria_128_cbc, :sha256},
                     {:dhe_rsa, :aria_256_cbc, :sha384},
                     {:dh_anon, :aria_128_cbc, :sha256},
                     {:dh_anon, :aria_256_cbc, :sha384},
                     {:ecdhe_ecdsa, :aria_128_cbc, :sha256},
                     {:ecdhe_ecdsa, :aria_256_cbc, :sha384},
                     {:ecdh_ecdsa, :aria_128_cbc, :sha256},
                     {:ecdh_ecdsa, :aria_256_cbc, :sha384},
                     {:ecdhe_rsa, :aria_128_cbc, :sha256},
                     {:ecdhe_rsa, :aria_256_cbc, :sha384},
                     {:ecdh_rsa, :aria_128_cbc, :sha256},
                     {:ecdh_rsa, :aria_256_cbc, :sha384},
                     {:rsa, :aria_128_gcm, :sha256},
                     {:rsa, :aria_256_gcm, :sha384},
                     {:dh_rsa, :aria_128_gcm, :sha256},
                     {:dh_rsa, :aria_256_gcm, :sha384},
                     {:dh_dss, :aria_128_gcm, :sha256},
                     {:dh_dss, :aria_256_gcm, :sha384},
                     {:dh_anon, :aria_128_gcm, :sha256},
                     {:dh_anon, :aria_256_gcm, :sha384},
                     {:ecdh_ecdsa, :aria_128_gcm, :sha256},
                     {:ecdh_ecdsa, :aria_256_gcm, :sha384},
                     {:ecdh_rsa, :aria_128_gcm, :sha256},
                     {:ecdh_rsa, :aria_256_gcm, :sha384},
                     {:psk, :aria_128_cbc, :sha256},
                     {:psk, :aria_256_cbc, :sha384},
                     {:dhe_psk, :aria_128_cbc, :sha256},
                     {:dhe_psk, :aria_256_cbc, :sha384},
                     {:rsa_psk, :aria_128_cbc, :sha256},
                     {:rsa_psk, :aria_256_cbc, :sha384},
                     {:psk, :aria_128_gcm, :sha256},
                     {:psk, :aria_256_gcm, :sha384},
                     {:rsa_psk, :aria_128_gcm, :sha256},
                     {:rsa_psk, :aria_256_gcm, :sha384},
                     {:ecdhe_psk, :aria_128_cbc, :sha256},
                     {:ecdhe_psk, :aria_256_cbc, :sha384},
                     {:ecdhe_ecdsa, :camellia_128_cbc, :sha256},
                     {:ecdhe_ecdsa, :camellia_256_cbc, :sha384},
                     {:ecdh_ecdsa, :camellia_128_cbc, :sha256},
                     {:ecdh_ecdsa, :camellia_256_cbc, :sha384},
                     {:ecdhe_rsa, :camellia_128_cbc, :sha256},
                     {:ecdhe_rsa, :camellia_256_cbc, :sha384},
                     {:ecdh_rsa, :camellia_128_cbc, :sha256},
                     {:ecdh_rsa, :camellia_256_cbc, :sha384},
                     {:rsa, :camellia_128_gcm, :sha256},
                     {:rsa, :camellia_256_gcm, :sha384},
                     {:dh_rsa, :camellia_128_gcm, :sha256},
                     {:dh_rsa, :camellia_256_gcm, :sha384},
                     {:dh_dss, :camellia_128_gcm, :sha256},
                     {:dh_dss, :camellia_256_gcm, :sha384},
                     {:dh_anon, :camellia_128_gcm, :sha256},
                     {:dh_anon, :camellia_256_gcm, :sha384},
                     {:ecdh_ecdsa, :camellia_128_gcm, :sha256},
                     {:ecdh_ecdsa, :camellia_256_gcm, :sha384},
                     {:ecdh_rsa, :camellia_128_gcm, :sha256},
                     {:ecdh_rsa, :camellia_256_gcm, :sha384},
                     {:psk, :camellia_128_gcm, :sha256},
                     {:psk, :camellia_256_gcm, :sha384},
                     {:rsa_psk, :camellia_128_gcm, :sha256},
                     {:rsa_psk, :camellia_256_gcm, :sha384},
                     {:psk, :camellia_128_cbc, :sha256},
                     {:psk, :camellia_256_cbc, :sha384},
                     {:dhe_psk, :camellia_128_cbc, :sha256},
                     {:dhe_psk, :camellia_256_cbc, :sha384},
                     {:rsa_psk, :camellia_128_cbc, :sha256},
                     {:rsa_psk, :camellia_256_cbc, :sha384},
                     {:ecdhe_psk, :camellia_128_cbc, :sha256},
                     {:ecdhe_psk, :camellia_256_cbc, :sha384},
                     {:rsa, :aes_128, :ccm},
                     {:rsa, :aes_256, :ccm},
                     {:rsa, :aes_128, :ccm_8},
                     {:rsa, :aes_256, :ccm_8},
                     {:psk, :aes_128, :ccm},
                     {:psk, :aes_256, :ccm},
                     {:psk, :aes_128, :ccm_8},
                     {:psk, :aes_256, :ccm_8}
                   ])

  @transport_opts [
    packet: :raw,
    mode: :binary,
    active: false
  ]

  @default_versions [:"tlsv1.3", :"tlsv1.2"]
  @default_timeout 30_000

  @default_send_opts [
    send_timeout: 30_000,
    send_timeout_close: true
  ]

  @tunnel_cb_info {Mint.Core.Transport.SSL.Tunnel, :ssl, :ssl_closed, :ssl_error, :ssl_passive}

  Record.defrecordp(
    :certificate,
    :Certificate,
    Record.extract(:Certificate, from_lib: "public_key/include/OTP-PUB-KEY.hrl")
  )

  Record.defrecordp(
    :tbs_certificate,
    :OTPTBSCertificate,
    Record.extract(:OTPTBSCertificate, from_lib: "public_key/include/OTP-PUB-KEY.hrl")
  )

  # TODO: Document how to enable revocation checking:
  #       crl_check: true
  #       crl_cache: {:ssl_crl_cache, {:internal, [http: 30_000]}}

  @impl true
  def connect(address, port, opts) do
    hostname = Mint.Core.Util.hostname(opts, address)
    opts = Keyword.delete(opts, :hostname)

    connect(address, hostname, port, opts)
  end

  defp connect(address, hostname, port, opts) when is_binary(address),
    do: connect(String.to_charlist(address), hostname, port, opts)

  defp connect(address, hostname, port, opts) do
    timeout = Keyword.get(opts, :timeout, @default_timeout)
    inet4? = Keyword.get(opts, :inet4, true)
    inet6? = Keyword.get(opts, :inet6, false)

    # The defaults are set after connecting, because before OTP 29 :ssl puts
    # other socket options before :inet_backend, which :gen_tcp requires first.
    send_opts = Keyword.drop(@default_send_opts, Keyword.keys(opts))
    opts = ssl_opts(String.to_charlist(hostname), opts)

    result =
      case Mint.Core.Util.address_family(address) do
        # IP literals can only be reached over their own family, so
        # connect once with it and ignore :inet6/:inet4.
        family when family in [:inet, :inet6] ->
          wrap_err(
            :ssl.connect(address, port, Mint.Core.Util.put_address_family(opts, family), timeout)
          )

        :hostname when inet6? ->
          # Try inet6 first, then fall back to the defaults provided by
          # ssl/gen_tcp if connection fails.
          case :ssl.connect(
                 address,
                 port,
                 Mint.Core.Util.put_address_family(opts, :inet6),
                 timeout
               ) do
            {:ok, sslsocket} ->
              {:ok, sslsocket}

            _error when inet4? ->
              wrap_err(:ssl.connect(address, port, opts, timeout))

            error ->
              wrap_err(error)
          end

        :hostname ->
          # Use the defaults provided by ssl/gen_tcp.
          wrap_err(:ssl.connect(address, port, opts, timeout))
      end

    with {:ok, sslsocket} <- result do
      # Setting the options fails when the server already closed the
      # connection, which the next call on the socket then reports.
      _ = setopts(sslsocket, send_opts)
      {:ok, sslsocket}
    end
  end

  @impl true
  # :ssl.connect/3's spec doesn't cover upgrading an :ssl socket, but the
  # function supports any socket type that the :cb_info callback module can
  # handle.
  @dialyzer {:nowarn_function, upgrade: 5}
  def upgrade(socket, :http, hostname, _port, opts) do
    hostname = String.to_charlist(hostname)
    timeout = Keyword.get(opts, :timeout, @default_timeout)

    # Seems like this is not set in :ssl.connect/2 correctly, so set it explicitly
    Mint.Core.Transport.TCP.setopts(socket, active: false)

    wrap_err(:ssl.connect(socket, ssl_opts(hostname, opts), timeout))
  end

  def upgrade(socket, :https, hostname, _port, opts) do
    hostname = String.to_charlist(hostname)
    timeout = Keyword.get(opts, :timeout, @default_timeout)

    with :ok <- setopts(socket, active: false) do
      # The TLS session to the host is nested inside the TLS session to the
      # proxy: the established :ssl socket acts as the transport for the new
      # connection, so :ssl needs a callback module that speaks :ssl instead
      # of :gen_tcp. Forced with Keyword.put/3 so that user-provided transport
      # options cannot override it.
      opts = Keyword.delete(opts, :hostname)
      opts = Keyword.put(ssl_opts(hostname, opts), :cb_info, @tunnel_cb_info)

      wrap_err(:ssl.connect(socket, opts, timeout))
    end
  end

  @impl true
  def negotiated_protocol(socket) do
    wrap_err(:ssl.negotiated_protocol(socket))
  end

  @impl true
  def send(socket, payload) do
    wrap_err(:ssl.send(socket, payload))
  end

  @impl true
  def close(socket) do
    wrap_err(:ssl.close(socket))
  end

  @impl true
  def recv(socket, bytes, timeout) do
    wrap_err(:ssl.recv(socket, bytes, timeout))
  end

  @impl true
  def controlling_process(socket, pid) do
    # We do this dance because it's what gen_tcp does in Erlang. However, ssl
    # doesn't do this so we need to do it ourselves. Implementation roughly
    # taken from this:
    # https://github.com/erlang/otp/blob/fc1f0444e32b039194189af97fb3d5358a2b91e3/lib/kernel/src/inet.erl#L1696-L1754
    with {:ok, active: active} <- getopts(socket, [:active]),
         :ok <- setopts(socket, active: false),
         :ok <- forward_messages_to_new_controlling_process(socket, pid),
         :ok <- wrap_err(:ssl.controlling_process(socket, pid)) do
      if(active == :once, do: setopts(socket, active: :once), else: :ok)
    end
  end

  defp forward_messages_to_new_controlling_process(socket, pid) do
    receive do
      {:ssl, ^socket, _data} = message ->
        Kernel.send(pid, message)
        forward_messages_to_new_controlling_process(socket, pid)

      {:ssl_error, ^socket, error} ->
        {:error, error}

      {:ssl_closed, ^socket} ->
        {:error, :closed}
    after
      0 ->
        :ok
    end
  end

  @impl true
  def setopts(socket, opts) do
    wrap_err(:ssl.setopts(socket, opts))
  end

  @impl true
  def getopts(socket, opts) do
    wrap_err(:ssl.getopts(socket, opts))
  end

  @impl true
  def wrap_error(reason) do
    %Mint.TransportError{reason: reason}
  end

  defp ssl_opts(hostname, opts) do
    if {:handshake, :hello} in opts do
      raise ArgumentError,
            "Mint requires a full TLS handshake and does not support handshake: :hello"
    end

    default_ssl_opts(hostname)
    |> Keyword.merge(opts)
    |> Keyword.merge(@transport_opts)
    |> Keyword.drop([:timeout, :inet4, :inet6])
    |> add_verify_opts(hostname)
    |> remove_incompatible_ssl_opts()
    |> add_ciphers_opt()
  end

  defp add_verify_opts(opts, hostname) do
    verify = Keyword.get(opts, :verify)

    if verify == :verify_peer do
      opts
      |> add_cacerts()
      |> add_partial_chain_fun()
      |> customize_hostname_check(hostname)
    else
      opts
    end
  end

  defp remove_incompatible_ssl_opts(opts) do
    # These are the TLS versions that are compatible with :reuse_sessions and :secure_renegotiate
    # If none of the compatible TLS versions are present in the transport options, then
    # :reuse_sessions and :secure_renegotiate will be removed from the transport options.
    compatible_versions = [:tlsv1, :"tlsv1.1", :"tlsv1.2"]
    versions_opt = Keyword.get(opts, :versions, [])

    if Enum.any?(compatible_versions, &(&1 in versions_opt)) do
      opts
    else
      opts
      |> Keyword.delete(:reuse_sessions)
      |> Keyword.delete(:secure_renegotiate)
    end
  end

  defp customize_hostname_check(opts, host_or_ip) do
    if ssl_version() >= [9, 0] do
      # From OTP 20.0 use built-in support for custom hostname checks
      add_customize_hostname_check(opts)
    else
      # Before OTP 20.0 use mint_shims for hostname check, from a custom
      # verify_fun
      add_verify_fun(opts, host_or_ip)
    end
  end

  defp add_customize_hostname_check(opts) do
    Keyword.put_new(opts, :customize_hostname_check, match_fun: &match_fun/2)
  end

  defp add_verify_fun(opts, host_or_ip) do
    Keyword.put_new_lazy(opts, :verify_fun, fn ->
      reference_ids = [dns_id: host_or_ip, ip: host_or_ip]
      {&verify_fun/3, reference_ids}
    end)
  end

  def verify_fun(_, {:bad_cert, _} = reason, _), do: {:fail, reason}
  def verify_fun(_, {:extension, _}, state), do: {:unknown, state}
  def verify_fun(_, :valid, state), do: {:valid, state}

  def verify_fun(cert, :valid_peer, state) do
    if :mint_shims.pkix_verify_hostname(cert, state, match_fun: &match_fun/2) do
      {:valid, state}
    else
      {:fail, {:bad_cert, :hostname_check_failed}}
    end
  end

  # Wildcard domain handling for DNS ID entries in the subjectAltName X.509
  # extension. Note that this is a subset of the wildcard patterns implemented
  # by OTP when matching against the subject CN attribute, but this is the only
  # wildcard usage defined by the CA/Browser Forum's Baseline Requirements, and
  # therefore the only pattern used in commercially issued certificates.
  defp match_fun({:dns_id, reference}, {:dNSName, [?*, ?. | presented]}) do
    case domain_without_host(reference) do
      ~c"" -> :default
      domain -> :string.casefold(domain) == :string.casefold(presented)
    end
  end

  # Workaround for a bug that was fixed in OTP 27:
  # Before OTP 27 when connecting to an IP address and the server offers a
  # certificate with its IP address in the "subject alternate names" extension,
  # the TLS handshake fails with a `{:bad_cert, :hostname_check_failed}`.
  # This clause can be removed once we depend on OTP 27+.
  defp match_fun({:dns_id, hostname}, {:iPAddress, ip}) do
    with {:ok, ip_tuple} <- :inet.parse_address(hostname),
         ^ip <- Tuple.to_list(ip_tuple) do
      true
    else
      _ -> :default
    end
  end

  defp match_fun(_reference, _presented), do: :default

  defp domain_without_host([]), do: []
  defp domain_without_host([?. | domain]), do: domain
  defp domain_without_host([_ | more]), do: domain_without_host(more)

  defp add_ciphers_opt(opts) do
    Keyword.put_new_lazy(opts, :ciphers, fn ->
      versions = opts[:versions]
      get_ciphers_for_versions(versions)
    end)
  end

  defp default_ssl_opts(hostname) do
    # TODO: Add revocation check

    # Note: the :ciphers option is added once the :versions option
    # has been merged with the user-specified value
    [
      server_name_indication: hostname,
      versions: ssl_versions(),
      verify: :verify_peer,
      depth: 4,
      secure_renegotiate: true,
      reuse_sessions: true
    ]
  end

  @doc false
  def ssl_versions() do
    available_versions = :ssl.versions()[:available]
    versions = Enum.filter(@default_versions, &(&1 in available_versions))

    # Remove buggy TLS 1.3 versions
    if ssl_version() < [10, 0] do
      versions -- [:"tlsv1.3"]
    else
      versions
    end
  end

  defp add_cacerts(opts) do
    if Keyword.has_key?(opts, :cacertfile) or Keyword.has_key?(opts, :cacerts) do
      opts
    else
      try do
        Keyword.put(opts, :cacerts, :public_key.cacerts_get())
      rescue
        _ ->
          raise_on_missing_castore!()
          Keyword.put(opts, :cacertfile, CAStore.file_path())
      end
    end
  end

  defp add_partial_chain_fun(opts) do
    if Keyword.has_key?(opts, :partial_chain) do
      opts
    else
      case Keyword.fetch(opts, :cacerts) do
        # The certificates are decoded when :ssl calls the handler. The closure
        # goes to every :ssl connection process, and decoding them here would
        # keep a decoded copy of the trust store in each one, where
        # :public_key.cacerts_get/0 records are shared from persistent_term.
        {:ok, cacerts} ->
          fun = fn certs -> partial_chain(decode_cacerts(cacerts), certs) end
          Keyword.put(opts, :partial_chain, fun)

        :error ->
          path = Keyword.fetch!(opts, :cacertfile)
          cacerts = get_cacertfile(path)
          fun = &partial_chain(cacerts, &1)
          Keyword.put(opts, :partial_chain, fun)
      end
    end
  end

  # The cache entry is checked against a hash of the file's contents so that a
  # file that is rewritten in place is decoded again. A file rewritten within
  # the same second with the same size keeps its mtime, ctime, size and inode.
  defp get_cacertfile(path) do
    key = {:mint, {:cacertfile, path}}

    case {File.read(path), :persistent_term.get(key, :error)} do
      {{:ok, contents}, cached} ->
        hash = :crypto.hash(:sha256, contents)

        case cached do
          {:ok, ^hash, cacerts} ->
            cacerts

          _other ->
            cacerts = decode_cacertfile(contents)
            :persistent_term.put(key, {:ok, hash, cacerts})
            cacerts
        end

      # A cached file that is briefly missing, for example while it's being
      # replaced, keeps its certificates until it's back.
      {{:error, :enoent}, {:ok, _hash, cacerts}} ->
        cacerts

      {{:error, _reason}, _cached} ->
        path |> File.read!() |> decode_cacertfile()
    end
  end

  defp decode_cacertfile(contents) do
    contents
    |> :public_key.pem_decode()
    |> Enum.filter(&match?({:Certificate, _, :not_encrypted}, &1))
    |> Enum.map(&:public_key.pem_entry_decode/1)
  end

  # :public_key.cacerts_get/0 keeps the OS certificates that decode as :otp,
  # which accepts some that :plain rejects, such as a countryName encoded as a
  # UTF8String. Those records are left out of the partial_chain anchors.
  defp decode_cacerts(certs) do
    Enum.flat_map(certs, fn
      cert when is_binary(cert) ->
        [:public_key.pkix_decode_cert(cert, :plain)]

      {:cert, der, _otp_certificate} ->
        try do
          [:public_key.pkix_decode_cert(der, :plain)]
        rescue
          _ -> []
        end
    end)
  end

  def partial_chain(cacerts, certs) do
    # TODO: Shim this with OTP 21.1 implementation?

    # The path starts at the root and ends with the peer certificate. The peer
    # certificate can't be the trusted anchor, since a path validated from it
    # skips the hostname check.
    certs =
      certs
      |> Enum.drop(-1)
      |> Enum.map(&{&1, :public_key.pkix_decode_cert(&1, :plain)})
      |> Enum.drop_while(&cert_expired?/1)

    trusted =
      Enum.find_value(certs, fn {der, cert} ->
        trusted? =
          Enum.find(cacerts, fn cacert ->
            extract_public_key_info(cacert) == extract_public_key_info(cert) and
              ca_certificate?(cacert) and not cert_expired?({nil, cacert})
          end)

        if trusted?, do: der
      end)

    if trusted do
      {:trusted_ca, trusted}
    else
      :unknown_ca
    end
  end

  # A certificate from the trust store is a trusted anchor only if it can issue
  # certificates: its basicConstraints extension sets cA, or it's self-signed,
  # which covers v1 roots without extensions.
  defp ca_certificate?(cert) do
    otp_cert = :public_key.pkix_decode_cert(:public_key.der_encode(:Certificate, cert), :otp)

    extensions = otp_cert |> certificate(:tbsCertificate) |> tbs_certificate(:extensions)

    :public_key.pkix_is_self_signed(otp_cert) or
      (is_list(extensions) and
         Enum.any?(
           extensions,
           &match?({:Extension, {2, 5, 29, 19}, _, {:BasicConstraints, true, _}}, &1)
         ))
  end

  defp cert_expired?({_der, cert}) do
    now = DateTime.utc_now()
    {not_before, not_after} = extract_validity(cert)

    DateTime.compare(now, not_before) == :lt or
      DateTime.compare(now, not_after) == :gt
  end

  defp extract_validity(cert) do
    {:Validity, not_before, not_after} =
      cert
      |> certificate(:tbsCertificate)
      |> tbs_certificate(:validity)

    {to_datetime!(not_before), to_datetime!(not_after)}
  end

  defp extract_public_key_info(cert) do
    cert
    |> certificate(:tbsCertificate)
    |> tbs_certificate(:subjectPublicKeyInfo)
  end

  # RFC 5280 4.1.2.5.1: UTCTime years 50 to 99 are 1950 to 1999.
  defp to_datetime!({:utcTime, time}) do
    century = if Enum.take(time, 2) >= ~c"50", do: "19", else: "20"

    "#{century}#{time}"
    |> to_datetime!()
  end

  defp to_datetime!({:generalTime, time}) do
    time
    |> to_string()
    |> to_datetime!()
  end

  defp to_datetime!(
         <<year::binary-size(4), month::binary-size(2), day::binary-size(2), hour::binary-size(2),
           minute::binary-size(2), second::binary-size(2), "Z"::binary>>
       ) do
    {:ok, datetime, _} =
      DateTime.from_iso8601("#{year}-#{month}-#{day}T#{hour}:#{minute}:#{second}Z")

    datetime
  end

  defp blocked_cipher?(%{cipher: cipher, key_exchange: kex, mac: :aead, prf: prf}),
    do: blocked_cipher?({kex, cipher, prf})

  defp blocked_cipher?(%{cipher: cipher, key_exchange: kex, mac: mac}),
    do: blocked_cipher?({kex, cipher, mac})

  defp blocked_cipher?({kex, cipher, _mac, prf}), do: blocked_cipher?({kex, cipher, prf})
  defp blocked_cipher?({_kex, _cipher, _prf} = suite), do: suite in @blocked_ciphers

  if Code.ensure_loaded?(CAStore) do
    defp raise_on_missing_castore! do
      :ok
    end
  else
    defp raise_on_missing_castore! do
      raise """
      default CA trust store not available; please add `:castore` to your project's \
      dependencies or specify the trust store using the :cacertfile/:cacerts option \
      within :transport_options. From OTP 25, you can also use:

        * :public_key.cacerts_get/0 to get certificates that you loaded from files or
        * from the OS with :public_key.cacerts_load/0,1

      See: https://www.erlang.org/blog/my-otp-25-highlights/#ca-certificates-can-be-fetched-from-the-os-standard-place
      """
    end
  end

  defp wrap_err({:error, reason}), do: {:error, wrap_error(reason)}
  defp wrap_err(other), do: other

  @doc false
  def ssl_version() do
    Application.spec(:ssl, :vsn)
    |> List.to_string()
    |> String.split(".")
    |> Enum.map(&String.to_integer/1)
  end

  # Dialyzer warns on :ssl.cipher_suites/1 for now.
  @dialyzer {:nowarn_function, get_ciphers_for_versions: 1}

  @doc false
  def get_ciphers_for_versions(versions) do
    if ssl_version() >= [8, 2, 4] do
      # :ssl.filter_cipher_suites/2 is available in ssl v8.2.4+
      versions
      |> Enum.flat_map(
        &:ssl.filter_cipher_suites(:ssl.cipher_suites(:all, &1),
          cipher: fn cipher -> cipher not in [:aes_128_ccm_8, :aes_256_ccm_8] end
        )
      )
      |> Enum.uniq()
    else
      :ssl.cipher_suites(:all)
    end
    |> Enum.reject(&blocked_cipher?/1)
  end
end
