defmodule Mint.Core.Transport.SSLTest do
  use ExUnit.Case, async: true

  alias Mint.Core.Transport.SSL
  alias Mint.{TestCertificates, TLSTestServer}

  setup_all do
    {:module, :ssl} = Code.ensure_loaded(:ssl)
    :ok
  end

  describe "default ciphers" do
    setup do
      versions = SSL.ssl_versions()
      default_ciphers = SSL.get_ciphers_for_versions(versions)
      {:ok, %{default_ciphers: default_ciphers}}
    end

    test "ECDHE with AES GCM", %{default_ciphers: default_ciphers} do
      assert :ssl.str_to_suite(~c"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") in default_ciphers
      assert :ssl.str_to_suite(~c"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384") in default_ciphers
    end

    test "no RSA key exchange", %{default_ciphers: default_ciphers} do
      refute :ssl.str_to_suite(~c"TLS_RSA_WITH_AES_128_CBC_SHA") in default_ciphers
      refute Enum.any?(default_ciphers, &(&1.key_exchange == :rsa))
    end

    test "no AES CBC", %{default_ciphers: default_ciphers} do
      refute :ssl.str_to_suite(~c"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA") in default_ciphers
      refute Enum.any?(default_ciphers, &(&1.cipher in [:aes_128_cbc, :aes_256_cbc]))
    end

    test "no 3DES", %{default_ciphers: default_ciphers} do
      refute :ssl.str_to_suite(~c"TLS_RSA_WITH_3DES_EDE_CBC_SHA") in default_ciphers
      refute Enum.any?(default_ciphers, &(&1.cipher == :"3des_ede_cbc"))
    end

    test "no CCM with 8-byte tags", %{default_ciphers: default_ciphers} do
      refute :ssl.str_to_suite(~c"TLS_AES_128_CCM_8_SHA256") in default_ciphers
      refute :ssl.str_to_suite(~c"TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8") in default_ciphers
      refute Enum.any?(default_ciphers, &(&1.cipher in [:aes_128_ccm_8, :aes_256_ccm_8]))
    end

    test "only AEAD ciphers", %{default_ciphers: default_ciphers} do
      assert Enum.all?(default_ciphers, &(&1.mac == :aead))
    end
  end

  # Based on https://bugs.erlang.org/browse/ERL-542
  @wildcard_san Path.expand("../../../support/mint/wildcard_san.pem", __DIR__)

  describe "wildcard in SAN" do
    setup [:wildcard_san_cert]

    test "custom match fun for wildcard in SAN", %{cert: cert} do
      assert {:valid, _} = SSL.verify_fun(cert, :valid_peer, dns_id: ~c"outlook.office365.com")

      assert {:valid, _} = SSL.verify_fun(cert, :valid_peer, dns_id: ~c"Outlook.office365.COM")

      assert {:valid, _} =
               SSL.verify_fun(
                 cert,
                 :valid_peer,
                 dns_id: ~c"test.outlook.office365.com"
               )

      assert {:valid, _} =
               SSL.verify_fun(
                 cert,
                 :valid_peer,
                 uri_id: ~c"https://outlook.office365.com"
               )

      assert {:fail, {:bad_cert, :hostname_check_failed}} =
               SSL.verify_fun(cert, :valid_peer, dns_id: ~c"live.com")

      assert {:fail, {:bad_cert, :hostname_check_failed}} =
               SSL.verify_fun(cert, :valid_peer, dns_id: ~c"out.look.office365.com")
    end
  end

  # These certificates and the test cases that use them were taken from
  # the `public_key` library test suite in Erlang/OTP 20.3
  @cn_cert Path.expand("../../../support/mint/pkix_verify_hostname_cn.pem", __DIR__)
  @subj_alt_name_cert Path.expand(
                        "../../../support/mint/pkix_verify_hostname_subjAltName.pem",
                        __DIR__
                      )
  @subj_alt_name_ip_cert Path.expand(
                           "../../../support/mint/pkix_verify_hostname_subjAltName_IP.pem",
                           __DIR__
                         )

  describe "verify_hostname (CN)" do
    setup [:cn_cert]

    test "OTP public_key test cases", %{cert: cert} do
      # Check that 1) only CNs are checked,
      #            2) an empty label does not match a wildcard and
      #            3) a wildcard does not match more than one label
      refute :mint_shims.pkix_verify_hostname(
               cert,
               dns_id: ~c"erlang.org",
               dns_id: ~c"foo.EXAMPLE.com",
               dns_id: ~c"b.a.foo.EXAMPLE.com"
             )

      # Check that a hostname is extracted from a https-uri and used for checking:
      assert :mint_shims.pkix_verify_hostname(cert, uri_id: ~c"HTTPS://EXAMPLE.com")

      # Check wildcard matching one label:
      assert :mint_shims.pkix_verify_hostname(cert, dns_id: ~c"a.foo.EXAMPLE.com")

      # Check wildcard with surrounding chars matches one label:
      assert :mint_shims.pkix_verify_hostname(cert, dns_id: ~c"accb.bar.EXAMPLE.com")

      # Check that a wildcard with surrounding chars matches an empty string:
      assert :mint_shims.pkix_verify_hostname(cert, uri_id: ~c"https://ab.bar.EXAMPLE.com")
    end
  end

  describe "verify_hostname (subj_alt_name)" do
    setup [:subj_alt_name_cert]

    test "OTP public_key test cases", %{cert: cert} do
      # Check that neither a uri nor dns hostname matches a CN if subjAltName is present:
      refute :mint_shims.pkix_verify_hostname(
               cert,
               uri_id: ~c"https://example.com",
               dns_id: ~c"example.com"
             )

      # Check that a uri_id matches a URI subjAltName:
      assert :mint_shims.pkix_verify_hostname(cert, uri_id: ~c"https://wws.example.org")

      # Check that a dns_id does not match a URI subjAltName:
      refute :mint_shims.pkix_verify_hostname(
               cert,
               dns_id: ~c"www.example.org",
               dns_id: ~c"wws.example.org"
             )

      # Check that a dns_id matches a DNS subjAltName:
      assert :mint_shims.pkix_verify_hostname(cert, dns_id: ~c"kb.example.org")
    end
  end

  describe "verify_hostname (subj_alt_name_ip)" do
    setup [:subj_alt_name_ip_cert]

    test "OTP public_key test cases", %{cert: cert} do
      refute :mint_shims.pkix_verify_hostname(cert, uri_id: ~c"https://1.2.3.4")
      assert :mint_shims.pkix_verify_hostname(cert, uri_id: ~c"https://10.11.12.13")
      assert :mint_shims.pkix_verify_hostname(cert, dns_id: ~c"1.2.3.4")
      assert :mint_shims.pkix_verify_hostname(cert, dns_id: "1.2.3.4")
      refute :mint_shims.pkix_verify_hostname(cert, dns_id: ~c"10.67.16.75")
      assert :mint_shims.pkix_verify_hostname(cert, ip: ~c"aBcD:ef:0::0:1")
      assert :mint_shims.pkix_verify_hostname(cert, ip: {0xABCD, 0xEF, 0, 0, 0, 0, 0, 1})
      assert :mint_shims.pkix_verify_hostname(cert, ip: ~c"10.67.16.75")
      assert :mint_shims.pkix_verify_hostname(cert, ip: "10.67.16.75")
      assert :mint_shims.pkix_verify_hostname(cert, ip: {10, 67, 16, 75})
      refute :mint_shims.pkix_verify_hostname(cert, ip: {1, 2, 3, 4})
      refute :mint_shims.pkix_verify_hostname(cert, ip: {10, 11, 12, 13})
    end

    test "custom match fun for IP addresses as hostname", %{cert: cert} do
      assert {:valid, _} = SSL.verify_fun(cert, :valid_peer, dns_id: ~c"10.67.16.75")
    end
  end

  # Certificate chain rooted in an expired root CA, and CA store containing
  # expired and alternate root CAs
  @chain Path.expand("../../../support/mint/chain.pem", __DIR__)
  @ca_store Path.expand("../../../support/mint/ca_store.pem", __DIR__)

  describe "partial_chain/2" do
    setup [:chain_with_expired_root]

    test "ignore expired CA cert(s)", %{chain: chain, ca_store: ca_store} do
      [_, cross_signed | _] = chain
      assert {:trusted_ca, ^cross_signed} = SSL.partial_chain(ca_store, chain)
    end

    test "uses a trust store CA whose validity starts before 2000" do
      root_key = :public_key.generate_key({:rsa, 2048, 17})

      %{server_config: server_config} =
        TestCertificates.pkix_test_chain(hostname: "localhost", root_key: root_key)

      {:RSAPrivateKey, _version, modulus, exponent, _, _, _, _, _, _, _} = root_key
      public_key = {:RSAPublicKey, modulus, exponent}
      [root] = Enum.filter(server_config[:cacerts], &:public_key.pkix_verify(&1, public_key))

      store_root =
        TestCertificates.with_validity(root, root_key, ~c"980101000000Z", ~c"491231235959Z")

      ca_store = [:public_key.pkix_decode_cert(store_root, :plain)]

      assert {:trusted_ca, ^root} = SSL.partial_chain(ca_store, [root, server_config[:cert]])
    end
  end

  describe "connect/3 with the default partial_chain" do
    @describetag :capture_log

    test "doesn't use the peer certificate as the trusted anchor" do
      %{server_config: server_config} = TestCertificates.pkix_test_chain(hostname: "localhost")
      {:ok, port} = TLSTestServer.start(server_config)

      assert {:error, %Mint.TransportError{reason: {:tls_alert, {:unknown_ca, _}}}} =
               SSL.connect("localhost", port,
                 hostname: "other.example",
                 cacerts: [server_config[:cert]],
                 log_alert: false,
                 reuse_sessions: false,
                 timeout: 5_000
               )
    end

    test "doesn't use an end-entity certificate from the trust store as the trusted anchor" do
      %{server_config: server_config} = TestCertificates.pkix_test_chain(hostname: "localhost")
      end_entity = server_config[:cert]
      key = server_config[:key]
      cert = TestCertificates.issue_with_certificate_key(end_entity, key, hostname: "localhost")
      {:ok, port} = TLSTestServer.start(cert: cert, key: key, cacerts: [end_entity])

      assert {:error, %Mint.TransportError{reason: {:tls_alert, {:unknown_ca, _}}}} =
               SSL.connect("localhost", port,
                 cacerts: [end_entity],
                 log_alert: false,
                 reuse_sessions: false,
                 timeout: 5_000
               )
    end

    for {name, not_before, not_after} <- [
          {"expired", ~c"200101000000Z", ~c"210101000000Z"},
          {"not yet valid", ~c"480101000000Z", ~c"490101000000Z"}
        ] do
      test "doesn't use a CA from the trust store that is #{name} as the trusted anchor" do
        root_key = :public_key.generate_key({:rsa, 2048, 17})

        %{server_config: server_config} =
          TestCertificates.pkix_test_chain(hostname: "localhost", root_key: root_key)

        # The server sends the root with current dates, so the chain carries a
        # certificate with the trust store CA's key that is within its validity.
        {:RSAPrivateKey, _version, modulus, exponent, _, _, _, _, _, _, _} = root_key
        public_key = {:RSAPublicKey, modulus, exponent}
        [root] = Enum.filter(server_config[:cacerts], &:public_key.pkix_verify(&1, public_key))

        trusted_root =
          TestCertificates.with_validity(root, root_key, unquote(not_before), unquote(not_after))

        {:ok, port} = TLSTestServer.start(server_config)

        assert {:error, %Mint.TransportError{reason: {:tls_alert, {:certificate_expired, _}}}} =
                 SSL.connect("localhost", port,
                   cacerts: [trusted_root],
                   log_alert: false,
                   reuse_sessions: false,
                   timeout: 5_000
                 )
      end
    end

    test "uses an intermediate CA from the trust store as the trusted anchor" do
      %{server_config: server_config} =
        TestCertificates.pkix_test_chain(hostname: "localhost", intermediates: 1)

      [intermediate] = Enum.reject(server_config[:cacerts], &:public_key.pkix_is_self_signed/1)
      {:ok, port} = TLSTestServer.start(server_config)

      assert {:ok, socket} =
               SSL.connect("localhost", port,
                 cacerts: [intermediate],
                 log_alert: false,
                 reuse_sessions: false,
                 timeout: 5_000
               )

      SSL.close(socket)
    end

    test "uses an intermediate CA given as a :public_key.cacerts_get/0 record as the trusted anchor" do
      %{server_config: server_config} =
        TestCertificates.pkix_test_chain(hostname: "localhost", intermediates: 1)

      [intermediate] = Enum.reject(server_config[:cacerts], &:public_key.pkix_is_self_signed/1)
      cacert = {:cert, intermediate, :public_key.pkix_decode_cert(intermediate, :otp)}
      {:ok, port} = TLSTestServer.start(server_config)

      assert {:ok, socket} =
               SSL.connect("localhost", port,
                 cacerts: [cacert],
                 log_alert: false,
                 reuse_sessions: false,
                 timeout: 5_000
               )

      SSL.close(socket)
    end

    test "connects when a :public_key.cacerts_get/0 record only decodes as :otp" do
      %{server_config: server_config} =
        TestCertificates.pkix_test_chain(hostname: "localhost", intermediates: 1)

      [intermediate] = Enum.reject(server_config[:cacerts], &:public_key.pkix_is_self_signed/1)
      {:ok, port} = TLSTestServer.start(server_config)

      utf8_country = TestCertificates.with_utf8_country_name(intermediate)

      cacerts =
        for der <- [utf8_country, intermediate] do
          {:cert, der, :public_key.pkix_decode_cert(der, :otp)}
        end

      assert {:ok, socket} =
               SSL.connect("localhost", port,
                 cacerts: cacerts,
                 log_alert: false,
                 reuse_sessions: false,
                 timeout: 5_000
               )

      SSL.close(socket)
    end
  end

  describe "connect/3" do
    test "connects when the server closes the connection right after the handshake" do
      ssl_opts = [
        certfile: Path.expand("../../../support/mint/certificate.pem", __DIR__),
        keyfile: Path.expand("../../../support/mint/key.pem", __DIR__),
        # In TLS 1.2 the server finishes the handshake first, so its close can
        # reach the client before connect/3 returns.
        versions: [:"tlsv1.2"],
        reuseaddr: true,
        active: false
      ]

      {:ok, listen_socket} = :ssl.listen(0, ssl_opts)
      {:ok, {_address, port}} = :ssl.sockname(listen_socket)

      spawn_link(fn ->
        for _ <- 1..50 do
          {:ok, socket} = :ssl.transport_accept(listen_socket)
          {:ok, socket} = :ssl.handshake(socket)
          :ssl.close(socket)
        end
      end)

      for _ <- 1..50 do
        assert {:ok, socket} =
                 SSL.connect("localhost", port, verify: :verify_none, timeout: 1000)

        SSL.close(socket)
      end
    end

    test "rejects a paused handshake before trying IPv6 or falling back to IPv4" do
      {:ok, listener} = :gen_tcp.listen(0, [:inet6, active: false])
      {:ok, port} = :inet.port(listener)

      assert_raise ArgumentError, ~r/handshake/, fn ->
        SSL.connect("localhost", port, inet6: true, handshake: :hello, timeout: 100)
      end

      assert {:error, :timeout} = :gen_tcp.accept(listener, 100)
    end

    test "can connect to IPv6 addresses" do
      ssl_opts = [
        :inet6,
        mode: :binary,
        packet: :raw,
        active: false,
        reuseaddr: true,
        nodelay: true,
        certfile: Path.expand("../../../support/mint/certificate.pem", __DIR__),
        keyfile: Path.expand("../../../support/mint/key.pem", __DIR__)
      ]

      {:ok, listen_socket} = :ssl.listen(0, ssl_opts)
      {:ok, {_address, port}} = :ssl.sockname(listen_socket)

      task =
        Task.async(fn ->
          {:ok, socket} = :ssl.transport_accept(listen_socket)

          if function_exported?(:ssl, :handshake, 1) do
            {:ok, _} = apply(:ssl, :handshake, [socket])
          else
            :ok = apply(:ssl, :ssl_accept, [socket])
          end

          {:ok, socket}
        end)

      assert {:ok, _socket} =
               SSL.connect({0, 0, 0, 0, 0, 0, 0, 1}, port,
                 active: false,
                 inet6: true,
                 hostname: "::1",
                 timeout: 1000,
                 verify: :verify_none
               )

      assert {:ok, _server_socket} = Task.await(task)
    end

    test "can fall back to IPv4 if IPv6 fails" do
      ssl_opts = [
        mode: :binary,
        packet: :raw,
        active: false,
        reuseaddr: true,
        nodelay: true,
        certfile: Path.expand("../../../support/mint/certificate.pem", __DIR__),
        keyfile: Path.expand("../../../support/mint/key.pem", __DIR__)
      ]

      {:ok, listen_socket} = :ssl.listen(0, ssl_opts)
      {:ok, {_address, port}} = :ssl.sockname(listen_socket)

      task =
        Task.async(fn ->
          {:ok, socket} = :ssl.transport_accept(listen_socket)

          if function_exported?(:ssl, :handshake, 1) do
            {:ok, _} = apply(:ssl, :handshake, [socket])
          else
            :ok = apply(:ssl, :ssl_accept, [socket])
          end

          {:ok, socket}
        end)

      assert {:ok, _socket} =
               SSL.connect("localhost", port,
                 active: false,
                 inet6: true,
                 timeout: 1000,
                 verify: :verify_none
               )

      assert {:ok, _server_socket} = Task.await(task)
    end

    test "does not fall back to IPv4 if IPv4 is disabled" do
      ssl_opts = [
        :inet,
        mode: :binary,
        packet: :raw,
        active: false,
        reuseaddr: true,
        nodelay: true,
        certfile: Path.expand("../../../support/mint/certificate.pem", __DIR__),
        keyfile: Path.expand("../../../support/mint/key.pem", __DIR__)
      ]

      {:ok, listen_socket} = :ssl.listen(0, ssl_opts)
      {:ok, {_address, port}} = :ssl.sockname(listen_socket)

      Task.async(fn ->
        {:ok, _socket} = :ssl.transport_accept(listen_socket)
      end)

      assert {:error, %Mint.TransportError{reason: :econnrefused}} =
               SSL.connect("localhost", port,
                 active: false,
                 inet6: true,
                 inet4: false,
                 timeout: 1000,
                 verify: :verify_none
               )
    end

    test "returns the connection error for IP literals instead of a lookup error" do
      v6_port = closed_port(:inet6, {0, 0, 0, 0, 0, 0, 0, 1})
      v4_port = closed_port(:inet, {127, 0, 0, 1})

      for {address, port, opts} <- [
            {"::1", v6_port, []},
            {"::1", v6_port, [inet6: true]},
            {"127.0.0.1", v4_port, [inet6: true, inet4: false]},
            {{127, 0, 0, 1}, v4_port, [inet6: true, inet4: false, hostname: "localhost"]}
          ] do
        assert {:error, %Mint.TransportError{reason: :econnrefused}} =
                 SSL.connect(
                   address,
                   port,
                   [active: false, timeout: 1000, verify: :verify_none] ++ opts
                 ),
               "for #{inspect(address)} with #{inspect(opts)}"
      end
    end

    # Before OTP 29, :ssl puts other socket options before :inet_backend, which
    # :gen_tcp rejects.
    @tag skip: System.otp_release() < "29" && ":ssl reorders :inet_backend before OTP 29"
    test "connects to IP literals with the socket backend" do
      port = closed_port(:inet, {127, 0, 0, 1})

      assert {:error, %Mint.TransportError{reason: :econnrefused}} =
               SSL.connect("127.0.0.1", port,
                 inet_backend: :socket,
                 active: false,
                 timeout: 1000,
                 verify: :verify_none
               )
    end

    # Before OTP 29, :ssl puts other socket options before :inet_backend, which
    # :gen_tcp rejects.
    @tag skip: System.otp_release() < "29" && ":ssl reorders :inet_backend before OTP 29"
    test "connects with inet6: true and the socket backend" do
      port = closed_port(:inet6, {0, 0, 0, 0, 0, 0, 0, 1})

      assert {:error, %Mint.TransportError{reason: reason}} =
               SSL.connect("localhost", port,
                 inet_backend: :socket,
                 inet6: true,
                 inet4: false,
                 active: false,
                 timeout: 1000,
                 verify: :verify_none
               )

      refute match?({:badarg, _}, reason)
    end

    @tag :capture_log
    # Before ssl 11.4 (OTP 28.1), :ssl.clear_pem_cache/0 crashes the :ssl
    # manager when a cached PEM file was deleted, as other tests here do.
    @tag skip: SSL.ssl_version() < [11, 4] && ":ssl.clear_pem_cache/0 crashes on deleted files"
    test "reads a :cacertfile again after it is rewritten" do
      trusted = Mint.TestCertificates.pkix_test_chain()
      other = Mint.TestCertificates.pkix_test_chain()
      {:ok, port} = Mint.TLSTestServer.start(trusted.server_config)

      cacertfile =
        Path.join(System.tmp_dir!(), "mint_ssl_test_#{System.unique_integer([:positive])}.pem")

      on_exit(fn -> File.rm(cacertfile) end)
      opts = [active: false, cacertfile: cacertfile, log_alert: false, reuse_sessions: false]

      write_pem_file!(cacertfile, trusted.client_config[:cacerts])
      assert {:ok, socket} = SSL.connect("localhost", port, opts)
      :ok = SSL.close(socket)

      # The new file holds more certificates, so its size differs from the old
      # one even when both writes happen within the same second.
      write_pem_file!(cacertfile, other.client_config[:cacerts] ++ other.server_config[:cacerts])
      :ssl.clear_pem_cache()

      assert {:error, %Mint.TransportError{reason: reason}} = SSL.connect("localhost", port, opts)
      assert match?({:tls_alert, {:unknown_ca, _}}, reason)
    end

    @tag :capture_log
    # Before ssl 11.4 (OTP 28.1), :ssl.clear_pem_cache/0 crashes the :ssl
    # manager when a cached PEM file was deleted, as other tests here do.
    @tag skip: SSL.ssl_version() < [11, 4] && ":ssl.clear_pem_cache/0 crashes on deleted files"
    test "reads a :cacertfile again after it is rewritten with the same size and mtime" do
      trusted = Mint.TestCertificates.pkix_test_chain()
      other = Mint.TestCertificates.pkix_test_chain()
      {:ok, port} = Mint.TLSTestServer.start(trusted.server_config)

      cacertfile =
        Path.join(System.tmp_dir!(), "mint_ssl_test_#{System.unique_integer([:positive])}.pem")

      on_exit(fn -> File.rm(cacertfile) end)
      opts = [active: false, cacertfile: cacertfile, log_alert: false, reuse_sessions: false]

      trusted_pem = pem_encode(trusted.client_config[:cacerts])
      other_pem = pem_encode(other.client_config[:cacerts])
      size = max(byte_size(trusted_pem), byte_size(other_pem))

      File.write!(cacertfile, String.pad_trailing(trusted_pem, size, "\n"))
      stat = File.stat!(cacertfile)
      assert {:ok, socket} = SSL.connect("localhost", port, opts)
      :ok = SSL.close(socket)

      File.write!(cacertfile, String.pad_trailing(other_pem, size, "\n"))
      File.touch!(cacertfile, stat.mtime)
      assert Map.take(File.stat!(cacertfile), [:mtime, :size]) == Map.take(stat, [:mtime, :size])
      :ssl.clear_pem_cache()

      assert {:error, %Mint.TransportError{reason: reason}} = SSL.connect("localhost", port, opts)
      assert match?({:tls_alert, {:unknown_ca, _}}, reason)
    end

    @tag :capture_log
    test "keeps using a cached :cacertfile while the file is missing" do
      chain = Mint.TestCertificates.pkix_test_chain()
      {:ok, port} = Mint.TLSTestServer.start(chain.server_config)

      cacertfile =
        Path.join(System.tmp_dir!(), "mint_ssl_test_#{System.unique_integer([:positive])}.pem")

      on_exit(fn -> File.rm(cacertfile) end)
      opts = [active: false, cacertfile: cacertfile, log_alert: false, reuse_sessions: false]

      write_pem_file!(cacertfile, chain.client_config[:cacerts])
      assert {:ok, socket} = SSL.connect("localhost", port, opts)
      :ok = SSL.close(socket)

      File.rm!(cacertfile)

      assert {:ok, socket} = SSL.connect("localhost", port, opts)
      :ok = SSL.close(socket)
    end

    @tag :capture_log
    test "doesn't use a cached :cacertfile that can't be read" do
      chain = Mint.TestCertificates.pkix_test_chain()
      {:ok, port} = Mint.TLSTestServer.start(chain.server_config)

      cacertfile =
        Path.join(System.tmp_dir!(), "mint_ssl_test_#{System.unique_integer([:positive])}.pem")

      on_exit(fn -> File.rm(cacertfile) end)
      opts = [active: false, cacertfile: cacertfile, log_alert: false, reuse_sessions: false]

      write_pem_file!(cacertfile, chain.client_config[:cacerts])
      assert {:ok, socket} = SSL.connect("localhost", port, opts)
      :ok = SSL.close(socket)

      File.chmod!(cacertfile, 0o000)

      assert_raise File.Error, fn -> SSL.connect("localhost", port, opts) end
    end
  end

  defp write_pem_file!(path, ders) do
    File.write!(path, pem_encode(ders))
  end

  defp pem_encode(ders) do
    :public_key.pem_encode(for der <- ders, do: {:Certificate, der, :not_encrypted})
  end

  defp closed_port(family, ip) do
    {:ok, socket} = :gen_tcp.listen(0, [family, ip: ip])
    {:ok, port} = :inet.port(socket)
    :ok = :gen_tcp.close(socket)
    port
  end

  describe "controlling_process/2" do
    @describetag :capture_log

    setup do
      parent = self()
      ref = make_ref()

      ssl_opts = [
        mode: :binary,
        packet: :raw,
        active: false,
        reuseaddr: true,
        nodelay: true,
        certfile: Path.expand("../../../support/mint/certificate.pem", __DIR__),
        keyfile: Path.expand("../../../support/mint/key.pem", __DIR__)
      ]

      spawn_link(fn ->
        {:ok, listen_socket} = :ssl.listen(0, ssl_opts)
        {:ok, {_address, port}} = :ssl.sockname(listen_socket)
        send(parent, {ref, port})

        {:ok, socket} = :ssl.transport_accept(listen_socket)

        if function_exported?(:ssl, :handshake, 1) do
          {:ok, _} = apply(:ssl, :handshake, [socket])
        else
          :ok = apply(:ssl, :ssl_accept, [socket])
        end

        send(parent, {ref, socket})

        # Keep the server alive forever.
        :ok = Process.sleep(:infinity)
      end)

      assert_receive {^ref, port} when is_integer(port), 500

      {:ok, socket} = SSL.connect("localhost", port, verify: :verify_none)
      assert_receive {^ref, server_socket}, 200

      {:ok, server_port: port, socket: socket, server_socket: server_socket}
    end

    test "changing the controlling process of a active: :once socket",
         %{socket: socket, server_socket: server_socket} do
      parent = self()
      ref = make_ref()

      # Send two SSL messages (that get translated to Erlang messages right
      # away because of "nodelay: true"), but wait after each one so that
      # it actually arrives and we can set the socket back to active: :once.
      :ok = SSL.setopts(socket, active: :once)
      :ok = :ssl.send(server_socket, "some data 1")
      Process.sleep(100)

      :ok = SSL.setopts(socket, active: :once)
      :ok = :ssl.send(server_socket, "some data 2")

      wait_until_passes(500, fn ->
        {:messages, messages} = Process.info(self(), :messages)
        assert {:ssl, socket, "some data 1"} in messages
        assert {:ssl, socket, "some data 2"} in messages
      end)

      other_process = spawn_link(fn -> process_mirror(parent, ref) end)

      assert :ok = SSL.controlling_process(socket, other_process)

      assert_receive {^ref, {:ssl, ^socket, "some data 1"}}
      assert_receive {^ref, {:ssl, ^socket, "some data 2"}}

      refute_received _message
    end

    test "changing the controlling process of a passive socket",
         %{socket: socket, server_socket: server_socket} do
      parent = self()
      ref = make_ref()

      :ok = :ssl.send(server_socket, "some data")

      other_process =
        spawn_link(fn ->
          assert_receive message, 500
          send(parent, {ref, message})
        end)

      assert :ok = SSL.controlling_process(socket, other_process)
      assert {:ok, [active: false]} = SSL.getopts(socket, [:active])
      :ok = SSL.setopts(socket, active: :once)

      assert_receive {^ref, {:ssl, ^socket, "some data"}}, 500

      refute_received _message
    end

    test "changing the controlling process of a closed socket",
         %{socket: socket} do
      other_process = spawn_link(fn -> :ok = Process.sleep(:infinity) end)

      :ok = SSL.close(socket)

      assert {:error, _error} = SSL.controlling_process(socket, other_process)
    end
  end

  defp cn_cert(_context) do
    [cert: load_cert(@cn_cert)]
  end

  defp subj_alt_name_cert(_context) do
    [cert: load_cert(@subj_alt_name_cert)]
  end

  defp subj_alt_name_ip_cert(_context) do
    [cert: load_cert(@subj_alt_name_ip_cert)]
  end

  defp wildcard_san_cert(_context) do
    [cert: load_cert(@wildcard_san)]
  end

  defp chain_with_expired_root(_context) do
    [
      chain: load_all_certs(@chain),
      ca_store: Enum.map(load_all_certs(@ca_store), &:public_key.pkix_decode_cert(&1, :plain))
    ]
  end

  defp load_cert(path) do
    [{_, binary, _} | _] = path |> File.read!() |> :public_key.pem_decode()
    :public_key.pkix_decode_cert(binary, :otp)
  end

  defp load_all_certs(path) do
    path
    |> File.read!()
    |> :public_key.pem_decode()
    |> Enum.map(&elem(&1, 1))
  end

  defp process_mirror(parent, ref) do
    receive do
      message ->
        send(parent, {ref, message})
        process_mirror(parent, ref)
    end
  end

  defp wait_until_passes(time_left, fun) when time_left <= 0 do
    fun.()
  end

  defp wait_until_passes(time_left, fun) do
    fun.()
  rescue
    _exception ->
      Process.sleep(10)
      wait_until_passes(time_left - 10, fun)
  end

  describe "connect/3 send options" do
    setup do
      {:ok, port} =
        Mint.TLSTestServer.start(
          certfile: Path.expand("../../../support/mint/certificate.pem", __DIR__),
          keyfile: Path.expand("../../../support/mint/key.pem", __DIR__)
        )

      %{port: port}
    end

    test "sets the default send timeout with the socket backend", %{port: port} do
      assert {:ok, socket} =
               SSL.connect("localhost", port,
                 inet_backend: :socket,
                 verify: :verify_none,
                 timeout: 1000
               )

      assert {:ok, opts} = SSL.getopts(socket, [:send_timeout, :send_timeout_close])
      assert Enum.sort(opts) == [send_timeout: 30_000, send_timeout_close: true]
    end

    test "sets a 30 second send timeout that closes the socket by default", %{port: port} do
      assert {:ok, socket} =
               SSL.connect("localhost", port, verify: :verify_none, timeout: 1000)

      assert {:ok, opts} = SSL.getopts(socket, [:send_timeout, :send_timeout_close])
      assert Enum.sort(opts) == [send_timeout: 30_000, send_timeout_close: true]
    end

    test "uses the send timeout options given by the caller", %{port: port} do
      assert {:ok, socket} =
               SSL.connect("localhost", port,
                 send_timeout: :infinity,
                 send_timeout_close: false,
                 verify: :verify_none,
                 timeout: 1000
               )

      assert {:ok, opts} = SSL.getopts(socket, [:send_timeout, :send_timeout_close])
      assert Enum.sort(opts) == [send_timeout: :infinity, send_timeout_close: false]
    end
  end
end
