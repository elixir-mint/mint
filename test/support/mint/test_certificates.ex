defmodule Mint.TestCertificates do
  @moduledoc false

  require Record

  Record.defrecordp(
    :otp_certificate,
    :OTPCertificate,
    Record.extract(:OTPCertificate, from_lib: "public_key/include/OTP-PUB-KEY.hrl")
  )

  Record.defrecordp(
    :otp_tbs_certificate,
    :OTPTBSCertificate,
    Record.extract(:OTPTBSCertificate, from_lib: "public_key/include/OTP-PUB-KEY.hrl")
  )

  # Generates a fresh CA and server certificate chain at runtime, with a
  # server certificate valid for the :hostname option ("localhost" by default,
  # as SAN), the number of intermediate CAs given by the :intermediates
  # option (0 by default) and a root CA with the private key given by the
  # :root_key option (a new one by default), so tests can exercise verify_peer
  # against local servers without committed fixtures that expire.
  def pkix_test_chain(opts \\ []) do
    hostname = Keyword.get(opts, :hostname, "localhost")
    intermediates = Keyword.get(opts, :intermediates, 0)
    san_extension = {:Extension, {2, 5, 29, 17}, false, [dNSName: String.to_charlist(hostname)]}
    cert_opts = [digest: :sha256, key: {:rsa, 2048, 17}]
    root_opts = [digest: :sha256, key: Keyword.get(opts, :root_key, {:rsa, 2048, 17})]

    :public_key.pkix_test_data(%{
      server_chain: %{
        root: root_opts,
        intermediates: List.duplicate(cert_opts, intermediates),
        peer: cert_opts ++ [extensions: [san_extension]]
      },
      client_chain: %{
        root: cert_opts,
        intermediates: [],
        peer: cert_opts
      }
    })
  end

  # Issues a certificate valid for the :hostname option ("localhost" by
  # default, as SAN) and signed with the key of the given certificate, whether
  # or not that certificate is a CA. The new certificate has the same public
  # key, so the server can use the issuer's key with it.
  def issue_with_certificate_key(issuer_der, {key_type, key_der}, opts \\ []) do
    hostname = Keyword.get(opts, :hostname, "localhost")
    san_extension = {:Extension, {2, 5, 29, 17}, false, [dNSName: String.to_charlist(hostname)]}
    otp_certificate(tbsCertificate: issuer_tbs) = :public_key.pkix_decode_cert(issuer_der, :otp)

    tbs =
      otp_tbs_certificate(issuer_tbs,
        serialNumber: :erlang.unique_integer([:positive]),
        issuer: otp_tbs_certificate(issuer_tbs, :subject),
        subject:
          {:rdnSequence, [[{:AttributeTypeAndValue, {2, 5, 4, 3}, {:utf8String, hostname}}]]},
        extensions: [san_extension]
      )

    :public_key.pkix_sign(tbs, :public_key.der_decode(key_type, key_der))
  end

  # Returns a copy of the given self-signed certificate that is valid from
  # not_before to not_after (UTCTime charlists such as ~c"200101000000Z"),
  # signed with the certificate's private key.
  def with_validity(cert_der, key, not_before, not_after) do
    otp_certificate(tbsCertificate: tbs) = :public_key.pkix_decode_cert(cert_der, :otp)

    tbs =
      otp_tbs_certificate(tbs,
        serialNumber: :erlang.unique_integer([:positive]),
        validity: {:Validity, {:utcTime, not_before}, {:utcTime, not_after}}
      )

    :public_key.pkix_sign(tbs, key)
  end

  # Returns a copy of the given certificate with its countryName attributes
  # encoded as a UTF8String instead of the PrintableString X.520 requires,
  # which :otp decoding accepts and :plain decoding rejects from OTP 28. Only the string
  # tag changes, so the signature no longer matches the contents.
  def with_utf8_country_name(cert_der) do
    printable = <<0x06, 0x03, 0x55, 0x04, 0x06, 0x13>>
    utf8 = <<0x06, 0x03, 0x55, 0x04, 0x06, 0x0C>>
    patched = :binary.replace(cert_der, printable, utf8, [:global])
    true = patched != cert_der
    patched
  end
end
