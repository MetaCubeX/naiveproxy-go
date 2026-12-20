// Emit the first ClientHello from the pinned BoringSSL client with Chromium's
// SSLClientSocketImpl and TlsClientHandshaker preferences.
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <vector>

#define REQUIRE(expr) do { if (!(expr)) {                                      \
  fprintf(stderr, "handshake.cc:%d: %s\n", __LINE__, #expr);                  \
  ERR_print_errors_fp(stderr); exit(1);                                        \
} } while (0)

// BoringSSL is built with OPENSSL_NO_ASM for the tests. Exercise both
// branches of the CPU preference, including the AES-capable Android build.
static int has_aes_hw;
extern "C" int __wrap_EVP_has_aes_hardware() { return has_aes_hw; }
static int decompress(SSL *, CRYPTO_BUFFER **, size_t, const uint8_t *, size_t) { return 0; }
static const SSL_QUIC_METHOD kMethod = {
  nullptr, nullptr,
  [](SSL *, ssl_encryption_level_t level, const uint8_t *p, size_t n) {
    return int(level == ssl_encryption_initial && fwrite(p, 1, n, stdout) == n);
  },
  [](SSL *) { return 1; }, nullptr,
};

int main(int argc, char **argv) {
  REQUIRE(argc == 7 || argc == 8);
  bool quic = !strcmp(argv[1], "h3");
  has_aes_hw = atoi(argv[2]);
  int permute = atoi(argv[3]);
  int min = atoi(argv[4]), max = atoi(argv[5]);
  std::vector<uint8_t> ids;
  for (int b; (b = getchar()) != EOF;) ids.push_back(b);
  bssl::UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_with_buffers_method()));
  REQUIRE(ctx);
  SSL_CTX_set_reverify_on_resume(ctx.get(), 1);
  if (!quic) {
    SSL_CTX_set_grease_enabled(ctx.get(), 1);
    SSL_CTX_set_grease_sigalgs_enabled(ctx.get(), 1);
  }
  REQUIRE(SSL_CTX_add_cert_compression_alg(ctx.get(), 2, nullptr, decompress));
  bssl::UniquePtr<SSL> ssl(SSL_new(ctx.get()));
  REQUIRE(ssl);
  SSL_set_connect_state(ssl.get());
  REQUIRE(SSL_set_min_proto_version(ssl.get(), min == 13 ? TLS1_3_VERSION : TLS1_2_VERSION));
  REQUIRE(SSL_set_max_proto_version(ssl.get(), max == 13 ? TLS1_3_VERSION : TLS1_2_VERSION));
  if (strcmp(argv[6], "-")) REQUIRE(SSL_set_tlsext_host_name(ssl.get(), argv[6]));
  constexpr uint16_t groups[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519,
                                  SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1};
  REQUIRE(SSL_set1_group_ids(ssl.get(), groups, std::size(groups)));
  REQUIRE(SSL_set1_client_key_shares(ssl.get(), groups, 2));
  SSL_set_alps_use_new_codepoint(ssl.get(), 1);
  if (argc == 8) {
    // The optional ECHConfigList precedes the trust anchor IDs on stdin.
    size_t len = atoi(argv[7]);
    REQUIRE(len <= ids.size() && SSL_set1_ech_config_list(ssl.get(), ids.data(), len));
    SSL_set_reject_unusable_ech_config(ssl.get(), 1);
    ids.erase(ids.begin(), ids.begin() + len);
  }
  if (!ids.empty()) REQUIRE(SSL_set1_requested_trust_anchors(ssl.get(), ids.data(), ids.size()));
  SSL_set_permute_extensions(ssl.get(), permute);
  SSL_set_enable_ech_grease(ssl.get(), 1);
  if (quic) {
    REQUIRE(SSL_set_quic_method(ssl.get(), &kMethod));
    static const uint8_t tp[] = {4, 2, 0x40, 64};
    REQUIRE(SSL_set_quic_transport_params(ssl.get(), tp, sizeof(tp)));
    static const uint8_t alpn[] = {2, 'h', '3'};
    REQUIRE(SSL_set_alpn_protos(ssl.get(), alpn, sizeof(alpn)) == 0);
    REQUIRE(SSL_add_application_settings(ssl.get(), alpn + 1, 2, nullptr, 0));
    SSL_set_early_data_enabled(ssl.get(), 1);
  } else {
    constexpr uint16_t prefs[] = {
      SSL_SIGN_ML_DSA_44, SSL_SIGN_ML_DSA_65, SSL_SIGN_ML_DSA_87,
      SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA256, SSL_SIGN_RSA_PKCS1_SHA256,
      SSL_SIGN_ECDSA_SECP384R1_SHA384, SSL_SIGN_RSA_PSS_RSAE_SHA384, SSL_SIGN_RSA_PKCS1_SHA384,
      SSL_SIGN_RSA_PSS_RSAE_SHA512, SSL_SIGN_RSA_PKCS1_SHA512,
    };
    REQUIRE(SSL_set_verify_algorithm_prefs(ssl.get(), prefs, std::size(prefs)));
    REQUIRE(SSL_set_strict_cipher_list(ssl.get(), "ALL:!aPSK:!ECDSA+SHA1:!3DES"));
    SSL_set_options(ssl.get(), SSL_OP_LEGACY_SERVER_CONNECT);
    SSL_set_mode(ssl.get(), SSL_MODE_CBC_RECORD_SPLITTING | SSL_MODE_ENABLE_FALSE_START);
    SSL_enable_signed_cert_timestamps(ssl.get());
    SSL_enable_ocsp_stapling(ssl.get());
    static const uint8_t alpn[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    if (!strcmp(argv[1], "http/1.1")) {
      // SSLClientSocketImpl::Init registers only the ALPNs remaining
      // after HttpServerProperties::MaybeForceHTTP11.
      REQUIRE(SSL_set_alpn_protos(ssl.get(), alpn + 3, sizeof(alpn) - 3) == 0);
    } else {
      REQUIRE(SSL_set_alpn_protos(ssl.get(), alpn, sizeof(alpn)) == 0);
      REQUIRE(SSL_add_application_settings(ssl.get(), alpn + 1, 2, nullptr, 0));
    }
    SSL_set_bio(ssl.get(), BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
  }
  int ret = SSL_do_handshake(ssl.get());
  REQUIRE(ret < 0 && SSL_get_error(ssl.get(), ret) == SSL_ERROR_WANT_READ);
  if (!quic) {
    const uint8_t *data;
    size_t len;
    REQUIRE(BIO_mem_contents(SSL_get_wbio(ssl.get()), &data, &len));
    REQUIRE(fwrite(data, 1, len, stdout) == len);
  }
  return 0;
}
