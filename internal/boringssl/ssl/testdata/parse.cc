// Test-only differential driver for the locked BoringSSL client parsers.
#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include "ssl/internal.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define REQUIRE(expr) do { if (!(expr)) {                                     \
  fprintf(stderr, "parse.cc:%d: %s\n", __LINE__, #expr);                     \
  ERR_print_errors_fp(stderr); exit(1);                                       \
} } while (0)

static int alert;
static void message(int writing, int, int type, const void *p, size_t n,
                    SSL *, void *) {
  if (writing && type == SSL3_RT_ALERT && n == 2) {
    alert = static_cast<const uint8_t *>(p)[1];
  }
}
static int decompress(SSL *, CRYPTO_BUFFER **, size_t, const uint8_t *, size_t) {
  return 0;
}

// Companion to TestHandshakeRecordErrorRestored. The handshake adds a
// diagnostic after the original record error has already been saved.
static void check_handshake_error_replay(SSL_CTX *ctx) {
  auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
  REQUIRE(ssl);
  SSL_set_connect_state(ssl.get());
  const uint8_t in[] = {SSL3_RT_ALERT, 3, 3, 0, 2, SSL3_AL_FATAL, SSL_AD_HANDSHAKE_FAILURE};
  SSL_set_bio(ssl.get(), BIO_new_mem_buf(in, sizeof(in)), BIO_new(BIO_s_mem()));
  for (bool peek : {false, false, true, false}) {
    uint8_t byte;
    int ret = peek ? SSL_peek(ssl.get(), &byte, 1) : SSL_do_handshake(ssl.get());
    REQUIRE(ret < 0 && SSL_get_error(ssl.get(), ret) == SSL_ERROR_SSL);
    REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE);
    if (!peek) {
      REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO);
    }
    REQUIRE(ERR_get_error() == 0);
  }
}

// Companion to TestFalseStart.
static void check_false_start(SSL_CTX *ctx) {
  constexpr int state_finish_flight = 16;  // ssl_client_hs_state_t
  struct Test {
    bool enable;
    bool alpn;
    uint16_t cipher;
    bool expect;
  };
  for (Test tc : {Test{true, true, 0xc02f, true},
                  Test{true, true, 0xc030, true},
                  Test{false, true, 0xc02f, false},
                  Test{true, false, 0xc02f, false},
                  Test{true, true, 0xc013, false},
                  Test{true, true, 0x009c, false}}) {
    auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
    REQUIRE(ssl);
    SSL_set_connect_state(ssl.get());
    SSL_set_bio(ssl.get(), BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    if (tc.enable) {
      SSL_set_mode(ssl.get(), SSL_MODE_ENABLE_FALSE_START);
    }
    SSL_set_renegotiate_mode(ssl.get(), ssl_renegotiate_explicit);
    SSL_set_shed_handshake_config(ssl.get(), 1);
    auto *impl = bssl::FromOpaque(ssl.get());
    auto *hs = impl->s3->hs.get();
    impl->s3->version = TLS1_2_VERSION;
    REQUIRE(bssl::ssl_get_new_session(hs));
    hs->new_cipher = SSL_get_cipher_by_value(tc.cipher);
    REQUIRE(hs->new_cipher);
    hs->new_session->cipher = hs->new_cipher;
    REQUIRE(hs->transcript.InitHash(TLS1_2_VERSION, hs->new_cipher));
    if (tc.alpn) {
      const uint8_t selected[] = {'h', '2'};
      REQUIRE(impl->s3->alpn_selected.CopyFrom(selected));
    }
    const uint8_t finished[] = {SSL3_MT_FINISHED, 0, 0, 12, 1, 2, 3, 4,
                                5, 6, 7, 8, 9, 10, 11, 12};
    REQUIRE(hs->transcript.Update(finished));
    uint8_t expected[64];
    size_t len;
    REQUIRE(hs->transcript.GetHash(expected, &len));
    REQUIRE(hs->new_session->original_handshake_hash.empty());
    hs->state = state_finish_flight;
    REQUIRE(SSL_in_init(ssl.get()) && !SSL_in_false_start(ssl.get()));
    int ret = SSL_do_handshake(ssl.get());
    REQUIRE(tc.expect ? ret == 1 : ret < 0 &&
            SSL_get_error(ssl.get(), ret) == SSL_ERROR_WANT_READ);
    REQUIRE(SSL_in_false_start(ssl.get()) == tc.expect && SSL_in_init(ssl.get()));
    REQUIRE(hs->new_session->original_handshake_hash.size() == len &&
            memcmp(hs->new_session->original_handshake_hash.data(), expected, len) == 0);
    SSL_set_renegotiate_mode(ssl.get(), ssl_renegotiate_never);
    REQUIRE(impl->s3->hs.get() == hs && impl->config);
    const uint8_t in[] = {SSL3_RT_ALERT, 3, 3, 0, 2, SSL3_AL_WARNING, SSL_AD_CLOSE_NOTIFY};
    REQUIRE(BIO_write(SSL_get_rbio(ssl.get()), in, sizeof(in)) == sizeof(in));
    uint8_t byte = 0;
    auto handshake = [&] {
      int n = SSL_do_handshake(ssl.get());
      REQUIRE(n == 0 && SSL_get_error(ssl.get(), n) == SSL_ERROR_ZERO_RETURN);
      REQUIRE(ERR_get_error() == 0);
    };
    auto payload = [&](int n) {
      REQUIRE(n < 0 && SSL_get_error(ssl.get(), n) == SSL_ERROR_SSL);
      REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_SSL_HANDSHAKE_FAILURE);
      REQUIRE(ERR_get_error() == 0);
    };
    handshake();
    payload(SSL_peek(ssl.get(), &byte, 1));
    payload(SSL_read(ssl.get(), &byte, 1));
    if (!tc.expect) payload(SSL_write(ssl.get(), &byte, 1));
    handshake();
    REQUIRE(SSL_in_false_start(ssl.get()) == tc.expect && SSL_in_init(ssl.get()));
    REQUIRE(SSL_get_shutdown(ssl.get()) == SSL_RECEIVED_SHUTDOWN);
  }
}

// Companion to TestHandshakeConfigShedding.
static void check_config_shedding(SSL_CTX *ctx) {
  constexpr int state_done = 21;  // ssl_client_hs_state_t
  for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
    for (auto mode : {ssl_renegotiate_never, ssl_renegotiate_explicit}) {
      for (bool enable : {false, true}) {
        auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
        REQUIRE(ssl);
        auto *impl = bssl::FromOpaque(ssl.get());
        REQUIRE(!impl->config->shed_handshake_config &&
                impl->config->alps_use_new_codepoint &&
                impl->renegotiate_mode == ssl_renegotiate_never);
        SSL_set_connect_state(ssl.get());
        SSL_set_renegotiate_mode(ssl.get(), mode);
        SSL_set_shed_handshake_config(ssl.get(), !enable);
        SSL_set_shed_handshake_config(ssl.get(), enable);
        impl->s3->version = version;
        impl->s3->hs->state = state_done;
        REQUIRE(impl->config && impl->config->shed_handshake_config == enable);
        REQUIRE(SSL_do_handshake(ssl.get()) == 1 && !impl->s3->hs);
        const bool keep = !enable ||
            (version == TLS1_2_VERSION && mode == ssl_renegotiate_explicit);
        REQUIRE(bool(impl->config) == keep);
        SSL_set_renegotiate_mode(ssl.get(), ssl_renegotiate_never);
        REQUIRE(bool(impl->config) == !enable);
        SSL_set_shed_handshake_config(ssl.get(), 1);
        REQUIRE(bool(impl->config) == !enable);
        SSL_set_renegotiate_mode(ssl.get(), ssl_renegotiate_never);
        REQUIRE(!impl->config);
      }
    }
  }
  auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
  REQUIRE(ssl);
  auto *impl = bssl::FromOpaque(ssl.get());
  SSL_set_connect_state(ssl.get());
  SSL_set_renegotiate_mode(ssl.get(), ssl_renegotiate_explicit);
  SSL_set_shed_handshake_config(ssl.get(), 1);
  impl->s3->version = TLS1_2_VERSION;
  impl->s3->hs->wait = bssl::ssl_hs_early_return;
  impl->s3->hs->state = state_done;
  REQUIRE(SSL_do_handshake(ssl.get()) == 1);
  SSL_set_renegotiate_mode(ssl.get(), ssl_renegotiate_never);
  REQUIRE(impl->s3->hs && impl->config &&
          impl->s3->hs->config == impl->config.get());
  REQUIRE(SSL_do_handshake(ssl.get()) == 1 && !impl->s3->hs && !impl->config);
}

// Companion to TestSSLSetConnectState.
static void check_connect_state(SSL_CTX *ctx) {
  auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
  REQUIRE(ssl);
  auto *s3 = bssl::FromOpaque(ssl.get())->s3;
  auto *hs = s3->hs.get();
  uint8_t byte = 0;
  auto check_error = [&](int ret, int expected) {
    REQUIRE(ret < 0 && SSL_get_error(ssl.get(), ret) == SSL_ERROR_SSL);
    REQUIRE(ERR_GET_REASON(ERR_get_error()) == expected);
    REQUIRE(ERR_get_error() == 0);
  };
  check_error(SSL_do_handshake(ssl.get()), SSL_R_CONNECTION_TYPE_NOT_SET);
  check_error(SSL_peek(ssl.get(), &byte, 1), SSL_R_UNINITIALIZED);
  check_error(SSL_read(ssl.get(), &byte, 1), SSL_R_UNINITIALIZED);
  check_error(SSL_write(ssl.get(), &byte, 1), SSL_R_UNINITIALIZED);
  check_error(SSL_shutdown(ssl.get()), SSL_R_UNINITIALIZED);
  REQUIRE(s3->hs.get() == hs && !s3->pending_flight && !SSL_get_shutdown(ssl.get()));
  SSL_set_connect_state(ssl.get());
  check_error(SSL_do_handshake(ssl.get()), SSL_R_BIO_NOT_SET);
  auto *flight = s3->pending_flight.get();
  REQUIRE(flight && flight->length > 0);
  std::vector<uint8_t> hello(flight->data, flight->data + flight->length);
  SSL_set_connect_state(ssl.get());
  check_error(SSL_do_handshake(ssl.get()), SSL_R_BIO_NOT_SET);
  auto *retry = s3->pending_flight.get();
  REQUIRE(s3->hs.get() == hs && retry && retry->length == hello.size() &&
          memcmp(retry->data, hello.data(), hello.size()) == 0);
}

// Companion to TestAttachBIOAfterHandshakeRetry, TestTLSWriteBeforeBIO
// and TestRecordAlertRestoresReadError.
static void check_bio_retry(SSL_CTX *ctx) {
  auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
  REQUIRE(ssl);
  SSL_set_connect_state(ssl.get());
  auto *impl = bssl::FromOpaque(ssl.get());
  auto *s3 = impl->s3;
  const uint8_t in[] = {SSL3_RT_APPLICATION_DATA, 3, 3, 0, 0, 0xff};
  uint8_t byte = 0;
  bool needs_handshake;
  size_t written;
  ERR_clear_error();
  REQUIRE(bssl::tls_write_app_data(impl, &needs_handshake, &written, in) < 0);
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_BIO_NOT_SET);
  REQUIRE(s3->write_sequence == 0 && s3->write_buffer.empty());

  std::vector<uint8_t> flight;
  for (int op : {0, 1, 2}) {
    int ret = op == 0 ? SSL_do_handshake(ssl.get())
              : op == 1 ? SSL_peek(ssl.get(), &byte, 1)
                        : SSL_write(ssl.get(), &byte, 1);
    REQUIRE(ret < 0 && SSL_get_error(ssl.get(), ret) == SSL_ERROR_SSL);
    REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_BIO_NOT_SET);
    REQUIRE(ERR_get_error() == 0);
    REQUIRE(s3->pending_flight && s3->pending_flight_offset == 0);
    auto *hello = s3->pending_flight.get();
    if (op == 0) {
      flight.assign(hello->data, hello->data + hello->length);
    }
    REQUIRE(!flight.empty() && flight.size() == hello->length);
    REQUIRE(memcmp(flight.data(), hello->data, flight.size()) == 0);
  }
  BIO *r = BIO_new(BIO_s_mem()), *w = BIO_new(BIO_s_mem());
  SSL_set_bio(ssl.get(), r, w);
  int ret = SSL_do_handshake(ssl.get());
  REQUIRE(ret < 0 && SSL_get_error(ssl.get(), ret) == SSL_ERROR_WANT_READ);
  const uint8_t *wire;
  size_t size;
  REQUIRE(BIO_mem_contents(w, &wire, &size) && size == flight.size());
  REQUIRE(memcmp(flight.data(), wire, size) == 0);

  REQUIRE(BIO_write(r, in, sizeof(in)) == sizeof(in));
  for (bool peek : {false, false, true}) {
    alert = 0;
    size_t before = BIO_ctrl_pending(w);
    ret = peek ? SSL_peek(ssl.get(), &byte, 1) : SSL_do_handshake(ssl.get());
    REQUIRE(ret < 0 && SSL_get_error(ssl.get(), ret) == SSL_ERROR_SSL);
    REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_UNEXPECTED_RECORD);
    REQUIRE(ERR_get_error() == 0);
    REQUIRE(BIO_ctrl_pending(r) == 1);
    REQUIRE(BIO_ctrl_pending(w) == flight.size() + 7);
    REQUIRE(alert == (before == flight.size() ? SSL_AD_UNEXPECTED_MESSAGE : 0));
  }
}

// Companion to TestVersionRange and TestVerifySignatureAlgorithms.
static void check_versions_and_signatures(SSL_CTX *ctx) {
  auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
  REQUIRE(ssl);
  SSL_set_connect_state(ssl.get());
  auto *impl = bssl::FromOpaque(ssl.get());
  auto *hs = impl->s3->hs.get();
  ERR_clear_error();
  REQUIRE(SSL_set_min_proto_version(ssl.get(), TLS1_3_VERSION));
  REQUIRE(SSL_set_max_proto_version(ssl.get(), TLS1_2_VERSION));
  REQUIRE(SSL_set_min_proto_version(ssl.get(), 0));
  REQUIRE(SSL_set_max_proto_version(ssl.get(), 0));
  REQUIRE(SSL_get_min_proto_version(ssl.get()) == TLS1_2_VERSION);
  REQUIRE(SSL_get_max_proto_version(ssl.get()) == TLS1_3_VERSION);

  static const SSL_QUIC_METHOD method = {};
  for (bool quic : {false, true}) {
    REQUIRE(SSL_set_quic_method(ssl.get(), quic ? &method : nullptr));
    for (int min : {TLS1_2_VERSION, TLS1_3_VERSION, 0xffff}) {
      for (int max : {TLS1_2_VERSION, TLS1_3_VERSION, 0xffff}) {
        impl->config->conf_min_version = min;
        impl->config->conf_max_version = max;
        uint16_t lo = 1, hi = 2;
        bool ok = bssl::ssl_get_version_range(hs, &lo, &hi);
        int floor = quic ? TLS1_3_VERSION : min;
        if (min == 0xffff || max == 0xffff) {
          REQUIRE(!ok && ERR_GET_REASON(ERR_get_error()) == ERR_R_INTERNAL_ERROR);
        } else if (floor > max) {
          REQUIRE(!ok && ERR_GET_REASON(ERR_get_error()) ==
                             SSL_R_NO_SUPPORTED_VERSIONS_ENABLED);
        } else {
          REQUIRE(ok && lo == floor && hi == max);
        }
        REQUIRE(ok || (lo == 1 && hi == 2));
        REQUIRE(ERR_get_error() == 0);
      }
    }
  }

  REQUIRE(SSL_set_quic_method(ssl.get(), nullptr));
  REQUIRE(SSL_set_min_proto_version(ssl.get(), 0));
  REQUIRE(SSL_set_max_proto_version(ssl.get(), 0));
  const uint8_t defaults[] = {4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1};
  const uint8_t override[] = {9, 5, 4, 3};
  const uint16_t prefs[] = {SSL_SIGN_ML_DSA_65, SSL_SIGN_ECDSA_SECP256R1_SHA256};
  for (int step : {0, 1, 2}) {
    if (step == 1) REQUIRE(SSL_set_verify_algorithm_prefs(ssl.get(), prefs, 2));
    if (step == 2) REQUIRE(SSL_set_verify_algorithm_prefs(ssl.get(), nullptr, 0));
    bssl::ScopedCBB out;
    REQUIRE(CBB_init(out.get(), 0) && bssl::tls12_add_verify_sigalgs(hs, out.get()));
    size_t len = step == 1 ? sizeof(override) : sizeof(defaults);
    REQUIRE(CBB_len(out.get()) == len);
    REQUIRE(memcmp(CBB_data(out.get()), step == 1 ? override : defaults, len) == 0);
  }

  impl->s3->hs.reset();
  impl->config.reset();
  REQUIRE(!SSL_set_min_proto_version(ssl.get(), 0));
  REQUIRE(!SSL_set_max_proto_version(ssl.get(), 0));
  REQUIRE(ERR_get_error() == 0);
}

// Companion to TestConnectionInvalidConfig and TestCertificateVerifyRetryStates.
static void check_config_and_verify_reasons(SSL_CTX *ctx) {
  auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
  REQUIRE(ssl);
  ERR_clear_error();
  const uint16_t groups[] = {SSL_GROUP_X25519, SSL_GROUP_SECP256R1};
  const uint16_t duplicates[] = {SSL_GROUP_X25519, SSL_GROUP_X25519};
  const uint16_t unknown[] = {0x1234, 0x1234};
  const uint16_t reversed[] = {SSL_GROUP_SECP256R1, SSL_GROUP_X25519};
  REQUIRE(!SSL_set1_group_ids(ssl.get(), duplicates, 2));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_DUPLICATE_GROUP);
  REQUIRE(!SSL_set1_group_ids(ssl.get(), unknown, 2));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_UNSUPPORTED_ELLIPTIC_CURVE);
  REQUIRE(SSL_set1_group_ids(ssl.get(), groups, 2));
  REQUIRE(!SSL_set1_client_key_shares(ssl.get(), duplicates, 2));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_DUPLICATE_GROUP);
  REQUIRE(!SSL_set1_client_key_shares(ssl.get(), reversed, 2));
  REQUIRE(ERR_get_error() == 0);

  uint32_t old_timeout = SSL_CTX_get_timeout(ctx);
  REQUIRE(SSL_CTX_set_timeout(ctx, 42) == old_timeout);
  REQUIRE(SSL_CTX_set_timeout(ctx, 0) == 42);
  REQUIRE(SSL_CTX_get_timeout(ctx) == old_timeout);
  REQUIRE(!SSL_set_min_proto_version(ssl.get(), 0xffff));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_UNKNOWN_SSL_VERSION);
  REQUIRE(!SSL_set_max_proto_version(ssl.get(), 0xffff));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_UNKNOWN_SSL_VERSION);
  const uint16_t sigalgs[] = {SSL_SIGN_ML_DSA_65, SSL_SIGN_RSA_PKCS1_MD5_SHA1,
                              SSL_SIGN_ECDSA_SECP256R1_SHA256};
  REQUIRE(SSL_set_verify_algorithm_prefs(ssl.get(), sigalgs, 3));
  REQUIRE(!SSL_set_verify_algorithm_prefs(ssl.get(), sigalgs + 1, 1));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_INVALID_SIGNATURE_ALGORITHM);
  REQUIRE(!SSL_set_verify_algorithm_prefs(ssl.get(), unknown, 1));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_INVALID_SIGNATURE_ALGORITHM);
  REQUIRE(!SSL_set_verify_algorithm_prefs(ssl.get(), unknown, 2));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_DUPLICATE_SIGNATURE_ALGORITHM);
  auto &prefs = bssl::FromOpaque(ssl.get())->config->verify_sigalgs;
  REQUIRE(prefs.size() == 2 && prefs[0] == sigalgs[0] && prefs[1] == sigalgs[2]);
  REQUIRE(SSL_set_verify_algorithm_prefs(ssl.get(), nullptr, 0));
  REQUIRE(prefs.size() == 0);
  REQUIRE(ERR_get_error() == 0);

  const uint8_t invalid[] = {1};
  REQUIRE(!SSL_set_tlsext_host_name(ssl.get(), ""));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_SSL3_EXT_INVALID_SERVERNAME);
  REQUIRE(SSL_set_alpn_protos(ssl.get(), invalid, sizeof(invalid)) != 0);
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_INVALID_ALPN_PROTOCOL_LIST);
  REQUIRE(!SSL_set1_requested_trust_anchors(ssl.get(), invalid, sizeof(invalid)));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_INVALID_TRUST_ANCHOR_LIST);
  REQUIRE(!SSL_set_strict_cipher_list(ssl.get(), "[+AES128-SHA]"));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_UNEXPECTED_OPERATOR_IN_GROUP);
  REQUIRE(!SSL_set_strict_cipher_list(ssl.get(), "[AES128-SHA]:!kRSA"));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_MIXED_SPECIAL_OPERATOR_WITH_GROUPS);
  REQUIRE(!SSL_set_strict_cipher_list(ssl.get(), "ALL:UNKNOWN"));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_INVALID_COMMAND);
  REQUIRE(!SSL_set_strict_cipher_list(ssl.get(), "ALL:!ALL"));
  REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_NO_CIPHER_MATCH);
  REQUIRE(ERR_get_error() == 0);

  for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
    ssl.reset(SSL_new(ctx));
    REQUIRE(ssl);
    SSL_set_connect_state(ssl.get());
    SSL_set_cert_cb(ssl.get(), [](SSL *, void *) { return 0; }, nullptr);
    SSL_set_bio(ssl.get(), BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    auto *impl = bssl::FromOpaque(ssl.get());
    impl->s3->version = version;
    auto *hs = impl->s3->hs.get();
    hs->cert_request = true;
    // state_send_client_certificate in handshake_client.cc and tls13_client.cc.
    hs->state = 12;
    hs->tls13_state = 11;
    ERR_clear_error();
    alert = 0;
    auto result = version == TLS1_2_VERSION ? bssl::ssl_client_handshake(hs)
                                           : bssl::tls13_client_handshake(hs);
    REQUIRE(result == bssl::ssl_hs_error && alert == SSL_AD_INTERNAL_ERROR);
    REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_CERT_CB_ERROR);
    REQUIRE(ERR_get_error() == 0);
  }

  for (int mode : {0, 1, 2}) {
    ssl.reset(SSL_new(ctx));
    REQUIRE(ssl);
    SSL_set_connect_state(ssl.get());
    SSL_set_custom_verify(ssl.get(), SSL_VERIFY_PEER, [](SSL *, uint8_t *) {
      return ssl_verify_invalid;
    });
    SSL_set_bio(ssl.get(), BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    int ret = SSL_do_handshake(ssl.get());
    REQUIRE(ret < 0 && SSL_get_error(ssl.get(), ret) == SSL_ERROR_WANT_READ);
    auto *impl = bssl::FromOpaque(ssl.get());
    impl->s3->version = TLS1_3_VERSION;
    auto *hs = impl->s3->hs.get();
    REQUIRE(bssl::ssl_get_new_session(hs));
    ERR_clear_error();
    alert = 0;
    auto result = mode == 0 ? bssl::ssl_verify_peer_cert(hs)
                            : bssl::ssl_reverify_peer_cert(hs, mode == 1);
    REQUIRE(result == ssl_verify_invalid);
    REQUIRE(alert == (mode == 2 ? 0 : SSL_AD_CERTIFICATE_UNKNOWN));
    REQUIRE(ERR_GET_REASON(ERR_get_error()) == SSL_R_CERTIFICATE_VERIFY_FAILED);
    REQUIRE(ERR_get_error() == 0);
  }
}

static int run(SSL_CTX *ctx, int op, const std::vector<uint8_t>& data) {
  auto ssl = bssl::UniquePtr<SSL>(SSL_new(ctx));
  REQUIRE(ssl);
  SSL_set_connect_state(ssl.get());
  REQUIRE(SSL_set_tlsext_host_name(ssl.get(), "proxy.example"));
  static const uint16_t groups[] = {
      SSL_GROUP_X25519, SSL_GROUP_SECP256R1, SSL_GROUP_SECP384R1};
  REQUIRE(SSL_set1_group_ids(ssl.get(), groups, 3));
  REQUIRE(SSL_set1_client_key_shares(ssl.get(), groups, 1));
  static const uint8_t tcp_alpn[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  static const uint8_t quic_alpn[] = {2, 'h', '3'};
  if (op == 'Q') {
    static const SSL_QUIC_METHOD method = {
        nullptr, nullptr,
        [](SSL *, ssl_encryption_level_t, const uint8_t *, size_t) { return 1; },
        [](SSL *) { return 1; },
        [](SSL *, ssl_encryption_level_t, uint8_t code) {
          alert = code;
          return 1;
        }};
    REQUIRE(SSL_set_quic_method(ssl.get(), &method));
    const uint8_t params[] = {1};
    REQUIRE(SSL_set_quic_transport_params(ssl.get(), params, sizeof(params)));
  }
  const uint8_t *alpn = op == 'Q' ? quic_alpn : tcp_alpn;
  size_t len = op == 'Q' ? sizeof(quic_alpn) : sizeof(tcp_alpn);
  REQUIRE(SSL_set_alpn_protos(ssl.get(), alpn, len) == 0);
  SSL_set_alps_use_new_codepoint(ssl.get(), 1);
  REQUIRE(SSL_add_application_settings(ssl.get(), alpn + 1, 2, nullptr, 0));
  SSL_set_enable_ech_grease(ssl.get(), 1);
  SSL_enable_signed_cert_timestamps(ssl.get());
  SSL_enable_ocsp_stapling(ssl.get());
  static const uint8_t ids[] = {1,9};
  REQUIRE(SSL_set1_requested_trust_anchors(ssl.get(), ids, sizeof(ids)));
  SSL_set_options(ssl.get(), SSL_OP_LEGACY_SERVER_CONNECT);
  REQUIRE(SSL_set_strict_cipher_list(ssl.get(), "ALL:!aPSK:!ECDSA+SHA1:!3DES"));
  SSL_set_bio(ssl.get(), BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
  int ret = SSL_do_handshake(ssl.get());
  REQUIRE(ret < 0 && SSL_get_error(ssl.get(), ret) == SSL_ERROR_WANT_READ);

  auto *impl = bssl::FromOpaque(ssl.get());
  auto *hs = impl->s3->hs.get();
  bool ok = false;
  if (op == 'H') {
    // Use a predictable session ID to exercise HRR and echo checks. The
    // generated ClientHello and the transcript are otherwise untouched.
    REQUIRE(hs->session_id.size() == 32);
    memset(hs->session_id.data(), 0xa5, hs->session_id.size());
    BIO *bio = SSL_get_rbio(ssl.get());
    REQUIRE(BIO_write(bio, data.data(), data.size()) == int(data.size()));
    ret = SSL_do_handshake(ssl.get());
    ok = ret > 0 || SSL_get_error(ssl.get(), ret) == SSL_ERROR_WANT_READ;
  } else {
    const bool tls12 = op == 'e' || op == 'r';
    impl->s3->version = tls12 ? TLS1_2_VERSION : TLS1_3_VERSION;
    REQUIRE(bssl::ssl_get_new_session(hs));
    hs->new_cipher = SSL_get_cipher_by_value(tls12 ? 0xc02b : 0x1301);
    hs->new_session->cipher = hs->new_cipher;
    CBS body;
    CBS_init(&body, data.data(), data.size());
    if (op == 'e' || op == 'E' || op == 'Q') {
      ok = bssl::ssl_parse_serverhello_tlsext(hs, &body);
    } else if (op == 'C' || op == 'Z') {
      bssl::SSLMessage msg = {};
      msg.type = op == 'C' ? SSL3_MT_CERTIFICATE : SSL3_MT_COMPRESSED_CERTIFICATE;
      msg.body = body;
      ok = bssl::tls13_process_certificate(hs, msg, false);
    } else if (op == 'r' || op == 'R') {
      REQUIRE(hs->transcript.InitHash(impl->s3->version, hs->new_cipher));
      REQUIRE(bssl::tls_append_handshake_data(impl, data));
      // state_read_certificate_request in the two client state machines.
      hs->state = 10;
      hs->tls13_state = 4;
      auto result = tls12 ? bssl::ssl_client_handshake(hs)
                          : bssl::tls13_client_handshake(hs);
      REQUIRE(result == bssl::ssl_hs_error || result == bssl::ssl_hs_read_message);
      ok = result == bssl::ssl_hs_read_message;
    } else if (op == 'N') {
      uint8_t zeros[32] = {};
      REQUIRE(hs->new_session->secret.TryCopyFrom(zeros));
      impl->s3->established_session = std::move(hs->new_session);
      ok = bssl::tls13_create_session_with_ticket(impl, &body) != nullptr;
    } else {
      REQUIRE(false);
    }
  }
  return ok ? 0 : (alert == 0 ? 255 : alert);
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "--cipher-queries") == 0) {
    for (unsigned id = 0; id <= 0xffff; id++) {
      if (const SSL_CIPHER *cipher = SSL_get_cipher_by_value(id)) {
        printf("%04x %d %d\n", SSL_CIPHER_get_protocol_id(cipher),
               SSL_CIPHER_get_kx_nid(cipher), SSL_CIPHER_is_aead(cipher));
      }
    }
    return 0;
  }
  const bool reasons = argc == 2 && strcmp(argv[1], "--reasons") == 0;
  bssl::UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_with_buffers_method()));
  REQUIRE(ctx);
  REQUIRE(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION));
  REQUIRE(SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION));
  REQUIRE(SSL_CTX_add_cert_compression_alg(ctx.get(), 2, nullptr, decompress));
  SSL_CTX_set_msg_callback(ctx.get(), message);
  check_handshake_error_replay(ctx.get());
  check_config_shedding(ctx.get());
  check_false_start(ctx.get());
  check_connect_state(ctx.get());
  check_bio_retry(ctx.get());
  check_versions_and_signatures(ctx.get());
  check_config_and_verify_reasons(ctx.get());
  for (;;) {
    int op = getchar();
    if (op == EOF) return 0;
    uint8_t size[4];
    REQUIRE(fread(size,1,4,stdin) == 4);
    size_t len = 0;
    for (uint8_t b : size) len = (len << 8) | b;
    REQUIRE(len <= 0x20000);
    std::vector<uint8_t> data(len);
    REQUIRE(fread(data.data(),1,len,stdin) == len);
    ERR_clear_error();
    alert = 0;
    putchar(run(ctx.get(), op, data));
    if (reasons) {
      // Preserve the order of SSL reasons, excluding diagnostics from
      // separately implemented primitive and ASN.1 libraries.
      while (uint32_t packed = ERR_get_error()) {
        if (ERR_GET_LIB(packed) == ERR_LIB_SSL) {
          uint16_t reason = ERR_GET_REASON(packed);
          putchar(reason >> 8);
          putchar(reason & 0xff);
        }
      }
      putchar(0);
      putchar(0);
    }
    fflush(stdout);
  }
}
