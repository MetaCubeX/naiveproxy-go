// Test-only TLS server linked to the pinned BoringSSL and Brotli sources.
// TCP uses a loopback listener. QUIC exchanges CRYPTO frames over pipes.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/hpke.h>
#include <openssl/mem.h>
#include <openssl/pool.h>
#include <openssl/ssl.h>
#include <brotli/encode.h>
#include "ssl/internal.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define REQUIRE(expr) do { if (!(expr)) {                                      \
  fprintf(stderr, "server.cc:%d: %s\n", __LINE__, #expr);                      \
  ERR_print_errors_fp(stderr); exit(1);                                         \
} } while (0)

static const char *protocol;
static const char *features;
static bool compressed;
static bool has(const char *flag) { return strstr(features, flag) != nullptr; }

// Publish only the serialized ECHConfigList to the client. BoringSSL owns
// the private key and independently reconstructs and verifies ClientHelloInner.
static void configure_ech(SSL_CTX *ctx) {
  bssl::ScopedEVP_HPKE_KEY key;
  REQUIRE(EVP_HPKE_KEY_generate(key.get(), EVP_hpke_x25519_hkdf_sha256()));
  bssl::UniquePtr<SSL_ECH_KEYS> keys(SSL_ECH_KEYS_new());
  uint8_t *config;
  size_t len;
  REQUIRE(SSL_marshal_ech_config(&config, &len, 7, key.get(), "cover.example", 64));
  REQUIRE(keys && SSL_ECH_KEYS_add(keys.get(), 1, config, len, key.get()));
  OPENSSL_free(config);
  REQUIRE(SSL_CTX_set1_ech_keys(ctx, keys.get()));
  REQUIRE(SSL_ECH_KEYS_marshal_retry_configs(keys.get(), &config, &len));
  REQUIRE(fwrite(config, 1, len, stdout) == len && fflush(stdout) == 0);
  OPENSSL_free(config);
}

static int select_alpn(SSL *, const uint8_t **out, uint8_t *out_len,
                       const uint8_t *in, unsigned in_len, void *) {
  CBS list, name;
  CBS_init(&list, in, in_len);
  while (CBS_len(&list) != 0) {
    if (!CBS_get_u8_length_prefixed(&list, &name)) return SSL_TLSEXT_ERR_ALERT_FATAL;
    if (CBS_mem_equal(&name, reinterpret_cast<const uint8_t *>(protocol), strlen(protocol)) ||
        (has("fallback") && CBS_mem_equal(&name, reinterpret_cast<const uint8_t *>("http/1.1"), 8))) {
      *out = CBS_data(&name);
      *out_len = CBS_len(&name);
      return SSL_TLSEXT_ERR_OK;
    }
  }
  return SSL_TLSEXT_ERR_NOACK;
}

static int compress(SSL *, CBB *out, const uint8_t *in, size_t len) {
  size_t n = BrotliEncoderMaxCompressedSize(len);
  std::vector<uint8_t> data(n);
  if (!BrotliEncoderCompress(6, 22, BROTLI_MODE_GENERIC, len, in, &n, data.data())) return 0;
  compressed = true;
  return CBB_add_bytes(out, data.data(), n);
}

static int frame(int tag, int level, uint16_t cipher, const uint8_t *p, size_t n) {
  putchar(tag); putchar(level);
  putchar(cipher >> 8); putchar(cipher);
  for (int i = 3; i >= 0; i--) putchar(n >> (8 * i));
  if (n != 0 && fwrite(p, 1, n, stdout) != n) return 0;
  return fflush(stdout) == 0;
}

static const SSL_QUIC_METHOD kQUICMethod = {
  [](SSL *, ssl_encryption_level_t level, const SSL_CIPHER *suite, const uint8_t *p, size_t n) {
    return frame('R', level, SSL_CIPHER_get_protocol_id(suite), p, n);
  },
  [](SSL *, ssl_encryption_level_t level, const SSL_CIPHER *suite, const uint8_t *p, size_t n) {
    return frame('W', level, SSL_CIPHER_get_protocol_id(suite), p, n);
  },
  [](SSL *, ssl_encryption_level_t level, const uint8_t *p, size_t n) {
    return frame('H', level, 0, p, n);
  },
  [](SSL *) { return 1; },
  [](SSL *, ssl_encryption_level_t level, uint8_t alert) {
    return frame('A', level, alert, nullptr, 0);
  },
};

static void quic_handshake(SSL *ssl, int index) {
  REQUIRE(SSL_set_quic_method(ssl, &kQUICMethod));
  // The CRYPTO-only peer does not exchange Initial packets. Use the
  // fixture connection ID for both the original destination and source.
  const uint8_t params[] = {
      0x04, 0x02, 0x60, 0x00,  // initial_max_data
      0x09, 0x01, 0x03,        // initial_max_streams_uni
      0x00, 8, 1, 2, 3, 4, 5, 6, 7, 8,
      0x0f, 8, 1, 2, 3, 4, 5, 6, 7, 8,
  };
  REQUIRE(SSL_set_quic_transport_params(ssl, params, sizeof(params)));
  if (has("early")) {
    SSL_set_early_data_enabled(ssl, !has("reject") || index == 0);
    REQUIRE(SSL_set_quic_early_data_context(ssl, params, sizeof(params)));
  }
  while (true) {
    int result = SSL_do_handshake(ssl);
    if (result == 1) {
      if (SSL_in_early_data(ssl)) continue;
      break;
    }
    REQUIRE(SSL_get_error(ssl, result) == SSL_ERROR_WANT_READ);
    REQUIRE(frame('N', SSL_quic_read_level(ssl), 0, nullptr, 0));
    uint8_t header[5];
    REQUIRE(fread(header, 1, sizeof(header), stdin) == sizeof(header));
    uint32_t len = 0;
    for (int i = 1; i < 5; ++i) len = (len << 8) + header[i];
    REQUIRE(len <= 1024 * 1024);
    std::vector<uint8_t> data(len);
    REQUIRE(fread(data.data(), 1, len, stdin) == len);
    REQUIRE(SSL_provide_quic_data(ssl, static_cast<ssl_encryption_level_t>(header[0]), data.data(), len));
  }
}

static int open_listener() {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  REQUIRE(fd >= 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);
  REQUIRE(listen(fd, 4) == 0);
  socklen_t len = sizeof(addr);
  REQUIRE(getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len) == 0);
  printf("%d\n", ntohs(addr.sin_port));
  fflush(stdout);
  return fd;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  REQUIRE(argc == 9);
  const uint16_t version = atoi(argv[3]) == 13 ? TLS1_3_VERSION : TLS1_2_VERSION;
  const uint16_t group = strtol(argv[4], nullptr, 0);
  const char *cipher = argv[5];
  protocol = argv[6];
  const bool quic = !strcmp(protocol, "h3");
  features = argv[7];
  const int count = atoi(argv[8]);
  bssl::UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_method()));
  REQUIRE(ctx);
  REQUIRE(SSL_CTX_set_min_proto_version(ctx.get(), version));
  REQUIRE(SSL_CTX_set_max_proto_version(ctx.get(), version));
  REQUIRE(SSL_CTX_use_certificate_chain_file(ctx.get(), argv[1]));
  REQUIRE(SSL_CTX_use_PrivateKey_file(ctx.get(), argv[2], SSL_FILETYPE_PEM));
  REQUIRE(SSL_CTX_check_private_key(ctx.get()));
  static const uint8_t sid[] = {1, 5, 4};
  REQUIRE(SSL_CTX_set_session_id_context(ctx.get(), sid, sizeof(sid)));
  SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_SERVER);
  if (group != 0) REQUIRE(SSL_CTX_set1_group_ids(ctx.get(), &group, 1));
  if (version == TLS1_2_VERSION && strcmp(cipher, "-")) REQUIRE(SSL_CTX_set_strict_cipher_list(ctx.get(), cipher));
  if (has("coalesce")) REQUIRE(SSL_CTX_set_num_tickets(ctx.get(), 0));
  if (has("sid")) SSL_CTX_set_options(ctx.get(), SSL_OP_NO_TICKET);
  if (has("status")) {
    const uint8_t try_later[] = {0x30, 0x03, 0x0a, 0x01, 0x03};
    const uint8_t scts[] = {0, 3, 0, 1, 1};
    REQUIRE(SSL_CTX_set_ocsp_response(ctx.get(), try_later, sizeof(try_later)));
    REQUIRE(SSL_CTX_set_signed_cert_timestamp_list(ctx.get(), scts, sizeof(scts)));
  }
  if (has("certreq")) SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
  if (has("canames")) {
    bssl::UniquePtr<STACK_OF(CRYPTO_BUFFER)> names(sk_CRYPTO_BUFFER_new_null());
    REQUIRE(names);
    for (uint8_t cn : {'A', 'B'}) {
      const uint8_t name[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 12, 1, cn};
      auto *der = CRYPTO_BUFFER_new(name, sizeof(name), nullptr);
      REQUIRE(der && sk_CRYPTO_BUFFER_push(names.get(), der));
    }
    SSL_CTX_set0_client_CAs(ctx.get(), names.release());
  }
  if (strcmp(protocol, "-")) SSL_CTX_set_alpn_select_cb(ctx.get(), select_alpn, nullptr);
  if (has("brotli")) REQUIRE(SSL_CTX_add_cert_compression_alg(ctx.get(), 2, compress, nullptr));
  if (has("ech")) configure_ech(ctx.get());
  int listener = quic ? -1 : open_listener();
  for (int i = 0; i < count; i++) {
    compressed = false;
    bssl::UniquePtr<SSL> ssl(SSL_new(ctx.get()));
    REQUIRE(ssl);
    SSL_set_accept_state(ssl.get());
    if (version == TLS1_3_VERSION && strcmp(cipher, "-")) {
      auto &list = bssl::FromOpaque(ssl.get())->config->tls13_cipher_list;
      const uint16_t suites[] = {uint16_t(strtol(cipher, nullptr, 0))};
      const bool in_group[] = {false};
      list.Reset();
      REQUIRE(list.Init(suites, in_group));
    }
    if (has("alps")) {
      static const uint8_t settings[] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
      SSL_set_alps_use_new_codepoint(ssl.get(), 1);
      REQUIRE(SSL_add_application_settings(ssl.get(), reinterpret_cast<const uint8_t *>(protocol),
                                           strlen(protocol), settings, sizeof(settings)));
    }
    int fd = -1;
    if (quic) {
      quic_handshake(ssl.get(), i);
    } else {
      fd = accept(listener, nullptr, nullptr);
      REQUIRE(fd >= 0);
      if (has("coalesce")) {
        // The socket test driver controls record delivery. Do not delay
        // its second short record while waiting for an unrelated TCP ACK.
        const int on = 1;
        REQUIRE(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) == 0);
      }
      REQUIRE(SSL_set_fd(ssl.get(), fd));
      const int result = SSL_accept(ssl.get());
      if (has("expect-failure") || (i > 0 && has("fail-resume"))) {
        REQUIRE(result <= 0);
        if (has("fail-resume")) REQUIRE(SSL_session_reused(ssl.get()));
        close(fd);
        ERR_clear_error();
        continue;
      }
      REQUIRE(result == 1);
      if (has("no-sni")) REQUIRE(SSL_get_servername(ssl.get(), TLSEXT_NAMETYPE_host_name) == nullptr);
    }
    if (has("ech-retry")) {
      // TLS 1.3 completes the outer handshake before the client reports
      // ECH rejection. No application bytes may precede the fatal alert.
      REQUIRE(!SSL_ech_accepted(ssl.get()));
      uint8_t byte;
      int n = SSL_read(ssl.get(), &byte, 1);
      REQUIRE(n < 0 && SSL_get_error(ssl.get(), n) == SSL_ERROR_SSL);
      REQUIRE(ERR_GET_REASON(ERR_peek_error()) == SSL_R_TLSV1_ALERT_ECH_REQUIRED);
      ERR_clear_error();
      close(fd);
      continue;
    }
    if (has("ech")) {
      REQUIRE(SSL_ech_accepted(ssl.get()));
      const char *name = SSL_get_servername(ssl.get(), TLSEXT_NAMETYPE_host_name);
      REQUIRE(name && !strcmp(name, "proxy.example"));
    }
    const uint16_t suite = SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(ssl.get()));
    const uint16_t gid = SSL_get_group_id(ssl.get());
    const uint8_t meta[] = {uint8_t(version >> 8), uint8_t(version), uint8_t(suite >> 8),
        uint8_t(suite), uint8_t(gid >> 8), uint8_t(gid), uint8_t(SSL_session_reused(ssl.get())),
        uint8_t(compressed), uint8_t(SSL_has_application_settings(ssl.get())),
        uint8_t(SSL_early_data_accepted(ssl.get()))};
    if (quic) {
      REQUIRE(frame('D', 0, 0, meta, sizeof(meta)));
    } else {
      if (has("update")) REQUIRE(SSL_key_update(ssl.get(), SSL_KEY_UPDATE_REQUESTED));
      REQUIRE(SSL_write(ssl.get(), meta, sizeof(meta)) == sizeof(meta));
      if (has("alert-source")) {
        int alert = getchar();
        REQUIRE(alert >= 0);
        if (alert) {
          REQUIRE(SSL_send_fatal_alert(ssl.get(), alert) == 1);
        } else {
          // The driver corrupts this record on the client side.
          REQUIRE(SSL_write(ssl.get(), "next", 4) == 4);
          uint8_t byte;
          int n = SSL_read(ssl.get(), &byte, 1);
          REQUIRE(n < 0 && SSL_get_error(ssl.get(), n) == SSL_ERROR_SSL);
          REQUIRE(ERR_GET_REASON(ERR_peek_error()) == SSL_R_SSLV3_ALERT_BAD_RECORD_MAC);
          ERR_clear_error();
        }
        close(fd);
        continue;
      }
      if (has("coalesce")) REQUIRE(SSL_write(ssl.get(), "next", 4) == 4);
      if (has("abort")) {
        // The client's transport is holding its first application write.
        // Disconnect must close TCP without submitting an alert or retry.
        uint8_t byte;
        REQUIRE(read(fd, &byte, 1) == 0);
        close(fd);
        continue;
      }
      uint8_t buf[16384];
      int n;
      while ((n = SSL_read(ssl.get(), buf, sizeof(buf))) > 0) {
        REQUIRE(SSL_write(ssl.get(), buf, n) == n);
      }
      REQUIRE(SSL_get_error(ssl.get(), n) == SSL_ERROR_ZERO_RETURN);
      SSL_shutdown(ssl.get());
      close(fd);
    }
  }
  if (listener >= 0) close(listener);
  return 0;
}
