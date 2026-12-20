// Test-only adapter for the locked BoringSSL sources.
#include <openssl/aead.h>
#include <openssl/chacha.h>
#include <openssl/hkdf.h>
#include <openssl/mlkem.h>
#include <openssl/poly1305.h>
#include <openssl/tls_prf.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include "crypto/fipsmodule/bcm_interface.h"
#include "crypto/fipsmodule/tls/internal.h"
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <vector>

using namespace bssl;

static void read_bytes(uint8_t *out, size_t n) {
  if (fread(out, 1, n, stdin) != n) abort();
}
static std::vector<uint8_t> read_vec() {
  uint8_t size[2];
  read_bytes(size, 2);
  std::vector<uint8_t> v((size[0] << 8) + size[1]);
  read_bytes(v.data(), v.size());
  return v;
}
static void emit(const uint8_t *in, size_t n) {
  if (fwrite(in, 1, n, stdout) != n) abort();
}

int main() {
  for (int op; (op=getchar()) != EOF;) {
    if (op == 'M') {
      uint8_t seed[MLKEM_SEED_BYTES], entropy[BCM_MLKEM_ENCAP_ENTROPY];
      read_bytes(seed, sizeof(seed));
      read_bytes(entropy, sizeof(entropy));
      MLKEM768_private_key priv;
      uint8_t pub[MLKEM768_PUBLIC_KEY_BYTES], ct[MLKEM768_CIPHERTEXT_BYTES];
      uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
      BCM_mlkem768_generate_key_external_seed(pub, &priv, seed);
      emit(pub, sizeof(pub));
      BCM_mlkem768_encap_external_entropy(ct, secret, BCM_mlkem768_public_of_private(&priv), entropy);
      emit(ct, sizeof(ct));
      emit(secret, sizeof(secret));
      if (!MLKEM768_decap(secret, ct, sizeof(ct), &priv)) abort();
      emit(secret, sizeof(secret));
      ct[((entropy[0] << 8) + entropy[1]) % sizeof(ct)] ^= 1;
      if (!MLKEM768_decap(secret, ct, sizeof(ct), &priv)) abort();
      emit(secret, sizeof(secret));
    } else if (op == 'C') {
      uint8_t key[32], nonce[12], mac[16];
      read_bytes(key, sizeof(key));
      read_bytes(nonce, sizeof(nonce));
      auto ad=read_vec(), msg=read_vec();
      std::vector<uint8_t> out(msg.size()+16);
      CRYPTO_chacha_20(out.data(), msg.data(), msg.size(), key, nonce, 0xfefdfcfb);
      emit(out.data(), msg.size());
      poly1305_state p;
      CRYPTO_poly1305_init(&p, key);
      CRYPTO_poly1305_update(&p, ad.data(), ad.size());
      CRYPTO_poly1305_update(&p, msg.data(), msg.size());
      CRYPTO_poly1305_finish(&p, mac);
      emit(mac, sizeof(mac));
      UniquePtr<EVP_AEAD_CTX> aead(EVP_AEAD_CTX_new(EVP_aead_chacha20_poly1305(), key, 32, 16));
      size_t n;
      if (!aead || !EVP_AEAD_CTX_seal(aead.get(), out.data(), &n, out.size(),
          nonce, sizeof(nonce), msg.data(), msg.size(), ad.data(), ad.size())) abort();
      emit(out.data(), n);
    } else if (op == 'B') {
      auto key=read_vec(), iv=read_vec(), ad=read_vec(), in=read_vec();
      const EVP_AEAD *aead=key.size()==36 ? EVP_aead_aes_128_cbc_sha1_tls() : EVP_aead_aes_256_cbc_sha1_tls();
      ScopedEVP_AEAD_CTX enc;
      if (!EVP_AEAD_CTX_init_with_direction(enc.get(), aead, key.data(), key.size(), 0, evp_aead_seal)) abort();
      std::vector<uint8_t> out(in.size()), tag(EVP_AEAD_max_overhead(aead));
      size_t n;
      if (!EVP_AEAD_CTX_seal_scatter(enc.get(), out.data(), tag.data(), &n, tag.size(),
                                     iv.data(), iv.size(), in.data(), in.size(),
                                     nullptr, 0, ad.data(), ad.size())) abort();
      out.insert(out.end(), tag.begin(), tag.begin() + n);
      emit(out.data(), out.size());

      ScopedEVP_AEAD_CTX dec;
      if (!EVP_AEAD_CTX_init_with_direction(dec.get(), aead, key.data(), key.size(), 0, evp_aead_open)) abort();
      auto buf = out;
      if (!EVP_AEAD_CTX_open(dec.get(), buf.data(), &n, buf.size(), iv.data(), iv.size(),
                             buf.data(), buf.size(), ad.data(), ad.size()) ||
          n != in.size() || !std::equal(in.begin(), in.end(), buf.begin())) abort();
      // EVP_AEAD_CTX_open clears the entire output on a truncated block.
      out.pop_back();
      if (EVP_AEAD_CTX_open(dec.get(), out.data(), &n, out.size(), iv.data(), iv.size(),
                            out.data(), out.size(), ad.data(), ad.size()) || n != 0 ||
          !std::all_of(out.begin(), out.end(), [](uint8_t b) { return b == 0; })) abort();
      ERR_clear_error();
    } else if (op == 'K') {
      auto secret=read_vec(), salt=read_vec(), info=read_vec();
      uint8_t size[2];
      read_bytes(size, 2);
      std::vector<uint8_t> out((size[0] << 8) + size[1]);
      const EVP_MD *md = getchar() ? EVP_sha384() : EVP_sha256();
      uint8_t prk[EVP_MAX_MD_SIZE]; size_t len;
      if (!HKDF_extract(prk, &len, md, secret.data(), secret.size(), salt.data(), salt.size())) abort();
      emit(prk, len);
      if (!HKDF_expand(out.data(), out.size(), md, prk, len, info.data(), info.size())) abort();
      emit(out.data(), out.size());
      static const uint8_t label[]="c hs traffic";
      if (!CRYPTO_tls13_hkdf_expand_label(out.data(), out.size(), md, secret.data(), secret.size(),
              label, sizeof(label)-1, info.data(), info.size())) abort();
      emit(out.data(), out.size());
      if (!CRYPTO_tls1_prf(md, out.data(), out.size(), secret.data(), secret.size(),
             label, sizeof(label)-1, salt.data(), salt.size(), info.data(), info.size())) abort();
      emit(out.data(), out.size());
    } else {
      abort();
    }
  }
}
