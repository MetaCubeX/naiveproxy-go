// Test-only oracle. Link against the unmodified pinned BoringSSL libcrypto.a.
#include <openssl/bytestring.h>
#include <openssl/mem.h>
#include <openssl/posix_time.h>
#include "crypto/bytestring/internal.h"
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

static std::string hex(const uint8_t *data, size_t len) {
  const char *digits = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < len; i++) {
    s.push_back(digits[data[i] >> 4]);
    s.push_back(digits[data[i] & 15]);
  }
  return s;
}

static void test(const std::vector<uint8_t> &data, uint64_t v) {
  CBS in, c, out;
  CBS_init(&in, data.data(), data.size());
  auto scalar = [&](int ok, uint64_t val) {
    std::cout << ok << ',' << CBS_len(&c) << ',' << val << ';';
  };
  auto block = [&](int ok) {
    std::cout << ok << ',' << CBS_len(&c) << ','
              << hex(CBS_data(&out), CBS_len(&out)) << ';';
  };
#define SCALAR(fn, type) do { c = in; type u = 41; int r = fn(&c, &u); scalar(r,u); } while (0)
  SCALAR(CBS_get_u8, uint8_t);
  SCALAR(CBS_get_u16, uint16_t);
  SCALAR(CBS_get_u16le, uint16_t);
  SCALAR(CBS_get_u24, uint32_t);
  SCALAR(CBS_get_u32, uint32_t);
  SCALAR(CBS_get_u32le, uint32_t);
  SCALAR(CBS_get_u48, uint64_t);
  SCALAR(CBS_get_u64, uint64_t);
  SCALAR(CBS_get_u64le, uint64_t);
  SCALAR(CBS_get_last_u8, uint8_t);
  SCALAR(CBS_get_u64_decimal, uint64_t);
  SCALAR(CBS_get_asn1_oid_component, uint64_t);
  SCALAR(CBS_get_asn1_uint64, uint64_t);
  SCALAR(CBS_get_asn1_int64, int64_t);
  SCALAR(CBS_get_utf8, uint32_t);
  SCALAR(CBS_get_latin1, uint32_t);
  SCALAR(CBS_get_ucs2_be, uint32_t);
  SCALAR(CBS_get_utf32_be, uint32_t);
#undef SCALAR
#define BLOCK(expr) do { c = in; CBS_init(&out, nullptr, 0); block(expr); } while (0)
  BLOCK(CBS_get_u8_length_prefixed(&c, &out));
  BLOCK(CBS_get_u16_length_prefixed(&c, &out));
  BLOCK(CBS_get_u24_length_prefixed(&c, &out));
  BLOCK(CBS_get_until_first(&c, &out, 0));
  BLOCK(CBS_get_until_first_of(&c, &out, "09.a"));
  BLOCK(CBS_get_until_first_not_of(&c, &out, "09.a"));
  BLOCK(CBS_get_asn1(&c, &out, CBS_ASN1_INTEGER));
  BLOCK(CBS_get_asn1_element(&c, &out, CBS_ASN1_SEQUENCE));
  for (int is_ber : {0,1}) {
    CBS_ASN1_TAG tag = 0;
    size_t hdr = 0;
    int found = 0, indefinite = 0;
    BLOCK(is_ber ? CBS_get_any_ber_asn1_element(&c,&out,&tag,&hdr,&found,&indefinite)
                 : CBS_get_any_asn1_element(&c,&out,&tag,&hdr));
    std::cout << tag << ',' << hdr << ',' << found << ',' << indefinite << ';';
  }
  uint8_t *storage = nullptr;
  BLOCK(bssl::CBS_asn1_ber_to_der(&c, &out, &storage));
  OPENSSL_free(storage);
  storage = nullptr;
  BLOCK(bssl::CBS_get_asn1_implicit_string(&c, &out, &storage,
                                          CBS_ASN1_CONTEXT_SPECIFIC, CBS_ASN1_OCTETSTRING));
  OPENSSL_free(storage);
  int present = 0;
  BLOCK(CBS_get_optional_asn1_octet_string(&c, &out, &present, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED));
  std::cout << present << ';';
#undef BLOCK
  c = in;
  int val = 0;
  int ok = CBS_get_asn1_bool(&c, &val);
  scalar(ok, val);
  c = in;
  uint64_t u = 0;
  ok = CBS_get_optional_asn1_uint64(&c, &u, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED, 42);
  scalar(ok, u);
  c = in;
  val = 0;
  ok = CBS_get_optional_asn1_bool(&c, &val, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED, 1);
  scalar(ok, val);
  std::cout << CBS_peek_any_asn1_tag(&in) << ',' << CBS_contains_zero_byte(&in)
            << CBS_is_valid_asn1_integer(&in, nullptr) << CBS_is_unsigned_asn1_integer(&in)
            << CBS_is_valid_asn1_oid(&in) << CBS_is_valid_asn1_bitstring(&in)
            << CBS_asn1_bitstring_has_bit(&in, v % 32) << ';';
  for (char *s : {CBS_asn1_oid_to_text(&in), CBS_asn1_relative_oid_to_text(&in)}) {
    std::cout << (s ? s : "-") << ';';
    OPENSSL_free(s);
  }
  for (int flags = 0; flags < 4; flags++) {
    struct tm t = {};
    int64_t epoch = 0;
    ok = flags & 2 ? CBS_parse_generalized_time(&in, &t, flags & 1)
                   : CBS_parse_utc_time(&in, &t, flags & 1);
    if (ok) OPENSSL_tm_to_posix(&t, &epoch);
    std::cout << ok << ',' << epoch << ';';
  }
  for (int mode = 0; mode < 10; mode++) {
    CBB b, child, nested;
    uint8_t buf[320] = {};
    if (mode == 1) CBB_init_fixed(&b,buf,v % sizeof(buf));
    else CBB_init(&b, 1);
    const char *text = reinterpret_cast<const char *>(data.data());
    switch (mode) {
      case 0: case 1:
        ok = CBB_add_u24_length_prefixed(&b, &child) &&
             CBB_add_asn1(&child, &nested, CBS_ASN1_CONTEXT_SPECIFIC | (v & CBS_ASN1_TAG_NUMBER_MASK)) &&
             CBB_add_bytes(&nested, data.data(), data.size()) &&
             CBB_add_asn1_int64(&child, int64_t(v)) &&
             CBB_add_asn1_uint64(&child, v) &&
             CBB_add_asn1_bool(&b, v & 1);
        break;
      case 2: ok = CBB_add_asn1_oid_from_text(&b, text, data.size()); break;
      case 3: ok = CBB_add_asn1_relative_oid_from_text(&b, text, data.size()); break;
      case 4: ok = CBB_add_u8_length_prefixed(&b,&child) &&
                   CBB_add_bytes(&child,data.data(),data.size()); break;
      case 5: ok = CBB_add_bytes(&b,data.data(),data.size()) && CBB_flush_asn1_set_of(&b); break;
      case 6: ok = CBB_add_utf8(&b,v) && CBB_add_ucs2_be(&b,v) && CBB_add_utf32_be(&b,v); break;
      case 7: ok = CBB_add_asn1_oid_component(&b,v) && CBB_add_u16le(&b,v) &&
                   CBB_add_u32le(&b,v) && CBB_add_u64le(&b,v) &&
                   CBB_add_u48(&b,v & 0xffffffffffffULL) && CBB_add_u24(&b,v & 0xffffff); break;
      case 8: ok = CBB_add_u24(&b,v); break;
      case 9: ok = CBB_add_utf8(&b,v); break;
    }
    uint8_t *result = nullptr;
    size_t len = 0;
    int finished = CBB_finish(&b, &result, &len);
    std::cout << ok << ',' << finished << ',' << hex(result,len) << ';';
    if (finished && mode != 1) OPENSSL_free(result);
    CBB_cleanup(&b);
  }
  CBB b, child;
  uint8_t *reserved = nullptr;
  CBB_init(&b, 0);
  CBB_add_u16_length_prefixed(&b, &child);
  CBB_add_bytes(&child,data.data(),data.size());
  CBB_discard_child(&b);
  CBB_add_u16_length_prefixed(&b, &child);
  CBB_reserve(&child, &reserved, 8);
  for (int i=0; i<8; i++) reserved[i] = uint8_t(v >> (8*i));
  CBB_did_write(&child, 8);
  CBB_discard(&child, 3);
  CBB_add_zeros(&child, 3);
  CBB_add_latin1(&child, uint32_t(v));
  CBB_add_asn1_octet_string(&child, data.data(), data.size());
  uint8_t *der = nullptr;
  int n = bssl::CBB_finish_i2d(&b, &der);
  std::cout << n << ',' << hex(der,n < 0 ? 0 : n) << ';';
  OPENSSL_free(der);
  CBB_cleanup(&b);
  std::cout << '\n';
}

int main() {
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);
  uint64_t v;
  std::string s;
  while (std::cin >> v >> s) {
    std::vector<uint8_t> data;
    for (size_t i = 1; i < s.size(); i += 2)
      data.push_back(std::stoul(s.substr(i,2),nullptr,16));
    test(data,v);
  }
  return 0;
}
