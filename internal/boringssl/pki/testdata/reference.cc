// Test-only adapter for the pinned BoringSSL. See tools/upstream/reference/boringssl.py.
#include <openssl/base64.h>
#include <openssl/digest.h>
#include <openssl/rsa.h>
#include <openssl/pool.h>
#include "crypto/fipsmodule/keccak/internal.h"
#include "pki/verify_signed_data.h"
#include "pki/simple_path_builder_delegate.h"
// Include the unmodified unit here to access its anonymous namespace helpers.
#include "pki/verify_certificate_chain.cc"
#include "pki/cert_errors.h"
#include "pki/common_cert_errors.h"
#include "pki/general_names.h"
#include "pki/name_constraints.h"
#include "pki/parse_name.h"
#include "pki/parsed_certificate.h"
#include "pki/pem.h"
#include "pki/string_util.h"
#include "pki/verify_name_match.h"
#include <algorithm>
#include <iostream>
#include <string>
#include <vector>

using namespace bssl;
using der::Input;

static void num(int64_t n) { std::cout << n << ';'; }

template <typename T> static void dump(const T &v) {
  const char *hex = "0123456789abcdef";
  for (unsigned char c : v) std::cout << hex[c >> 4] << hex[c & 15];
  std::cout << ';';
}
template <typename T> static void list(const std::vector<T> &v) {
  num(v.size());
  for (auto &x : v) dump(x);
}
template <typename T> static void opt(std::optional<T> value) {
  num(value ? int(*value) : -1);
}
static void input(const std::optional<Input> &s) {
  num(bool(s));
  if (s) dump(*s);
}
static void names(const GeneralNames &g) {
  num(g.present_name_types);
  list(g.other_names);
  list(g.rfc822_names);
  list(g.dns_names);
  list(g.x400_addresses);
  list(g.directory_names);
  list(g.edi_party_names);
  list(g.uniform_resource_identifiers);
  list(g.ip_addresses);
  list(g.registered_ids);
  num(g.ip_address_ranges.size());
  for (auto &pair : g.ip_address_ranges) {
    dump(pair.first);
    dump(pair.second);
  }
}

static void check_constraints(const NameConstraints &nc) {
  num(nc.constrained_name_types());
  names(nc.permitted_subtrees());
  names(nc.excluded_subtrees());
  for (auto name : {"", ".", "example.com", ".example.com", "A.Example.com.",
                    "badexample.com", "*.example.com", "a.b.example.com", "bad.example.com"})
    num(nc.IsPermittedDNSName(name));
  for (auto email : {"a@b", "x@@y", "@b", "Bad@example.com", "bad@example.com",
                     "me@foo.example.com", "a.b+tag@EXAMPLE.com", "x y@a"})
    for (bool flag : {false, true}) num(nc.IsPermittedRfc822Name(email, flag));
  uint8_t addresses[][4] = {{10,0,0,1}, {10,3,1,0}, {192,168,1,1}};
  for (auto &ip : addresses) num(nc.IsPermittedIP(Input(ip)));
  CertErrors errors;
  nc.IsPermittedCert({}, nullptr, &errors);
  dump(errors.ToDebugString());
}


static void public_key(Input data) {
  UniquePtr<EVP_PKEY> key;
  bool ok = ParsePublicKey(data, &key);
  num(ok);
  if (!ok) return;
  num(EVP_PKEY_id(key.get()));
  num(EVP_PKEY_size(key.get()));
  num(EVP_PKEY_bits(key.get()));
  if (EVP_PKEY_id(key.get()) == EVP_PKEY_RSA) {
    const RSA *rsa = EVP_PKEY_get0_RSA(key.get());
    num(RSA_bits(rsa));
    num(RSA_size(rsa));
  } else if (EVP_PKEY_id(key.get()) == EVP_PKEY_EC) {
    num(EVP_PKEY_get_ec_curve_nid(key.get()));
    num(EVP_PKEY_get_ec_point_conv_form(key.get()));
  }
  ScopedCBB b;
  if (!CBB_init(b.get(), 128) || !EVP_marshal_public_key(b.get(), key.get())) abort();
  dump(Input(CBB_data(b.get()), CBB_len(b.get())));
}

static void sponge(Input data) {
  for (auto config : {boringssl_sha3_256, boringssl_sha3_512, boringssl_shake128,
                      boringssl_shake256, boringssl_turboshake128, boringssl_turboshake256}) {
    size_t size = config == boringssl_sha3_256 ? 32 : config == boringssl_sha3_512 ? 64 : 345;
    std::vector<uint8_t> out(size);
    BORINGSSL_keccak_st state;
    BORINGSSL_keccak_init(&state, config);
    for (size_t pos = 0; pos < data.size(); pos += 71) {
      BORINGSSL_keccak_absorb(&state, data.data()+pos, std::min<size_t>(71, data.size()-pos));
    }
    if (size > 64) {
      BORINGSSL_keccak_squeeze(&state, out.data(), 137);
      BORINGSSL_keccak_squeeze(&state, out.data()+137, size-137);
    } else {
      BORINGSSL_keccak_squeeze(&state, out.data(), size);
    }
    dump(out);
  }
}

static void cert(Input data, bool allow) {
  ParseCertificateOptions options;
  options.allow_invalid_serial_numbers = allow;
  CertPathErrors errors;
  ParsedCertificateList chain;
  auto buf = UniquePtr<CRYPTO_BUFFER>(CRYPTO_BUFFER_new(data.data(), data.size(), nullptr));
  bool ok = ParsedCertificate::CreateAndAddToVector(std::move(buf), options, &chain,
                                                    errors.GetErrorsForCert(0));
  num(ok);
  dump(errors.ToDebugString(chain));
  if (!ok) return;
  auto &c = *chain[0];
  num(int(c.tbs().version));
  dump(c.tbs().serial_number);
  dump(c.tbs().spki_tlv);
  dump(c.signature_algorithm_tlv());
  num(c.signature_value().unused_bits());
  dump(c.signature_value().bytes());
  opt(c.signature_algorithm());
  dump(c.normalized_subject());
  dump(c.normalized_issuer());
  RDNSequence subject;
  std::string text;
  num(ParseName(c.subject_tlv(), &subject) && ConvertToRFC2253(subject, &text));
  dump(text);
  num(c.extensions().size());
  for (auto &pair : c.extensions()) {
    dump(pair.first);
    num(pair.second.critical);
    dump(pair.second.value);
  }
  num(c.has_basic_constraints());
  if (c.has_basic_constraints()) {
    auto &bc = c.basic_constraints();
    num(bc.is_ca);
    num(bc.has_path_len);
    if (bc.has_path_len) num(bc.path_len);
  }
  num(c.has_key_usage());
  if (c.has_key_usage()) {
    num(c.key_usage().unused_bits());
    dump(c.key_usage().bytes());
  }
  if (c.has_extended_key_usage()) list(c.extended_key_usage()); else num(0);
  if (c.has_subject_alt_names()) names(*c.subject_alt_names());
  if (c.has_name_constraints()) {
    const auto &nc = c.name_constraints();
    check_constraints(nc);
    CertErrors check;
    nc.IsPermittedCert(c.normalized_subject(), c.subject_alt_names(), &check);
    dump(check.ToDebugString());
  }
  list(c.ca_issuers_uris());
  list(c.ocsp_uris());
  if (c.has_policy_oids()) list(c.policy_oids()); else num(0);
  if (c.has_policy_constraints()) {
    opt(c.policy_constraints().require_explicit_policy);
    opt(c.policy_constraints().inhibit_policy_mapping);
  }
  if (c.has_policy_mappings()) {
    for (auto &m : c.policy_mappings()) {
      dump(m.issuer_domain_policy);
      dump(m.subject_domain_policy);
    }
  }
  opt(c.inhibit_any_policy());
  input(c.subject_key_identifier());
  if (auto &a = c.authority_key_identifier()) {
    input(a->key_identifier);
    input(a->authority_cert_issuer);
    input(a->authority_cert_serial_number);
  }
}

static void algorithm(Input data) {
  CBS cbs;
  CBS_init(&cbs, data.data(), data.size());
  int nid = EVP_parse_digest_algorithm_nid(&cbs);
  num(nid);
  num(CBS_len(&cbs));
  if (nid) {
    for (auto f : {EVP_marshal_digest_algorithm, EVP_marshal_digest_algorithm_no_params}) {
      ScopedCBB b;
      if (!CBB_init(b.get(), 0) || !f(b.get(), EVP_get_digestbynid(nid))) abort();
      dump(Input(CBB_data(b.get()), CBB_len(b.get())));
    }
  }
  DigestAlgorithm hash;
  if (ParseHashAlgorithm(data, &hash)) num(int(hash)); else num(-1);
  auto sig = ParseSignatureAlgorithm(data);
  opt(sig);
  if (sig) opt(GetTlsServerEndpointDigestAlgorithm(*sig));
}

static void base64(const std::string &s) {
  std::string text;
  num(string_util::Base64Encode(s, &text));
  dump(text);
  text.clear();
  num(string_util::Base64Decode(s, &text));
  dump(text);
  auto ptr = reinterpret_cast<const uint8_t *>(s.data());
  std::vector<uint8_t> tmp(2*s.size() + 128);
  int n = EVP_DecodeBlock(tmp.data(), ptr, s.size());
  num(n);
  if (n >= 0) dump(Input(tmp.data(), n));
  EVP_ENCODE_CTX *ctx = EVP_ENCODE_CTX_new();
  for (bool encode : {false, true}) {
    if (encode) EVP_EncodeInit(ctx); else EVP_DecodeInit(ctx);
    for (size_t off = 0; off < s.size(); off += 17) {
      size_t size = std::min<size_t>(17, s.size()-off);
      if (encode) EVP_EncodeUpdate(ctx, tmp.data(), &n, ptr+off, size);
      else num(EVP_DecodeUpdate(ctx, tmp.data(), &n, ptr+off, size));
      dump(Input(tmp.data(), n));
    }
    if (encode) EVP_EncodeFinal(ctx, tmp.data(), &n);
    else num(EVP_DecodeFinal(ctx, tmp.data(), &n));
    dump(Input(tmp.data(), n));
  }
  EVP_ENCODE_CTX_free(ctx);
  dump(PEMEncode(s, "CERTIFICATE"));
  auto one = PEMDecodeSingle(s, "CERTIFICATE");
  num(bool(one));
  if (one) dump(*one);
  std::string_view types[] = {"CERTIFICATE", "TEST"};
  for (auto &token : PEMDecode(s, types)) {
    dump(token.type);
    dump(token.data);
  }
}


struct TraceCache : SignatureVerifyCache {
  Value current = Value::kUnknown;
  std::string saved;
  void Store(const std::string &key, Value value) override {
    num(1);
    dump(key);
    num(int(value));
    saved = key;
    current = value;
  }
  Value Check(const std::string &key) override {
    num(2);
    dump(key);
    return key == saved ? current : Value::kUnknown;
  }
};

static void verify(Input data) {
  CBS cbs, spki, signature;
  uint8_t alg, unused;
  CBS_init(&cbs, data.data(), data.size());
  if (!CBS_get_u8(&cbs, &alg) || !CBS_get_u8(&cbs, &unused) ||
      !CBS_get_u16_length_prefixed(&cbs, &spki) ||
      !CBS_get_u16_length_prefixed(&cbs, &signature)) abort();
  der::BitString bits(Input(CBS_data(&signature), CBS_len(&signature)), unused);
  TraceCache cache;
  for (int i = 0; i < 2; i++) {
    bool ok = VerifySignedData(static_cast<SignatureAlgorithm>(alg),
                               Input(CBS_data(&cbs), CBS_len(&cbs)), bits,
                               Input(CBS_data(&spki), CBS_len(&spki)), &cache);
    num(ok);
  }
}

// This option generates a fresh corpus. Only public bytes go to stdout.
static void sign_fixture(int id, EVP_PKEY *key, const EVP_MD *md, bool wrong_salt = false) {
  const std::string message = "NaiveProxy BoringSSL signature test " + std::to_string(id);
  ScopedEVP_MD_CTX ctx;
  EVP_PKEY_CTX *pctx = nullptr;
  if (!EVP_DigestSignInit(ctx.get(), &pctx, md, nullptr, key)) abort();
  if (id >= 8 && id <= 10) {
    if (!EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) ||
        !EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, wrong_salt ? 8 : RSA_PSS_SALTLEN_DIGEST)) abort();
  }
  std::vector<uint8_t> sig(EVP_PKEY_size(key));
  size_t n = sig.size();
  if (!EVP_DigestSign(ctx.get(), sig.data(), &n, reinterpret_cast<const uint8_t *>(message.data()),
                      message.size())) abort();
  ScopedCBB b;
  CBB pub, bits;
  if (!CBB_init(b.get(), 0) || !CBB_add_u8(b.get(), id) || !CBB_add_u8(b.get(), 0) ||
      !CBB_add_u16_length_prefixed(b.get(), &pub) || !EVP_marshal_public_key(&pub, key) ||
      !CBB_add_u16_length_prefixed(b.get(), &bits) || !CBB_add_bytes(&bits, sig.data(), n) ||
      !CBB_add_bytes(b.get(), reinterpret_cast<const uint8_t *>(message.data()), message.size()) ||
      !CBB_flush(b.get())) abort();
  std::cout << (wrong_salt ? '-' : '+');
  dump(Input(CBB_data(b.get()), CBB_len(b.get())));
  std::cout << '\n';
}

static void fixtures() {
  UniquePtr<EVP_PKEY> rsa(EVP_PKEY_generate_from_alg(EVP_pkey_rsa()));
  if (!rsa) {
    UniquePtr<EVP_PKEY_CTX> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY *raw = nullptr;
    if (!ctx || !EVP_PKEY_keygen_init(ctx.get()) ||
        !EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 2048) ||
        !EVP_PKEY_keygen(ctx.get(), &raw)) abort();
    rsa.reset(raw);
  }
  const EVP_MD *mds[] = {EVP_sha1(), EVP_sha256(), EVP_sha384(), EVP_sha512()};
  for (int i = 0; i < 4; i++) sign_fixture(i, rsa.get(), mds[i]);
  for (auto alg : {EVP_pkey_ec_p256(), EVP_pkey_ec_p384(), EVP_pkey_ec_p521()}) {
    UniquePtr<EVP_PKEY> key(EVP_PKEY_generate_from_alg(alg));
    if (!key) abort();
    for (int i = 0; i < 4; i++) sign_fixture(4+i, key.get(), mds[i]);
  }
  for (int i = 0; i < 3; i++) {
    sign_fixture(8+i, rsa.get(), mds[i+1]);
    sign_fixture(8+i, rsa.get(), mds[i+1], true);
  }
  int id = 12;
  for (auto alg : {EVP_pkey_ml_dsa_44(), EVP_pkey_ml_dsa_65(), EVP_pkey_ml_dsa_87()}) {
    UniquePtr<EVP_PKEY> key(EVP_PKEY_generate_from_alg(alg));
    if (!key) abort();
    sign_fixture(id++, key.get(), nullptr);
  }
}

static void policy(Input data) {
  ParseCertificateOptions options;
  options.allow_invalid_serial_numbers = true;
  auto buf = UniquePtr<CRYPTO_BUFFER>(CRYPTO_BUFFER_new(data.data(), data.size(), nullptr));
  auto cert = ParsedCertificate::Create(std::move(buf), options, nullptr);
  num(bool(cert));
  if (!cert) return;
  CertErrors errors;
  num(IsSelfIssued(*cert));
  num(VerifyCertificateIsSelfSigned(*cert, nullptr, &errors));
  num(VerifySignatureAlgorithmsMatch(*cert, &errors));
  for (auto time : {cert->tbs().validity_not_before, cert->tbs().validity_not_after,
                    der::GeneralizedTime{2026, 12, 18, 0, 0, 0}}) {
    VerifyTimeValidity(*cert, time, &errors);
  }
  UniquePtr<EVP_PKEY> key;
  bool ok = ParsePublicKey(cert->tbs().spki_tlv, &key);
  num(ok);
  using Policy = SimplePathBuilderDelegate::DigestPolicy;
  for (auto mode : {Policy::kStrong, Policy::kWeakAllowSha1}) {
    SimplePathBuilderDelegate delegate(3072, mode);
    if (cert->signature_algorithm())
      num(delegate.IsSignatureAlgorithmAcceptable(*cert->signature_algorithm(), &errors));
    if (ok) num(delegate.IsPublicKeyAcceptable(key.get(), &errors));
  }
  dump(errors.ToDebugString());
  for (int i = 0; i <= int(KeyPurpose::C2PA_MANIFEST); i++) {
    auto purpose = static_cast<KeyPurpose>(i);
    CertErrors usage;
    VerifyNoUnconsumedCriticalExtensions(*cert, &usage, false, purpose);
    VerifyNoUnconsumedCriticalExtensions(*cert, &usage, true, purpose);
    VerifyExtendedKeyUsage(*cert, purpose, &usage, true, false);
    VerifyExtendedKeyUsage(*cert, purpose, &usage, false, true);
    VerifyExtendedKeyUsage(*cert, purpose, &usage, false, false);
    dump(usage.ToDebugString());
  }
}
#include "chain.inc"
#include "pki/ocsp.h"
static void ocsp(Input in) {
  CBS c, leaf, root;
  CBS_init(&c,in.data(),in.size());
  if (!CBS_get_u16_length_prefixed(&c,&leaf)||!CBS_get_u16_length_prefixed(&c,&root)) abort();
  auto parse=[](CBS &v) {
    return ParsedCertificate::Create(UniquePtr<CRYPTO_BUFFER>(CRYPTO_BUFFER_new(CBS_data(&v), CBS_len(&v),nullptr)),ParseCertificateOptions{},nullptr);
  };
  auto cert=parse(leaf), issuer=parse(root);
  if (!cert||!issuer) abort();
  std::vector<uint8_t> request;
  num(CreateOCSPRequest(cert.get(),issuer.get(),&request)); dump(request);
  dump(*CreateOCSPGetURL(cert.get(),issuer.get(),"http://a"));
  auto raw=std::string_view(reinterpret_cast<const char*>(CBS_data(&c)),CBS_len(&c));
  for (int age : {-1,0,86400}) {
    OCSPVerifyResult::ResponseStatus d;
    auto status=CheckOCSP(raw,cert.get(),issuer.get(),1767225600,
      age<0?std::nullopt:std::optional<int64_t>(age),&d);
    num(int(status)); num(int(d));
  }
}

static void test(char kind, const std::string &raw) {
  Input data(raw);
  CertErrors errors;
  switch (kind) {
    case 'X': case 'I': case 'T': chain(kind, data); return;
    case 'H': {
      for (auto md : {EVP_sha1(), EVP_sha224(), EVP_sha256(), EVP_sha384(),
                      EVP_sha512(), EVP_sha512_256()}) {
        uint8_t out[EVP_MAX_MD_SIZE];
        unsigned size;
        num(EVP_MD_size(md));
        if (!EVP_Digest(data.data(), data.size(), out, &size, md, nullptr)) abort();
        dump(Input(out, size));
        ScopedEVP_MD_CTX ctx;
        size_t split = data.size() / 2;
        if (!EVP_DigestInit(ctx.get(), md) ||
            !EVP_DigestUpdate(ctx.get(), data.data(), split) ||
            !EVP_DigestUpdate(ctx.get(), data.data() + split, data.size() - split) ||
            !EVP_DigestFinal(ctx.get(), out, &size)) abort();
        dump(Input(out, size));
      }
      return;
    }
    case 'J': {
      TreeHash hash;
      if (data.size() < hash.size()) abort();
      std::copy_n(data.data(), hash.size(), hash.begin());
      data = data.subspan(hash.size());
      auto buf = UniquePtr<CRYPTO_BUFFER>(CRYPTO_BUFFER_new(data.data(), data.size(), nullptr));
      auto cert = ParsedCertificate::Create(std::move(buf), ParseCertificateOptions{}, nullptr);
      num(bool(cert));
      if (cert) {
        const uint8_t id[] = {1, 2, 3};
        MTCAnchor anchor(id, SignatureAlgorithm::kEcdsaSha256, nullptr,
                         std::vector<LogTrustedSubtrees>{{1, {{{0, 1}, hash}}}});
        SimplePathBuilderDelegate delegate(2048, SimplePathBuilderDelegate::DigestPolicy::kStrong);
        num(VerifyMTC(*cert, &anchor, &delegate));
      }
      return;
    }
    case 'O': ocsp(data); return;
    case 'L': tree(data); return;
    case 'C': case 'c': cert(data, kind == 'c'); return;
    case 'D': policy(data); return;
    case 'V': verify(data); return;
    case 'K': public_key(data); return;
    case 'S': sponge(data); return;
    case 'A': algorithm(data); return;
    case 'B': base64(raw); return;
    case 'N': case 'n': {
      auto nc = NameConstraints::Create(data, kind == 'N', &errors);
      num(bool(nc));
      if (nc) check_constraints(*nc);
      break;
    }
    case 'P': {
      std::vector<PolicyInformation> policies;
      num(ParseCertificatePoliciesExtension(data, &policies, &errors));
      for (auto &policy : policies) {
        dump(policy.policy_oid);
        for (auto &q : policy.policy_qualifiers) {
          dump(q.qualifier_oid);
          dump(q.qualifier);
        }
      }
      std::vector<Input> oids;
      num(ParseCertificatePoliciesExtensionOids(data, true, &oids, &errors));
      list(oids);
      break;
    }
    case 'R': {
      std::vector<ParsedDistributionPoint> points;
      num(ParseCrlDistributionPoints(data, &points));
      num(points.size());
      for (auto &dp : points) {
        if (dp.distribution_point_fullname) names(*dp.distribution_point_fullname);
        input(dp.distribution_point_name_relative_to_crl_issuer);
        input(dp.reasons);
        input(dp.crl_issuer);
      }
      break;
    }
    case 'M': {
      std::string text, norm;
      RDNSequence seq;
      num(ParseNameValue(data, &seq) && ConvertToRFC2253(seq, &text));
      dump(text);
      bool ok = NormalizeName(data, &norm, &errors);
      num(ok);
      dump(norm);
      num(VerifyNameMatch(data, Input(norm)));
      num(VerifyNameInSubtree(data, Input(norm)));
      std::vector<std::string> emails;
      num(FindEmailAddressesInName(data, &emails));
      list(emails);
      break;
    }
    case 'G': {
      auto g = GeneralNames::Create(data, &errors);
      num(bool(g));
      if (g) names(*g);
      break;
    }
    default: abort();
  }
  dump(errors.ToDebugString());
}

int main(int argc, char **argv) {
  if (argc == 2 && std::string(argv[1]) == "--sign-fixtures") {
    fixtures();
    return 0;
  }
  std::string line;
  while (std::getline(std::cin, line)) {
    std::string data;
    for (size_t i = 1; i < line.size(); i += 2)
      data.push_back(char(std::stoi(line.substr(i, 2), nullptr, 16)));
    test(line.at(0), data);
    std::cout << '\n';
  }
}
