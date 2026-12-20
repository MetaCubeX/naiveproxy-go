// Test-only adapters for Chromium's extracted net/cert implementations.
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <vector>
#include <openssl/pool.h>
#include <openssl/bytestring.h>
#include <openssl/pkcs7.h>
#include <openssl/sha2.h>
#include "pki/pem.h"
#define NOTREACHED() if (false) std::cerr

namespace base {
template<class T> using span=bssl::Span<T>;
std::string_view as_string_view(span<const uint8_t> b) {
 return {reinterpret_cast<const char*>(b.data()), b.size()};
}
span<const uint8_t> as_byte_span(std::string_view s) {
 return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}
}
#define FROM_HERE 0
namespace crypto { struct OpenSSLErrStackTracer {explicit OpenSSLErrStackTracer(int){}}; }
template<class T>using scoped_refptr=bssl::UniquePtr<CRYPTO_BUFFER>;
using CertificateList = std::vector<bssl::UniquePtr<CRYPTO_BUFFER>>;

#include "pki/encode_values.h"
#include "pki/parse_certificate.h"
#include "pki/parse_name.h"
#include "pki/signature_algorithm.h"

namespace x509_util {
CRYPTO_BUFFER_POOL* GetBufferPool(){return nullptr;}
bssl::UniquePtr<CRYPTO_BUFFER> CreateCryptoBuffer(base::span<const uint8_t> data) {
 return bssl::UniquePtr<CRYPTO_BUFFER>(CRYPTO_BUFFER_new(data.data(),data.size(),nullptr));
}
bssl::Span<const uint8_t> CryptoBufferAsSpan(const CRYPTO_BUFFER* b) {
  return {CRYPTO_BUFFER_data(b), CRYPTO_BUFFER_len(b)};
}
}

bool GeneralizedTimeToTime(const bssl::der::GeneralizedTime& t, int64_t* out) {
  return bssl::der::GeneralizedTimeToPosixTime(t, out);
}

struct CertPrincipal {
  enum class PrintableStringHandling { kDefault, kAsUTF8Hack };
  bool ParseDistinguishedName(bssl::der::Input, PrintableStringHandling);
  std::string GetDisplayName() const;
  std::string common_name, locality_name, state_or_province_name, country_name;
  std::vector<std::string> organization_names, organization_unit_names;
};

struct X509Certificate {
 enum Format {
  FORMAT_SINGLE_CERTIFICATE=1, FORMAT_PEM_CERT_SEQUENCE=2, FORMAT_PKCS7=4, FORMAT_AUTO=7
 };
 static CertificateList CreateCertificateListFromBytes(base::span<const uint8_t>,int);
 static CertificateList CreateCertBuffersFromBytes(base::span<const uint8_t>,Format);
 static bssl::UniquePtr<CRYPTO_BUFFER> CreateFromBuffer(bssl::UniquePtr<CRYPTO_BUFFER> buf,CertificateList) {
  ParsedFields fields;
  if (!fields.Initialize(buf.get(),{})) return nullptr;
  return buf;
 }
  struct UnsafeCreateOptions { bool printable_string_is_utf8 = false; };
  struct ParsedFields {
    bool Initialize(const CRYPTO_BUFFER*, UnsafeCreateOptions);
    CertPrincipal subject_, issuer_;
    int64_t valid_start_, valid_expiry_;
    bssl::der::Input serial_number_;
    std::optional<bssl::SignatureAlgorithm> signature_algorithm_;
  };
};

constexpr X509Certificate::Format kFormatDecodePriority[]={
 X509Certificate::FORMAT_SINGLE_CERTIFICATE, X509Certificate::FORMAT_PKCS7
};
constexpr char kPKCS7Header[]="PKCS7";
constexpr char kCertificateHeader[]="CERTIFICATE";
#include "x509.inc"

template <typename T>
void Hex(const T& value) {
  static const char digits[] = "0123456789abcdef";
  for (uint8_t c : value) {
    std::cout << digits[c >> 4] << digits[c & 15];
  }
  std::cout << '|';
}

void Print(const CertPrincipal& p) {
  Hex(p.common_name);
  Hex(p.locality_name);
  Hex(p.state_or_province_name);
  Hex(p.country_name);
  for (const auto& s : p.organization_names) Hex(s);
  std::cout << '/';
  for (const auto& s : p.organization_unit_names) Hex(s);
  std::cout << '/';
  Hex(p.GetDisplayName());
}

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty() || line.size() % 2 != 1) return 1;
    std::string input;
    for (size_t i = 1; i < line.size(); i += 2) {
      input.push_back(static_cast<char>(std::stoi(line.substr(i, 2), nullptr, 16)));
    }
    if (line[0] == 'L') {
      auto list=X509Certificate::CreateCertificateListFromBytes(base::as_byte_span(input),X509Certificate::FORMAT_AUTO);
      for(const auto& cert : list){
        uint8_t hash[32];
        SHA256(CRYPTO_BUFFER_data(cert.get()),CRYPTO_BUFFER_len(cert.get()),hash);
        Hex(hash);
      }
    } else if (line[0] == 'C') {
      bssl::UniquePtr<CRYPTO_BUFFER> b(CRYPTO_BUFFER_new(
          reinterpret_cast<const uint8_t*>(input.data()), input.size(), nullptr));
      X509Certificate::ParsedFields f;
      if (!b || !f.Initialize(b.get(), {})) {
        std::cout << "-\n";
        continue;
      }
      Print(f.subject_);
      Print(f.issuer_);
      std::cout << f.valid_start_ << '|' << f.valid_expiry_ << '|';
      Hex(f.serial_number_);
      std::cout << (f.signature_algorithm_ ? int(*f.signature_algorithm_) : -1);
    } else {
      CertPrincipal p;
      using Mode = CertPrincipal::PrintableStringHandling;
      if (!p.ParseDistinguishedName(bssl::der::Input(input),
                                    line[0] == 'N' ? Mode::kDefault : Mode::kAsUTF8Hack)) {
        std::cout << "-\n";
        continue;
      }
      Print(p);
    }
    std::cout << '\n';
  }
}
