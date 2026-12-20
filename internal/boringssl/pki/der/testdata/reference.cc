// Only linked into the test executable. See tools/upstream/reference/boringssl.py.
#include "pki/parser.h"
#include "pki/parse_values.h"
#include <iostream>
#include <vector>
#include <string>

using namespace bssl::der;

template <typename T>
static void dump(const T &xs) {
  const char *digits = "0123456789abcdef";
  for (unsigned char x : xs) std::cout << digits[x >> 4] << digits[x & 15];
  std::cout << ';';
}

static void test(Input data) {
  bool b = false;
  bool ok = ParseBool(data,&b);
  std::cout << ok << b;
  ok = ParseBoolRelaxed(data,&b);
  std::cout << ok << b;
  ok = IsValidInteger(data,&b);
  std::cout << ok << b << ';';
  uint64_t u = 37;
  uint8_t v = 39;
  ok = ParseUint64(data,&u);
  std::cout << ok << ',' << u << ';';
  ok = ParseUint8(data,&v);
  std::cout << ok << ',' << unsigned(v) << ';';
  auto bitstring = ParseBitString(data);
  std::cout << bool(bitstring);
  if (bitstring) {
    std::cout << unsigned(bitstring->unused_bits());
    for (int i = 0; i < 17; i++) std::cout << bitstring->AssertsBit(i);
  }
  std::cout << ';';
  for (auto fn : {ParseUTCTime,ParseGeneralizedTime}) {
    GeneralizedTime t = {};
    std::cout << fn(data,&t) << ',' << t.year << ',' << unsigned(t.month) << ','
              << unsigned(t.day) << ',' << unsigned(t.hours) << ',' << unsigned(t.minutes)
              << ',' << unsigned(t.seconds) << ',' << t.InUTCTimeRange() << ';';
  }
  for (auto fn : {ParseIA5String, ParseVisibleString, ParsePrintableString,
                  ParseTeletexStringAsLatin1, ParseUniversalString, ParseBmpString}) {
    std::string s = "?";
    std::cout << fn(data,&s);
    dump(s);
  }
  for (int i = 0; i < 5; i++) {
    Parser p(data);
    Input out;
    bool present = false;
    CBS_ASN1_TAG tag = 0;
    switch (i) {
      case 0: ok = p.PeekTagAndValue(&tag,&out); break;
      case 1: ok = p.ReadTag(CBS_ASN1_INTEGER,&out); break;
      case 2: ok = p.ReadOptionalTag(CBS_ASN1_INTEGER,&out,&present); break;
      case 3: ok = p.ReadRawTLV(&out); break;
      case 4: ok = p.ReadTagAndValue(&tag,&out); break;
    }
    std::cout << ok << present << ',' << tag << ',' << p.RemainingBytes().size() << ',';
    dump(out);
    bool advanced = p.Advance();
    std::cout << advanced << ',' << p.RemainingBytes().size() << ';';
  }
  std::cout << '\n';
}

int main() {
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);
  std::string s;
  while (std::cin >> s) {
    std::vector<uint8_t> data;
    for (size_t i=1; i<s.size(); i+=2)
      data.push_back(std::stoul(s.substr(i,2),nullptr,16));
    test(Input(data.data(),data.size()));
  }
}
