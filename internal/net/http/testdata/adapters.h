#pragma once
// Test-only adapters for Chromium base services. The tokenizers, header
// storage, status parsing, enumeration, and encoders are built from source.
#include <algorithm>
#include <array>
#include <charconv>
#include <compare>
#include <iostream>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "../../base/testdata/reference_io.h"
#include "modp_b64.h"
#define NET_EXPORT
#define NET_EXPORT_PRIVATE
#define ALWAYS_INLINE
#define LIFETIME_BOUND
#define UNSAFE_TODO(...) __VA_ARGS__
#define HTTP_LWS " \t"
#define DCHECK(...) if(false) std::cerr
#define DCHECK_EQ(...) DCHECK(0)
#define DCHECK_LT(...) DCHECK(0)
#define DCHECK_LE(...) DCHECK(0)
#define CHECK(x) if(!(x)) std::abort(); else if(false) std::cerr
#define CHECK_LT(x,y) CHECK((x)<(y))
#define CHECK_GE(x,y) CHECK((x)>=(y))
#define CHECK_EQ(x,y) CHECK((x)==(y))
#define CHECK_LE(x,y) CHECK((x)<=(y))
#define DVLOG(...) DCHECK(0)
#define LOG(...) DCHECK(0)
#define NOTREACHED() std::abort()
namespace absl { template<class T,size_t> using InlinedVector=std::vector<T>; }
namespace base {
using std::span;
enum CompareCase{INSENSITIVE_ASCII};
enum {TRIM_WHITESPACE,SPLIT_WANT_NONEMPTY};
constexpr bool IsAsciiDigit(char c){return c>='0'&&c<='9';}
constexpr bool IsAsciiWhitespace(char c){return c==' '||(c>=9&&c<=13);}
std::string ToLowerASCII(std::string_view s){
 std::string r(s);
 for(auto& c:r)if(c>='A'&&c<='Z')c+=32;
 return r;
}
bool EqualsCaseInsensitiveASCII(std::string_view a,std::string_view b){
 return ToLowerASCII(a)==ToLowerASCII(b);
}
bool StartsWith(std::string_view a,std::string_view b,CompareCase){
 return EqualsCaseInsensitiveASCII(a.substr(0,b.size()),b);
}
void StrAppend(std::string* s,std::initializer_list<std::string_view> l){for(auto v:l)*s+=v;}
std::string StrCat(const std::vector<std::string_view>& v){std::string r;for(auto s:v)r+=s;return r;}
std::string_view as_string_view(span<const uint8_t> b){return {(const char*)b.data(),b.size()};}
span<const uint8_t> as_byte_span(std::string_view s){return {(const uint8_t*)s.data(),s.size()};}
std::vector<std::string_view> SplitStringPieceUsingSubstr(std::string_view s,std::string_view sep,int,int){
 std::vector<std::string_view> out;
 while(!s.empty()){
  size_t n=s.find(sep);
  auto tok=s.substr(0,n);
  while(!tok.empty()&&IsAsciiWhitespace(tok.front()))tok.remove_prefix(1);
  while(!tok.empty()&&IsAsciiWhitespace(tok.back()))tok.remove_suffix(1);
  if(!tok.empty())out.push_back(tok);
  if(n==s.npos)break;
  s.remove_prefix(n+sep.size());
 }
 return out;
}
template<class T> bool number(std::string_view s,T* out){
 auto r=std::from_chars(s.data(),s.data()+s.size(),*out);
 if(r.ec==std::errc::result_out_of_range)*out=std::numeric_limits<T>::max();
 return r.ec==std::errc()&&r.ptr==s.data()+s.size();
}
bool StringToInt(std::string_view s,int* out){return number(s,out);}
bool StringToInt64(std::string_view s,int64_t* out){return number(s,out);}
}
namespace net {
constexpr int HTTP_OK=200;
constexpr char kCharsetLatin1[]="ISO-8859-1";
bool ConvertToUtf8AndNormalize(std::string_view,const char*,std::string*){return false;}
}
#include "methods.h"
