// Test-only stand-ins for Chromium's logging, containers and feature registry.
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include "icu_utf.h"

#define DCHECK_IS_ON() 0
#define DCHECK(...) if (false) std::cerr
#define DCHECK_EQ(...) DCHECK(0)
#define DCHECK_GE(...) DCHECK(0)
#define DCHECK_LE(...) DCHECK(0)
#define DCHECK_LT(...) DCHECK(0)
#define DCHECK_NE(...) DCHECK(0)
#define CHECK(expr) if (!(expr)) std::abort(); else if(false) std::cerr
#define CHECK_GE(x,y) CHECK((x)>=(y))
#define CHECK_GT(x,y) CHECK((x)>(y))
#define CHECK_LE(x,y) CHECK((x)<=(y))
#define COMPONENT_EXPORT(...)
#define EXPORT_TEMPLATE_DECLARE(...)
#define EXPORT_TEMPLATE_DEFINE(...)
#define LIFETIME_BOUND
#define UNSAFE_BUFFER_USAGE
#define RAW_PTR_EXCLUSION
#define UNSAFE_BUFFERS(...) __VA_ARGS__
#define STACK_UNINITIALIZED
#define STACK_ALLOCATED()
#define BASE_DECLARE_FEATURE(x) extern const base::Feature x
#define BASE_FEATURE(x,default_value) const base::Feature x = {default_value}
constexpr int UnprotectedInRelease = 1;
template<class T,int = 0> using raw_ptr = T*;

namespace base {
constexpr bool FEATURE_DISABLED_BY_DEFAULT=false, FEATURE_ENABLED_BY_DEFAULT=true;
struct Feature { bool default_state; };
struct FeatureList {
 static FeatureList* GetInstance(){return nullptr;}
 static bool IsEnabled(Feature f){return f.default_state;}
};
using std::span;
template<class T> struct NoDestructor {
 T t{};
 T* get(){return &t;}
 T& operator*() { return t; }
};
template<class T> struct ClampedNumeric {
 T x;
 explicit ClampedNumeric(T v): x(v){}
 ClampedNumeric operator+(T n){return ClampedNumeric(x+n);}
 T RawValue(){return x;}
};
template<class To,class From> constexpr To checked_cast(From x) { return To(x); }
namespace bits { template<class T> constexpr T AlignDown(T x,T a) { return x&~(a-1); } }
template<class C> constexpr bool IsAsciiAlpha(C c) {
 return ('a'<=c&&c<='z')||('A'<=c&&c<='Z');
}
template<class C> constexpr C ToUpperASCII(C c) {return 'a'<=c&&c<='z'?c-32:c;}
template<class A,class B> bool EqualsCaseInsensitiveASCII(const A& a,const B& b){
 auto s=std::basic_string_view(a); auto t=std::string_view(b);
 return s.size()==t.size() && std::equal(s.begin(),s.end(),t.begin(),
  [](auto x,auto y){return ToUpperASCII(x)==ToUpperASCII(y);});
}
template<size_t N,class...Args> int SpanPrintf(std::array<char,N>& buf,const char* format,Args...args){
 return std::snprintf(buf.data(),N,format,args...);
}
template<size_t N,class...Args> int SpanPrintf(char(&buf)[N],const char* format,Args...args){
 return std::snprintf(buf,N,format,args...);
}
inline void AppendHexEncodedByte(uint8_t b,std::string& out){
 const char* hex="0123456789ABCDEF";out+=hex[b>>4];out+=hex[b&15];
}
inline bool ReadUnicodeCharacter(std::string_view s,size_t* i,base_icu::UChar32* cp){
 if(*i>=s.size())return false;
 auto bytes=reinterpret_cast<const uint8_t*>(s.data());
 CBU8_NEXT(bytes,*i,s.size(),*cp);
 --*i;
 return *cp>=0 && *cp<=0x10ffff && !CBU16_IS_SURROGATE(*cp);
}
inline bool ReadUnicodeCharacter(std::u16string_view s,size_t* i,base_icu::UChar32* cp){
 if(*i>=s.size())return false;
 *cp=s[*i];
 if(!CBU16_IS_SURROGATE(*cp))return true;
 if(!CBU16_IS_SURROGATE_LEAD(*cp)||*i+1>=s.size()||!CBU16_IS_TRAIL(s[*i+1]))return false;
 *cp=CBU16_GET_SUPPLEMENTARY(*cp,s[++*i]);
 return true;
}
std::string UTF16ToUTF8(std::u16string_view);
}
