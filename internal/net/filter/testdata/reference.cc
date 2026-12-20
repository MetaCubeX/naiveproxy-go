// Minimal test-only Chromium infrastructure. The actual header and filtering
// state machines below are compiled untouched from the locked source.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#include <brotli/decode.h>
#include <brotli/shared_dictionary.h>
#include <zlib.h>
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <zstd_errors.h>
#define NET_EXPORT
#define NET_EXPORT_PRIVATE
#define NOINLINE
#define NOT_TAIL_CALLED
#define NO_CODE_FOLDING()
#define CHECK(x) do { if (!(x)) std::abort(); } while(0)
#define CHECK_LE(x,y) CHECK((x)<=(y))
#define CHECK_GE(x,y) CHECK((x)>=(y))
#define CHECK_EQ(x,y) CHECK((x)==(y))
#define DCHECK(...)
#define DCHECK_NE(...)
#define DCHECK_EQ(...)
#define NOTREACHED() std::abort()
#define UMA_HISTOGRAM_PERCENTAGE(...)
#define UMA_HISTOGRAM_ENUMERATION(...)
#define UMA_HISTOGRAM_MEMORY_KB(...)
#include "source_stream_type.h"

template<class T> using scoped_refptr = std::shared_ptr<T>;
namespace base {
template<class T> class span {
 T* p_; size_t n_;
 public:
 span(T* p,size_t n):p_(p),n_(n) {}
 T* data() const { return p_; }
 T* begin() const { return p_; }
 T* end() const { return p_+n_; }
 size_t size() const { return n_; }
 bool empty() const { return !n_; }
 span subspan(size_t n) const { return {p_+n,n_-n}; }
 operator span<const T>() const { return {p_,n_}; }
};
template<class E> struct unexpected { E e; explicit unexpected(E v): e(v) {} };
template<class T,class E> struct expected {
 T val; E err;
 expected(T x): val(x),err(E(0)) {}
 expected(unexpected<E> x): val(0),err(x.e) {}
 bool has_value() const { return !err; }
 T value() const { return val; }
 E error() const { return err; }
};
template<class T> std::unique_ptr<T> WrapUnique(T* x){return std::unique_ptr<T>(x);}
template<class T,class A> std::shared_ptr<T> MakeRefCounted(A& arg){return std::make_shared<T>(arg);}
template<class T,class A> T checked_cast(A a) { return static_cast<T>(a); }
namespace bits { int Log2Ceiling(uint32_t x) { return x>1?32-__builtin_clz(x-1):0; } }
namespace debug { void DumpWithoutCrashing(){} }
}
namespace net {
enum Error { ERR_CONTENT_DECODING_FAILED=-330, ERR_ZSTD_WINDOW_SIZE_TOO_BIG=-386 };
class IOBuffer {
 uint8_t* p_;
 public:
 IOBuffer(uint8_t* p):p_(p){}
 char* data(){return reinterpret_cast<char*>(p_);}
 base::span<uint8_t> first(size_t n){return {p_,n};}
};
class WrappedIOBuffer : public IOBuffer {
 public:
 WrappedIOBuffer(std::vector<uint8_t>& data):IOBuffer(data.data()){}
};
class SourceStream {
 public:
 virtual ~SourceStream()=default;
};
class FilterSourceStream : public SourceStream {
 SourceStreamType t_;
 public:
 FilterSourceStream(SourceStreamType t,std::unique_ptr<SourceStream>):t_(t){}
 SourceStreamType type()const{return t_;}
 virtual std::string GetTypeAsString() const=0;
 virtual base::expected<size_t,Error> FilterData(IOBuffer*,size_t,IOBuffer*,size_t,size_t*,bool)=0;
};
}
#include "gzip_header.h"
#include "gzip_header.cc"
#include "gzip_source_stream.h"
#include "gzip_source_stream.cc"
#include "brotli_source_stream.cc"
#include "zstd_source_stream.h"
#include "zstd_source_stream.cc"

uint32_t read32() {uint32_t v; CHECK(fread(&v,4,1,stdin)==1); return v;}
void write32(uint32_t v) {CHECK(fwrite(&v,4,1,stdout)==1);}
int main() {
 using namespace net;
 for (int op;(op=getchar())!=EOF;){
  CHECK(op=='D');
  size_t n=read32();
  std::vector<uint8_t> src(n+1);
  CHECK(fread(src.data(),1,n,stdin)==n);
  auto type=SourceStreamType(read32());
  size_t chunk=read32(),cap=read32();
  std::vector<uint8_t> dst(cap+1);
  std::unique_ptr<FilterSourceStream> filter;
  auto previous=std::make_unique<SourceStream>();
  switch(type){
   case SourceStreamType::kBrotli:filter=CreateBrotliSourceStream(std::move(previous));break;
   case SourceStreamType::kZstd:filter=CreateZstdSourceStream(std::move(previous));break;
   default:filter=GzipSourceStream::Create(std::move(previous),type);
  }
  size_t pos=0;
  for(;;){
   IOBuffer input(src.data()+pos),output(dst.data());
   size_t size=std::min(n-pos,chunk),used=0;
   auto r=filter->FilterData(&output,cap,&input,size,&used,!size);
   write32(r.has_value()?0:int(r.error()));
   write32(used);write32(r.val);
   fwrite(dst.data(),1,r.val,stdout);
   pos+=used;
   if(!r.has_value()||(!r.val&&!used))break;
  }
 }
}
