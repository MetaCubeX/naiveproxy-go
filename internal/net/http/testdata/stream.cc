// CONNECT uses a synthetic HTTPS URL, even with a plaintext HTTP proxy.
#define CONNECT_STREAM_REFERENCE
#include <memory>
#include <cstring>
#include <cstdint>
template<class T> using scoped_refptr=std::shared_ptr<T>;
namespace base {
template<class T,class... A> auto MakeRefCounted(A&&... a){
 return std::make_shared<T>(std::forward<A>(a)...);
}
template<class T,class U> T checked_cast(U n){return T(n);}
struct ByteSize {
 uint64_t n;
 ByteSize(uint64_t v=0):n(v){}
 uint64_t InBytes()const{return n;}
 ByteSize& operator+=(ByteSize b){n+=b.n;return *this;}
};
template<class T> struct ClampedNumeric {
 T n;
 explicit ClampedNumeric(T v):n(v){}
 ClampedNumeric operator-(T m)const{return ClampedNumeric(n>m?n-m:0);}
 T RawValue()const{return n;}
};
struct Time {
 static Time Now(){return {true};}
 bool valid=false;
 bool is_null()const{return !valid;}
};
using TimeTicks=Time;
}
#include "adapters.h"
// ParsedHeader must be complete when libc++ instantiates the vector destructor.
net::HttpResponseHeaders::HttpResponseHeaders(std::string data) { Parse(data); }
#define DCHECK_GT(...) DCHECK(0)
#include "stream_methods.h"

int main(){
 using namespace net;
 std::string input;
 while(read_string(input)){
  HttpStreamParser parser;
  auto& socket=*parser.stream_socket_;
  socket.first=(uint8_t)input[0]+256*(uint8_t)input[1];
  socket.step=(uint8_t)input[2]+256*(uint8_t)input[3];
  parser.url_.port=input[4]?443:80;
  socket.wire=std::string_view(input).substr(5);
  int result;
  do {
   result=parser.HandleReadHeaderResult(parser.DoReadHeaders());
  } while(parser.io_state_==HttpStreamParser::STATE_READ_HEADERS);
  put_string(std::to_string(result));
  put_string(socket.sizes);
  put_string(std::to_string(socket.wire.size()));
  put_string(result==OK?parser.response_->headers->GetStatusLine():"");
  put_string(result==OK&&parser.IsMoreDataBuffered()?"1":"0");
 }
}
