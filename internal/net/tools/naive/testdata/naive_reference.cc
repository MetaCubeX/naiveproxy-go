#include <memory>
#include <map>
#include <cstring>
#include <cstdarg>
#include "quiche/http2/hpack/hpack_constants.h"
#include "quiche/common/structured_headers.h"
#include "adapters.h"
#define CHECK_GT(x,y) CHECK((x)>(y))
#define DCHECK_GT(x,y) DCHECK(0)
#define DCHECK_GE(x,y) DCHECK(0)
#define NOTIMPLEMENTED() DCHECK(0)
#define BindOnce(...) NullCallback()
namespace base {
template<class T,class E> using expected=T;
span<uint8_t> as_writable_byte_span(std::string& s){return {reinterpret_cast<uint8_t*>(s.data()),s.size()};}
std::string JoinString(const std::vector<std::string_view>& v,std::string_view sep){
 std::string r;
 for(size_t i=0;i<v.size();++i){if(i)r.append(sep);r.append(v[i]);}
 return r;
}
std::string StringPrintf(const char* format,const char* arg){
 char buf[512];snprintf(buf,sizeof(buf),format,arg);return buf;
}
int NullCallback(){return 0;}
template<class T> std::shared_ptr<T> MakeRefCounted(int n){return std::make_shared<T>(n,'\0');}
template<class T,class U> std::shared_ptr<T> MakeRefCounted(U b,int n){return std::make_shared<T>(b,n);}
enum {TRIM_LEADING};
std::string_view TrimWhitespaceASCII(std::string_view s,int){
 while(!s.empty()&&IsAsciiWhitespace(s[0]))s.remove_prefix(1);
 return s;
}
uint64_t next_random=0;
uint64_t RandUint64(){
 next_random=next_random*6364136223846793005ULL+1442695040888963407ULL;
 return next_random;
}
struct Version {
 explicit Version(const std::string& v):major(std::stoi(v)){}
 int major;
 bool IsValid()const{return true;}
 std::vector<int> components()const{return {major};}
};
std::string NumberToString(int n){return std::to_string(n);}
void StringAppendF(std::string* s,const char* f,...){
 char buf[500];va_list ap;va_start(ap,f);vsnprintf(buf,sizeof(buf),f,ap);va_end(ap);
 *s+=buf;
}
}
namespace net {namespace structured_headers=quiche::structured_headers;}
namespace blink {
struct UserAgentBrandVersion {
 std::string brand,version;
 UserAgentBrandVersion()=default;
 UserAgentBrandVersion(const std::string&,const std::string&);
};
using UserAgentBrandList=std::vector<UserAgentBrandVersion>;
enum class UserAgentBrandVersionType{kMajorVersion,kFullVersion};
struct UserAgentMetadata {
 static const std::string SerializeBrandVersionList(const UserAgentBrandList&);
};
}
#include "methods_naive.h"

net::PreambleGetter makeGetter(int seed){
 net::PreambleGetter g;
 auto list=GenerateBrandVersionList(seed,"Google Chrome",std::to_string(seed),
    blink::UserAgentBrandVersionType::kMajorVersion,std::nullopt);
 g.sec_ch_ua_=blink::UserAgentMetadata::SerializeBrandVersionList(list);
 using namespace net::structured_headers;
 g.sec_ch_ua_mobile_=SerializeItem(Item(false)).value_or("");
 g.sec_ch_ua_platform_=SerializeItem(Item(std::string("Linux"))).value_or("");
 g.user_agent_=BuildUserAgentFromOSAndProduct("X11; Linux x86_64","Chrome/"+std::to_string(seed)+".0.0.0");
 return g;
}

void traceNaive(char,std::string_view);
int main(){
 using namespace net;
 InitializeNonindexCodes();
 auto getter=makeGetter(154);
 std::string input;
 while(read_string(input)){
  char op=input[0];
  input.erase(0,1);
  if(op=='X'||op=='A'){
   traceNaive(op,input);
  }else if(op=='F'){
   uint64_t bits=0;
   memcpy(&bits,input.data(),8);
   std::string h((unsigned char)input[8],'\0');
   FillNonindexHeaderValue(bits,{reinterpret_cast<uint8_t*>(h.data()),h.size()});
   put_string(h);
  }else if(op=='V'){
   NaivePaddingSocket socket;
   socket.read_buf_=base::MakeRefCounted<IOBufferWithSize>(kMaxBufferSize);
   socket.capture.limit=(uint8_t)input[0]+256*(uint8_t)input[1];
   if(!input[2])socket.padding_type_=PaddingType::kNone;
   socket.capture.input=std::string_view(input).substr(3);
   IOBuffer buf(kMaxBufferSize,'\0');
   std::string sizes,output;
   for(;;){
    int n=socket.Read(&buf,kMaxBufferSize,0);
    if(n<=0)break;
    sizes+=std::to_string(n)+",";
    output.append(buf.data(),n);
   }
   put_string(socket.capture.sizes);
   put_string(sizes);
   put_string(output);
  }else if(op=='B'){
   memcpy(&base::next_random,input.data(),8);
   relay::NaiveConnection conn;
   auto& socket=conn.endpoint.socket;
   socket.capture.limit=(unsigned char)input[8]+256*(unsigned char)input[9];
   if(!input[10])socket.padding_type_=PaddingType::kNone;
   std::string trace;
   for(size_t off=11;off+2<input.size();off+=3){
    int n=(unsigned char)input[off]+256*(unsigned char)input[off+1];
    if(!n)n=65536;
    conn.now+=(unsigned char)input[off+2];
    auto& block=conn.read_buffers_[kClient];
    block=std::make_shared<IOBuffer>(n,'\0');
    for(int i=0;i<n;++i)(*block)[i]=char(i+off);
    auto& posted=relay::base::SingleThreadTaskRunner::GetCurrentDefault()->posted;
    posted=false;
    conn.Push(kClient,kServer,n);
    trace+=std::to_string(conn.endpoint.pushes)+"/"+
      std::to_string(conn.bytes_passed_without_yielding_[kClient])+
      (posted?"+":"-");
   }
   put_string(trace);
   put_string(socket.capture.sizes);
   put_string(socket.capture.binary);
  }else if(op=='P'){
   memcpy(&base::next_random,input.data(),8);
   input.erase(0,8);
   NaivePaddingSocket socket;
   int used=socket.WritePaddingV1(&input,input.size(),0,0);
   put_string(std::to_string(used));
   put_string(socket.capture.sizes);
   put_string(socket.capture.binary);
  }else if(op=='R'){
   int stride=(unsigned char)input[0]+1;
   NaivePaddingFramer f(8);
   std::string data,trace;
   for(size_t off=1;off<input.size();off+=stride){
    char payload[256];
    int n=f.Read(input.data()+off,std::min<size_t>(stride,input.size()-off),payload,sizeof(payload));
    data.append(payload,n);
    trace+=std::to_string(n)+"/"+std::to_string(f.num_read_frames())+",";
   }
   put_string(data);put_string(trace);
  }else if(op=='L'){
   auto urls=ExtractLinkAndScriptURLs(input);
   std::string list;
   for(auto s:urls){list+=std::to_string(s.size())+":";list+=s;}
   put_string(list);
  }else if(op=='H'){
   HttpRequestHeaders headers;
   if(input.empty())getter.AddRootHeaders(headers);
   else getter.AddHeaders("/dir/file."+input+"?v=42",input,headers);
   put_string(headers.ToString());
  }else if(op=='S'){
   HttpResponseHeaders h;
   h.Parse(HttpUtil::AssembleRawHeaders("HTTP/1.1 200 OK\r\n"+input+(input.empty()?"\r\n":"\r\n\r\n")));
   auto type=NaiveProxyDelegate::ParsePaddingHeaders(h);
   put_string(type?ToString(*type):"-");
  }else if(op=='D'){
   memcpy(&base::next_random,input.data(),8);
   size_t pos=input.find('\0',8);
   HttpRequestHeaders extra;
   extra.AddHeadersFromString(input.substr(8,pos-8));
   NaiveProxyDelegate d(extra,{PaddingType::kVariant1,PaddingType::kNone});
   ProxyChain chain;
   auto send=[&](){
    HttpRequestHeaders delegated=d.OnBeforeTunnelRequest(chain,0,0);
    HttpRequestHeaders headers,merged;
    merged.SetHeader("Proxy-Authorization","Basic ZGVtbzpwYXNz");
    merged.MergeFrom(delegated);
    std::string line;
    ProxyClientSocket::BuildTunnelRequest({},merged,"",&line,&headers);
    put_string(line+headers.ToString());
   };
   send();
   HttpResponseHeaders response;
   response.Parse(HttpUtil::AssembleRawHeaders("HTTP/1.1 200 OK\r\n"+input.substr(pos+1)+"\r\n\r\n"));
   Error err=d.OnTunnelHeadersReceived(chain,0,response,0);
   auto padding=d.GetProxyChainPaddingType(chain);
   put_string(err==OK && padding?ToString(*padding):"-");
   send();
  }else if(op=='U'){
   auto g=makeGetter(std::stoi(input));
   put_string(g.sec_ch_ua_);
  }else{std::abort();}
 }
}
