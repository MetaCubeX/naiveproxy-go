// The original synchronous path writes to an in-memory capture socket.
// Callback storage and asynchronous I/O are unreachable in this driver.
using Error=int;
constexpr Error OK=0, ERR_INVALID_RESPONSE=-320;
struct ProxyServer {
 bool is_socks()const{return false;}
 bool operator<(const ProxyServer&)const{return false;}
};
const char* ProxyServerToProxyUri(const ProxyServer&){return "test";}
struct ProxyChain{
 ProxyServer server;
 bool is_direct()const{return false;}
 size_t length()const{return 1;}
 const ProxyServer& GetProxyServer(size_t)const{return server;}
 const ProxyServer& Last()const{return server;}
};
struct HostPortPair{
 std::string ToString()const{return "[2001:db8::1]:443";}
};
struct ProxyClientSocket {
 static void BuildTunnelRequest(const HostPortPair&,const HttpRequestHeaders&,const std::string&,std::string*,HttpRequestHeaders*);
};
struct NaiveProxyDelegate {
 NaiveProxyDelegate(const HttpRequestHeaders&,const std::vector<PaddingType>&);
 ~NaiveProxyDelegate();
 using OnBeforeTunnelRequestCallback=int;
 HttpRequestHeaders extra_headers_;
 std::map<ProxyServer,std::optional<PaddingType>> padding_type_by_server_;
 HttpRequestHeaders OnBeforeTunnelRequest(const ProxyChain&,size_t,int);
 Error OnTunnelHeadersReceived(const ProxyChain&,size_t,const HttpResponseHeaders&,int);
 std::optional<PaddingType> GetProxyChainPaddingType(const ProxyChain&);
 static std::optional<PaddingType> ParsePaddingHeaders(const HttpResponseHeaders&);
};
struct PreambleGetter {
 struct Root {
  std::string spec() const {return "https://proxy.test:8443/";}
 } root_;
 std::string sec_ch_ua_,sec_ch_ua_mobile_,sec_ch_ua_platform_,user_agent_;
 void AddRootHeaders(HttpRequestHeaders&);
 void AddHeaders(const std::string&,const std::string&,HttpRequestHeaders&);
};
using IOBufferWithSize=std::string;
using IOBuffer=std::string;
using CompletionOnceCallback=int;
using NetworkTrafficAnnotationTag=int;
constexpr int ERR_IO_PENDING=-1;
struct DrainableIOBuffer {
 std::shared_ptr<std::string> buf;
 int size,pos=0;
 DrainableIOBuffer(std::shared_ptr<std::string> b,int n):buf(std::move(b)),size(n){}
 int BytesRemaining(){return size-pos;}
 void DidConsume(int n){pos+=n;}
};
struct Capture {
 std::string binary,sizes;
 int limit=137;
 std::string_view input;
 int Read(IOBuffer* buf,int n,int){
  sizes+=std::to_string(n)+",";
  int used=std::min(n,int(input.size()));
  if(limit)used=std::min(used,limit);
  std::memcpy(buf->data(),input.data(),used);
  input.remove_prefix(used);
  return used;
 }
 int Append(const char* bytes,int n){
  int sent=limit?std::min(n,limit):n;
  sizes+=std::to_string(n)+",";
  binary.append(bytes,sent);
  return sent;
 }
 int Write(DrainableIOBuffer* buf,int n,int,int){return Append(buf->buf->data()+buf->pos,n);}
 int Write(IOBuffer* buf,int n,int,int){return Append(buf->data(),n);}
};
struct NaivePaddingSocket {
 PaddingType padding_type_=PaddingType::kVariant1;
 Direction direction_=kServer;
 std::shared_ptr<IOBufferWithSize> read_buf_;
 IOBuffer* read_user_buf_=nullptr;
 int read_user_buf_len_=0,read_callback_=0;
 int Read(IOBuffer*,int,CompletionOnceCallback);
 int ReadNoPadding(IOBuffer*,int,CompletionOnceCallback);
 int ReadPaddingV1(IOBuffer*,int,CompletionOnceCallback);
 int ReadPaddingV1Payload();
 int Write(IOBuffer*,int,CompletionOnceCallback,const NetworkTrafficAnnotationTag&);
 int WriteNoPadding(IOBuffer*,int,CompletionOnceCallback,const NetworkTrafficAnnotationTag&);
 NaivePaddingFramer framer_{8};
 int write_user_payload_len_=0,write_callback_=0,weak_ptr_factory_=0;
 std::shared_ptr<DrainableIOBuffer> write_buf_;
 Capture capture;
 Capture* transport_socket_=&capture;
 int WritePaddingV1(IOBuffer*,int,CompletionOnceCallback,const NetworkTrafficAnnotationTag&);
 int WritePaddingV1Drain(const NetworkTrafficAnnotationTag&);
};
