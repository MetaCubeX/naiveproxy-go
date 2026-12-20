// Minimal platform and socket surface used by HttpStreamParser's pinned
// CONNECT header read. All methods under test come from http_stream_parser.cc.
constexpr int OK=0,ERR_CONNECTION_CLOSED=-100,ERR_SSL_CLIENT_AUTH_CERT_NEEDED=-110,
 ERR_EMPTY_RESPONSE=-324,ERR_RESPONSE_HEADERS_TOO_BIG=-325,
 ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH=-346,
 ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION=-349,
 ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION=-350,ERR_RESPONSE_HEADERS_TRUNCATED=-357,
 ERR_INVALID_HTTP_RESPONSE=-370;
constexpr int HTTP_EARLY_HINTS=103,HTTP_NO_CONTENT=204,HTTP_RESET_CONTENT=205,HTTP_NOT_MODIFIED=304;

struct SSLCertRequestInfo{};
struct HttpChunkedDecoder{};
enum class HttpConnectionInfo{kHTTP0_9,kHTTP1_0,kHTTP1_1};
namespace url {
int DefaultPortForScheme(std::string_view s){return s=="https"?443:80;}
}
struct Target {
 int port;
 bool SchemeIsCryptographic()const{return true;}
 std::string_view scheme()const{return "https";}
 int EffectiveIntPort()const{return port;}
};
struct Response {
 base::Time response_time,original_response_time;
 scoped_refptr<SSLCertRequestInfo> cert_request_info;
 scoped_refptr<HttpResponseHeaders> headers;
 HttpConnectionInfo connection_info;
};
struct Growable {
 std::vector<uint8_t> bytes;
 int pos=0;
 int offset()const{return pos;}
 int capacity()const{return int(bytes.size());}
 int RemainingCapacity()const{return capacity()-offset();}
 void set_offset(int next){pos=next;}
 void SetCapacity(int size){bytes.resize(size);pos=std::min(pos,size);}
 uint8_t* data(){return bytes.data()+pos;}
 struct Span:std::span<uint8_t>{
  using std::span<uint8_t>::span;
  void copy_prefix_from(std::span<uint8_t> src){std::memmove(data(),src.data(),src.size());}
 };
 Span everything(){return Span(bytes.data(),bytes.size());}
 std::span<uint8_t> span_before_offset(){return everything().first(pos);}
};
struct ScriptedRead {
 std::string_view wire;
 std::string sizes;
 int first,step;
 int Read(Growable* b,int n,int){
  int limit=sizes.empty()?first:step;
  sizes+=std::to_string(n)+",";
  n=std::min(n,int(wire.size()));
  if(limit)n=std::min(limit,n);
  std::memcpy(b->data(),wire.data(),n);
  wire.remove_prefix(n);
  return n;
 }
 void GetSSLCertRequestInfo(SSLCertRequestInfo*){std::abort();}
};
struct HttpStreamParser {
 #include "stream_sizes.h"
 enum State {STATE_READ_HEADERS,STATE_READ_HEADERS_COMPLETE,STATE_DONE,STATE_READ_BODY_COMPLETE};
 State io_state_=STATE_READ_HEADERS;
 Target url_;
 std::string method_="CONNECT";
 std::unique_ptr<Growable> read_buf_=std::make_unique<Growable>();
 std::unique_ptr<ScriptedRead> stream_socket_=std::make_unique<ScriptedRead>();
 std::unique_ptr<Response> response_=std::make_unique<Response>();
 std::unique_ptr<HttpChunkedDecoder> chunked_decoder_;
 int io_callback_=0;
 bool connection_is_reused_=false,response_is_keep_alive_=false,has_seen_status_line_=false;
 base::TimeTicks first_response_start_time_,current_response_start_time_,
     non_informational_response_start_time_,first_early_hints_time_;
 size_t read_buf_unused_offset_=0,response_header_start_offset_=std::string::npos;
 int64_t response_body_length_=-1;
 base::ByteSize received_bytes_;
 int DoReadHeaders();
 int HandleReadHeaderResult(int result);
 int FindAndParseResponseHeaders(int new_bytes);
 int ParseResponseHeaders(size_t end_offset);
 void CalculateResponseBodySize();
 bool IsMoreDataBuffered()const;
};
