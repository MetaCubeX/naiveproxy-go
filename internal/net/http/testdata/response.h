// Declaration for the subset of HttpResponseHeaders linked by the test.
class HttpResponseHeaders {
 public:
  struct ParsedHeader;
  enum class ContainsCommas {kNo,kYes,kMaybe};
  ~HttpResponseHeaders();
#ifdef CONNECT_STREAM_REFERENCE
  explicit HttpResponseHeaders(std::string data);
  static scoped_refptr<HttpResponseHeaders> TryToCreate(std::string_view);
  std::optional<base::ByteSize> GetContentLength()const;
  int response_code()const{return response_code_;}
#endif
  void Parse(std::string_view);
  HttpVersion ParseVersion(std::string_view);
  void ParseStatusLine(std::string_view,bool);
  std::optional<std::string> GetNormalizedHeader(std::string_view)const;
  std::string GetStatusLine()const;
  std::string GetStatusText()const;
  std::string_view header_name(const ParsedHeader&)const;
  std::string_view header_value(const ParsedHeader&)const;
  std::string_view subrange(size_t a,size_t b)const{return std::string_view(raw_headers_).substr(a,b-a);}
  HttpVersion GetHttpVersion()const{return http_version_;}
  bool EnumerateHeaderLines(size_t*,std::string*,std::string*)const;
  std::optional<std::string_view> EnumerateHeader(size_t*,std::string_view)const;
  bool EnumerateHeader(size_t*,std::string_view,std::string*)const;
  bool HasHeaderValue(std::string_view,std::string_view)const;
  bool HasHeader(std::string_view)const;
  size_t FindHeader(size_t,std::string_view)const;
  void AddHeader(size_t,size_t,size_t,size_t,ContainsCommas);
  void AddToParsed(size_t,size_t,size_t,size_t);
  bool IsKeepAlive()const;
  bool IsChunkEncoded()const;
  std::optional<int64_t> GetInt64HeaderValue(std::string_view)const;
  std::string raw_headers_;
  std::vector<ParsedHeader> parsed_;
  HttpVersion http_version_;
  int response_code_;
};
