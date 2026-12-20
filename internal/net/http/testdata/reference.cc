#include "adapters.h"

int main(){
 using namespace net;
 std::string data;
 while(read_string(data)){
  std::string encoded(modp_b64_encode_data_len(data.size()),'\0');
  modp_b64_encode_data(encoded.data(),data.data(),data.size());
  put_string(encoded);
  HttpRequestHeaders req;
  req.AddHeadersFromString(data);
  put_string(req.ToString());
  HttpAuthChallengeTokenizer a(data);
  std::string realm;
  put_string(a.auth_scheme());
  put_string(a.base64_param());
  put_string(ParseRealm(a,&realm)?"1":"0");
  auto bytes=base::as_byte_span(data);
  put_string(std::to_string(int(HttpUtil::LocateStartOfStatusLine(bytes))));
  put_string(std::to_string(int(HttpUtil::LocateEndOfHeaders(bytes))));
  auto raw=HttpUtil::AssembleRawHeaders(data);
  put_string(raw);
  HttpResponseHeaders h;
  h.Parse(raw);
  put_string(h.GetStatusLine());
  put_string(std::to_string(h.response_code_));
  auto cl=h.GetInt64HeaderValue("Content-Length");
  put_string(cl?std::to_string(*cl):"-");
  put_string(h.IsKeepAlive()?"1":"0");
  put_string(h.IsChunkEncoded()?"1":"0");
  std::string lines,k,v;
  size_t i=0;
  while(h.EnumerateHeaderLines(&i,&k,&v)){lines+=k+":"+v;lines+='\0';}
  put_string(lines);
  for(auto name:{"content-length","content-disposition","location","proxy-authenticate","x","content-encoding","padding-type-reply"}){
   i=0;
   std::string values;
   while(auto v=h.EnumerateHeader(&i,name)){values+=*v;values+='\0';}
   put_string(values);
   put_string(HttpUtil::HeadersContainMultipleCopiesOfField(h,name)?"1":"0");
  }
  put_string(h.GetNormalizedHeader("padding-type-reply").value_or("MISSING"));
 }
}
