// Test-only HTTP/3 frames: the linked implementation is the pinned QUICHE.
#include "quiche/testdata/protocol.h"
#include <deque>
#include "quiche/common/structured_headers.h"
#include "quiche/http2/adapter/header_validator.h"
#include "quiche/quic/core/http/spdy_utils.h"
#include "quiche/quic/core/http/quic_spdy_stream_body_manager.h"
#include "quiche/quic/core/quic_stream_priority.h"
#include "quiche/quic/core/http/http_decoder.h"
#include "quiche/quic/core/http/http_encoder.h"
#include "control_flow.h"
using namespace quic;

class Allocator : public quiche::QuicheBufferAllocator {
 public:
  char* New(size_t n) override { return new char[n]; }
  char* New(size_t n, bool) override { return New(n); }
  void Delete(char* p) override { delete[] p; }
};
class Trace : public HttpDecoder::Visitor {
 public:
  unsigned pause=0;
  bool next() { return pause==0 || --pause!=0; }
  void OnError(HttpDecoder* d) override {
    put<uint8_t>(1); put<uint32_t>(d->error()); putString(d->error_detail());
  }
  bool OnMaxPushIdFrame() override {
    put<uint8_t>(2); return next();
  }
  bool OnGoAwayFrame(const GoAwayFrame& g) override {
    put<uint8_t>(3); put<uint64_t>(g.id); return next();
  }
  bool OnSettingsFrameStart(uint64_t h) override {
    put<uint8_t>(4); put<uint64_t>(h); return next();
  }
  bool OnSettingsFrame(const SettingsFrame& s) override {
    put<uint8_t>(5); putString(HttpEncoder::SerializeSettingsFrame(s)); return next();
  }
  bool OnDataFrameStart(uint64_t h, uint64_t n) override {
    put<uint8_t>(6); put<uint64_t>(h); put<uint64_t>(n); return next();
  }
  bool OnDataFramePayload(absl::string_view p) override {
    put<uint8_t>(7); putString(p); return next();
  }
  bool OnDataFrameEnd() override {
    put<uint8_t>(8); return next();
  }
  bool OnHeadersFrameStart(uint64_t h, uint64_t n) override {
    put<uint8_t>(9); put<uint64_t>(h); put<uint64_t>(n); return next();
  }
  bool OnHeadersFramePayload(absl::string_view p) override {
    put<uint8_t>(10); putString(p); return next();
  }
  bool OnHeadersFrameEnd() override {
    put<uint8_t>(11); return next();
  }
  bool OnPriorityUpdateFrameStart(uint64_t h) override {
    put<uint8_t>(12); put<uint64_t>(h); return next();
  }
  bool OnPriorityUpdateFrame(const PriorityUpdateFrame& u) override {
    put<uint8_t>(13); put<uint64_t>(u.prioritized_element_id); putString(u.priority_field_value); return next();
  }
  bool OnOriginFrameStart(uint64_t h) override {
    put<uint8_t>(14); put<uint64_t>(h); return next();
  }
  bool OnOriginFrame(const OriginFrame& o) override {
    put<uint8_t>(15); putString(HttpEncoder::SerializeOriginFrame(o)); return next();
  }
  bool OnAcceptChFrameStart(uint64_t h) override {
    put<uint8_t>(16); put<uint64_t>(h); return next();
  }
  bool OnAcceptChFrame(const AcceptChFrame& a) override {
    put<uint8_t>(17); putString(HttpEncoder::SerializeAcceptChFrame(a)); return next();
  }
  void OnWebTransportStreamFrameType(uint64_t h, WebTransportSessionId id) override {
    put<uint8_t>(18); put<uint64_t>(h); put<uint64_t>(id);
  }
  bool OnMetadataFrameStart(uint64_t h, uint64_t n) override {
    put<uint8_t>(19); put<uint64_t>(h); put<uint64_t>(n); return next();
  }
  bool OnMetadataFramePayload(absl::string_view p) override {
    put<uint8_t>(20); putString(p); return next();
  }
  bool OnMetadataFrameEnd() override {
    put<uint8_t>(21); return next();
  }
  bool OnUnknownFrameStart(uint64_t t, uint64_t h, uint64_t n) override {
    put<uint8_t>(22); put<uint64_t>(t); put<uint64_t>(h); put<uint64_t>(n); return next();
  }
  bool OnUnknownFramePayload(absl::string_view p) override {
    put<uint8_t>(23); putString(p); return next();
  }
  bool OnUnknownFrameEnd() override {
    put<uint8_t>(24); return next();
  }
};

int main() {
  Allocator alloc;
  for(int op;(op=getchar())!=EOF;){
    switch(op){
      case 'S': control_flow::send(); break;
      case 'R': control_flow::receive(); break;
      case 'U': {
        QuicHeaderList list;
        for (auto i=get<uint32_t>();i--;){
          auto name=getString(), value=getString();
          list.OnHeader(name,value);
          put<uint8_t>(http2::adapter::HeaderValidator::IsValidHeaderName(name));
        }
        int64_t length=-1;
        quiche::HttpHeaderBlock headers, trailers;
        put<uint8_t>(SpdyUtils::CopyAndValidateHeaders(list,&length,&headers));
        put<uint64_t>(length);
        size_t offset=0;
        put<uint8_t>(SpdyUtils::CopyAndValidateTrailers(list,false,&offset,&trailers));
        for(auto block:{&headers,&trailers}){
          put<uint32_t>(block->size());
          for(const auto& [key,value]: *block){putString(key);putString(value);}
        }
        break;
      }
      case 'B': {
        QuicSpdyStreamBodyManager manager;
        std::deque<std::string> fragments;
        for(auto i=get<uint32_t>();i--;){
          switch(get<uint8_t>()){
            case 0:put<uint64_t>(manager.OnNonBody(get<uint32_t>()));break;
            case 1:fragments.push_back(getString());manager.OnBody(fragments.back());break;
            case 2:put<uint64_t>(manager.OnBodyConsumed(get<uint32_t>()));break;
            case 3:{
              size_t n=0;
              std::string buffer(get<uint32_t>(),'\0');
              iovec iov{buffer.data(),buffer.size()};
              put<uint64_t>(manager.ReadBody(&iov,1,&n));
              putString(buffer.substr(0,n));
              break;
            }
            case 4:manager.Clear();break;
            default:std::abort();
          }
          iovec vec[3]{};
          int n=manager.PeekBody(vec,3);
          put<uint8_t>(n);
          for(int j=0;j<n;++j)putString(absl::string_view(static_cast<char*>(vec[j].iov_base),vec[j].iov_len));
          put<uint64_t>(manager.ReadableBytes());
          put<uint64_t>(manager.total_body_bytes_received());
        }
        break;
      }
      case 'P': {
        auto field=getString();
        auto parsed=ParsePriorityFieldValue(field);
        put<uint8_t>(!!parsed);
        if(parsed) {
          putString(SerializePriorityFieldValue(*parsed));
          auto dictionary=quiche::structured_headers::ParseDictionary(field);
          auto serialized=quiche::structured_headers::SerializeDictionary(*dictionary);
          put<uint8_t>(!!serialized);
          if(serialized)putString(*serialized);
        }
        break;
      }
      case 'E': {
        auto id=get<uint64_t>();
        auto text=getString();
        putString(HttpEncoder::SerializeHeadersFrameHeader(id));
        putString(HttpEncoder::SerializeMetadataFrameHeader(id));
        putString(HttpEncoder::SerializeWebTransportStreamFrameHeader(id));
        putString(HttpEncoder::SerializeGoAwayFrame({id}));
        putString(HttpEncoder::SerializePriorityUpdateFrame({id,text}));
        auto p=HttpEncoder::SerializeDataFrameHeader(id,&alloc);
        putString({p.data(),p.size()});
        break;
      }
      case 'D': {
        Trace t; t.pause=get<uint32_t>();
        HttpDecoder d(&t);
        if(get<uint8_t>())d.EnableWebTransportStreamParsing();
        std::string full, pending;
        for(uint32_t count=get<uint32_t>();count>0;--count) {
          auto data=getString();
          full+=data;
          if(d.error()!=QUIC_NO_ERROR)continue;
          pending+=data;
          auto n=d.ProcessInput(pending.data(),pending.size());
          put<uint8_t>(0); put<uint32_t>(n); put<uint8_t>(d.AtFrameBoundary());
          pending.erase(0,n);
        }
        put<uint32_t>(d.decoded_frame_types().size());
        for(auto x:d.decoded_frame_types())put<uint64_t>(x);
        SettingsFrame frame;
        put<uint8_t>(HttpDecoder::DecodeSettings(full.data(),full.size(),&frame));
        putString(HttpEncoder::SerializeSettingsFrame(frame));
        break;
      }
      default:std::abort();
    }
  }
}
