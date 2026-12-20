// Test-only comparison of QUICHE callbacks, state and serialized frame bytes.
#include "quiche/testdata/protocol.h"
#include "quiche/http2/core/http2_frame_decoder_adapter.h"
#include "quiche/http2/core/spdy_no_op_visitor.h"
#include "quiche/http2/core/spdy_framer.h"
using namespace spdy;

class Trace : public SpdyNoOpVisitor {
 public:
  bool accept=true;
  void OnError(http2::Http2DecoderAdapter::SpdyFramerError err, std::string detail) override {
    put<uint8_t>(1); put<uint32_t>(uint32_t(err)); putString(detail);
  }
  void OnCommonHeader(uint32_t id, size_t n, uint8_t kind, uint8_t flags) override {
    put<uint8_t>(2); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(n)); put<uint32_t>(uint32_t(kind)); put<uint32_t>(uint32_t(flags));
  }
  void OnDataFrameHeader(uint32_t id, size_t n, bool fin) override {
    put<uint8_t>(3); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(n)); put<uint8_t>(fin);
  }
  void OnStreamFrameData(uint32_t id, const char* data, size_t len) override {
    put<uint8_t>(4); put<uint32_t>(uint32_t(id)); putString({data,len});
  }
  void OnStreamEnd(uint32_t id) override {
    put<uint8_t>(5); put<uint32_t>(uint32_t(id));
  }
  void OnStreamPadLength(uint32_t id, size_t n) override {
    put<uint8_t>(6); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(n));
  }
  void OnStreamPadding(uint32_t id, size_t n) override {
    put<uint8_t>(7); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(n));
  }
  SpdyHeadersHandlerInterface* OnHeaderFrameStart(uint32_t id) override {
    put<uint8_t>(8); put<uint32_t>(uint32_t(id)); return this;
  }
  void OnHeaderFrameEnd(uint32_t id) override {
    put<uint8_t>(9); put<uint32_t>(uint32_t(id));
  }
  void OnRstStream(uint32_t id, SpdyErrorCode code) override {
    put<uint8_t>(10); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(code));
  }
  void OnSettings() override {
    put<uint8_t>(11);
  }
  void OnSetting(SpdySettingsId sid, uint32_t value) override {
    put<uint8_t>(12); put<uint32_t>(uint32_t(sid)); put<uint32_t>(uint32_t(value));
  }
  void OnSettingsAck() override {
    put<uint8_t>(13);
  }
  void OnSettingsEnd() override {
    put<uint8_t>(14);
  }
  void OnPing(uint64_t ping, bool ack) override {
    put<uint8_t>(15); put<uint64_t>(ping); put<uint8_t>(ack);
  }
  void OnGoAway(uint32_t id, SpdyErrorCode code) override {
    put<uint8_t>(16); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(code));
  }
  void OnHeaders(uint32_t id, size_t n, bool pri, int weight, uint32_t parent, bool exc, bool fin, bool end) override {
    put<uint8_t>(17); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(n)); put<uint8_t>(pri); put<uint32_t>(uint32_t(weight)); put<uint32_t>(uint32_t(parent)); put<uint8_t>(exc); put<uint8_t>(fin); put<uint8_t>(end);
  }
  void OnWindowUpdate(uint32_t id, int delta) override {
    put<uint8_t>(18); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(delta));
  }
  bool OnGoAwayFrameData(const char* data, size_t len) override {
    put<uint8_t>(19); putString({data,len}); return accept;
  }
  void OnPushPromise(uint32_t id, uint32_t pid, bool end) override {
    put<uint8_t>(20); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(pid)); put<uint8_t>(end);
  }
  void OnContinuation(uint32_t id, size_t n, bool end) override {
    put<uint8_t>(21); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(n)); put<uint8_t>(end);
  }
  void OnAltSvc(uint32_t id, absl::string_view origin, const SpdyAltSvcWireFormat::AlternativeServiceVector& services) override {
    put<uint8_t>(22); put<uint32_t>(uint32_t(id)); putString(origin); put<uint32_t>(services.size());
    for (const auto& s : services) {
      putString(s.protocol_id); putString(s.host);
      put<uint32_t>(s.port); put<uint32_t>(s.max_age_seconds);
      put<uint32_t>(s.version.size());
      for (auto v : s.version) put<uint32_t>(v);
    }
  }
  void OnPriority(uint32_t id, uint32_t parent, int weight, bool exc) override {
    put<uint8_t>(23); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(parent)); put<uint32_t>(uint32_t(weight)); put<uint8_t>(exc);
  }
  void OnPriorityUpdate(uint32_t id, absl::string_view text) override {
    put<uint8_t>(24); put<uint32_t>(uint32_t(id)); putString(text);
  }
  bool OnUnknownFrame(uint32_t id, uint8_t kind) override {
    put<uint8_t>(25); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(kind)); return accept;
  }
  void OnUnknownFrameStart(uint32_t id, size_t n, uint8_t kind, uint8_t flags) override {
    put<uint8_t>(26); put<uint32_t>(uint32_t(id)); put<uint32_t>(uint32_t(n)); put<uint32_t>(uint32_t(kind)); put<uint32_t>(uint32_t(flags));
  }
  void OnUnknownFramePayload(uint32_t id, absl::string_view payload) override {
    put<uint8_t>(27); put<uint32_t>(uint32_t(id)); putString(payload);
  }
  void OnHeaderBlockStart() override {
    put<uint8_t>(28);
  }
  void OnHeader(absl::string_view name, absl::string_view field) override {
    put<uint8_t>(29); putString(name); putString(field);
  }
  void OnHeaderBlockEnd(size_t uncompressed, size_t compressed) override {
    put<uint8_t>(30); put<uint64_t>(uncompressed); put<uint64_t>(compressed);
  }
};

void frame(SpdySerializedFrame f){putString({f.data(),f.size()});}
int main() {
  SpdyFramer f(SpdyFramer::ENABLE_COMPRESSION);
  for (int op;(op=getchar())!=EOF;) {
    switch(op) {
      case 'D': {
        Trace t; t.accept=get<uint8_t>();
        http2::Http2DecoderAdapter d;
        d.set_visitor(&t);
        d.SetMaxFrameSize(get<uint32_t>());
        for (uint32_t n=get<uint32_t>();n>0;--n) {
          const auto input=getString();
          auto processed=d.ProcessInput(input.data(),input.size());
          put<uint8_t>(0); put<uint32_t>(processed); put<uint32_t>(d.state());
          put<uint32_t>(d.spdy_framer_error()); put<uint8_t>(d.probable_http_response());
        }
        break;
      }
      case 'S': f.UpdateHeaderEncoderTableSize(get<uint32_t>()); break;
      case 'H': {
        auto id=get<uint32_t>(); bool fin=get<uint8_t>(); int pad=get<uint32_t>();
        auto parent=get<uint32_t>(); auto weight=get<uint32_t>(); bool exc=get<uint8_t>();
        quiche::HttpHeaderBlock h;
        for(uint32_t n=get<uint32_t>();n>0;--n){
          std::string name=getString(); std::string value=getString();
          h.AppendValueOrAddHeader(name,value);
        }
        SpdyHeadersIR headers(id,std::move(h)); headers.set_fin(fin);
        if(pad)headers.set_padding_len(pad);
        if(weight){
          headers.set_has_priority(true); headers.set_parent_stream_id(parent);
          headers.set_weight(weight); headers.set_exclusive(exc);
        }
        frame(f.SerializeHeaders(headers)); break;
      }
      case 'E': {
        auto id=get<uint32_t>(); bool fin=get<uint8_t>(); int pad=get<uint32_t>();
        auto parent=get<uint32_t>(); int weight=get<uint32_t>(); bool exc=get<uint8_t>();
        auto code=SpdyErrorCode(get<uint8_t>()); auto v=get<uint64_t>();
        auto data=getString();
        SpdyDataIR d(id,data); d.set_fin(fin); if(pad)d.set_padding_len(pad);
        frame(f.SerializeData(d));
        frame(f.SerializeGoAway(SpdyGoAwayIR(id,code,data)));
        frame(f.SerializePriority(SpdyPriorityIR(id,parent,weight,exc)));
        frame(f.SerializePriorityUpdate(SpdyPriorityUpdateIR(0,id,data)));
        frame(f.SerializeRstStream(SpdyRstStreamIR(id,code)));
        frame(f.SerializeWindowUpdate(SpdyWindowUpdateIR(id,parent)));
        SpdyPingIR ping(v); ping.set_is_ack(fin); frame(f.SerializePing(ping));
        SpdySettingsIR settings; settings.set_is_ack(fin);
        if(!fin){settings.AddSetting(8,parent);settings.AddSetting(4,id);settings.AddSetting(1,weight);}
        frame(f.SerializeSettings(settings));
        put<uint32_t>(Spdy3PriorityToHttp2Weight(code));
        put<uint32_t>(Http2WeightToSpdy3Priority(weight));
        break;
      }
      default: std::abort();
    }
  }
}
