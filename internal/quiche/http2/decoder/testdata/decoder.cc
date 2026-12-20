// Test-only trace of every original QUICHE HTTP/2 frame callback.
#include "quiche/testdata/protocol.h"
#include "quiche/http2/decoder/http2_frame_decoder.h"
using namespace http2;

class Trace : public Http2FrameDecoderListener {
 public:
  bool accept=true;
  void header(const Http2FrameHeader& h) {
    put<uint32_t>(h.payload_length); put<uint8_t>(uint8_t(h.type)); put<uint8_t>(h.flags); put<uint32_t>(h.stream_id);
  }
  bool OnFrameHeader(const Http2FrameHeader& h) override {
    put<uint8_t>(1); header(h); return accept;
  }
  void OnDataStart(const Http2FrameHeader& h) override {
    put<uint8_t>(2); header(h);
  }
  void OnDataPayload(const char* d, size_t len) override {
    put<uint8_t>(3); putString({d,len});
  }
  void OnDataEnd() override {
    put<uint8_t>(4);
  }
  void OnHeadersStart(const Http2FrameHeader& h) override {
    put<uint8_t>(5); header(h);
  }
  void OnHeadersPriority(const Http2PriorityFields& p) override {
    put<uint8_t>(6); put<uint32_t>(p.stream_dependency); put<uint8_t>(p.is_exclusive); put<uint32_t>(p.weight);
  }
  void OnHpackFragment(const char* d, size_t len) override {
    put<uint8_t>(7); putString({d,len});
  }
  void OnHeadersEnd() override {
    put<uint8_t>(8);
  }
  void OnPriorityFrame(const Http2FrameHeader& h, const Http2PriorityFields& p) override {
    put<uint8_t>(9); header(h); put<uint32_t>(p.stream_dependency); put<uint8_t>(p.is_exclusive); put<uint32_t>(p.weight);
  }
  void OnContinuationStart(const Http2FrameHeader& h) override {
    put<uint8_t>(10); header(h);
  }
  void OnContinuationEnd() override {
    put<uint8_t>(11);
  }
  void OnPadLength(size_t n) override {
    put<uint8_t>(12); put<uint32_t>(uint32_t(n));
  }
  void OnPadding(const char* d, size_t len) override {
    put<uint8_t>(13); putString({d,len});
  }
  void OnRstStream(const Http2FrameHeader& h, Http2ErrorCode e) override {
    put<uint8_t>(14); header(h); put<uint32_t>(uint32_t(e));
  }
  void OnSettingsStart(const Http2FrameHeader& h) override {
    put<uint8_t>(15); header(h);
  }
  void OnSetting(const Http2SettingFields& s) override {
    put<uint8_t>(16); put<uint32_t>(uint32_t(s.parameter)); put<uint32_t>(s.value);
  }
  void OnSettingsEnd() override {
    put<uint8_t>(17);
  }
  void OnSettingsAck(const Http2FrameHeader& h) override {
    put<uint8_t>(18); header(h);
  }
  void OnPushPromiseStart(const Http2FrameHeader& h, const Http2PushPromiseFields& r, size_t n) override {
    put<uint8_t>(19); header(h); put<uint32_t>(r.promised_stream_id); put<uint32_t>(uint32_t(n));
  }
  void OnPushPromiseEnd() override {
    put<uint8_t>(20);
  }
  void OnPing(const Http2FrameHeader& h, const Http2PingFields& g) override {
    put<uint8_t>(21); header(h); putString({reinterpret_cast<const char*>(g.opaque_bytes),8});
  }
  void OnPingAck(const Http2FrameHeader& h, const Http2PingFields& g) override {
    put<uint8_t>(22); header(h); putString({reinterpret_cast<const char*>(g.opaque_bytes),8});
  }
  void OnGoAwayStart(const Http2FrameHeader& h, const Http2GoAwayFields& w) override {
    put<uint8_t>(23); header(h); put<uint32_t>(w.last_stream_id); put<uint32_t>(uint32_t(w.error_code));
  }
  void OnGoAwayOpaqueData(const char* d, size_t len) override {
    put<uint8_t>(24); putString({d,len});
  }
  void OnGoAwayEnd() override {
    put<uint8_t>(25);
  }
  void OnWindowUpdate(const Http2FrameHeader& h, uint32_t u) override {
    put<uint8_t>(26); header(h); put<uint32_t>(uint32_t(u));
  }
  void OnAltSvcStart(const Http2FrameHeader& h, size_t n, size_t m) override {
    put<uint8_t>(27); header(h); put<uint32_t>(uint32_t(n)); put<uint32_t>(uint32_t(m));
  }
  void OnAltSvcOriginData(const char* d, size_t len) override {
    put<uint8_t>(28); putString({d,len});
  }
  void OnAltSvcValueData(const char* d, size_t len) override {
    put<uint8_t>(29); putString({d,len});
  }
  void OnAltSvcEnd() override {
    put<uint8_t>(30);
  }
  void OnPriorityUpdateStart(const Http2FrameHeader& h, const Http2PriorityUpdateFields& a) override {
    put<uint8_t>(31); header(h); put<uint32_t>(a.prioritized_stream_id);
  }
  void OnPriorityUpdatePayload(const char* d, size_t len) override {
    put<uint8_t>(32); putString({d,len});
  }
  void OnPriorityUpdateEnd() override {
    put<uint8_t>(33);
  }
  void OnUnknownStart(const Http2FrameHeader& h) override {
    put<uint8_t>(34); header(h);
  }
  void OnUnknownPayload(const char* d, size_t len) override {
    put<uint8_t>(35); putString({d,len});
  }
  void OnUnknownEnd() override {
    put<uint8_t>(36);
  }
  void OnPaddingTooLong(const Http2FrameHeader& h, size_t n) override {
    put<uint8_t>(37); header(h); put<uint32_t>(uint32_t(n));
  }
  void OnFrameSizeError(const Http2FrameHeader& h) override {
    put<uint8_t>(38); header(h);
  }
};

int main() {
  while (getchar()!=EOF) {
    Trace t; t.accept=get<uint8_t>();
    Http2FrameDecoder d(&t);
    d.set_maximum_payload_size(get<uint32_t>());
    for (uint32_t n=get<uint32_t>();n>0;--n) {
      const auto input=getString();
      DecodeBuffer b(input.data(),input.size());
      do {
        const auto status=d.DecodeFrame(&b);
        put<uint8_t>(0); put<uint8_t>(uint8_t(status));
        put<uint32_t>(b.Offset()); put<uint8_t>(d.IsDiscardingPayload());
      } while(b.HasData()||d.IsDiscardingPayload()&&d.remaining_payload()+d.remaining_padding()==0);
    }
  }
}
