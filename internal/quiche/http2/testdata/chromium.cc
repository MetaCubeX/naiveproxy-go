// Test-only adapter for the pinned Chromium net/spdy implementation.
#include <algorithm>
#include <array>
#include <list>
#include <map>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>
#include "quiche/testdata/protocol.h"
#include "quiche/http2/core/http2_frame_decoder_adapter.h"
#include "quiche/http2/core/spdy_framer.h"
#include "quiche/http2/core/spdy_no_op_visitor.h"

#define NET_EXPORT_PRIVATE
#define CHECK(c) QUICHE_CHECK(c)
#define DCHECK(c) QUICHE_DCHECK(c)
#define DCHECK_EQ(a,b) QUICHE_DCHECK_EQ(a,b)

template<class T> using raw_ptr = T*;
namespace base {
template<class T> using span = std::span<T>;
struct TimeTicks { static TimeTicks Now() { return {}; } };
struct FeatureList { static bool IsEnabled(bool enabled) { return enabled; } };
static uint8_t bypass;
template<class T> void UmaHistogramEnumeration(const char*, T value) {
  bypass = static_cast<uint8_t>(value);
}
void StringAppendF(std::string*, const char*, ...) {}
}  // namespace base
namespace net {
struct NetLogWithSource {};
namespace features {
constexpr bool kAlpsParsing = true;
constexpr bool kAlpsClientHintParsing = true;
}
struct HttpUtil {
  static bool IsTokenChar(char);
  static bool IsToken(std::string_view);
  static bool IsValidHeaderName(std::string_view);
};
}  // namespace net
#include "net_spdy.h"
#include "spdy_flow.h"

namespace {
void block(const quiche::HttpHeaderBlock& b) {
  put<uint32_t>(b.size());
  for (const auto& f : b) {
    putString(f.first);
    putString(f.second);
  }
}

void dependency(uint32_t parent, int weight, bool exclusive) {
  put<uint32_t>(parent);
  put<uint32_t>(weight);
  put<uint8_t>(exclusive);
}

struct Trace : net::BufferedSpdyFramerVisitorInterface {
  bool accept;
  void OnError(http2::Http2DecoderAdapter::SpdyFramerError e) override {
    put<uint8_t>(1); put<uint32_t>(uint32_t(e));
  }
  void OnStreamError(uint32_t id, const std::string& detail) override {
    put<uint8_t>(2); put<uint32_t>(id); putString(detail);
  }
  void OnDataFrameHeader(uint32_t id, size_t n, bool fin) override {
    put<uint8_t>(3); put<uint32_t>(id); put<uint32_t>(n); put<uint8_t>(fin);
  }
  void OnStreamFrameData(uint32_t id, const char* data, size_t n) override {
    put<uint8_t>(4); put<uint32_t>(id); putString({data,n});
  }
  void OnStreamEnd(uint32_t id) override {
    put<uint8_t>(5); put<uint32_t>(id);
  }
  void OnStreamPadding(uint32_t id, size_t n) override {
    put<uint8_t>(6); put<uint32_t>(id); put<uint32_t>(n);
  }
  void OnRstStream(uint32_t id, spdy::SpdyErrorCode code) override {
    put<uint8_t>(7); put<uint32_t>(id); put<uint32_t>(uint32_t(code));
  }
  void OnSettings() override { put<uint8_t>(8); }
  void OnSetting(spdy::SpdySettingsId k, uint32_t v) override {
    put<uint8_t>(9); put<uint32_t>(uint32_t(k)); put<uint32_t>(v);
  }
  void OnSettingsAck() override { put<uint8_t>(10); }
  void OnSettingsEnd() override { put<uint8_t>(11); }
  void OnPing(uint64_t ping, bool ack) override {
    put<uint8_t>(12); put<uint64_t>(ping); put<uint8_t>(ack);
  }
  void OnGoAway(uint32_t id, spdy::SpdyErrorCode code, std::string_view debug) override {
    put<uint8_t>(13); put<uint32_t>(id); put<uint32_t>(uint32_t(code)); putString(debug);
  }
  void OnHeaders(uint32_t id, bool has_priority, int weight, uint32_t parent,
                 bool exclusive, bool fin, quiche::HttpHeaderBlock b, base::TimeTicks) override {
    put<uint8_t>(14); put<uint32_t>(id); put<uint8_t>(has_priority);
    if (has_priority) dependency(parent,weight,exclusive);
    put<uint8_t>(fin); block(b);
  }
  void OnWindowUpdate(uint32_t id, int delta) override {
    put<uint8_t>(15); put<uint32_t>(id); put<uint32_t>(delta);
  }
  void OnPushPromise(uint32_t id, uint32_t promised, quiche::HttpHeaderBlock b) override {
    put<uint8_t>(16); put<uint32_t>(id); put<uint32_t>(promised); block(b);
  }
  void OnAltSvc(uint32_t id, std::string_view origin,
                const spdy::SpdyAltSvcWireFormat::AlternativeServiceVector& v) override {
    put<uint8_t>(17); put<uint32_t>(id); putString(origin); put<uint32_t>(v.size());
  }
  bool OnUnknownFrame(uint32_t id, uint8_t type) override {
    put<uint8_t>(18); put<uint32_t>(id); put<uint8_t>(type); return accept;
  }
};

void buffered() {
  Trace visitor;
  visitor.accept = get<uint8_t>();
  net::BufferedSpdyFramer d(get<uint32_t>(), {});
  d.set_visitor(&visitor);
  d.UpdateHeaderDecoderTableSize(get<uint32_t>());
  for (auto n = get<uint32_t>(); n != 0; --n) {
    const auto data = getString();
    const auto consumed = d.ProcessInput(data.data(), data.size());
    put<uint8_t>(0);
    put<uint32_t>(consumed);
    put<uint32_t>(uint32_t(d.state()));
    put<uint32_t>(uint32_t(d.spdy_framer_error()));
    put<uint8_t>(d.HasError());
  }
}

void alps() {
  net::AlpsDecoder d;
  const auto data = getString();
  const auto e = d.Decode({data.data(), data.size()});
  put<uint8_t>(uint8_t(e));
  put<uint8_t>(base::bypass);
  put<uint32_t>(d.settings_frame_count());
  put<uint32_t>(d.GetSettings().size());
  for (const auto& kv : d.GetSettings()) {
    put<uint32_t>(uint32_t(kv.first));
    put<uint32_t>(kv.second);
  }
  put<uint32_t>(d.GetAcceptCh().size());
  for (const auto& kv : d.GetAcceptCh()) {
    putString(kv.origin);
    putString(kv.value);
  }
}

void coalescer() {
  net::HeaderCoalescer h(get<uint32_t>(), {});
  h.OnHeaderBlockStart();
  for (auto n = get<uint32_t>(); n != 0; --n) {
    const auto name = getString();
    const auto value = getString();
    h.OnHeader(name, value);
    put<uint8_t>(h.error_seen());
  }
  h.OnHeaderBlockEnd(0, 0);
  block(h.release_headers());
}
}  // namespace

int main() {
  net::Http2PriorityDependencies p;
  for (int op; (op = getchar()) != EOF;) {
    switch (op) {
      case 'A': alps(); break;
      case 'Q': readQueue(); break;
      case 'F': flow(); break;
      case 'H': coalescer(); break;
      case 'B': buffered(); break;
      case 'C': {
        const auto id = get<uint32_t>();
        uint32_t parent = 0;
        int weight = 0;
        bool exclusive = false;
        p.OnStreamCreation(id, get<uint8_t>(), &parent, &weight, &exclusive);
        dependency(parent, weight, exclusive);
        break;
      }
      case 'U': {
        const auto id = get<uint32_t>();
        const auto changes = p.OnStreamUpdate(id, get<uint8_t>());
        put<uint32_t>(changes.size());
        for (const auto& d : changes) {
          put<uint32_t>(d.id);
          dependency(d.parent_stream_id, d.weight, d.exclusive);
        }
        break;
      }
      case 'D': p.OnStreamDestruction(get<uint32_t>()); break;
      default: std::abort();
    }
  }
}
