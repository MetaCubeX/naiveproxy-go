// Test-only adapters around the original QUICHE control-stream callbacks.
// Trace each WriteOrBufferData and the end of each outer flusher, as well
// as the processed prefix returned to the receive sequencer.
#pragma once
#include <cstring>
#include "absl/strings/str_cat.h"
#include "quiche/quic/core/crypto/quic_random.h"
#include "quiche/quic/core/http/http_constants.h"
#include "quiche/quic/core/quic_data_writer.h"
#include "quiche/quic/platform/api/quic_flags.h"
#include "quiche/quic/platform/api/quic_bug_tracker.h"

namespace quiche {
struct SuppliedRandom : QuicheRandom {
  std::string bytes;
  void RandBytes(void* dst, size_t n) override {
    if (n > bytes.size()) std::abort();
    std::memcpy(dst, bytes.data(), n);
    bytes.erase(0, n);
  }
  uint64_t RandUint64() override { std::abort(); }
  void InsecureRandBytes(void*, size_t) override { std::abort(); }
  uint64_t InsecureRandUint64() override { std::abort(); }
};
static SuppliedRandom supplied;
QuicheRandom* QuicheRandom::GetInstance() { return &supplied; }
}  // namespace quiche

namespace quic::control_flow {
struct QuicConnection {
  int depth = 0;
  struct ScopedPacketFlusher {
    QuicConnection* conn;
    explicit ScopedPacketFlusher(QuicConnection* c) : conn(c) { ++conn->depth; }
    ~ScopedPacketFlusher() { if (!--conn->depth) put<uint8_t>('F'); }
  };
  QuicErrorCode error = QUIC_NO_ERROR;
  std::string detail;
  bool connected() const { return error == QUIC_NO_ERROR; }
};
struct DebugVisitor {
  void OnSettingsFrameSent(const SettingsFrame&) {}
  void OnPriorityUpdateFrameSent(const PriorityUpdateFrame&) {}
  void OnGoAwayFrameSent(QuicStreamId) {}
  void OnPriorityUpdateFrameReceived(const PriorityUpdateFrame&) {}
  void OnGoAwayFrameReceived(const GoAwayFrame&) {}
  void OnOriginFrameReceived(const OriginFrame&) {}
  void OnAcceptChFrameReceived(const AcceptChFrame&) {}
  void OnUnknownFrameReceived(QuicStreamId, uint64_t, QuicByteCount) {}
};
struct Session {
  QuicConnection conn;
  QuicConnection* connection() { return &conn; }
  Perspective perspective() const { return Perspective::IS_CLIENT; }
  DebugVisitor* debug_visitor() { return nullptr; }
  void OnStreamError(QuicErrorCode error, absl::string_view detail) {
    if (!conn.connected()) return;
    conn.error = error;
    conn.detail = std::string(detail);
  }
  bool OnSettingsFrame(const SettingsFrame& frame) {
    put<uint8_t>('S'); putString(HttpEncoder::SerializeSettingsFrame(frame));
    return true;
  }
  void OnHttp3GoAway(uint64_t id) { put<uint8_t>('G'); put<uint64_t>(id); }
  void OnOriginFrame(const OriginFrame& frame) {
    put<uint8_t>('O'); putString(HttpEncoder::SerializeOriginFrame(frame));
  }
  void OnAcceptChFrame(const AcceptChFrame& frame) {
    put<uint8_t>('A'); putString(HttpEncoder::SerializeAcceptChFrame(frame));
  }
  bool OnPriorityUpdateForRequestStream(QuicStreamId, HttpStreamPriority) {
    return true;
  }
};
struct Stream {
  Session* spdy_session_;
  QuicStreamId id_;
  Stream(Session* s, QuicStreamId id) : spdy_session_(s), id_(id) {}
  Session* spdy_session() { return spdy_session_; }
  Session* session() { return spdy_session_; }
  Session* stream_delegate() { return spdy_session_; }
  QuicStreamId id() const { return id_; }
  void WriteOrBufferData(absl::string_view data, bool fin, std::nullptr_t) {
    if (fin || session()->conn.depth == 0) std::abort();
    put<uint8_t>('W'); put<uint8_t>(id_); putString(data);
  }
};
struct QuicSendControlStream : Stream {
  bool settings_sent_ = false;
  SettingsFrame settings_;
  using Stream::Stream;
  void MaybeSendSettingsFrame();
  void WritePriorityUpdate(QuicStreamId, HttpStreamPriority);
  void SendGoAway(QuicStreamId);
};
struct QpackSendStream : Stream {
  bool stream_type_sent_ = false;
  uint64_t http3_stream_type_;
  QpackSendStream(Session* s, QuicStreamId id, uint64_t type)
      : Stream(s, id), http3_stream_type_(type) {}
  void WriteStreamData(absl::string_view);
  void MaybeSendStreamType();
};
struct Sequencer {
  std::string region;
  bool GetReadableRegion(iovec* vec) {
    vec->iov_base = region.data();
    vec->iov_len = region.size();
    return !region.empty();
  }
  void MarkConsumed(uint64_t n) {
    if (n > region.size()) std::abort();
    region.erase(0, n);
    put<uint8_t>('M'); put<uint64_t>(n);
  }
  bool IsClosed() const { return false; }
};
class QuicReceiveControlStream : public Stream, public HttpDecoder::Visitor {
 public:
  explicit QuicReceiveControlStream(Session* s) : Stream(s, 3), decoder_(this) {}
  Sequencer* sequencer() { return &seq; }
  bool reading_stopped() { return !session()->conn.connected(); }
  void OnDataAvailable();
#include "control_visitor.h"
 private:
  bool ValidateFrameType(HttpFrameType);
  bool settings_frame_received_ = false;
  HttpDecoder decoder_;
  Sequencer seq;
};
#include "control_stream.h"

void send() {
  quiche::supplied.bytes = getString();
  Session s;
  QuicSendControlStream control(&s, 2);
  QpackSendStream encoder(&s, 10, kQpackEncoderStream);
  QpackSendStream decoder(&s, 6, kQpackDecoderStream);
  for (auto n = get<uint8_t>(); n; --n) {
    auto id = get<uint64_t>();
    control.settings_.values[id] = get<uint64_t>();
  }
  for (auto n = get<uint32_t>(); n; --n) {
    switch (get<uint8_t>()) {
      case 'S': control.MaybeSendSettingsFrame(); break;
      case 'P': {
        auto id = get<uint32_t>();
        HttpStreamPriority p;
        p.urgency = get<uint8_t>();
        p.incremental = get<uint8_t>();
        control.WritePriorityUpdate(id, p);
        break;
      }
      case 'G': control.SendGoAway(get<uint32_t>()); break;
      case 'E': encoder.WriteStreamData(getString()); break;
      case 'D': decoder.WriteStreamData(getString()); break;
      default: std::abort();
    }
  }
}

void receive() {
  Session s;
  QuicReceiveControlStream stream(&s);
  for (auto n = get<uint32_t>(); n; --n) {
    stream.sequencer()->region = getString();
    if (s.conn.connected()) stream.OnDataAvailable();
    put<uint8_t>(0);
    put<uint32_t>(s.conn.error);
    putString(s.conn.detail);
  }
}
}  // namespace quic::control_flow
