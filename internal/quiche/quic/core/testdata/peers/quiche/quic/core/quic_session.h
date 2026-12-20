// Test fixture for the clock, RTT and frame sink used by QuicFlowController.
// The flow-control algorithm itself is compiled unchanged from QUICHE.
#pragma once

#include "quiche/quic/core/congestion_control/rtt_stats.h"
#include "quiche/quic/core/quic_clock.h"
#include "quiche/quic/core/quic_control_frame_manager.h"
#include "quiche/quic/core/quic_versions.h"

namespace quic {
class QuicConnection {
 public:
  const QuicClock* clock() const { return time; }
  const RttStats* GetRttStats() const { return rtt; }
  const QuicConnection& sent_packet_manager() const { return *this; }
  bool connected() const { return true; }
  QuicTransportVersion transport_version() const { return QUIC_VERSION_IETF_RFC_V1; }
  void CloseConnection(QuicErrorCode, const std::string&, ConnectionCloseBehavior) {
    std::abort();
  }
  const QuicClock* time;
  const RttStats* rtt;
};

class QuicSession final: public QuicControlFrameManager::DelegateInterface {
 public:
  QuicConnection* connection() { return &link; }
  Perspective perspective() const { return Perspective::IS_CLIENT; }
  QuicTransportVersion transport_version() const { return link.transport_version(); }
  void SendWindowUpdate(QuicStreamId, QuicStreamOffset) { ++updates; }
  void SendBlocked(QuicStreamId, QuicStreamOffset) { ++blocks; }
  void OnControlFrameManagerError(QuicErrorCode, std::string) override { std::abort(); }
  bool WriteControlFrame(const QuicFrame&, TransmissionType) override { return false; }
  QuicConnection link;
  size_t updates = 0, blocks = 0;
};
}  // namespace quic
