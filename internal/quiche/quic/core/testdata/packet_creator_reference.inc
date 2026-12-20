// The delegate supplies only the external decisions consulted by the
// original packet creator. All room checks, framing, packet boundaries,
// padding, AEAD and header protection are executed by QUICHE.
#include "quiche/quic/core/quic_packet_creator.h"
#include "quiche/quic/core/quic_coalesced_packet.h"
#include "quiche/quic/core/quic_stream_frame_data_producer.h"
#include "quiche/quic/core/crypto/aes_128_gcm_encrypter.h"
#include <openssl/sha.h>

class PacketWriter final : public QuicPacketCreator::DelegateInterface,
                           public QuicStreamFrameDataProducer {
 public:
  QuicPacketCreator* collector = nullptr;
  QuicCoalescedPacket datagram;
  quiche::SimpleBufferAllocator allocator;
  bool coalesce = false;
  int budget = 0;
  int gate = -1;
  uint64_t window = UINT64_MAX;
  QuicPacketBuffer GetPacketBuffer() override { return {}; }
  bool ShouldGeneratePacket(HasRetransmittableData data, IsHandshake) override {
    if (gate >= 0) {
      return gate == 2 || (gate == 1 && data == NO_RETRANSMITTABLE_DATA);
    }
    return budget != 0;
  }
  void MaybeBundleOpportunistically(TransmissionType) override {}
  QuicByteCount GetFlowControlSendWindowSize(QuicStreamId) override {
    return window;
  }
  SerializedPacketFate GetSerializedPacketFate(bool, EncryptionLevel) override {
    return coalesce ? COALESCE : SEND_TO_WRITER;
  }
  bool NextSpinBitToSend() override { return false; }
  void OnUnrecoverableError(QuicErrorCode code,
                            const std::string& text) override {
    std::cerr << code << " " << text << "\n";
    std::abort();
  }
  void PrintWire(const char* bytes, size_t length) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const uint8_t*>(bytes), length, hash);
    std::cout << length << "."
              << absl::BytesToHexString(absl::string_view(
                     reinterpret_cast<const char*>(hash), sizeof(hash)))
              << " ";
  }
  void FlushCoalesced() {
    if (datagram.length() == 0) return;
    char buffer[kMaxOutgoingPacketSize];
    auto length = collector->SerializeCoalescedPacket(
        datagram, buffer, sizeof(buffer));
    if (!length) std::abort();
    PrintWire(buffer, length);
    datagram.Clear();
  }
  void OnSerializedPacket(SerializedPacket packet) override {
    --budget;
    if (!collector) {
      PrintWire(packet.encrypted_buffer, packet.encrypted_length);
      return;
    }
    // QuicConnection::WritePacket, case COALESCE. Same connected
    // addresses, ECN and flow label throughout a flight.
    auto add = [&] {
      return datagram.MaybeCoalescePacket(
          packet, {}, {}, &allocator, collector->max_packet_length(),
          ECN_NOT_ECT, 0);
    };
    if (!add()) {
      FlushCoalesced();
      if (!add()) std::abort();
    }
    if (datagram.length() < datagram.max_packet_length()) {
      collector->SetSoftMaxPacketLength(
          datagram.max_packet_length() - datagram.length());
    }
  }
  WriteStreamDataResult WriteStreamData(QuicStreamId id, QuicStreamOffset off,
                                        QuicByteCount n,
                                        QuicDataWriter* writer) override {
    for (size_t i = 0; i < n; ++i) {
      if (!writer->WriteUInt8(static_cast<uint8_t>(id * 53 + off + i))) {
        return WRITE_FAILED;
      }
    }
    return WRITE_SUCCESS;
  }
  bool WriteCryptoData(EncryptionLevel, QuicStreamOffset off,
                       QuicByteCount n, QuicDataWriter* writer) override {
    return WriteStreamData(0, off, n, writer) == WRITE_SUCCESS;
  }
};

static void packet_creator_case(bool frame_retry) {
  int mode = 0, maximum = 1250, pn = 1, soft = 0, prefix, count = 0, action = 0;
  PacketWriter writer;
  if (frame_retry) {
    std::cin >> prefix >> writer.gate >> action;
  } else {
    std::cin >> mode >> maximum >> pn >> soft >> prefix >> writer.budget >> count;
  }
  Random random;
  QuicFramer framer({ParsedQuicVersion::RFCv1()}, QuicTime::Zero(),
                    Perspective::IS_CLIENT, 8);
  framer.set_data_producer(&writer);
  QuicPacketCreator creator(QuicConnectionId("abcdefgh", 8), &framer,
                            &random, &writer);
  auto encrypter = [] {
    auto enc = std::make_unique<Aes128GcmEncrypter>();
    if (!enc->SetKey(std::string(16, 1)) ||
        !enc->SetIV(std::string(12, 2)) ||
        !enc->SetHeaderProtectionKey(std::string(16, 3))) std::abort();
    return enc;
  };
  const EncryptionLevel levels[] = {
      ENCRYPTION_FORWARD_SECURE, ENCRYPTION_ZERO_RTT,
      ENCRYPTION_INITIAL, ENCRYPTION_HANDSHAKE};
  EncryptionLevel level = mode == 4 ? ENCRYPTION_INITIAL : levels[mode];
  writer.coalesce = mode != 0;
  if (mode == 4) {
    writer.collector = &creator;
    for (auto l : levels) creator.SetEncrypter(l, encrypter());
  } else {
    creator.SetEncrypter(level, encrypter());
  }
  creator.set_encryption_level(level);
  creator.packet_.packet_number_length = static_cast<QuicPacketNumberLength>(pn);
  creator.SetMaxPacketLength(maximum);
  creator.AttachPacketFlusher();
  if (frame_retry) {
    if (prefix != 0 && !creator.AddFrame(QuicFrame(QuicPaddingFrame(prefix)),
                                         NOT_RETRANSMISSION)) std::abort();
    QuicAckFrame ack;
    ack.packets.Add(QuicPacketNumber(23));
    ack.largest_acked = QuicPacketNumber(23);
    ack.ack_delay_time = QuicTime::Delta::Zero();
    bool ok = false;
    switch (action) {
      case 0:
        ok = creator.AddPathResponseFrame({});
        break;
      case 1:
        ok = creator.FlushAckFrame({QuicFrame(&ack)});
        break;
      case 2: {
        QuicFrame frame(QuicWindowUpdateFrame(1, 4, 100));
        ok = creator.ConsumeRetransmittableControlFrame(frame);
        if (!ok) DeleteFrame(&frame);
        break;
      }
      case 3:
        ok = creator.ConsumeRetransmittableControlFrame(QuicFrame(QuicPingFrame()));
        break;
      default:
        std::abort();
    }
    creator.Flush();
    std::cout << ok << "\n";
    return;
  }
  if (soft > 0) creator.SetSoftMaxPacketLength(soft);
  if (prefix > 0) {
    if (!creator.AddFrame(QuicFrame(QuicPaddingFrame(prefix)),
                          NOT_RETRANSMISSION)) std::abort();
  } else if (prefix == -1) {
    if (!creator.AddFrame(QuicFrame(QuicPingFrame()), NOT_RETRANSMISSION))
      std::abort();
  } else if (prefix == -2) {
    if (!creator.AddPathResponseFrame({})) std::abort();
  }
  uint64_t total = 0;
  int fins = 0;
  for (int i = 0; i < count; ++i) {
    uint32_t id;
    uint64_t off, n;
    bool fin;
    int action = mode;
    if (mode == 4) {
      std::cin >> action;
      if (level != levels[action]) {
        creator.FlushCurrentPacket();
        level = levels[action];
        creator.set_encryption_level(level);
      }
    }
    std::cin >> id >> off >> n >> fin >> writer.window;
    if (action >= 2) {
      total += creator.ConsumeCryptoData(level, n, off);
    } else {
      auto c = creator.ConsumeData(id, n, off, fin ? FIN : NO_FIN);
      total += c.bytes_consumed;
      fins += c.fin_consumed;
    }
  }
  creator.Flush();
  writer.FlushCoalesced();
  std::cout << total << " " << fins << "\n";
}
