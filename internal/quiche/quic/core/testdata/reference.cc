// Test driver for the original QUICHE sources. One request and result per line.
#include <iostream>
#include <map>
#include "quiche/quic/core/quic_session.h"
#include "quiche/quic/core/quic_flow_controller.h"
#include "quiche/quic/core/quic_write_blocked_list.h"
#include <string>
#include "absl/strings/escaping.h"
#include "quiche/quic/core/quic_data_reader.h"
#include "quiche/quic/core/quic_data_writer.h"
#include "quiche/quic/core/crypto/transport_parameters.h"

#include "quiche/quic/core/quic_framer.h"
#include "quiche/quic/core/crypto/quic_decrypter.h"
#include "quiche/quic/core/crypto/quic_encrypter.h"

#include "quiche/quic/core/quic_received_packet_manager.h"
#include "quiche/quic/core/quic_connection_stats.h"
#include "quiche/quic/core/congestion_control/rtt_stats.h"
#include "quiche/quic/core/congestion_control/tcp_cubic_sender_bytes.h"
#include "quiche/quic/core/congestion_control/pacing_sender.h"
#include "quiche/quic/core/quic_sent_packet_manager.h"
#include "quiche/quic/core/quic_clock.h"
#include "quiche/quic/core/quic_connection_id_manager.h"
#include "quiche/quic/core/quic_alarm_factory.h"
#include "quiche/quic/core/session_notifier_interface.h"
#include "quiche/quic/core/quic_stream_sequencer_buffer.h"
#include "quiche/quic/core/quic_stream_send_buffer_inlining.h"
#include "quiche/quic/core/quic_stream_id_manager.h"
#include "quiche/common/simple_buffer_allocator.h"
#include "quiche/quic/core/quic_chaos_protector.h"
#include "quiche/quic/core/crypto/quic_random.h"
using namespace quic;
class Random final:public QuicRandom {
 public:
  std::array<uint64_t,4> s = {1,2,3,4};
  void RandBytes(void*,size_t) override{std::abort();}
  uint64_t RandUint64() override{std::abort();}
  void InsecureRandBytes(void*,size_t) override{std::abort();}
  uint64_t InsecureRandUint64() override{
     auto x=s[0]+s[3];
     auto value=((x<<23)|(x>>41))+s[0];
     auto t=s[1]<<17;
     s[2]^=s[0];s[3]^=s[1];s[1]^=s[2];s[0]^=s[3];
     s[2]^=t;s[3]=(s[3]<<45)|(s[3]>>19);
     return value;
  }
};
class StreamDelegate final:public QuicStreamIdManager::DelegateInterface {
public:
  bool CanSendMaxStreams() override{return true;}
  void SendMaxStreams(QuicStreamCount,bool) override{}
};
uint64_t checksum(absl::string_view data) {
  uint64_t sum=0;
  for(uint8_t b:data) sum=sum*31+b;
  return sum;
}
class Clock final : public QuicClock {
 public:
  uint64_t now=1;
  QuicTime ApproximateNow() const override {return Now();}
  QuicTime Now() const override {return CreateTimeFromMicroseconds(now);}
  QuicWallTime WallNow() const override {return QuicWallTime::FromUNIXMicroseconds(now);}
};
// Alarm callbacks are driven by the test operations, without an event loop.
class Alarm final : public QuicAlarm {
 public:
  using QuicAlarm::QuicAlarm;
  void SetImpl() override {}
  void CancelImpl() override {}
};
class AlarmFactory final : public QuicAlarmFactory {
 public:
  QuicAlarm* CreateAlarm(QuicAlarm::Delegate* d) override {
    return new Alarm(QuicArenaScopedPtr<QuicAlarm::Delegate>(d));
  }
  QuicArenaScopedPtr<QuicAlarm> CreateAlarm(QuicArenaScopedPtr<QuicAlarm::Delegate> d,
                                           QuicConnectionArena*) override {
    return QuicArenaScopedPtr<QuicAlarm>(new Alarm(std::move(d)));
  }
};
class Notify final : public SessionNotifierInterface {
public:
  bool OnFrameAcked(const QuicFrame&,QuicTime::Delta,QuicTime,bool) override{return true;}
  void OnStreamFrameRetransmitted(const QuicStreamFrame&) override{}
  void OnFrameLost(const QuicFrame&) override{}
  bool RetransmitFrames(const QuicFrames&,TransmissionType) override{return true;}
  bool IsFrameOutstanding(const QuicFrame&) const override{return true;}
  bool HasUnackedCryptoData() const override{return false;}
  bool HasUnackedStreamData() const override{return true;}
};
#include "visitor.h"
#include "packet_creator_reference.inc"
int main(){
  QuicConnectionStats stats;
  RttStats rtt;
  QuicReceivedPacketManager received(&stats);
  received.set_max_ack_ranges(255);
  TcpCubicSenderBytes sender(nullptr,&rtt,false,32,2000,&stats);
  PacingSender pacing;
  pacing.set_sender(&sender);
  QuicStreamSequencerBuffer seq(8*8192+123);
  quiche::SimpleBufferAllocator allocator;
  QuicStreamSendBufferInlining send(&allocator);
  Random random;
  StreamDelegate streamDelegate;
  QuicStreamIdManager streams(&streamDelegate,true,Perspective::IS_CLIENT,ParsedQuicVersion::RFCv1(),23,103);
  Clock clock;
  Notify notify;
  AlarmFactory factory;
  std::unique_ptr<QuicPeerIssuedConnectionIdManager> cids;
  QuicSentPacketManager manager(Perspective::IS_CLIENT,&clock,nullptr,&stats,kCubicBytes);
  manager.SetSessionNotifier(&notify);
  manager.EnableMultiplePacketNumberSpacesSupport();
  manager.EnableIetfPtoAndLossDetection();
  manager.using_pacing_=true;
  const auto us=QuicTime::Delta::FromMicroseconds;
  QuicSession session;
  session.link.time=&clock;
  session.link.rtt=&rtt;
  QuicControlFrameManager ctrl(&session);
  std::map<uint32_t,QuicFrame> sent;
  QuicFlowController connection_flow(&session,UINT32_MAX,true,32768,15<<20,128<<20,true,nullptr);
  QuicFlowController flow(&session,12,false,8192,6<<20,64<<20,true,&connection_flow);
  QuicWriteBlockedList scheduler;
  for (char op;std::cin>>op;) {
    if (op=='V') {
      uint64_t value;
      int cap, force;
      std::cin>>value>>cap>>force;
      char scratch[8];
      QuicDataWriter w(cap,scratch);
      bool ok=force ? w.WriteVarInt62WithForcedLength(value,static_cast<quiche::QuicheVariableLengthIntegerLength>(force)) :
                      w.WriteVarInt62(value);
      std::cout<<ok<<" "<<w.length()<<" "<<absl::BytesToHexString(absl::string_view(scratch,w.length()))<<"\n";
    } else if(op=='R') {
      std::string hex,b;
      std::cin>>hex;
      if(hex!="-"&&!absl::HexStringToBytes(hex,&b)) return 1;
      QuicDataReader r(b);
      uint64_t value=42;
      int length=r.PeekVarInt62Length();
      bool ok=r.ReadVarInt62(&value);
      std::cout<<ok<<" "<<value<<" "<<length<<" "<<r.BytesRemaining()<<"\n";
     } else if(op=='T') {
      int64_t send_delta,delay;
      std::cin>>send_delta>>delay;
      auto ok=rtt.UpdateRtt(us(send_delta),us(delay),QuicTime::Zero()+us(1000));
      std::cout<<ok<<" "<<rtt.min_rtt().ToMicroseconds()<<" "<<rtt.latest_rtt().ToMicroseconds()<<" "
               <<rtt.smoothed_rtt().ToMicroseconds()<<" "<<rtt.previous_srtt().ToMicroseconds()<<" "
               <<rtt.mean_deviation().ToMicroseconds()<<"\n";
    } else if(op=='A') {
      uint64_t n,least;
      int64_t receipt,now;
      bool eliciting,reset;
      std::cin>>n>>receipt>>now>>eliciting>>reset>>least;
      if(reset) received.ResetAckStates();
      if(least!=UINT64_MAX) received.DontWaitForPacketsBefore(QuicPacketNumber(least));
      QuicPacketHeader h;
      h.packet_number=QuicPacketNumber(n);
      bool awaited=received.IsAwaitingPacket(h.packet_number);
      auto t=QuicTime::Zero()+us(now);
      if(awaited) {
        received.RecordPacketReceived(h,QuicTime::Zero()+us(receipt),ECN_NOT_ECT);
        received.MaybeUpdateAckTimeout(eliciting,h.packet_number,QuicTime::Zero()+us(receipt),t,&rtt);
      }
      received.GetUpdatedAckFrame(t);
      std::cout<<awaited<<" "<<received.ack_frame_updated()<<" "<<received.GetLargestObserved().ToUint64()<<" "
               <<(received.ack_timeout()-QuicTime::Zero()).ToMicroseconds()<<" "<<received.ack_frame().packets.NumIntervals()<<" "
               <<received.ack_frame().ack_delay_time.ToMicroseconds()<<" "<<received.ack_frequency_<<"\n";
    } else if(op=='S') {
      uint64_t now,n,bytes,prior;
      int type;
      std::cin>>now>>type>>n>>bytes>>prior;
      auto t=QuicTime::Zero()+us(now);
      auto number=QuicPacketNumber(n);
      if(type<2) {
        pacing.OnPacketSent(t,prior,number,bytes,type?HAS_RETRANSMITTABLE_DATA:NO_RETRANSMITTABLE_DATA);
      } else if(type==4) {
        pacing.OnApplicationLimited();
      } else {
        AckedPacketVector acked;
        LostPacketVector lost;
        if(type==2) acked.emplace_back(number,bytes,t);
        else lost.emplace_back(number,bytes);
        pacing.OnCongestionEvent(type==2,prior,t,acked,lost,0,0);
      }
      auto wait=pacing.TimeUntilSend(t,prior);
      std::cout<<sender.GetCongestionWindow()<<" "<<sender.GetSlowStartThreshold()<<" "<<sender.InSlowStart()<<" "
               <<sender.InRecovery()<<" "<<sender.CanSend(prior)<<" "<<sender.PacingRate(prior).ToBitsPerSecond()<<" "
               <<(wait.IsInfinite()?-1:wait.ToMicroseconds())<<"\n";
    } else if(op=='M') {
      uint64_t n,bytes,delay;
      int type,l;
      std::cin>>clock.now>>type>>l>>n>>bytes>>delay;
      auto t=clock.Now();
      auto pn=QuicPacketNumber(n);
      auto level=static_cast<EncryptionLevel>(l);
      if(type<2){
        SerializedPacket packet(pn,PACKET_2BYTE_PACKET_NUMBER,nullptr,bytes,false,false);
        packet.encryption_level=level;
        if(type)packet.retransmittable_frames.emplace_back(QuicPingFrame(n));
        manager.OnPacketSent(&packet,t,NOT_RETRANSMISSION,type?HAS_RETRANSMITTABLE_DATA:NO_RETRANSMITTABLE_DATA,true,ECN_NOT_ECT);
      }else if(type==2){
        manager.OnAckFrameStart(pn,us(delay),t);
        manager.OnAckRange(QuicPacketNumber(bytes),pn+1);
        manager.OnAckFrameEnd(t,QuicPacketNumber(clock.now),level,std::nullopt);
      }else if(type==3){
        manager.OnRetransmissionTimeout();
        manager.MaybeSendProbePacket();
      }else if(type==4)manager.NeuterUnencryptedPackets();
      else if(type==5)manager.SetHandshakeConfirmed();
      else if(type==6)manager.MarkInitialPacketsForRetransmission();
      auto wait=manager.TimeUntilSend(t);
      std::cout<<manager.GetLeastUnacked().ToUint64()<<" "<<manager.unacked_packets_.bytes_in_flight()<<" "
               <<manager.GetRttStats()->smoothed_rtt().ToMicroseconds()<<" "<<manager.GetCongestionWindowInBytes()<<" "
               <<(manager.GetRetransmissionTime()-QuicTime::Zero()).ToMicroseconds()<<" "
               <<(wait.IsInfinite()?-1:wait.ToMicroseconds())<<" "<<manager.GetPtoDelay().ToMicroseconds()<<"\n";
    } else if(op=='B') {
      int method,value;
      uint64_t offset,length,hash=0;
      std::cin>>method>>offset>>length>>value;
      std::string b(length,static_cast<char>(value)),err;
      size_t processed=0;
      QuicErrorCode code=QUIC_NO_ERROR;
      if(method==0)code=seq.OnStreamData(offset,b,&processed,&err);
      else if(method==1){
        iovec io{b.data(),b.size()};
        code=seq.Readv(&io,1,&processed,&err);
        hash=checksum(absl::string_view(b).substr(0,processed));
      }else if(method==2)processed=seq.MarkConsumed(length);
      else if(method==3)processed=seq.FlushBufferedFrames();
      else if(method==5){
        iovec region{};
        if(seq.PeekRegion(offset,&region)){
          processed=region.iov_len;
          hash=checksum(absl::string_view(static_cast<const char*>(region.iov_base),processed));
        }
      }else seq.ReleaseWholeBuffer();
      std::cout<<static_cast<int>(code)<<" "<<processed<<" "<<hash<<" "<<seq.BytesConsumed()<<" "<<seq.BytesBuffered()<<" "
               <<seq.ReadableBytes()<<" "<<seq.NextExpectedByte()<<" "<<seq.current_blocks_count_<<"\n";
    } else if(op=='D') {
      int method,value;
      uint64_t offset,length,processed=0;
      std::cin>>method>>offset>>length>>value;
      std::string data(length,static_cast<char>(value));
      bool ok=true;
      if(method==0)send.SaveStreamData(data);
      else if(method==1)send.OnStreamDataConsumed(length);
      else if(method==2)ok=send.OnStreamDataAcked(offset,length,&processed);
      else if(method==3)send.OnStreamDataLost(offset,length);
      else if(method==4)send.OnStreamDataRetransmitted(offset,length);
      else {
        QuicDataWriter w(length,data.data());
        ok=send.WriteStreamData(offset,length,&w);
        if(ok)processed=checksum(data);
      }
      StreamPendingRetransmission next(0,0);
      if(send.HasPendingRetransmission())next=send.NextPendingRetransmission();
      std::cout<<ok<<" "<<processed<<" "<<send.stream_offset()<<" "<<send.stream_bytes_written()<<" "
               <<send.stream_bytes_outstanding()<<" "<<send.TotalDataBufferedForTest()<<" "<<send.size()<<" "
               <<next.offset<<" "<<next.length<<"\n";
    } else if(op=='I') {
      int method;
      uint32_t n;
      std::cin>>method>>n;
      uint64_t value=0;
      std::string err;
      if(method==0)value=streams.MaybeIncreaseLargestPeerStreamId(n,&err);
      else if(method==1)streams.OnStreamClosed(n);
      else if(method==2)value=streams.IsAvailableStream(n);
      else if(method==3)value=streams.MaybeAllowNewOutgoingStreams(n);
      else if(method==4&&streams.CanOpenNextOutgoingStream())value=streams.GetNextOutgoingStreamId();
      std::cout<<value<<" "<<streams.outgoing_max_streams_<<" "<<streams.outgoing_stream_count_<<" "
               <<streams.incoming_actual_max_streams_<<" "<<streams.incoming_advertised_max_streams_<<" "
               <<streams.incoming_stream_count_<<" "<<streams.available_streams_.size()<<" "<<err<<"\n";
    } else if(op=='C') {
      int offset,n,padding;
      bool ack;
      std::cin>>offset>>n>>padding>>ack;
      QuicChaosProtector chaos(1320,ENCRYPTION_INITIAL,nullptr,&random);
      QuicFrames frames;
      if(ack)frames.emplace_back(new QuicAckFrame());
      frames.emplace_back(new QuicCryptoFrame(ENCRYPTION_INITIAL,offset,n));
      frames.emplace_back(QuicPaddingFrame(padding));
      if(!chaos.IngestFrames(frames))return 1;
      chaos.SplitCryptoFrame();
      chaos.AddPingFrames();
      chaos.SpreadPadding();
      chaos.ReorderFrames();
      for(auto& f:chaos.frames_){
        if(f.type==CRYPTO_FRAME)std::cout<<"c"<<f.crypto_frame->offset<<"+"<<f.crypto_frame->data_length;
        else if(f.type==PADDING_FRAME)std::cout<<"p"<<f.padding_frame.num_padding_bytes;
        else if(f.type==ACK_FRAME)std::cout<<"a";
        else std::cout<<"g";
      }
      std::cout<<"\n";
      DeleteFrames(&frames);
    } else if(op=='N') {
      int n;
      uint64_t base,value;
      std::cin>>n>>base>>value;
      QuicPacketNumber a;
      if(base!=UINT64_MAX) a=QuicPacketNumber(base);
      std::cout<<QuicFramer::CalculatePacketNumberFromWire(static_cast<QuicPacketNumberLength>(n),a,value)
               <<" "<<static_cast<int>(QuicFramer::GetMinPacketNumberLength(QuicPacketNumber(value)))<<"\n";
    } else if(op=='H') {
      std::string hex,b;
      int len;
      std::cin>>len>>hex;
      if(hex!="-"&&!absl::HexStringToBytes(hex,&b)) return 1;
      QuicFramer framer({ParsedQuicVersion::RFCv1()},QuicTime::Zero(),Perspective::IS_CLIENT,8);
      framer.SetExpectedClientConnectionIdLength(len);
      QuicPacketHeader h;
      QuicDataReader r(b);
      std::optional<uint8_t> scone;
      if(!framer.ProcessIetfPacketHeader(&r,&h,scone)) {
        std::cout<<0<<" "<<framer.detailed_error()<<"\n";
      } else {
        std::cout<<1<<" "<<static_cast<int>(h.long_packet_type)<<" "<<r.BytesRemaining()<<" "
                 <<static_cast<int>(h.destination_connection_id.length())<<" "<<static_cast<int>(h.source_connection_id.length())<<" "
                 <<h.retry_token.size()<<" "<<h.spin_bit<<"\n";
      }
    } else if(op=='F') {
      std::string hex,b;
      int level;
      std::cin>>level>>hex;
      if(hex!="-"&&!absl::HexStringToBytes(hex,&b)) return 1;
      auto version=ParsedQuicVersion::RFCv1();
      QuicFramer framer({version},QuicTime::Zero(),Perspective::IS_CLIENT,8);
      Visitor v;
      framer.set_visitor(&v);
      QuicPacketHeader h;
      h.version=version;
      h.form=(level==3?IETF_QUIC_SHORT_HEADER_PACKET:IETF_QUIC_LONG_HEADER_PACKET);
      h.long_packet_type=(level==0?INITIAL:(level==2?ZERO_RTT_PROTECTED:HANDSHAKE));
      QuicDataReader r(b);
      int ok=framer.ProcessIetfFrameData(&r,h,static_cast<EncryptionLevel>(level));
      std::cout<<ok<<" "<<static_cast<int>(framer.error())<<" "<<r.BytesRemaining()<<" "<<v.count<<" "<<framer.detailed_error()<<"\n";
    } else if(op=='W') {
      int action, urgency, inc, length;
      QuicStreamId id;
      std::cin>>action>>id>>urgency>>inc>>length;
      QuicStreamPriority priority(HttpStreamPriority{urgency, inc!=0});
      if(action==0) scheduler.RegisterStream(id, (id & 2)!=0, priority);
      if(action==1) scheduler.AddStream(id);
      if(action==2) scheduler.UpdateStreamPriority(id,priority);
      if(action==3) {
        id=scheduler.PopFront();
        scheduler.UpdateBytesForStream(id,length);
        if(inc) scheduler.AddStream(id);
      }
      std::cout<<id<<" "<<scheduler.NumBlockedStreams()<<" "
               <<scheduler.NumBlockedSpecialStreams()<<" "<<scheduler.IsStreamBlocked(id)<<"\n";
    } else if(op=='E') {
      auto read=[](TransportParameters* params){
        std::string hex,b,error;
        std::cin>>hex;
        if(hex!="-"&&!absl::HexStringToBytes(hex,&b)) std::abort();
        return ParseTransportParameters(ParsedQuicVersion::RFCv1(),Perspective::IS_SERVER,
          reinterpret_cast<const uint8_t*>(b.data()),b.size(),params,&error);
      };
      TransportParameters a,b;
      bool ok1=read(&a),ok2=read(&b);
      std::cout<<(ok1 && ok2 && a==b)<<"\n";
    } else if(op=='L') {
      int action;
      uint64_t n;
      std::cin>>clock.now>>action>>n;
      bool ok=false;
      switch(action) {
      case 0: flow.AddBytesConsumed(n); connection_flow.AddBytesConsumed(n); break;
      case 1: ok=flow.UpdateHighestReceivedOffset(n); break;
      case 2: flow.AddBytesSent(n);flow.MaybeSendBlocked();break;
      case 3: ok=flow.UpdateSendWindowOffset(n);break;
      case 4: flow.EnsureWindowAtLeast(n);break;
      case 5: flow.MaybeSendBlocked();break;
      }
      std::cout<<ok<<" "<<flow.SendWindowSize()<<" "<<flow.bytes_consumed()<<" "
               <<flow.receive_window_offset_<<" "<<flow.receive_window_size()<<" "
               <<flow.highest_received_byte_offset()<<" "<<flow.FlowControlViolation()<<" "
               <<connection_flow.receive_window_offset_<<" "<<connection_flow.receive_window_size()<<" "
               <<session.updates<<" "<<session.blocks<<"\n";
    } else if(op=='U') {
      int action;
      uint32_t id;
      std::cin>>action>>id;
      bool acked=false;
      if(action==0)ctrl.WriteOrBufferWindowUpdate(id,500);
      if(action==1)ctrl.WriteOrBufferStreamsBlocked(1,true);
      if(action==2)ctrl.WriteOrBufferMaxStreams(3,false);
      if(action==3)ctrl.WriteOrBufferBlocked(id,100);
      if(action==4){
        auto frame=ctrl.HasPendingRetransmission()?ctrl.NextPendingRetransmission():
                   ctrl.control_frames_.at(ctrl.least_unsent_-ctrl.least_unacked_);
        id=GetControlFrameId(frame);
        sent[id]=frame;
        ctrl.OnControlFrameSent(frame);
      }
      if(action==5)acked=ctrl.OnControlFrameAcked(sent.at(id));
      if(action==6)ctrl.OnControlFrameLost(sent.at(id));
      std::cout<<id<<" "<<acked<<" "<<ctrl.least_unacked_<<" "<<ctrl.least_unsent_<<" "
               <<ctrl.control_frames_.size()<<" "<<ctrl.pending_retransmissions_.size()<<" "
               <<ctrl.NumBufferedMaxStreams()<<" "<<ctrl.window_update_frames_.size()<<" "
               <<ctrl.WillingToWrite()<<"\n";
    } else if(op=='Y') {
      int64_t initial,smooth,dev,delay;
      int count,multiple;
      std::cin>>initial>>smooth>>dev>>delay>>count>>multiple;
      manager.SetInitialRtt(us(initial),false);
      manager.rtt_stats_.smoothed_rtt_=us(smooth);
      manager.rtt_stats_.mean_deviation_=us(dev);
      manager.consecutive_pto_count_=count;
      manager.peer_max_ack_delay_=us(delay);
      manager.unacked_packets_.bytes_in_flight_=multiple?2000:500;
      std::cout<<manager.GetRttStats()->initial_rtt().ToMicroseconds()<<" "
               <<manager.GetProbeTimeoutDelay(INITIAL_DATA).ToMicroseconds()<<" "
               <<manager.GetPtoDelay().ToMicroseconds()<<" "
               <<manager.GetPathDegradingDelay().ToMicroseconds()<<" "
               <<manager.GetNetworkBlackholeDelay(5).ToMicroseconds()<<"\n";
    } else if(op=='J') {
      int limit,flush;
      uint64_t sequence,prior,value;
      std::cin>>limit>>sequence>>prior>>value>>flush;
      if(limit) cids=std::make_unique<QuicPeerIssuedConnectionIdManager>(limit,QuicConnectionId("0",1),
                                       &clock,&factory,nullptr,nullptr);
      QuicNewConnectionIdFrame frame;
      frame.sequence_number=sequence;
      frame.retire_prior_to=prior;
      auto text=std::to_string(value);
      frame.connection_id=QuicConnectionId(text.data(),text.size());
      std::string error;
      bool duplicate=false;
      auto code=cids->OnNewConnectionIdFrame(frame,&error,&duplicate);
      uint64_t retired=0;
      if(flush && code==QUIC_NO_ERROR) {
        cids->retire_connection_id_alarm_->Cancel();
        if(cids->active_connection_id_data_.empty())cids->ConsumeOneUnusedConnectionId();
        for(auto n:cids->ConsumeToBeRetiredConnectionIdSequenceNumbers())retired=retired*257+n+1;
      }
      uint64_t active=cids->active_connection_id_data_.empty()?UINT64_MAX:cids->active_connection_id_data_.front().sequence_number;
      std::cout<<static_cast<uint32_t>(code)<<" "<<duplicate<<" "<<active<<" "
               <<cids->unused_connection_id_data_.size()<<" "<<cids->to_be_retired_connection_id_data_.size()<<" "
               <<cids->recent_new_connection_id_sequence_numbers_.Size()<<" "<<retired<<"\n";
    } else if(op=='G'||op=='K') {
      packet_creator_case(op=='K');
    } else if(op=='P') {
      std::string hex,b;
      int server;
      std::cin>>server>>hex;
      if(hex!="-"&&!absl::HexStringToBytes(hex,&b)) return 1;
      TransportParameters params;
      std::string error;
      bool ok=ParseTransportParameters(ParsedQuicVersion::RFCv1(),server?Perspective::IS_SERVER:Perspective::IS_CLIENT,
          reinterpret_cast<const uint8_t*>(b.data()),b.size(),&params,&error);
      std::cout<<ok<<"\n";
    } else return 1;
  }
}
