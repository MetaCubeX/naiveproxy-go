// Test-only process. Protocol implementations and flags are QUICHE originals.
#include <map>
#include <memory>
#include "quiche/common/http/http_header_block.h"
#include "quiche/quic/core/qpack/qpack_encoder.h"
#include "quiche/quic/core/qpack/qpack_decoder.h"
#include "quiche/quic/core/qpack/qpack_decoded_headers_accumulator.h"
#include "quiche/quic/core/qpack/qpack_required_insert_count.h"
#include "quiche/quic/core/qpack/qpack_index_conversions.h"
#include "quiche/testdata/protocol.h"

namespace {
using namespace quic;
struct Sender : public QpackStreamSenderDelegate {
  explicit Sender(uint8_t tag): tag(tag) {}
  uint8_t tag;
  uint64_t buffered=0;
  void WriteStreamData(absl::string_view data) override {put(tag);putString(data);}
  uint64_t NumBytesBuffered() const override {return buffered;}
};
struct Errors : public QpackEncoder::DecoderStreamErrorDelegate,
                public QpackDecoder::EncoderStreamErrorDelegate {
  void OnDecoderStreamError(QuicErrorCode code,absl::string_view msg) override {
    put<uint8_t>('d');put<uint32_t>(code);putString(msg);
  }
  void OnEncoderStreamError(QuicErrorCode code,absl::string_view msg) override {
    put<uint8_t>('e');put<uint32_t>(code);putString(msg);
  }
};
struct Headers : public QpackDecodedHeadersAccumulator::Visitor {
  explicit Headers(uint32_t id,QpackDecoder* d,uint64_t limit)
      :id(id),acc(id,d,this,limit){}
  uint32_t id;
  QpackDecodedHeadersAccumulator acc;
  bool done=false;
  void OnHeadersDecoded(QuicHeaderList headers,bool exceeded) override{
    put<uint8_t>('H');put(id);put<uint8_t>(exceeded);
    put<uint64_t>(headers.uncompressed_header_bytes());
    put<uint64_t>(headers.compressed_header_bytes());
    for(const auto& [name,value]:headers){put<uint8_t>(1);putString(name);putString(value);}
    put<uint8_t>(0);
    done=true;
  }
  void OnHeaderDecodingError(QuicErrorCode code,absl::string_view message) override {
    put<uint8_t>('!');put(id);put<uint32_t>(code);putString(message);
    done=true;
  }
};
}
int main(){
 using namespace quic;
 Errors errors;
 Sender sendE('A'),sendD('B');
 std::unique_ptr<QpackEncoder> e;
 std::unique_ptr<QpackDecoder> d;
 std::map<uint32_t,std::unique_ptr<Headers>> streams;
 for(int op;(op=getchar())!=EOF;){
  switch(op){
   case 'R':{
    streams.clear();
    auto capacity=get<uint64_t>();
    auto blocked=get<uint64_t>();
    auto huffman=get<uint8_t>()?HuffmanEncoding::kEnabled:HuffmanEncoding::kDisabled;
    auto cookie=get<uint8_t>()?CookieCrumbling::kEnabled:CookieCrumbling::kDisabled;
    e=std::make_unique<QpackEncoder>(&errors,huffman,cookie);
    d=std::make_unique<QpackDecoder>(capacity,blocked,&errors);
    e->set_qpack_stream_sender_delegate(&sendE);
    d->set_qpack_stream_sender_delegate(&sendD);
    e->SetMaximumDynamicTableCapacity(capacity);
    e->SetMaximumBlockedStreams(blocked);
    break;
   }
   case 'T':e->SetDynamicTableCapacity(get<uint64_t>());break;
   case 'M':put<uint8_t>(e->SetMaximumBlockedStreams(get<uint64_t>()));break;
   case 'E':{
    auto id=get<uint32_t>();sendE.buffered=get<uint64_t>();
    quiche::HttpHeaderBlock headers;
    for(size_t count=get<uint32_t>();count--;){
      auto name=getString();auto value=getString();
      headers.AppendValueOrAddHeader(name,value);
    }
    QuicByteCount sent=0;
    auto block=e->EncodeHeaderList(id,headers,&sent);
    put<uint8_t>('E');putString(block);put<uint64_t>(sent);
    put<uint8_t>(e->dynamic_table_entry_referenced());
    break;
   }
   case 'e':
   case 'd':{
    auto chunk=get<uint32_t>();auto data=getString();
    auto* receiver=op=='e'?d->encoder_stream_receiver():e->decoder_stream_receiver();
    for(size_t pos=0;pos<data.size();pos+=chunk){
      receiver->Decode(absl::string_view(data).substr(pos,chunk));
    }
    break;
   }
   case 'F':d->FlushDecoderStream();break;
   case 'C':{
    auto id=get<uint32_t>();streams.erase(id);d->OnStreamReset(id);break;
   }
   case 'D':{
    auto id=get<uint32_t>();
    auto limit=get<uint64_t>();auto chunk=get<uint32_t>();auto input=getString();
    auto& h=streams[id];h=std::make_unique<Headers>(id,d.get(),limit);
    for(size_t pos=0;pos<input.size()&&!h->done;pos+=chunk){
      h->acc.Decode(absl::string_view(input).substr(pos,chunk));
    }
    if(!h->done)h->acc.EndHeaderBlock();
    put<uint8_t>(d->dynamic_table_entry_referenced());
    break;
   }
   case 'X':{
    uint64_t a=get<uint64_t>(),b=get<uint64_t>(),total=get<uint64_t>();
    uint64_t n=123;
    put<uint8_t>(QpackEncoderStreamRelativeIndexToAbsoluteIndex(a,b,&n));put(n);
    put<uint8_t>(QpackRequestStreamRelativeIndexToAbsoluteIndex(a,b,&n));put(n);
    put<uint8_t>(QpackPostBaseIndexToAbsoluteIndex(a,b,&n));put(n);
    put<uint8_t>(QpackDecodeRequiredInsertCount(a,b,total,&n));put(n);
    if(b>0)put<uint64_t>(QpackEncodeRequiredInsertCount(a,b));
    break;
   }
   default:std::abort();
  }
 }
}
