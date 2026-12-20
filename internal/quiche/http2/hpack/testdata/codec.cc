// Test-only adapter. Use the unmodified HPACK encoder, decoder and tables.
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <memory>
#include <string>
#include "quiche/common/http/http_header_block.h"
#include "quiche/http2/hpack/hpack_encoder.h"
#include "quiche/http2/hpack/decoder/hpack_decoder.h"
#include "quiche/http2/hpack/huffman/hpack_huffman_decoder.h"
#include "quiche/http2/hpack/huffman/hpack_huffman_encoder.h"
#include "quiche/http2/hpack/varint/hpack_varint_decoder.h"
#include "quiche/http2/hpack/varint/hpack_varint_encoder.h"

#include "quiche/testdata/protocol.h"
namespace {
struct Listener : public http2::HpackDecoderListener{
  void OnHeaderListStart() override {put<uint8_t>('B');}
  void OnHeader(absl::string_view n,absl::string_view v) override{
    put<uint8_t>('H');putString(n);putString(v);
  }
  void OnHeaderListEnd() override{put<uint8_t>('E');}
  void OnHeaderErrorDetected(absl::string_view msg) override{put<uint8_t>('!');putString(msg);}
};
}
int main(){
 Listener listener;
 auto decoder=std::make_unique<http2::HpackDecoder>(&listener,32768);
 auto encoder=std::make_unique<spdy::HpackEncoder>();
 for(int op;(op=getchar())!=EOF;){
   switch(op){
    case 'R':{
      decoder=std::make_unique<http2::HpackDecoder>(&listener,get<uint32_t>());
      encoder=std::make_unique<spdy::HpackEncoder>();
      break;
    }
    case 'B':encoder->SetHeaderTableSizeBound(get<uint32_t>());break;
    case 'S':encoder->ApplyHeaderTableSizeSetting(get<uint32_t>());break;
    case 's':decoder->ApplyHeaderTableSizeSetting(get<uint32_t>());break;
    case 'E':{
      size_t chunk=get<uint32_t>();
      quiche::HttpHeaderBlock headers;
      for(size_t count=get<uint32_t>();count--;){
        std::string name=getString();
        std::string value=getString();
        headers.AppendValueOrAddHeader(name,value);
      }
      if(chunk==0){
        putString(encoder->EncodeHeaderBlock(headers));
      }else{
        auto p=encoder->EncodeHeaderSet(headers);
        while(p->HasNext())putString(p->Next(chunk));
      }
      put<uint32_t>(encoder->GetDynamicTableSize());
      break;
    }
    case 'D':{
      const size_t chunk=get<uint32_t>();
      const std::string data=getString();
      bool ok=decoder->StartDecodingBlock();
      size_t pos=0;
      do{
        if(!ok)break;
        http2::DecodeBuffer db(data.data()+pos,std::min(chunk,data.size()-pos));
        ok=decoder->DecodeFragment(&db);
        pos+=db.Offset();
        put<uint32_t>(db.Offset());
        put<uint8_t>(ok);
      }while(pos<data.size());
      if(ok)ok=decoder->EndDecodingBlock();
      put<uint8_t>(ok);
      put<uint8_t>(static_cast<uint8_t>(decoder->error()));
      put<uint32_t>(decoder->GetDynamicTableSize());
      break;
    }
    case 'V':{
      auto high=get<uint8_t>();
      auto prefix=get<uint8_t>();
      auto value=get<uint64_t>();
      std::string out;
      http2::HpackVarintEncoder::Encode(high,prefix,value,&out);
      putString(out);
      break;
    }
    case 'v':{
      auto prefix=get<uint8_t>();
      const std::string data=getString();
      http2::HpackVarintDecoder d;
      http2::DecodeBuffer db(data);
      auto b=db.DecodeUInt8();
      auto r=d.Start(b,prefix,&db);
      put<uint8_t>(static_cast<uint8_t>(r));
      put<uint32_t>(db.Offset());
      if(r==http2::DecodeStatus::kDecodeDone)put<uint64_t>(d.value());
      break;
    }
    case 'H':{
      const std::string data=getString();
      std::string out;
      http2::HuffmanEncode(data,http2::HuffmanSize(data),&out);
      putString(out);
      break;
    }
    case 'h':{
      const size_t chunk=get<uint32_t>();
      const std::string input=getString();
      std::string out;
      http2::HpackHuffmanDecoder d;
      bool ok=true;
      for(size_t pos=0;pos<input.size()&&ok;pos+=chunk){
        ok=d.Decode(absl::string_view(input).substr(pos,chunk),&out);
      }
      put<uint8_t>(ok);
      put<uint8_t>(d.InputProperlyTerminated());
      putString(out);
      break;
    }
    default:std::abort();
   }
 }
}
