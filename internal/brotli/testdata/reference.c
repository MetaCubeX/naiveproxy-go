// Test-only stream adapter. All inputs are test-controlled.
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <brotli/decode.h>
#include <brotli/encode.h>

static uint32_t read32(void) {
  uint32_t n;
  if (fread(&n, sizeof(n), 1, stdin) != 1) abort();
  return n;
}
static void write32(uint32_t value) {
  if (fwrite(&value, sizeof(value), 1, stdout) != 1) abort();
}
int main(void) {
  for (int op; (op=getchar())!=EOF;) {
    size_t len=read32();
    uint8_t *data=malloc(len+1);
    if (fread(data,1,len,stdin)!=len) abort();
    if (op=='C') {
      int quality=read32(), lgwin=read32(), mode=read32();
      size_t cap=BrotliEncoderMaxCompressedSize(len);
      uint8_t *encoded=malloc(cap);
      if (!BrotliEncoderCompress(quality,lgwin,(BrotliEncoderMode)mode,len,data,&cap,encoded)) abort();
      write32(cap);
      fwrite(encoded,1,cap,stdout);
      free(encoded);
    } else if (op=='D') {
      size_t chunk=read32(), cap=read32(), pos=0;
      uint8_t *out=malloc(cap+1);
      BrotliDecoderState *s=BrotliDecoderCreateInstance(NULL,NULL,NULL);
      for(;;) {
        size_t n=chunk<len-pos?chunk:len-pos;
        const uint8_t *in=data+pos;
        size_t avail=n, space=cap, total=0;
        uint8_t *p=out;
        BrotliDecoderResult r=BrotliDecoderDecompressStream(s,&avail,&in,&space,&p,&total);
        pos+=n-avail;
        write32(r); write32(BrotliDecoderGetErrorCode(s)); write32(n-avail);
        write32(total); write32(cap-space); fwrite(out,1,cap-space,stdout);
        if (r<=1 || (r==2 && pos==len)) break;
        if (n==avail && space==cap) abort();
      }
      BrotliDecoderDestroyInstance(s);
      free(out);
    } else abort();
    free(data);
  }
  return 0;
}
