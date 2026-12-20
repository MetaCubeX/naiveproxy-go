// Test-only binary record adapter. No part of it is linked into the client.
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#ifdef REF_ZSTD
#define ZSTD_STATIC_LINKING_ONLY
#include "zstd.h"
#include "zstd_errors.h"
#else
#include "zlib.h"
#endif

static uint32_t read32(void) {
  uint32_t n;
  if (fread(&n, sizeof(n), 1, stdin) != 1) abort();
  return n;
}
static void write32(uint32_t n) {
  if (fwrite(&n, sizeof(n), 1, stdout) != 1) abort();
}
int main(void) {
  for (int op; (op = getchar()) != EOF;) {
    uint32_t n = read32();
    unsigned char *src = malloc(n+1);
    if (fread(src, 1, n, stdin) != n) abort();
    if (op == 'C') {
      int level = (int)read32(), window = (int)read32(), flags = (int)read32();
#ifdef REF_ZSTD
      ZSTD_CCtx *s = ZSTD_createCCtx();
      ZSTD_CCtx_setParameter(s, ZSTD_c_compressionLevel, level);
      ZSTD_CCtx_setParameter(s, ZSTD_c_windowLog, window);
      ZSTD_CCtx_setParameter(s, ZSTD_c_checksumFlag, flags & 1);
      ZSTD_CCtx_setParameter(s, ZSTD_c_contentSizeFlag, (flags >> 1) & 1);
      size_t cap = ZSTD_compressBound(n);
      unsigned char *dst = malloc(cap);
      size_t written = ZSTD_compress2(s, dst, cap, src, n);
      if (ZSTD_isError(written)) abort();
      ZSTD_freeCCtx(s);
#else
      z_stream s = {0};
      if (deflateInit2(&s, level, Z_DEFLATED, window, 8, flags) != Z_OK) abort();
      size_t cap = deflateBound(&s, n);
      unsigned char *dst = malloc(cap);
      s.next_in = src; s.avail_in = n;
      s.next_out = dst; s.avail_out = cap;
      if (deflate(&s, Z_FINISH) != Z_STREAM_END) abort();
      size_t written = cap - s.avail_out;
      deflateEnd(&s);
#endif
      write32(written);
      fwrite(dst, 1, written, stdout);
      free(dst);
    } else if (op == 'D') {
      int window = (int)read32();
      size_t pos = 0, chunk = read32(), cap = read32();
      unsigned char *dst = malloc(cap+1);
#ifdef REF_ZSTD
      ZSTD_DCtx *s = ZSTD_createDCtx();
      ZSTD_DCtx_setParameter(s, ZSTD_d_windowLogMax, window);
#else
      z_stream s = {0};
      if (inflateInit2(&s, window) != Z_OK) abort();
#endif
      for (;;) {
        size_t ask = n - pos < chunk ? n - pos : chunk;
#ifdef REF_ZSTD
        ZSTD_inBuffer in = {src+pos, ask, 0};
        ZSTD_outBuffer out = {dst, cap, 0};
        size_t r = ZSTD_decompressStream(s, &out, &in);
        size_t consumed = in.pos, written = out.pos;
        int done = ZSTD_isError(r) || !r;
        write32(ZSTD_isError(r) ? -(int)ZSTD_getErrorCode(r) : (int)r);
#else
        s.next_in = src + pos; s.avail_in = ask;
        s.next_out = dst; s.avail_out = cap;
        int r = inflate(&s, Z_NO_FLUSH);
        size_t consumed = ask - s.avail_in, written = cap - s.avail_out;
        int done = r != Z_OK;
        write32(r); write32(s.data_type); write32(s.adler);
#endif
        pos += consumed;
        write32(consumed); write32(written);
        fwrite(dst, 1, written, stdout);
        if (done || (!written && !consumed)) break;
      }
#ifdef REF_ZSTD
      ZSTD_freeDCtx(s);
#else
      inflateEnd(&s);
#endif
      free(dst);
    } else abort();
    free(src);
  }
  return 0;
}
