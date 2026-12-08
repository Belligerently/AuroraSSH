#include "buf.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher.h"

void buf_init(Buf *b) { memset(b, 0, sizeof(*b)); }

void buf_free(Buf *b) {
  if (b->p) {
    crypto_wipe(b->p, b->cap);
    free(b->p);
  }
  memset(b, 0, sizeof(*b));
}

void buf_clear(Buf *b) { b->len = 0; }

int buf_reserve(Buf *b, size_t extra) {
  if (b->oom) return 0;
  if (extra > SIZE_MAX / 2 - b->len) { b->oom = 1; return 0; }
  if (b->len + extra <= b->cap) return 1;
  size_t cap = b->cap ? b->cap : 64;
  while (cap < b->len + extra) cap *= 2;
  /* Not realloc: the old block may hold keys or plaintext, so it is wiped. */
  uint8_t *p = malloc(cap);
  if (!p) { b->oom = 1; return 0; }
  if (b->p) {
    memcpy(p, b->p, b->len);
    crypto_wipe(b->p, b->cap);
    free(b->p);
  }
  b->p = p;
  b->cap = cap;
  return 1;
}

uint8_t *buf_extend(Buf *b, size_t n) {
  if (!buf_reserve(b, n)) return NULL;
  uint8_t *p = b->p + b->len;
  b->len += n;
  return p;
}

void buf_put(Buf *b, const void *p, size_t n) {
  uint8_t *d = buf_extend(b, n);
  if (d && n) memcpy(d, p, n);
}

void buf_u8(Buf *b, uint8_t v) { buf_put(b, &v, 1); }
void buf_bool(Buf *b, int v) { buf_u8(b, v ? 1 : 0); }

void buf_u32(Buf *b, uint32_t v) {
  uint8_t t[4];
  put32(t, v);
  buf_put(b, t, 4);
}

void buf_u64(Buf *b, uint64_t v) {
  buf_u32(b, (uint32_t)(v >> 32));
  buf_u32(b, (uint32_t)v);
}

void buf_str(Buf *b, const void *p, size_t n) {
  buf_u32(b, (uint32_t)n);
  buf_put(b, p, n);
}

void buf_cstr(Buf *b, const char *s) { buf_str(b, s, strlen(s)); }

void buf_mpint(Buf *b, const uint8_t *be, size_t n) {
  while (n && !*be) { be++; n--; }
  if (n && (be[0] & 0x80)) {
    buf_u32(b, (uint32_t)n + 1);
    buf_u8(b, 0);
  } else {
    buf_u32(b, (uint32_t)n);
  }
  buf_put(b, be, n);
}

void buf_consume(Buf *b, size_t n) {
  if (n >= b->len) { b->len = 0; return; }
  memmove(b->p, b->p + n, b->len - n);
  b->len -= n;
}

void buf_printf(Buf *b, const char *fmt, ...) {
  char tmp[256];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if ((size_t)n < sizeof(tmp)) { buf_put(b, tmp, (size_t)n); return; }
  uint8_t *d = buf_extend(b, (size_t)n + 1);
  if (!d) return;
  va_start(ap, fmt);
  vsnprintf((char *)d, (size_t)n + 1, fmt, ap);
  va_end(ap);
  b->len--; /* drop the 0 */
}

void rd_init(Rd *r, const void *p, size_t n) {
  r->p = p;
  r->len = n;
  r->off = 0;
  r->err = 0;
}

size_t rd_left(const Rd *r) { return r->err ? 0 : r->len - r->off; }

const uint8_t *rd_bytes(Rd *r, size_t n) {
  if (r->err || n > r->len - r->off) { r->err = 1; return NULL; }
  const uint8_t *p = r->p + r->off;
  r->off += n;
  return p;
}

uint8_t rd_u8(Rd *r) {
  const uint8_t *p = rd_bytes(r, 1);
  return p ? p[0] : 0;
}

int rd_bool(Rd *r) { return rd_u8(r) != 0; }

uint32_t rd_u32(Rd *r) {
  const uint8_t *p = rd_bytes(r, 4);
  return p ? get32(p) : 0;
}

uint64_t rd_u64(Rd *r) {
  uint64_t hi = rd_u32(r);
  return hi << 32 | rd_u32(r);
}

const uint8_t *rd_str(Rd *r, size_t *n) {
  uint32_t len = rd_u32(r);
  const uint8_t *p = rd_bytes(r, len);
  *n = p ? len : 0;
  return p;
}

int rd_cstr(Rd *r, char *out, size_t cap) {
  size_t n;
  const uint8_t *p = rd_str(r, &n);
  if (!p || n >= cap || memchr(p, 0, n)) { r->err = 1; if (cap) out[0] = 0; return 0; }
  memcpy(out, p, n);
  out[n] = 0;
  return 1;
}

int str_is(const uint8_t *p, size_t n, const char *s) {
  size_t m = strlen(s);
  return p && n == m && !memcmp(p, s, m);
}
