/* Growable byte buffers for building SSH and SFTP messages, and a bounds-
 * checked reader for parsing them. Every read on a Rd is checked: once a read
 * runs past the end, `err` is set and every later read returns zeroes, so a
 * parser can read a whole message and test `err` once at the end. */
#ifndef AURORA_SSHD_BUF_H
#define AURORA_SSHD_BUF_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint8_t *p;
  size_t len, cap;
  int oom; /* set once an allocation failed; the buffer then stops growing */
} Buf;

void buf_init(Buf *b);
void buf_free(Buf *b);            /* wipes, then frees */
void buf_clear(Buf *b);           /* len = 0, keeps the memory */
int buf_reserve(Buf *b, size_t extra);
uint8_t *buf_extend(Buf *b, size_t n); /* n new bytes at the end, or NULL */
void buf_put(Buf *b, const void *p, size_t n);
void buf_u8(Buf *b, uint8_t v);
void buf_bool(Buf *b, int v);
void buf_u32(Buf *b, uint32_t v);
void buf_u64(Buf *b, uint64_t v);
void buf_str(Buf *b, const void *p, size_t n); /* uint32 length + bytes */
void buf_cstr(Buf *b, const char *s);
void buf_mpint(Buf *b, const uint8_t *be, size_t n); /* unsigned big-endian */
void buf_consume(Buf *b, size_t n); /* drop n bytes from the front */
void buf_printf(Buf *b, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

typedef struct {
  const uint8_t *p;
  size_t len, off;
  int err;
} Rd;

void rd_init(Rd *r, const void *p, size_t n);
size_t rd_left(const Rd *r);
uint8_t rd_u8(Rd *r);
int rd_bool(Rd *r);
uint32_t rd_u32(Rd *r);
uint64_t rd_u64(Rd *r);
const uint8_t *rd_bytes(Rd *r, size_t n);
/* An SSH string: its bytes (not 0-terminated) and length; NULL on error. */
const uint8_t *rd_str(Rd *r, size_t *n);
/* An SSH string copied into `out` with a 0 byte; error if it does not fit
 * or holds a 0 byte. */
int rd_cstr(Rd *r, char *out, size_t cap);
/* Whether an SSH string equals the C string `s`. */
int str_is(const uint8_t *p, size_t n, const char *s);

static inline uint32_t get32(const uint8_t *p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static inline void put32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

#endif
