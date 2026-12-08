#include "util.h"

#include <stdio.h>
#include <string.h>

#include "buf.h"
#include "monocypher-ed25519.h"
#include "monocypher.h"
#include "sha256.h"

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void b64_encode(const uint8_t *in, size_t n, char *out, int pad) {
  size_t i = 0;
  char *o = out;
  for (; i + 3 <= n; i += 3) {
    uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
    *o++ = B64[v >> 18]; *o++ = B64[(v >> 12) & 63];
    *o++ = B64[(v >> 6) & 63]; *o++ = B64[v & 63];
  }
  if (n - i == 1) {
    uint32_t v = (uint32_t)in[i] << 16;
    *o++ = B64[v >> 18]; *o++ = B64[(v >> 12) & 63];
    if (pad) { *o++ = '='; *o++ = '='; }
  } else if (n - i == 2) {
    uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8;
    *o++ = B64[v >> 18]; *o++ = B64[(v >> 12) & 63]; *o++ = B64[(v >> 6) & 63];
    if (pad) *o++ = '=';
  }
  *o = 0;
}

static int b64_val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

long b64_decode(const char *in, size_t n, uint8_t *out, size_t cap) {
  uint32_t acc = 0;
  int bits = 0;
  size_t o = 0;
  for (size_t i = 0; i < n && in[i] != '='; i++) {
    int v = b64_val(in[i]);
    if (v < 0) return -1;
    acc = acc << 6 | (uint32_t)v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (o >= cap) return -1;
      out[o++] = (uint8_t)(acc >> bits);
    }
  }
  return (long)o;
}

/* The generator: a 32-byte key; each call draws a ChaCha20 block stream
 * under a fresh nonce, keeps its first 32 bytes as the next key and hands out
 * the rest, so a key that leaks later says nothing about earlier output. */
static uint8_t g_key[32];
static uint64_t g_ctr;
static int g_seeded;

void rng_seed(const void *entropy, size_t n) {
  crypto_blake2b_ctx c;
  uint8_t h[32];
  crypto_blake2b_init(&c, 32);
  crypto_blake2b_update(&c, g_key, 32);
  crypto_blake2b_update(&c, entropy, n);
  crypto_blake2b_final(&c, h);
  memcpy(g_key, h, 32);
  crypto_wipe(h, sizeof(h));
  if (n >= 32) g_seeded = 1;
}

int rng_ready(void) { return g_seeded; }

void rng_bytes(void *out, size_t n) {
  uint8_t *o = out;
  while (n) {
    uint8_t block[256], nonce[8];
    size_t take = n < sizeof(block) - 32 ? n : sizeof(block) - 32;
    for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)(g_ctr >> (8 * i));
    g_ctr++;
    memset(block, 0, sizeof(block));
    crypto_chacha20_djb(block, block, 32 + take, g_key, nonce, 0);
    memcpy(g_key, block, 32);
    memcpy(o, block + 32, take);
    crypto_wipe(block, sizeof(block));
    o += take;
    n -= take;
  }
}

void hostkey_from_seed(HostKey *k, const uint8_t seed[32]) {
  uint8_t tmp[32];
  Buf b;
  uint8_t h[32];
  char b64[64];
  memcpy(k->seed, seed, 32);
  memcpy(tmp, seed, 32); /* key_pair wipes its seed argument */
  crypto_ed25519_key_pair(k->sk, k->pk, tmp);
  buf_init(&b);
  buf_cstr(&b, "ssh-ed25519");
  buf_str(&b, k->pk, 32);
  memcpy(k->blob, b.p, sizeof(k->blob));
  buf_free(&b);
  sha256(k->blob, sizeof(k->blob), h);
  b64_encode(h, 32, b64, 0);
  snprintf(k->fingerprint, sizeof(k->fingerprint), "SHA256:%s", b64);
}

int hostkey_load_or_create(HostKey *k, const char *path) {
  uint8_t seed[32];
  FILE *f = fopen(path, "rb");
  if (f) {
    size_t got = fread(seed, 1, 32, f);
    fclose(f);
    if (got != 32) return -1;
    hostkey_from_seed(k, seed);
    crypto_wipe(seed, 32);
    return 0;
  }
  if (!rng_ready()) return -1;
  rng_bytes(seed, 32);
  f = fopen(path, "wb");
  if (!f) return -1;
  int ok = fwrite(seed, 1, 32, f) == 32;
  if (fclose(f) != 0) ok = 0;
  if (!ok) { remove(path); return -1; }
  hostkey_from_seed(k, seed);
  crypto_wipe(seed, 32);

  char pubpath[512], b64[80];
  snprintf(pubpath, sizeof(pubpath), "%s.pub", path);
  b64_encode(k->blob, sizeof(k->blob), b64, 1);
  f = fopen(pubpath, "w");
  if (f) {
    fprintf(f, "ssh-ed25519 %s aurora-sshd\n", b64);
    fclose(f);
  }
  return 0;
}
