/* Base64, the random generator, and the host key. */
#ifndef AURORA_SSHD_UTIL_H
#define AURORA_SSHD_UTIL_H

#include <stddef.h>
#include <stdint.h>

/* Base64 with padding unless `pad` is 0 (fingerprints have none). `out` holds
 * 4 * ((n + 2) / 3) + 1 bytes. */
void b64_encode(const uint8_t *in, size_t n, char *out, int pad);
/* Decodes `n` characters; returns the byte count, or -1. Stops at '='. */
long b64_decode(const char *in, size_t n, uint8_t *out, size_t cap);

/* A fast-key-erasure ChaCha20 generator. rng_seed() mixes in entropy (call it
 * at start with at least 32 good bytes, and again whenever more is around);
 * rng_bytes() fills a buffer. */
void rng_seed(const void *entropy, size_t n);
void rng_bytes(void *out, size_t n);
int rng_ready(void);

typedef struct {
  uint8_t seed[32]; /* the private key as stored */
  uint8_t sk[64];   /* Monocypher's secret key: seed || public */
  uint8_t pk[32];
  uint8_t blob[51]; /* string "ssh-ed25519", string pk */
  char fingerprint[80]; /* "SHA256:..." as ssh-keygen -l shows it */
} HostKey;

/* Loads the key from `path` (the 32-byte seed), or makes one and writes it
 * there, with an OpenSSH public key line in `path`.pub. 0 on success. */
int hostkey_load_or_create(HostKey *k, const char *path);
void hostkey_from_seed(HostKey *k, const uint8_t seed[32]);

#endif
