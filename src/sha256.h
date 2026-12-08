/* SHA-256 (FIPS 180-4), for the curve25519-sha256 exchange hash, key
 * derivation and host key fingerprints. Monocypher has no SHA-256. */
#ifndef AURORA_SSHD_SHA256_H
#define AURORA_SSHD_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint32_t h[8];
  uint64_t total;
  uint8_t block[64];
  size_t used;
} Sha256;

void sha256_init(Sha256 *c);
void sha256_update(Sha256 *c, const void *p, size_t n);
void sha256_final(Sha256 *c, uint8_t out[32]);
void sha256(const void *p, size_t n, uint8_t out[32]);

#endif
