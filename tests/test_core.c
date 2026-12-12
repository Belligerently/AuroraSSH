/* Unit tests for the parts that are easy to get subtly wrong. */
#include <stdio.h>
#include <string.h>

#include "chan.h"
#include "sha256.h"
#include "uitext.h"
#include "util.h"

static int fails;
#define CHECK(cond, ...) do { if (!(cond)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void hex(const uint8_t *p, size_t n, char *out) {
  for (size_t i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", p[i]);
}

static void test_sha256(void) {
  uint8_t h[32];
  char x[65];
  sha256("", 0, h);
  hex(h, 32, x);
  CHECK(!strcmp(x, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "empty: %s", x);
  sha256("abc", 3, h);
  hex(h, 32, x);
  CHECK(!strcmp(x, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "abc: %s", x);
  const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  sha256(m, strlen(m), h);
  hex(h, 32, x);
  CHECK(!strcmp(x, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "448: %s", x);
  /* A million 'a's, fed unevenly. */
  Sha256 c;
  static char a[1001];
  memset(a, 'a', sizeof(a));
  sha256_init(&c);
  for (int i = 0; i < 1000; i++) sha256_update(&c, a, i % 2 ? 999 : 1001);
  sha256_final(&c, h);
  hex(h, 32, x);
  CHECK(!strcmp(x, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "1M: %s", x);
}

static void test_b64(void) {
  char out[32];
  uint8_t back[32];
  b64_encode((const uint8_t *)"foobar", 6, out, 1);
  CHECK(!strcmp(out, "Zm9vYmFy"), "%s", out);
  b64_encode((const uint8_t *)"fooba", 5, out, 1);
  CHECK(!strcmp(out, "Zm9vYmE="), "%s", out);
  b64_encode((const uint8_t *)"foob", 4, out, 0);
  CHECK(!strcmp(out, "Zm9vYg"), "%s", out);
  long n = b64_decode("Zm9vYmE=", 8, back, sizeof(back));
  CHECK(n == 5 && !memcmp(back, "fooba", 5), "decode %ld", n);
  CHECK(b64_decode("Zm9v!", 5, back, sizeof(back)) < 0, "bad char");
  CHECK(b64_decode("Zm9vYmFy", 8, back, 3) < 0, "overflow");
}

static void test_resolve(void) {
  static const char *cases[][3] = {
      {"/", ".", "/"},
      {"/", "..", "/"},
      {"/", "../../etc/passwd", "/etc/passwd"},
      {"/a/b", "../c", "/a/c"},
      {"/a/b", "/x/./y//z/", "/x/y/z"},
      {"/a", "", "/a"},
      {"/a/b", "../../..", "/"},
      {"/", "a/../../b", "/b"},
      {"/Aurora", "Apps", "/Aurora/Apps"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char out[256];
    int rc = vfs_resolve(cases[i][0], cases[i][1], out, sizeof(out));
    CHECK(rc == 0 && !strcmp(out, cases[i][2]), "resolve(%s, %s) = %s, want %s", cases[i][0],
          cases[i][1], out, cases[i][2]);
  }
  char small[4];
  CHECK(vfs_resolve("/", "abcdef", small, sizeof(small)) < 0, "too long");
}

static void test_hostkey(void) {
  /* RFC 8032 test 1: this seed has this public key. */
  static const uint8_t seed[32] = {
      0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
      0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
  HostKey k;
  char x[65];
  hostkey_from_seed(&k, seed);
  hex(k.pk, 32, x);
  CHECK(!strcmp(x, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), "pk %s", x);
  CHECK(k.blob[3] == 11 && !memcmp(k.blob + 4, "ssh-ed25519", 11) && k.blob[18] == 32, "blob");
  CHECK(!strncmp(k.fingerprint, "SHA256:", 7) && strlen(k.fingerprint) == 7 + 43, "fp %s", k.fingerprint);
}

static void test_uitext(void) {
  static const struct { const char *in, *out; int kind; } c[] = {
      {"[192.168.1.85:50524] zac logged in (key me@mac)", "zac signed in", UIT_GOOD},
      {"[192.168.1.85:50524] sftp: reading /AURORAOS.BIN", "Download AURORAOS.BIN", UIT_NORMAL},
      {"[1.2.3.4:5] sftp: writing /Aurora/Apps/C/AuroraSSH.bin", "Upload AuroraSSH.bin", UIT_NORMAL},
      {"[1.2.3.4:5] sftp: removed /uptest.bin", "Deleted uptest.bin", UIT_NORMAL},
      {"[1.2.3.4:5] sftp: removed folder /a/b", "Deleted folder b", UIT_NORMAL},
      {"[1.2.3.4:5] sftp: made /a/new", "New folder new", UIT_NORMAL},
      {"[1.2.3.4:5] sftp: renamed /a/x.txt to /a/y.txt", "Renamed x.txt to y.txt", UIT_NORMAL},
      {"[1.2.3.4:5] exec: ls /", "Ran ls /", UIT_NORMAL},
      {"[1.2.3.4:5] zac has a new key: asking for the pairing code", "zac is pairing a new key", UIT_NORMAL},
      {"[1.2.3.4:5] zac paired a new key", "Paired zac's key", UIT_GOOD},
      {"[1.2.3.4:5] zac logged in (key paired)", "zac signed in", UIT_GOOD},
      {"[1.2.3.4:5] pairing code wrong for zac", "Wrong pairing code from zac", UIT_WARN},
      {"[1.2.3.4:5] shell started", "Opened a shell", UIT_NORMAL},
      {"[1.2.3.4:5] reboot requested", "Reboot requested", UIT_WARN},
      {"[1.2.3.4:5] bad signature for zac", "Sign-in failed for zac", UIT_WARN},
      {"Connection from 192.168.1.85:50524", "Connection from 192.168.1.85", UIT_NORMAL},
      {"192.168.1.85:50524 left", "Disconnected", UIT_NORMAL},
      {"Listening on port 22", "Ready on port 22", UIT_GOOD},
      {"[1.2.3.4:5] keys exchanged (strict)", NULL, 0},
      {"[1.2.3.4:5] client SSH-2.0-OpenSSH_9.9", NULL, 0},
      {"[1.2.3.4:5] sftp: session started", NULL, 0},
      {"in 22966 out 1165 waiting 0", NULL, 0},
      {"Host key SHA256:abc", NULL, 0},
  };
  for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
    char out[96];
    int kind = -1;
    int shown = uitext_translate(c[i].in, out, sizeof(out), &kind);
    if (!c[i].out) { CHECK(!shown, "should hide: %s -> %s", c[i].in, out); continue; }
    CHECK(shown && !strcmp(out, c[i].out) && kind == c[i].kind, "%s -> %s (%d)", c[i].in, out, kind);
  }
  char tiny[8];
  int kind;
  CHECK(uitext_translate("[a] sftp: reading /a-very-long-name", tiny, sizeof(tiny), &kind) && strlen(tiny) == 7,
        "truncates: %s", tiny);
}

int main(void) {
  uint8_t e[32] = {1};
  rng_seed(e, 32);
  test_sha256();
  test_b64();
  test_resolve();
  test_hostkey();
  test_uitext();
  printf(fails ? "%d test(s) failed\n" : "all core tests passed\n", fails);
  return fails != 0;
}
