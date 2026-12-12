/* The SSH-2 transport (RFC 4253), user authentication (RFC 4252) and
 * connection (RFC 4254) layers. See ssh.h. */
#include "ssh.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chan.h"
#include "monocypher-ed25519.h"
#include "monocypher.h"
#include "sha256.h"

/* Message numbers. */
enum {
  MSG_DISCONNECT = 1, MSG_IGNORE = 2, MSG_UNIMPLEMENTED = 3, MSG_DEBUG = 4,
  MSG_SERVICE_REQUEST = 5, MSG_SERVICE_ACCEPT = 6, MSG_EXT_INFO = 7,
  MSG_KEXINIT = 20, MSG_NEWKEYS = 21,
  MSG_KEX_ECDH_INIT = 30, MSG_KEX_ECDH_REPLY = 31,
  MSG_USERAUTH_REQUEST = 50, MSG_USERAUTH_FAILURE = 51,
  MSG_USERAUTH_SUCCESS = 52, MSG_USERAUTH_PK_OK = 60,
  MSG_USERAUTH_INFO_REQUEST = 60, MSG_USERAUTH_INFO_RESPONSE = 61,
  MSG_GLOBAL_REQUEST = 80, MSG_REQUEST_SUCCESS = 81, MSG_REQUEST_FAILURE = 82,
  MSG_CHANNEL_OPEN = 90, MSG_CHANNEL_OPEN_CONFIRMATION = 91,
  MSG_CHANNEL_OPEN_FAILURE = 92, MSG_CHANNEL_WINDOW_ADJUST = 93,
  MSG_CHANNEL_DATA = 94, MSG_CHANNEL_EXTENDED_DATA = 95,
  MSG_CHANNEL_EOF = 96, MSG_CHANNEL_CLOSE = 97, MSG_CHANNEL_REQUEST = 98,
  MSG_CHANNEL_SUCCESS = 99, MSG_CHANNEL_FAILURE = 100,
};

enum {
  DISC_PROTOCOL_ERROR = 2, DISC_KEY_EXCHANGE_FAILED = 3, DISC_MAC_ERROR = 5,
  DISC_SERVICE_NOT_AVAILABLE = 7, DISC_PROTOCOL_VERSION = 8,
  DISC_BY_APPLICATION = 11, DISC_NO_MORE_AUTH_METHODS = 14,
};

#define KEX_ALGS "curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com"
#define HOSTKEY_ALGS "ssh-ed25519"
#define CIPHER "chacha20-poly1305@openssh.com"
/* Never used with an AEAD cipher, but some clients want the list to match. */
#define MAC_ALGS "hmac-sha2-256"

#define MAX_PACKET 66000u     /* largest packet_length accepted */
#define CHANNELS 4
#define LOCAL_WINDOW (256u * 1024u)
#define LOCAL_MAXPKT 32768u
#define OUT_HIGH (256u * 1024u) /* stop working while this much waits */
#define IN_HIGH (128u * 1024u)
#define AUTH_TIMEOUT_MS 120000u
#define AUTH_MAX_FAILS 10

enum { ST_VERSION, ST_PACKETS };

struct SshSession {
  const SshConfig *cfg;
  char peer[64];
  int state;
  int over;      /* nothing more is read; flush and close */
  Buf in, out;
  char vc[256];  /* the client's version line, without CR LF */
  size_t vc_len;
  uint32_t start_ms;

  /* Key exchange */
  Buf i_c, i_s;  /* the two KEXINIT payloads */
  int kex_out;   /* our KEXINIT sent, our NEWKEYS not yet: hold other output */
  int kex_got_init;     /* the client's KEXINIT is in */
  int kex_sent_reply;   /* awaiting the client's NEWKEYS */
  int ignore_guess;     /* drop the client's wrongly guessed packet */
  int strict, ext_info_c, initial_done;
  uint32_t packets_in;
  uint8_t session_id[32];
  int have_sid;
  uint8_t next_key_in[64];
  Buf deferred;  /* payloads (length-prefixed) held during key exchange */

  /* chacha20-poly1305@openssh.com: key[0..31] for the payload and the MAC,
   * key[32..63] for the length. */
  int enc_in, enc_out;
  uint8_t key_in[64], key_out[64];
  uint32_t seq_in, seq_out;

  /* Authentication */
  int userauth_ok;  /* "ssh-userauth" service accepted */
  int authed;
  int auth_fails;
  char user[64];
  /* Pairing: a key the client proved it holds, waiting for the code. */
  uint8_t pair_blob[64];
  size_t pair_blob_n;
  int pair_asked;  /* an INFO_REQUEST is out */
  int pair_tries;

  Chan ch[CHANNELS];
};

/* ---- logging and small helpers ---- */

static void slog(SshSession *s, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static void slog(SshSession *s, const char *fmt, ...) {
  char line[256];
  int n = snprintf(line, sizeof(line), "[%s] ", s->peer);
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
  va_end(ap);
  if (s->cfg->hooks.log) s->cfg->hooks.log(s->cfg->hooks.ud, line);
}

static uint32_t now_ms(SshSession *s) {
  return s->cfg->hooks.millis ? s->cfg->hooks.millis(s->cfg->hooks.ud) : 0;
}

/* Whether `name` is in the comma-separated `list`. */
static int in_list(const char *list, const uint8_t *name, size_t n) {
  const char *p = list;
  while (*p) {
    const char *e = strchr(p, ',');
    size_t len = e ? (size_t)(e - p) : strlen(p);
    if (len == n && !memcmp(p, name, n)) return 1;
    if (!e) break;
    p = e + 1;
  }
  return 0;
}

/* The first name of the client's list `cl` that is also in `ours`, copied to
 * `out`. `first` gets whether it was the client's first choice. */
static int choose(const uint8_t *cl, size_t n, const char *ours, char *out,
                  size_t cap, int *first) {
  size_t i = 0;
  int idx = 0;
  while (i < n) {
    size_t j = i;
    while (j < n && cl[j] != ',') j++;
    if (j > i && in_list(ours, cl + i, j - i) && j - i < cap) {
      memcpy(out, cl + i, j - i);
      out[j - i] = 0;
      if (first) *first = idx == 0;
      return 1;
    }
    idx++;
    i = j + 1;
  }
  return 0;
}

/* ---- the binary packet protocol ---- */

static void chacha_poly_seal(const uint8_t key[64], uint32_t seq, uint8_t *pkt,
                             size_t len /* 4 + packet_length */, uint8_t mac[16]) {
  uint8_t nonce[8] = {0, 0, 0, 0}, polykey[32];
  static const uint8_t zero[32];
  put32(nonce + 4, seq);
  crypto_chacha20_djb(pkt, pkt, 4, key + 32, nonce, 0);
  crypto_chacha20_djb(polykey, zero, 32, key, nonce, 0);
  crypto_chacha20_djb(pkt + 4, pkt + 4, len - 4, key, nonce, 1);
  crypto_poly1305(mac, pkt, len, polykey);
  crypto_wipe(polykey, sizeof(polykey));
}

static int is_kex_msg(uint8_t t) { return t <= 4 || (t >= 20 && t <= 49); }

/* Encodes one packet into s->out, whatever the key exchange state. */
static void emit(SshSession *s, const uint8_t *payload, size_t n) {
  if (s->over && payload[0] != MSG_DISCONNECT) return;
  size_t aad = s->enc_out ? 4 : 0;
  size_t pad = 8 - ((4 + 1 + n - aad) % 8);
  if (pad < 4) pad += 8;
  size_t plen = 1 + n + pad;
  size_t total = 4 + plen + (s->enc_out ? 16 : 0);
  uint8_t *p = buf_extend(&s->out, total);
  if (!p) { s->over = 1; return; }
  put32(p, (uint32_t)plen);
  p[4] = (uint8_t)pad;
  memcpy(p + 5, payload, n);
  rng_bytes(p + 5 + n, pad);
  if (s->enc_out) chacha_poly_seal(s->key_out, s->seq_out, p, 4 + plen, p + 4 + plen);
  s->seq_out++;
  if (payload[0] == MSG_NEWKEYS && s->strict) s->seq_out = 0;
}

/* Sends a payload, holding non-transport messages while keys change. */
static void send_payload(SshSession *s, Buf *b) {
  if (b->oom || !b->len) { s->over = 1; return; }
  if (s->kex_out && !is_kex_msg(b->p[0])) {
    buf_u32(&s->deferred, (uint32_t)b->len);
    buf_put(&s->deferred, b->p, b->len);
    if (s->deferred.oom) s->over = 1;
  } else {
    emit(s, b->p, b->len);
  }
}

static void send_and_free(SshSession *s, Buf *b) {
  send_payload(s, b);
  buf_free(b);
}

static void disconnect(SshSession *s, uint32_t reason, const char *why) {
  if (s->over) return;
  Buf b;
  buf_init(&b);
  buf_u8(&b, MSG_DISCONNECT);
  buf_u32(&b, reason);
  buf_cstr(&b, why);
  buf_cstr(&b, "");
  emit(s, b.p, b.len);
  buf_free(&b);
  slog(s, "disconnecting: %s", why);
  s->over = 1;
}

/* ---- key exchange ---- */

static void send_kexinit(SshSession *s) {
  Buf b;
  uint8_t cookie[16];
  buf_init(&b);
  buf_u8(&b, MSG_KEXINIT);
  rng_bytes(cookie, 16);
  buf_put(&b, cookie, 16);
  buf_cstr(&b, KEX_ALGS);
  buf_cstr(&b, HOSTKEY_ALGS);
  buf_cstr(&b, CIPHER);
  buf_cstr(&b, CIPHER);
  buf_cstr(&b, MAC_ALGS);
  buf_cstr(&b, MAC_ALGS);
  buf_cstr(&b, "none");
  buf_cstr(&b, "none");
  buf_cstr(&b, "");
  buf_cstr(&b, "");
  buf_bool(&b, 0);
  buf_u32(&b, 0);
  buf_clear(&s->i_s);
  buf_put(&s->i_s, b.p, b.len);
  s->kex_out = 1;
  emit(s, b.p, b.len);
  buf_free(&b);
}

static void on_kexinit(SshSession *s, const uint8_t *p, size_t n) {
  Rd r;
  const uint8_t *l[10];
  size_t ln[10];
  char kex[64], hk[32], c1[64], c2[64], z1[16], z2[16];
  int kex_first = 0, hk_first = 0;

  if (s->kex_got_init) { disconnect(s, DISC_PROTOCOL_ERROR, "second KEXINIT"); return; }
  rd_init(&r, p, n);
  rd_u8(&r);
  rd_bytes(&r, 16);
  for (int i = 0; i < 10; i++) l[i] = rd_str(&r, &ln[i]);
  int follows = rd_bool(&r);
  rd_u32(&r);
  if (r.err) { disconnect(s, DISC_PROTOCOL_ERROR, "bad KEXINIT"); return; }

  if (!s->initial_done) {
    s->strict = 0;
    /* The client's markers live in its kex list. */
    size_t i = 0;
    while (i < ln[0]) {
      size_t j = i;
      while (j < ln[0] && l[0][j] != ',') j++;
      if (str_is(l[0] + i, j - i, "kex-strict-c-v00@openssh.com")) s->strict = 1;
      if (str_is(l[0] + i, j - i, "ext-info-c")) s->ext_info_c = 1;
      i = j + 1;
    }
    if (s->strict && s->packets_in != 1) {
      disconnect(s, DISC_PROTOCOL_ERROR, "strict KEX: KEXINIT was not first");
      return;
    }
  }

  if (!choose(l[0], ln[0], "curve25519-sha256,curve25519-sha256@libssh.org",
              kex, sizeof(kex), &kex_first) ||
      !choose(l[1], ln[1], HOSTKEY_ALGS, hk, sizeof(hk), &hk_first) ||
      !choose(l[2], ln[2], CIPHER, c1, sizeof(c1), NULL) ||
      !choose(l[3], ln[3], CIPHER, c2, sizeof(c2), NULL) ||
      !choose(l[6], ln[6], "none", z1, sizeof(z1), NULL) ||
      !choose(l[7], ln[7], "none", z2, sizeof(z2), NULL)) {
    disconnect(s, DISC_KEY_EXCHANGE_FAILED,
               "no shared algorithms (AuroraSSH needs curve25519-sha256, "
               "ssh-ed25519 and chacha20-poly1305@openssh.com)");
    return;
  }
  /* The MAC lists are not checked: chacha20-poly1305 brings its own. */
  s->ignore_guess = follows && !(kex_first && hk_first);

  buf_clear(&s->i_c);
  buf_put(&s->i_c, p, n);
  s->kex_got_init = 1;
  if (!s->kex_out) send_kexinit(s); /* the client started a rekey */
}

/* HASH(K || H || letter || session_id), stretched to 64 bytes. */
static void derive(const Buf *k, const uint8_t h[32], const uint8_t sid[32],
                   char letter, uint8_t out[64]) {
  Sha256 c;
  sha256_init(&c);
  sha256_update(&c, k->p, k->len);
  sha256_update(&c, h, 32);
  sha256_update(&c, &letter, 1);
  sha256_update(&c, sid, 32);
  sha256_final(&c, out);
  sha256_init(&c);
  sha256_update(&c, k->p, k->len);
  sha256_update(&c, h, 32);
  sha256_update(&c, out, 32);
  sha256_final(&c, out + 32);
}

static void on_ecdh_init(SshSession *s, const uint8_t *p, size_t n) {
  Rd r;
  size_t qn;
  uint8_t eph[32], qs[32], shared[32], h[32], sig[64];
  static const uint8_t zero[32];

  if (!s->kex_got_init || s->kex_sent_reply) {
    disconnect(s, DISC_PROTOCOL_ERROR, "unexpected KEX_ECDH_INIT");
    return;
  }
  rd_init(&r, p, n);
  rd_u8(&r);
  const uint8_t *qc = rd_str(&r, &qn);
  if (r.err || qn != 32) { disconnect(s, DISC_KEY_EXCHANGE_FAILED, "bad client key"); return; }

  rng_bytes(eph, 32);
  crypto_x25519_public_key(qs, eph);
  crypto_x25519(shared, eph, qc);
  crypto_wipe(eph, sizeof(eph));
  if (crypto_verify32(shared, zero) == 0) {
    disconnect(s, DISC_KEY_EXCHANGE_FAILED, "bad client key");
    return;
  }

  Buf k, hb, b;
  buf_init(&k);
  buf_init(&hb);
  buf_init(&b);
  buf_mpint(&k, shared, 32);
  crypto_wipe(shared, sizeof(shared));

  buf_str(&hb, s->vc, s->vc_len);
  buf_cstr(&hb, "SSH-2.0-AuroraSSH_" AURORA_SSHD_VERSION);
  buf_str(&hb, s->i_c.p, s->i_c.len);
  buf_str(&hb, s->i_s.p, s->i_s.len);
  buf_str(&hb, s->cfg->hostkey->blob, sizeof(s->cfg->hostkey->blob));
  buf_str(&hb, qc, 32);
  buf_str(&hb, qs, 32);
  buf_put(&hb, k.p, k.len);
  if (hb.oom || k.oom) { buf_free(&k); buf_free(&hb); s->over = 1; return; }
  sha256(hb.p, hb.len, h);
  buf_free(&hb);
  if (!s->have_sid) {
    memcpy(s->session_id, h, 32);
    s->have_sid = 1;
  }

  crypto_ed25519_sign(sig, s->cfg->hostkey->sk, h, 32);
  buf_u8(&b, MSG_KEX_ECDH_REPLY);
  buf_str(&b, s->cfg->hostkey->blob, sizeof(s->cfg->hostkey->blob));
  buf_str(&b, qs, 32);
  buf_u32(&b, 4 + 11 + 4 + 64);
  buf_cstr(&b, "ssh-ed25519");
  buf_str(&b, sig, 64);
  emit(s, b.p, b.len);
  buf_free(&b);

  /* C: client to server, D: server to client. */
  derive(&k, h, s->session_id, 'C', s->next_key_in);
  uint8_t out_key[64];
  derive(&k, h, s->session_id, 'D', out_key);
  buf_free(&k);

  uint8_t nk = MSG_NEWKEYS;
  emit(s, &nk, 1);
  memcpy(s->key_out, out_key, 64);
  crypto_wipe(out_key, sizeof(out_key));
  s->enc_out = 1;
  s->kex_sent_reply = 1;
  s->kex_out = 0;

  if (!s->initial_done && s->ext_info_c) {
    buf_init(&b);
    buf_u8(&b, MSG_EXT_INFO);
    buf_u32(&b, 1);
    buf_cstr(&b, "server-sig-algs");
    buf_cstr(&b, "ssh-ed25519");
    emit(s, b.p, b.len);
    buf_free(&b);
  }
  /* What was held during the exchange goes out under the new keys. */
  Rd d;
  rd_init(&d, s->deferred.p, s->deferred.len);
  while (rd_left(&d)) {
    uint32_t len = rd_u32(&d);
    const uint8_t *q = rd_bytes(&d, len);
    if (!q) break;
    emit(s, q, len);
  }
  buf_clear(&s->deferred);
}

static void on_newkeys(SshSession *s) {
  if (!s->kex_sent_reply) { disconnect(s, DISC_PROTOCOL_ERROR, "unexpected NEWKEYS"); return; }
  memcpy(s->key_in, s->next_key_in, 64);
  crypto_wipe(s->next_key_in, 64);
  s->enc_in = 1;
  if (s->strict) s->seq_in = 0;
  s->kex_got_init = s->kex_sent_reply = 0;
  buf_clear(&s->i_c);
  if (!s->initial_done) slog(s, "keys exchanged%s", s->strict ? " (strict)" : "");
  else slog(s, "keys renewed");
  s->initial_done = 1;
}

/* ---- authentication ---- */

/* Whether the ssh-ed25519 key `blob` is in the authorized_keys file. */
static int key_authorized(SshSession *s, const uint8_t *blob, size_t n, char *comment,
                          size_t ccap) {
  FILE *f = fopen(s->cfg->authorized_keys, "r");
  if (!f) {
    slog(s, "no %s: add your public key there", s->cfg->authorized_keys);
    return 0;
  }
  static char line[8192];
  uint8_t dec[128];
  int found = 0;
  while (!found && fgets(line, sizeof(line), f)) {
    size_t len = strlen(line);
    if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
      /* A longer line (an RSA key, say): skip the rest. */
      int ch;
      while ((ch = fgetc(f)) != EOF && ch != '\n') {}
      continue;
    }
    char *t = strstr(line, "ssh-ed25519 ");
    if (!t || line[0] == '#') continue;
    t += 12;
    while (*t == ' ' || *t == '\t') t++;
    char *e = t;
    while (*e && *e != ' ' && *e != '\t' && *e != '\r' && *e != '\n') e++;
    long dn = b64_decode(t, (size_t)(e - t), dec, sizeof(dec));
    if (dn == (long)n && !memcmp(dec, blob, n)) {
      found = 1;
      while (*e == ' ' || *e == '\t') e++;
      size_t cl = strcspn(e, "\r\n");
      if (cl >= ccap) cl = ccap - 1;
      memcpy(comment, e, cl);
      comment[cl] = 0;
    }
  }
  fclose(f);
  return found;
}

static int pairing_open(const SshSession *s) {
  return s->cfg->pair_code && s->cfg->pair_code[0];
}

/* Appends the key the client proved it holds to authorized_keys. */
static int pair_save(SshSession *s, const char *user) {
  char b64[96];
  b64_encode(s->pair_blob, s->pair_blob_n, b64, 1);
  FILE *f = fopen(s->cfg->authorized_keys, "a");
  if (!f) return 0;
  /* The comment names who paired it, from where. */
  char who[80];
  snprintf(who, sizeof(who), "%.40s@%.32s", user, s->peer);
  char *colon = strrchr(who, ':');
  if (colon) *colon = 0;
  int ok = fprintf(f, "ssh-ed25519 %s %s paired\n", b64, who) > 0;
  return fclose(f) == 0 && ok;
}

static void auth_reply(SshSession *s, const char *methods, int partial, int counts) {
  Buf b;
  buf_init(&b);
  buf_u8(&b, MSG_USERAUTH_FAILURE);
  buf_cstr(&b, methods);
  buf_bool(&b, partial);
  send_and_free(s, &b);
  if (counts && ++s->auth_fails >= AUTH_MAX_FAILS)
    disconnect(s, DISC_NO_MORE_AUTH_METHODS, "too many failed logins");
}

static void auth_failure(SshSession *s, int counts) {
  auth_reply(s, "publickey", 0, counts);
}

static void auth_success(SshSession *s, const char *user) {
  s->authed = 1;
  if (user != s->user) snprintf(s->user, sizeof(s->user), "%s", user);
  Buf b;
  buf_init(&b);
  buf_u8(&b, MSG_USERAUTH_SUCCESS);
  send_and_free(s, &b);
}

/* keyboard-interactive, used only for pairing: one prompt for the code. */
static void pair_ask(SshSession *s) {
  Buf b;
  buf_init(&b);
  buf_u8(&b, MSG_USERAUTH_INFO_REQUEST);
  buf_cstr(&b, "Pair with AuroraSSH");
  buf_cstr(&b, "Type the 6-digit code shown on your 3DS.");
  buf_cstr(&b, "");
  buf_u32(&b, 1);
  buf_cstr(&b, "Pairing code: ");
  buf_bool(&b, 1);
  send_and_free(s, &b);
  s->pair_asked = 1;
}

static void on_info_response(SshSession *s, const uint8_t *p, size_t n) {
  if (s->authed || !s->pair_asked) {
    disconnect(s, DISC_PROTOCOL_ERROR, "unexpected INFO_RESPONSE");
    return;
  }
  s->pair_asked = 0;
  Rd r;
  rd_init(&r, p, n);
  rd_u8(&r);
  uint32_t k = rd_u32(&r);
  size_t an = 0;
  const uint8_t *a = k >= 1 ? rd_str(&r, &an) : NULL;
  if (r.err) { disconnect(s, DISC_PROTOCOL_ERROR, "bad INFO_RESPONSE"); return; }
  const SshHooks *h = &s->cfg->hooks;
  /* The code is compared without stopping at the first difference. */
  const char *code = pairing_open(s) ? s->cfg->pair_code : "";
  size_t cn = strlen(code);
  int ok = cn > 0 && a && an == cn;
  unsigned diff = 0;
  for (size_t i = 0; ok && i < cn; i++) diff |= (unsigned)(a[i] ^ (uint8_t)code[i]);
  ok = ok && diff == 0;
  if (ok && !pair_save(s, s->user)) {
    slog(s, "pairing: cannot write %s", s->cfg->authorized_keys);
    ok = 0;
  }
  if (h->paired) h->paired(h->ud, s->user, ok);
  if (!ok) {
    slog(s, "pairing code wrong for %s", s->user);
    /* Three tries a session; the client asks again while it may. */
    if (++s->pair_tries >= 3 || !pairing_open(s)) {
      s->pair_blob_n = 0;
      auth_reply(s, "publickey", 0, 1);
    } else {
      auth_reply(s, "keyboard-interactive", 1, 1);
    }
    return;
  }
  slog(s, "%s paired a new key", s->user);
  s->pair_blob_n = 0;
  auth_success(s, s->user);
  slog(s, "%s logged in (key paired)", s->user);
}

static void on_userauth(SshSession *s, const uint8_t *p, size_t n) {
  Rd r;
  char user[64], service[32], method[32];
  if (s->authed) return; /* RFC 4252: ignored after success */
  if (!s->userauth_ok) { disconnect(s, DISC_PROTOCOL_ERROR, "no ssh-userauth service"); return; }
  rd_init(&r, p, n);
  rd_u8(&r);
  rd_cstr(&r, user, sizeof(user));
  rd_cstr(&r, service, sizeof(service));
  rd_cstr(&r, method, sizeof(method));
  if (r.err) { disconnect(s, DISC_PROTOCOL_ERROR, "bad USERAUTH_REQUEST"); return; }
  if (strcmp(service, "ssh-connection")) {
    disconnect(s, DISC_SERVICE_NOT_AVAILABLE, "unknown service");
    return;
  }
  if (!strcmp(method, "keyboard-interactive") && s->pair_blob_n && pairing_open(s) &&
      !strcmp(user, s->user)) {
    pair_ask(s);
    return;
  }
  if (strcmp(method, "publickey")) {
    if (s->pair_blob_n) auth_reply(s, "keyboard-interactive", 1, 0);
    else auth_failure(s, strcmp(method, "none") != 0);
    return;
  }

  int has_sig = rd_bool(&r);
  size_t an, bn, sn = 0;
  const uint8_t *alg = rd_str(&r, &an);
  const uint8_t *blob = rd_str(&r, &bn);
  const uint8_t *sigblob = has_sig ? rd_str(&r, &sn) : NULL;
  if (r.err) { disconnect(s, DISC_PROTOCOL_ERROR, "bad publickey request"); return; }

  /* Only ssh-ed25519: string "ssh-ed25519", string key[32]. */
  Rd kb;
  size_t tn, kn;
  rd_init(&kb, blob, bn);
  const uint8_t *kt = rd_str(&kb, &tn);
  const uint8_t *pk = rd_str(&kb, &kn);
  if (!str_is(alg, an, "ssh-ed25519") || kb.err || rd_left(&kb) ||
      !str_is(kt, tn, "ssh-ed25519") || kn != 32) {
    auth_failure(s, 0); /* a key type we do not take; the client tries the next */
    return;
  }
  char comment[64] = "";
  int known = key_authorized(s, blob, bn, comment, sizeof(comment));
  /* While pairing, an unknown key goes on: the client proves it holds the
   * key, then is asked for the code. */
  int pairing = !known && pairing_open(s) && bn <= sizeof(s->pair_blob);
  if (!known && !pairing) {
    auth_failure(s, 1);
    return;
  }
  Buf b;
  buf_init(&b);
  if (!has_sig) {
    buf_u8(&b, MSG_USERAUTH_PK_OK);
    buf_str(&b, alg, an);
    buf_str(&b, blob, bn);
    send_and_free(s, &b);
    return;
  }

  Rd sr;
  size_t stn, sgn;
  rd_init(&sr, sigblob, sn);
  const uint8_t *st = rd_str(&sr, &stn);
  const uint8_t *sg = rd_str(&sr, &sgn);
  if (sr.err || rd_left(&sr) || !str_is(st, stn, "ssh-ed25519") || sgn != 64) {
    auth_failure(s, 1);
    return;
  }
  buf_str(&b, s->session_id, 32);
  buf_u8(&b, MSG_USERAUTH_REQUEST);
  buf_cstr(&b, user);
  buf_cstr(&b, service);
  buf_cstr(&b, "publickey");
  buf_bool(&b, 1);
  buf_str(&b, alg, an);
  buf_str(&b, blob, bn);
  int ok = !b.oom && crypto_ed25519_check(sg, pk, b.p, b.len) == 0;
  buf_free(&b);
  if (!ok) {
    slog(s, "bad signature for %s", user);
    auth_failure(s, 1);
    return;
  }
  if (pairing) {
    memcpy(s->pair_blob, blob, bn);
    s->pair_blob_n = bn;
    snprintf(s->user, sizeof(s->user), "%s", user);
    slog(s, "%s has a new key: asking for the pairing code", user);
    auth_reply(s, "keyboard-interactive", 1, 0);
    return;
  }
  slog(s, "%s logged in (key %s)", user, comment[0] ? comment : "unnamed");
  auth_success(s, user);
}

/* ---- channels ---- */

static Chan *chan_by_id(SshSession *s, uint32_t id) {
  if (id >= CHANNELS || !s->ch[id].used) return NULL;
  return &s->ch[id];
}

static void chan_free(Chan *c) {
  if (c->ops && c->ops->done) c->ops->done(c);
  buf_free(&c->out);
  memset(c, 0, sizeof(*c));
}

/* Moves channel output into packets, as the client's window allows, and
 * closes channels whose app has finished. */
static void chan_flush(Chan *c) {
  SshSession *s = c->s;
  while (c->out.len && c->remote_window && !c->sent_eof && s->out.len < OUT_HIGH &&
         !s->over) {
    size_t n = c->out.len;
    if (n > c->remote_window) n = c->remote_window;
    if (n > c->remote_maxpkt) n = c->remote_maxpkt;
    if (n > 32768) n = 32768;
    Buf b;
    buf_init(&b);
    buf_u8(&b, MSG_CHANNEL_DATA);
    buf_u32(&b, c->remote_id);
    buf_str(&b, c->out.p, n);
    send_and_free(s, &b);
    buf_consume(&c->out, n);
    c->remote_window -= (uint32_t)n;
  }
  if (c->finishing && !c->out.len && !c->sent_close) {
    Buf b;
    if (c->exit_status >= 0 && !c->got_close) {
      buf_init(&b);
      buf_u8(&b, MSG_CHANNEL_REQUEST);
      buf_u32(&b, c->remote_id);
      buf_cstr(&b, "exit-status");
      buf_bool(&b, 0);
      buf_u32(&b, (uint32_t)c->exit_status);
      send_and_free(s, &b);
    }
    if (!c->sent_eof && !c->got_close) {
      buf_init(&b);
      buf_u8(&b, MSG_CHANNEL_EOF);
      buf_u32(&b, c->remote_id);
      send_and_free(s, &b);
      c->sent_eof = 1;
    }
    buf_init(&b);
    buf_u8(&b, MSG_CHANNEL_CLOSE);
    buf_u32(&b, c->remote_id);
    send_and_free(s, &b);
    c->sent_close = 1;
  }
  if (c->sent_close && c->got_close) chan_free(c);
}

void chan_write(Chan *c, const void *p, size_t n) {
  if (c->finishing || c->sent_close) return;
  buf_put(&c->out, p, n);
  if (c->out.oom) c->s->over = 1;
}

void chan_puts(Chan *c, const char *str) { chan_write(c, str, strlen(str)); }

void chan_printf(Chan *c, const char *fmt, ...) {
  char tmp[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  chan_write(c, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1);
}

void chan_consumed(Chan *c, size_t n) {
  c->unacked += (uint32_t)n;
  if (c->unacked >= LOCAL_WINDOW / 2 && !c->got_eof && !c->got_close) {
    Buf b;
    buf_init(&b);
    buf_u8(&b, MSG_CHANNEL_WINDOW_ADJUST);
    buf_u32(&b, c->remote_id);
    buf_u32(&b, c->unacked);
    send_and_free(c->s, &b);
    c->unacked = 0;
  }
}

size_t chan_backlog(const Chan *c) { return c->out.len; }

void chan_finish(Chan *c, int status) {
  if (c->finishing) return;
  c->finishing = 1;
  c->exit_status = status;
}

void chan_log(Chan *c, const char *fmt, ...) {
  char line[200];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  slog(c->s, "%s", line);
}

const char *chan_user(const Chan *c) { return c->s->user; }

static void chan_reply(SshSession *s, Chan *c, int ok) {
  Buf b;
  buf_init(&b);
  buf_u8(&b, ok ? MSG_CHANNEL_SUCCESS : MSG_CHANNEL_FAILURE);
  buf_u32(&b, c->remote_id);
  send_and_free(s, &b);
}

static void on_channel_open(SshSession *s, const uint8_t *p, size_t n) {
  Rd r;
  size_t tn;
  rd_init(&r, p, n);
  rd_u8(&r);
  const uint8_t *type = rd_str(&r, &tn);
  uint32_t sender = rd_u32(&r), window = rd_u32(&r), maxpkt = rd_u32(&r);
  if (r.err) { disconnect(s, DISC_PROTOCOL_ERROR, "bad CHANNEL_OPEN"); return; }

  Buf b;
  buf_init(&b);
  int id = -1;
  for (int i = 0; i < CHANNELS; i++)
    if (!s->ch[i].used) { id = i; break; }
  if (!str_is(type, tn, "session") || id < 0) {
    buf_u8(&b, MSG_CHANNEL_OPEN_FAILURE);
    buf_u32(&b, sender);
    buf_u32(&b, id < 0 ? 4 : 3); /* resource shortage / unknown type */
    buf_cstr(&b, id < 0 ? "too many channels" : "only session channels");
    buf_cstr(&b, "");
    send_and_free(s, &b);
    return;
  }
  Chan *c = &s->ch[id];
  memset(c, 0, sizeof(*c));
  c->used = 1;
  c->s = s;
  c->cfg = s->cfg;
  c->local_id = (uint32_t)id;
  c->remote_id = sender;
  c->remote_window = window;
  c->remote_maxpkt = maxpkt ? maxpkt : 1;
  c->exit_status = -1;
  buf_init(&c->out);
  buf_u8(&b, MSG_CHANNEL_OPEN_CONFIRMATION);
  buf_u32(&b, sender);
  buf_u32(&b, c->local_id);
  buf_u32(&b, LOCAL_WINDOW);
  buf_u32(&b, LOCAL_MAXPKT);
  send_and_free(s, &b);
}

static void on_channel_request(SshSession *s, const uint8_t *p, size_t n) {
  Rd r;
  size_t tn;
  rd_init(&r, p, n);
  rd_u8(&r);
  Chan *c = chan_by_id(s, rd_u32(&r));
  const uint8_t *type = rd_str(&r, &tn);
  int want = rd_bool(&r);
  if (r.err || !c) { disconnect(s, DISC_PROTOCOL_ERROR, "bad CHANNEL_REQUEST"); return; }
  int ok = 0;

  if (str_is(type, tn, "pty-req")) {
    size_t mn;
    rd_cstr(&r, c->term, sizeof(c->term));
    c->cols = rd_u32(&r);
    c->rows = rd_u32(&r);
    rd_u32(&r);
    rd_u32(&r);
    rd_str(&r, &mn);
    ok = !r.err && !c->started;
    if (ok) c->pty = 1;
  } else if (str_is(type, tn, "window-change")) {
    c->cols = rd_u32(&r);
    c->rows = rd_u32(&r);
    if (!r.err && c->ops && c->ops->resize) c->ops->resize(c);
    ok = !r.err;
  } else if (!c->started && str_is(type, tn, "shell")) {
    ok = shell_start(c, NULL) == 0;
    c->started = ok;
  } else if (!c->started && str_is(type, tn, "exec")) {
    char cmd[1024];
    ok = rd_cstr(&r, cmd, sizeof(cmd)) && shell_start(c, cmd) == 0;
    c->started = ok;
  } else if (!c->started && str_is(type, tn, "subsystem")) {
    char name[32];
    ok = rd_cstr(&r, name, sizeof(name)) && !strcmp(name, "sftp") && sftp_start(c) == 0;
    c->started = ok;
  }
  /* env, x11-req, auth-agent-req@openssh.com, signal, break: refused. */
  if (want) chan_reply(s, c, ok);
}

static void dispatch_channel(SshSession *s, uint8_t t, const uint8_t *p, size_t n) {
  Rd r;
  rd_init(&r, p, n);
  rd_u8(&r);
  Chan *c = chan_by_id(s, rd_u32(&r));
  if (r.err || !c) { disconnect(s, DISC_PROTOCOL_ERROR, "message for no channel"); return; }
  switch (t) {
  case MSG_CHANNEL_WINDOW_ADJUST: {
    uint32_t add = rd_u32(&r);
    if (r.err) break;
    uint64_t w = (uint64_t)c->remote_window + add;
    c->remote_window = w > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)w;
    break;
  }
  case MSG_CHANNEL_DATA: {
    size_t dn;
    const uint8_t *d = rd_str(&r, &dn);
    if (r.err) break;
    if (c->started && !c->got_eof && c->ops && c->ops->data)
      c->ops->data(c, d, dn);
    else
      chan_consumed(c, dn);
    break;
  }
  case MSG_CHANNEL_EXTENDED_DATA: {
    size_t dn;
    rd_u32(&r);
    rd_str(&r, &dn);
    if (!r.err) chan_consumed(c, dn);
    break;
  }
  case MSG_CHANNEL_EOF:
    c->got_eof = 1;
    if (c->started && c->ops && c->ops->eof) c->ops->eof(c);
    else if (!c->started) chan_finish(c, -1);
    break;
  case MSG_CHANNEL_CLOSE:
    c->got_close = 1;
    if (!c->finishing) chan_finish(c, -1);
    c->out.len = 0; /* nothing more may be sent on it */
    break;
  }
  if (r.err) disconnect(s, DISC_PROTOCOL_ERROR, "bad channel message");
}

/* ---- dispatch ---- */

static void unimplemented(SshSession *s, uint32_t seq) {
  Buf b;
  buf_init(&b);
  buf_u8(&b, MSG_UNIMPLEMENTED);
  buf_u32(&b, seq);
  send_and_free(s, &b);
}

static void dispatch(SshSession *s, const uint8_t *p, size_t n, uint32_t seq) {
  uint8_t t = p[0];
  s->packets_in++;

  if (s->ignore_guess && t >= 30 && t <= 49) { s->ignore_guess = 0; return; }

  /* Strict KEX: until the first exchange is over, nothing but its messages. */
  if (!s->initial_done && t != MSG_KEXINIT && t != MSG_KEX_ECDH_INIT &&
      t != MSG_NEWKEYS) {
    if (s->strict || t > MSG_DEBUG || t == MSG_DISCONNECT) {
      if (t != MSG_DISCONNECT) disconnect(s, DISC_PROTOCOL_ERROR, "unexpected message during key exchange");
      else s->over = 1;
      return;
    }
  }

  switch (t) {
  case MSG_DISCONNECT: s->over = 1; slog(s, "client disconnected"); return;
  case MSG_IGNORE: case MSG_DEBUG: case MSG_UNIMPLEMENTED: return;
  case MSG_KEXINIT: on_kexinit(s, p, n); return;
  case MSG_KEX_ECDH_INIT: on_ecdh_init(s, p, n); return;
  case MSG_NEWKEYS: on_newkeys(s); return;
  case MSG_SERVICE_REQUEST: {
    Rd r;
    char name[32];
    rd_init(&r, p, n);
    rd_u8(&r);
    if (!rd_cstr(&r, name, sizeof(name)) || strcmp(name, "ssh-userauth")) {
      disconnect(s, DISC_SERVICE_NOT_AVAILABLE, "service not available");
      return;
    }
    s->userauth_ok = 1;
    Buf b;
    buf_init(&b);
    buf_u8(&b, MSG_SERVICE_ACCEPT);
    buf_cstr(&b, name);
    send_and_free(s, &b);
    return;
  }
  case MSG_USERAUTH_REQUEST: on_userauth(s, p, n); return;
  case MSG_USERAUTH_INFO_RESPONSE: on_info_response(s, p, n); return;
  }
  if (t >= 80 && t <= 127 && !s->authed) {
    disconnect(s, DISC_PROTOCOL_ERROR, "not logged in");
    return;
  }
  switch (t) {
  case MSG_GLOBAL_REQUEST: {
    Rd r;
    size_t nn;
    rd_init(&r, p, n);
    rd_u8(&r);
    rd_str(&r, &nn);
    if (rd_bool(&r) && !r.err) {
      uint8_t f = MSG_REQUEST_FAILURE;
      Buf b;
      buf_init(&b);
      buf_put(&b, &f, 1);
      send_and_free(s, &b);
    }
    return;
  }
  case MSG_CHANNEL_OPEN: on_channel_open(s, p, n); return;
  case MSG_CHANNEL_REQUEST: on_channel_request(s, p, n); return;
  case MSG_CHANNEL_WINDOW_ADJUST: case MSG_CHANNEL_DATA:
  case MSG_CHANNEL_EXTENDED_DATA: case MSG_CHANNEL_EOF: case MSG_CHANNEL_CLOSE:
    dispatch_channel(s, t, p, n);
    return;
  case MSG_CHANNEL_SUCCESS: case MSG_CHANNEL_FAILURE:
  case MSG_REQUEST_SUCCESS: case MSG_REQUEST_FAILURE:
    return;
  }
  unimplemented(s, seq);
}

/* One packet from s->in, if a whole one is there: 1 handled, 0 need more,
 * -1 fatal. */
static int next_packet(SshSession *s) {
  size_t maclen = s->enc_in ? 16 : 0;
  if (s->in.len < 4) return 0;
  uint32_t plen;
  uint8_t nonce[8] = {0, 0, 0, 0};
  put32(nonce + 4, s->seq_in);
  if (s->enc_in) {
    uint8_t l[4];
    crypto_chacha20_djb(l, s->in.p, 4, s->key_in + 32, nonce, 0);
    plen = get32(l);
  } else {
    plen = get32(s->in.p);
  }
  if (plen < 5 || plen > MAX_PACKET || (!s->enc_in && (plen + 4) % 8)) {
    disconnect(s, DISC_PROTOCOL_ERROR, "bad packet length");
    return -1;
  }
  if (s->in.len < 4 + plen + maclen) return 0;

  uint8_t *pkt = s->in.p;
  if (s->enc_in) {
    uint8_t polykey[32], mac[16];
    static const uint8_t zero[32];
    crypto_chacha20_djb(polykey, zero, 32, s->key_in, nonce, 0);
    crypto_poly1305(mac, pkt, 4 + plen, polykey);
    crypto_wipe(polykey, sizeof(polykey));
    if (crypto_verify16(mac, pkt + 4 + plen) != 0) {
      disconnect(s, DISC_MAC_ERROR, "corrupt packet (MAC)");
      return -1;
    }
    crypto_chacha20_djb(pkt + 4, pkt + 4, plen, s->key_in, nonce, 1);
  }
  uint8_t padn = pkt[4];
  if ((size_t)padn + 1 >= plen || padn < 4) {
    disconnect(s, DISC_PROTOCOL_ERROR, "bad padding");
    return -1;
  }
  uint32_t seq = s->seq_in++;
  dispatch(s, pkt + 5, plen - 1 - padn, seq);
  buf_consume(&s->in, 4 + plen + maclen);
  return 1;
}

static int read_version(SshSession *s) {
  for (;;) {
    uint8_t *nl = s->in.len ? memchr(s->in.p, '\n', s->in.len) : NULL;
    if (!nl) {
      if (s->in.len > 255) { disconnect(s, DISC_PROTOCOL_VERSION, "no version line"); return -1; }
      return 0;
    }
    size_t len = (size_t)(nl - s->in.p);
    size_t l = len;
    if (l && s->in.p[l - 1] == '\r') l--;
    if (l >= 4 && !memcmp(s->in.p, "SSH-", 4)) {
      if (l > sizeof(s->vc) - 1 ||
          (memcmp(s->in.p, "SSH-2.0-", 8) && memcmp(s->in.p, "SSH-1.99-", 9))) {
        disconnect(s, DISC_PROTOCOL_VERSION, "SSH-2.0 only");
        return -1;
      }
      memcpy(s->vc, s->in.p, l);
      s->vc[l] = 0;
      s->vc_len = l;
      buf_consume(&s->in, len + 1);
      s->state = ST_PACKETS;
      slog(s, "client %s", s->vc);
      return 1;
    }
    buf_consume(&s->in, len + 1); /* lines before the version are allowed */
  }
}

static void work(SshSession *s) {
  while (!s->over) {
    if (s->state == ST_VERSION) {
      if (read_version(s) <= 0) break;
      continue;
    }
    if (s->out.len >= OUT_HIGH) break;
    if (next_packet(s) <= 0) break;
  }
  for (int i = 0; i < CHANNELS && !s->over; i++) {
    Chan *c = &s->ch[i];
    if (!c->used) continue;
    if (c->started && !c->finishing && c->ops && c->ops->pump &&
        c->out.len < CHAN_BACKLOG_MAX && s->out.len < OUT_HIGH)
      c->ops->pump(c);
    chan_flush(c);
  }
}

/* ---- the public API ---- */

SshSession *ssh_session_new(const SshConfig *cfg, const char *peer) {
  SshSession *s = calloc(1, sizeof(*s));
  if (!s) return NULL;
  s->cfg = cfg;
  snprintf(s->peer, sizeof(s->peer), "%s", peer ? peer : "?");
  buf_init(&s->in);
  buf_init(&s->out);
  buf_init(&s->i_c);
  buf_init(&s->i_s);
  buf_init(&s->deferred);
  s->start_ms = now_ms(s);
  buf_put(&s->out, "SSH-2.0-AuroraSSH_" AURORA_SSHD_VERSION "\r\n",
          strlen("SSH-2.0-AuroraSSH_" AURORA_SSHD_VERSION "\r\n"));
  send_kexinit(s);
  return s;
}

void ssh_session_free(SshSession *s) {
  if (!s) return;
  for (int i = 0; i < CHANNELS; i++)
    if (s->ch[i].used) chan_free(&s->ch[i]);
  buf_free(&s->in);
  buf_free(&s->out);
  buf_free(&s->i_c);
  buf_free(&s->i_s);
  buf_free(&s->deferred);
  crypto_wipe(s, sizeof(*s));
  free(s);
}

int ssh_session_feed(SshSession *s, const uint8_t *data, size_t n) {
  if (s->over) return -1;
  buf_put(&s->in, data, n);
  if (s->in.oom) { s->over = 1; return -1; }
  /* Packet timing is a little entropy for the next ephemeral key. */
  uint32_t t = now_ms(s);
  rng_seed(&t, sizeof(t));
  work(s);
  return s->over ? -1 : 0;
}

int ssh_session_tick(SshSession *s) {
  if (s->over) return -1;
  if (!s->authed && now_ms(s) - s->start_ms > AUTH_TIMEOUT_MS)
    disconnect(s, DISC_BY_APPLICATION, "login timed out");
  else
    work(s);
  return s->over ? -1 : 0;
}

int ssh_session_wants_input(const SshSession *s) {
  return !s->over && s->in.len < IN_HIGH && s->out.len < OUT_HIGH;
}

const uint8_t *ssh_session_output(const SshSession *s, size_t *n) {
  *n = s->out.len;
  return s->out.p;
}

void ssh_session_sent(SshSession *s, size_t n) { buf_consume(&s->out, n); }

int ssh_session_done(const SshSession *s) { return s->over; }

const char *ssh_session_user(const SshSession *s) { return s->authed ? s->user : ""; }
