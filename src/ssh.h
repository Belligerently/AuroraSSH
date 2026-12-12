/* AuroraSSH: an SSH-2 server with no I/O of its own.
 *
 * The caller owns the socket. It feeds received bytes in with
 * ssh_session_feed(), sends whatever ssh_session_output() holds, and calls
 * ssh_session_tick() every frame. Everything runs on one thread, so the
 * single-threaded AuroraOS app and the PC test build share this code as is.
 *
 * Algorithms: curve25519-sha256 key exchange (with OpenSSH's strict-kex
 * countermeasure for Terrapin), ssh-ed25519 host and user keys, and
 * chacha20-poly1305@openssh.com. Logins are public key only; a key not yet
 * known can be added by pairing (SshConfig.pair_code). Sessions offer a
 * small built-in shell (shell.c) and SFTP version 3 (sftp.c). */
#ifndef AURORA_SSHD_SSH_H
#define AURORA_SSHD_SSH_H

#include <stddef.h>
#include <stdint.h>

#include "buf.h"
#include "util.h"

#define AURORA_SSHD_VERSION "0.1.5"

enum { SSH_XFER_DOWN = 1, SSH_XFER_UP = 2 };
enum { SSH_XFER_MOVING = 0, SSH_XFER_DONE = 1, SSH_XFER_CUT = 2 };

typedef struct {
  /* A line for the screen or the console. */
  void (*log)(void *ud, const char *line);
  /* The shell's `info` command: lines about the device, ending in "\n". */
  void (*info)(void *ud, Buf *out);
  /* `reboot` and `poweroff`: 0 if the platform will do it once this session
   * has been flushed and closed, -1 if it cannot. */
  int (*power)(void *ud, int reboot);
  /* Milliseconds from any fixed point. */
  uint32_t (*millis)(void *ud);
  /* SFTP file transfers, for a progress display: `dir` is SSH_XFER_DOWN (the
   * client reads) or SSH_XFER_UP; `done` is how far into the file it has got
   * and `total` the file's size, 0 when not known (an upload). Called when
   * the file opens, as it moves, and with `state` SSH_XFER_DONE when it is
   * closed or SSH_XFER_CUT when the session ends with it open. May be NULL. */
  void (*transfer)(void *ud, int dir, const char *path, uint64_t done,
                   uint64_t total, int state);
  /* Pairing: called after each code typed, `ok` 1 when it was right (the key
   * has been added to authorized_keys) or 0. The platform should show a new
   * code, or stop pairing, after a few wrong ones. May be NULL. */
  void (*paired)(void *ud, const char *user, int ok);
  void *ud;
} SshHooks;

typedef struct {
  const HostKey *hostkey;
  const char *authorized_keys; /* path of an OpenSSH authorized_keys file */
  /* Prefix that turns the client's "/a/b" into a path for fopen(): "" on
   * AuroraOS (the SD card is "/"), a folder in the PC build. No trailing
   * slash. */
  const char *fs_root;
  const char *hostname; /* for the shell prompt */
  /* Pairing: while this points to a code (not ""), a client whose ed25519 key
   * is not in authorized_keys proves it holds the key, then is asked for the
   * code (keyboard-interactive); the right code adds the key. NULL or ""
   * when pairing is closed. The platform may change the text at any time. */
  const char *pair_code;
  SshHooks hooks;
} SshConfig;

typedef struct SshSession SshSession;

/* `peer` is shown in logs ("192.168.1.5:51234"). NULL if out of memory. */
SshSession *ssh_session_new(const SshConfig *cfg, const char *peer);
void ssh_session_free(SshSession *s);

/* Bytes from the socket. Returns 0, or -1 once the session is over (send
 * what output is left, then close). */
int ssh_session_feed(SshSession *s, const uint8_t *data, size_t n);
/* Call often (every frame): timeouts, and work held back while output was
 * waiting. Returns 0 or -1 as above. */
int ssh_session_tick(SshSession *s);
/* Whether the caller should read more from the socket now. False while
 * output is backed up, so a fast client cannot fill the heap. */
int ssh_session_wants_input(const SshSession *s);

/* Bytes waiting to be sent, and how many were sent. */
const uint8_t *ssh_session_output(const SshSession *s, size_t *n);
void ssh_session_sent(SshSession *s, size_t n);

/* Set once the session has ended; close after the output is sent. */
int ssh_session_done(const SshSession *s);
/* Who logged in ("" before), for the status screen. */
const char *ssh_session_user(const SshSession *s);

#endif
