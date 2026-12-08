/* Session channels, as the shell and SFTP see them. */
#ifndef AURORA_SSHD_CHAN_H
#define AURORA_SSHD_CHAN_H

#include <stddef.h>
#include <stdint.h>

#include "buf.h"
#include "ssh.h"

typedef struct Chan Chan;

typedef struct {
  /* Data from the client. The app calls chan_consumed() as it uses it up,
   * which is what lets the client send more. */
  void (*data)(Chan *c, const uint8_t *p, size_t n);
  /* The client will send no more. */
  void (*eof)(Chan *c);
  /* Room to write more: called while chan_backlog() is low. */
  void (*pump)(Chan *c);
  /* The channel is gone: free the app's state. */
  void (*done)(Chan *c);
  /* The terminal changed size. May be NULL. */
  void (*resize)(Chan *c);
} ChanOps;

struct Chan {
  SshSession *s;
  const SshConfig *cfg;
  int used;
  uint32_t local_id, remote_id;
  uint32_t remote_window, remote_maxpkt;
  uint32_t unacked; /* data consumed since the last WINDOW_ADJUST */
  Buf out;          /* app output not yet sent */
  int started;      /* shell, exec or subsystem running */
  int got_eof, got_close, sent_eof, sent_close;
  int finishing;    /* the app is done: send the rest, then close */
  int exit_status;
  int pty;
  uint32_t cols, rows;
  char term[32];
  const ChanOps *ops;
  void *app;
};

/* The app's output (the client's stdout). */
void chan_write(Chan *c, const void *p, size_t n);
void chan_puts(Chan *c, const char *s);
void chan_printf(Chan *c, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
/* `n` bytes of the client's data were used up. */
void chan_consumed(Chan *c, size_t n);
/* Output waiting in this channel. */
size_t chan_backlog(const Chan *c);
/* The app is finished: once its output is sent, the client gets the exit
 * status (if `status` >= 0), EOF and CLOSE. */
void chan_finish(Chan *c, int status);
void chan_log(Chan *c, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
const char *chan_user(const Chan *c);

/* Apps write until their channel holds this much, then wait for pump(). */
#define CHAN_BACKLOG_MAX (64u * 1024u)

/* Starting the apps (shell.c, sftp.c). 0 on success. */
int shell_start(Chan *c, const char *command /* NULL: interactive */);
int sftp_start(Chan *c);

/* Maps the client's absolute, normalised path ("/a/b") to one for fopen(). */
void vfs_real(const SshConfig *cfg, const char *vpath, char *out, size_t cap);
/* Resolves `path` against `cwd` (both may hold "." and ".."), into an
 * absolute path that never climbs above "/". 0, or -1 if too long. */
int vfs_resolve(const char *cwd, const char *path, char *out, size_t cap);

#endif
