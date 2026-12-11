/* SFTP version 3 (draft-ietf-secsh-filexfer-02), as OpenSSH's sftp and scp,
 * WinSCP, FileZilla and the like speak it, over the C library's files. */
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "chan.h"

enum {
  FXP_INIT = 1, FXP_VERSION = 2, FXP_OPEN = 3, FXP_CLOSE = 4, FXP_READ = 5,
  FXP_WRITE = 6, FXP_LSTAT = 7, FXP_FSTAT = 8, FXP_SETSTAT = 9,
  FXP_FSETSTAT = 10, FXP_OPENDIR = 11, FXP_READDIR = 12, FXP_REMOVE = 13,
  FXP_MKDIR = 14, FXP_RMDIR = 15, FXP_REALPATH = 16, FXP_STAT = 17,
  FXP_RENAME = 18, FXP_READLINK = 19, FXP_SYMLINK = 20,
  FXP_STATUS = 101, FXP_HANDLE = 102, FXP_DATA = 103, FXP_NAME = 104,
  FXP_ATTRS = 105, FXP_EXTENDED = 200, FXP_EXTENDED_REPLY = 201,
};
enum {
  FX_OK = 0, FX_EOF = 1, FX_NO_SUCH_FILE = 2, FX_PERMISSION_DENIED = 3,
  FX_FAILURE = 4, FX_BAD_MESSAGE = 5, FX_OP_UNSUPPORTED = 8,
};
enum { ATTR_SIZE = 1, ATTR_UIDGID = 2, ATTR_PERMISSIONS = 4, ATTR_ACMODTIME = 8,
       ATTR_EXTENDED = 0x80000000u };
enum { PF_READ = 1, PF_WRITE = 2, PF_APPEND = 4, PF_CREAT = 8, PF_TRUNC = 0x10,
       PF_EXCL = 0x20 };

#define HANDLES 8
#define MAX_SFTP_PACKET (256u * 1024u)
#define MAX_READ 32768u
#define PATH_MAX_V 512

typedef struct {
  int kind; /* 0 free, 1 file, 2 folder */
  FILE *f;
  DIR *d;
  int append;
  int dir;              /* SSH_XFER_DOWN or SSH_XFER_UP, for files */
  uint64_t done, total; /* for the transfer hook */
  char vpath[PATH_MAX_V];
} Handle;

typedef struct {
  Buf in;
  int inited, eof;
  Handle h[HANDLES];
} Sftp;

/* ---- replies ---- */

static void reply(Chan *c, Buf *b) {
  /* b holds the message from its type byte on; prefix the length. */
  uint8_t len[4];
  put32(len, (uint32_t)b->len);
  chan_write(c, len, 4);
  chan_write(c, b->p, b->len);
  buf_free(b);
}

static void status(Chan *c, uint32_t id, uint32_t code, const char *msg) {
  Buf b;
  buf_init(&b);
  buf_u8(&b, FXP_STATUS);
  buf_u32(&b, id);
  buf_u32(&b, code);
  buf_cstr(&b, msg);
  buf_cstr(&b, "en");
  reply(c, &b);
}

static void status_errno(Chan *c, uint32_t id, int e) {
  uint32_t code = e == ENOENT || e == ENOTDIR ? FX_NO_SUCH_FILE
                  : e == EACCES || e == EPERM || e == EROFS ? FX_PERMISSION_DENIED
                                                            : FX_FAILURE;
  status(c, id, code, strerror(e));
}

static void put_attrs(Buf *b, const struct stat *st) {
  buf_u32(b, ATTR_SIZE | ATTR_UIDGID | ATTR_PERMISSIONS | ATTR_ACMODTIME);
  buf_u64(b, (uint64_t)st->st_size);
  buf_u32(b, 0);
  buf_u32(b, 0);
  buf_u32(b, (uint32_t)st->st_mode);
  buf_u32(b, (uint32_t)st->st_mtime);
  buf_u32(b, (uint32_t)st->st_mtime);
}

/* "drwxr-xr-x  1 user  user  4096 Dec  7 12:00 name", for `ls -l`. */
static void longname(Buf *b, const char *name, const struct stat *st, const char *user) {
  char perm[11];
  static const char *mon[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                              "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  mode_t m = st->st_mode;
  perm[0] = S_ISDIR(m) ? 'd' : '-';
  for (int i = 0; i < 9; i++) perm[1 + i] = (m & (0400 >> i)) ? "rwxrwxrwx"[i] : '-';
  perm[10] = 0;
  time_t t = st->st_mtime;
  struct tm *tm = gmtime(&t);
  Buf l;
  buf_init(&l);
  buf_printf(&l, "%s    1 %-8s %-8s %8llu %s %2d %02d:%02d %s", perm, user, user,
             (unsigned long long)st->st_size, tm ? mon[tm->tm_mon % 12] : "Jan",
             tm ? tm->tm_mday : 1, tm ? tm->tm_hour : 0, tm ? tm->tm_min : 0, name);
  buf_str(b, l.p, l.len);
  buf_free(&l);
}

/* ---- requests ---- */

static Handle *handle_of(Sftp *sf, Rd *r, int kind) {
  size_t n;
  const uint8_t *p = rd_str(r, &n);
  if (!p || n != 4) return NULL;
  uint32_t i = get32(p);
  if (i >= HANDLES || sf->h[i].kind != kind) return NULL;
  return &sf->h[i];
}

static void send_handle(Chan *c, uint32_t id, Sftp *sf, Handle *h) {
  Buf b;
  uint8_t hb[4];
  put32(hb, (uint32_t)(h - sf->h));
  buf_init(&b);
  buf_u8(&b, FXP_HANDLE);
  buf_u32(&b, id);
  buf_str(&b, hb, 4);
  reply(c, &b);
}

static Handle *new_handle(Sftp *sf) {
  for (int i = 0; i < HANDLES; i++)
    if (!sf->h[i].kind) return &sf->h[i];
  return NULL;
}

/* Tells the platform how a file transfer is going (SshHooks.transfer). */
static void xfer(Chan *c, const Handle *h, int state) {
  const SshHooks *k = &c->cfg->hooks;
  if (h->kind == 1 && h->dir && k->transfer)
    k->transfer(k->ud, h->dir, h->vpath, h->done, h->total, state);
}

static void close_handle(Handle *h) {
  if (h->f) fclose(h->f);
  if (h->d) closedir(h->d);
  memset(h, 0, sizeof(*h));
}

/* A path argument: resolved against "/" and mapped for fopen(). */
static int path_arg(Chan *c, Rd *r, char *vpath, char *real) {
  char raw[PATH_MAX_V];
  if (!rd_cstr(r, raw, sizeof(raw))) return 0;
  if (vfs_resolve("/", raw, vpath, PATH_MAX_V)) return 0;
  vfs_real(c->cfg, vpath, real, PATH_MAX_V + 256);
  return 1;
}

static void skip_attrs(Rd *r) {
  uint32_t f = rd_u32(r);
  if (f & ATTR_SIZE) rd_u64(r);
  if (f & ATTR_UIDGID) { rd_u32(r); rd_u32(r); }
  if (f & ATTR_PERMISSIONS) rd_u32(r);
  if (f & ATTR_ACMODTIME) { rd_u32(r); rd_u32(r); }
  if (f & ATTR_EXTENDED) {
    uint32_t n = rd_u32(r);
    for (uint32_t i = 0; i < n && !r->err; i++) {
      size_t l;
      rd_str(r, &l);
      rd_str(r, &l);
    }
  }
}

static void do_open(Chan *c, Sftp *sf, uint32_t id, Rd *r) {
  char vpath[PATH_MAX_V], real[PATH_MAX_V + 256];
  if (!path_arg(c, r, vpath, real)) { status(c, id, FX_BAD_MESSAGE, "bad path"); return; }
  uint32_t pf = rd_u32(r);
  skip_attrs(r);
  if (r->err) { status(c, id, FX_BAD_MESSAGE, "bad request"); return; }

  struct stat st;
  int exists = stat(real, &st) == 0;
  if (exists && S_ISDIR(st.st_mode)) { status(c, id, FX_FAILURE, "is a folder"); return; }
  if (exists && (pf & PF_EXCL) && (pf & PF_CREAT)) { status(c, id, FX_FAILURE, "file exists"); return; }
  if (!exists && !(pf & PF_CREAT)) { status(c, id, FX_NO_SUCH_FILE, "no such file"); return; }
  const char *mode;
  if (!(pf & PF_WRITE)) mode = "rb";
  else if ((pf & PF_TRUNC) || !exists) mode = (pf & PF_READ) ? "w+b" : "wb";
  else mode = "r+b";

  Handle *h = new_handle(sf);
  if (!h) { status(c, id, FX_FAILURE, "too many open files"); return; }
  FILE *f = fopen(real, mode);
  if (!f) { status_errno(c, id, errno); return; }
  h->kind = 1;
  h->f = f;
  h->append = (pf & PF_APPEND) != 0;
  snprintf(h->vpath, sizeof(h->vpath), "%s", vpath);
  h->dir = (pf & PF_WRITE) ? SSH_XFER_UP : SSH_XFER_DOWN;
  h->total = (!(pf & PF_WRITE) && exists) ? (uint64_t)st.st_size : 0;
  if (pf & PF_WRITE) chan_log(c, "sftp: writing %s", vpath);
  else chan_log(c, "sftp: reading %s", vpath);
  xfer(c, h, SSH_XFER_MOVING);
  send_handle(c, id, sf, h);
}

static void do_read(Chan *c, Sftp *sf, uint32_t id, Rd *r) {
  Handle *h = handle_of(sf, r, 1);
  uint64_t off = rd_u64(r);
  uint32_t len = rd_u32(r);
  if (r->err || !h) { status(c, id, FX_FAILURE, "bad handle"); return; }
  if (len > MAX_READ) len = MAX_READ;
  if (fseek(h->f, (long)off, SEEK_SET)) { status_errno(c, id, errno); return; }
  Buf b;
  buf_init(&b);
  buf_u8(&b, FXP_DATA);
  buf_u32(&b, id);
  buf_u32(&b, 0); /* the length, below */
  uint8_t *d = buf_extend(&b, len);
  if (!d) { buf_free(&b); status(c, id, FX_FAILURE, "out of memory"); return; }
  size_t got = fread(d, 1, len, h->f);
  if (!got) {
    int err = ferror(h->f);
    buf_free(&b);
    if (err) status(c, id, FX_FAILURE, "read error");
    else status(c, id, FX_EOF, "end of file");
    return;
  }
  b.len = 9 + got;
  put32(b.p + 5, (uint32_t)got);
  reply(c, &b);
  if (off + got > h->done) { h->done = off + got; xfer(c, h, SSH_XFER_MOVING); }
}

static void do_write(Chan *c, Sftp *sf, uint32_t id, Rd *r) {
  Handle *h = handle_of(sf, r, 1);
  uint64_t off = rd_u64(r);
  size_t n;
  const uint8_t *d = rd_str(r, &n);
  if (r->err || !h) { status(c, id, FX_FAILURE, "bad handle"); return; }
  if (h->append ? fseek(h->f, 0, SEEK_END) : fseek(h->f, (long)off, SEEK_SET)) {
    status_errno(c, id, errno);
    return;
  }
  if (fwrite(d, 1, n, h->f) != n) { status(c, id, FX_FAILURE, "write error (card full?)"); return; }
  status(c, id, FX_OK, "");
  if (off + n > h->done) { h->done = off + n; xfer(c, h, SSH_XFER_MOVING); }
}

static void do_stat(Chan *c, Sftp *sf, uint32_t id, Rd *r, int by_handle) {
  struct stat st;
  int ok;
  if (by_handle) {
    Handle *h = handle_of(sf, r, 1);
    if (!h) { status(c, id, FX_FAILURE, "bad handle"); return; }
    fflush(h->f);
    char real[PATH_MAX_V + 256];
    vfs_real(c->cfg, h->vpath, real, sizeof(real));
    ok = stat(real, &st) == 0;
  } else {
    char vpath[PATH_MAX_V], real[PATH_MAX_V + 256];
    if (!path_arg(c, r, vpath, real)) { status(c, id, FX_BAD_MESSAGE, "bad path"); return; }
    ok = stat(real, &st) == 0;
  }
  if (!ok) { status_errno(c, id, errno); return; }
  Buf b;
  buf_init(&b);
  buf_u8(&b, FXP_ATTRS);
  buf_u32(&b, id);
  put_attrs(&b, &st);
  reply(c, &b);
}

static void do_opendir(Chan *c, Sftp *sf, uint32_t id, Rd *r) {
  char vpath[PATH_MAX_V], real[PATH_MAX_V + 256];
  if (!path_arg(c, r, vpath, real)) { status(c, id, FX_BAD_MESSAGE, "bad path"); return; }
  Handle *h = new_handle(sf);
  if (!h) { status(c, id, FX_FAILURE, "too many open folders"); return; }
  DIR *d = opendir(real);
  if (!d) { status_errno(c, id, errno); return; }
  h->kind = 2;
  h->d = d;
  snprintf(h->vpath, sizeof(h->vpath), "%s", vpath);
  send_handle(c, id, sf, h);
}

static void do_readdir(Chan *c, Sftp *sf, uint32_t id, Rd *r) {
  Handle *h = handle_of(sf, r, 2);
  if (!h) { status(c, id, FX_FAILURE, "bad handle"); return; }
  Buf b, names;
  buf_init(&b);
  buf_init(&names);
  uint32_t count = 0;
  struct dirent *e;
  while (count < 64 && names.len < 16000 && (e = readdir(h->d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    char vchild[PATH_MAX_V], real[PATH_MAX_V + 256];
    if (vfs_resolve(h->vpath, e->d_name, vchild, sizeof(vchild))) continue;
    vfs_real(c->cfg, vchild, real, sizeof(real));
    struct stat st;
    if (stat(real, &st)) continue;
    buf_cstr(&names, e->d_name);
    longname(&names, e->d_name, &st, chan_user(c)[0] ? chan_user(c) : "aurora");
    put_attrs(&names, &st);
    count++;
  }
  if (!count) {
    buf_free(&names);
    status(c, id, FX_EOF, "end of folder");
    return;
  }
  buf_u8(&b, FXP_NAME);
  buf_u32(&b, id);
  buf_u32(&b, count);
  buf_put(&b, names.p, names.len);
  buf_free(&names);
  reply(c, &b);
}

static void do_realpath(Chan *c, uint32_t id, Rd *r) {
  char raw[PATH_MAX_V], vpath[PATH_MAX_V];
  if (!rd_cstr(r, raw, sizeof(raw)) || vfs_resolve("/", raw, vpath, sizeof(vpath))) {
    status(c, id, FX_BAD_MESSAGE, "bad path");
    return;
  }
  Buf b;
  buf_init(&b);
  buf_u8(&b, FXP_NAME);
  buf_u32(&b, id);
  buf_u32(&b, 1);
  buf_cstr(&b, vpath);
  buf_cstr(&b, vpath);
  buf_u32(&b, 0); /* no attributes */
  reply(c, &b);
}

static void do_rename(Chan *c, uint32_t id, Rd *r, int replace) {
  char v1[PATH_MAX_V], r1[PATH_MAX_V + 256], v2[PATH_MAX_V], r2[PATH_MAX_V + 256];
  if (!path_arg(c, r, v1, r1) || !path_arg(c, r, v2, r2)) {
    status(c, id, FX_BAD_MESSAGE, "bad path");
    return;
  }
  struct stat st;
  if (!replace && stat(r2, &st) == 0) { status(c, id, FX_FAILURE, "target exists"); return; }
  if (rename(r1, r2)) { status_errno(c, id, errno); return; }
  chan_log(c, "sftp: renamed %s to %s", v1, v2);
  status(c, id, FX_OK, "");
}

static void do_path_op(Chan *c, uint32_t id, Rd *r, int op) {
  char vpath[PATH_MAX_V], real[PATH_MAX_V + 256];
  if (!path_arg(c, r, vpath, real)) { status(c, id, FX_BAD_MESSAGE, "bad path"); return; }
  if (!strcmp(vpath, "/")) { status(c, id, FX_PERMISSION_DENIED, "not the root"); return; }
  struct stat st;
  int rc;
  if (op == FXP_REMOVE) {
    if (stat(real, &st) == 0 && S_ISDIR(st.st_mode)) { status(c, id, FX_FAILURE, "is a folder"); return; }
    rc = remove(real);
  } else if (op == FXP_MKDIR) {
    rc = mkdir(real, 0777);
  } else {
    rc = rmdir(real);
  }
  if (rc) { status_errno(c, id, errno); return; }
  chan_log(c, "sftp: %s %s", op == FXP_REMOVE ? "removed" : op == FXP_MKDIR ? "made" : "removed folder", vpath);
  status(c, id, FX_OK, "");
}

static void handle_packet(Chan *c, Sftp *sf, const uint8_t *p, size_t n) {
  Rd r;
  rd_init(&r, p, n);
  uint8_t t = rd_u8(&r);
  if (t == FXP_INIT) {
    Buf b;
    buf_init(&b);
    buf_u8(&b, FXP_VERSION);
    buf_u32(&b, 3);
    buf_cstr(&b, "posix-rename@openssh.com");
    buf_cstr(&b, "1");
    buf_cstr(&b, "fsync@openssh.com");
    buf_cstr(&b, "1");
    reply(c, &b);
    sf->inited = 1;
    return;
  }
  uint32_t id = rd_u32(&r);
  if (r.err || !sf->inited) { chan_finish(c, -1); return; }

  switch (t) {
  case FXP_OPEN: do_open(c, sf, id, &r); break;
  case FXP_CLOSE: {
    size_t hn;
    const uint8_t *hp = rd_str(&r, &hn);
    uint32_t i = hp && hn == 4 ? get32(hp) : HANDLES;
    if (i >= HANDLES || !sf->h[i].kind) { status(c, id, FX_FAILURE, "bad handle"); break; }
    int bad = sf->h[i].f && fflush(sf->h[i].f) != 0;
    xfer(c, &sf->h[i], bad ? SSH_XFER_CUT : SSH_XFER_DONE);
    close_handle(&sf->h[i]);
    status(c, id, bad ? FX_FAILURE : FX_OK, bad ? "write error" : "");
    break;
  }
  case FXP_READ: do_read(c, sf, id, &r); break;
  case FXP_WRITE: do_write(c, sf, id, &r); break;
  case FXP_LSTAT: case FXP_STAT: do_stat(c, sf, id, &r, 0); break;
  case FXP_FSTAT: do_stat(c, sf, id, &r, 1); break;
  case FXP_SETSTAT: case FXP_FSETSTAT:
    /* FAT has no owners or modes; times and sizes are left as they are. */
    status(c, id, FX_OK, "");
    break;
  case FXP_OPENDIR: do_opendir(c, sf, id, &r); break;
  case FXP_READDIR: do_readdir(c, sf, id, &r); break;
  case FXP_REMOVE: case FXP_MKDIR: case FXP_RMDIR: do_path_op(c, id, &r, t); break;
  case FXP_REALPATH: do_realpath(c, id, &r); break;
  case FXP_RENAME: do_rename(c, id, &r, 0); break;
  case FXP_EXTENDED: {
    char name[64];
    rd_cstr(&r, name, sizeof(name));
    if (!strcmp(name, "posix-rename@openssh.com")) {
      do_rename(c, id, &r, 1);
    } else if (!strcmp(name, "fsync@openssh.com")) {
      Handle *h = handle_of(sf, &r, 1);
      if (!h) status(c, id, FX_FAILURE, "bad handle");
      else status(c, id, fflush(h->f) ? FX_FAILURE : FX_OK, "");
    } else {
      status(c, id, FX_OP_UNSUPPORTED, "unsupported extension");
    }
    break;
  }
  default: status(c, id, FX_OP_UNSUPPORTED, "unsupported"); break;
  }
}

static void sftp_pump(Chan *c) {
  Sftp *sf = c->app;
  while (sf->in.len >= 4 && chan_backlog(c) < CHAN_BACKLOG_MAX && !c->finishing) {
    uint32_t len = get32(sf->in.p);
    if (len == 0 || len > MAX_SFTP_PACKET) {
      chan_log(c, "sftp: bad packet");
      chan_finish(c, -1);
      return;
    }
    if (sf->in.len < 4 + (size_t)len) break;
    handle_packet(c, sf, sf->in.p + 4, len);
    buf_consume(&sf->in, 4 + (size_t)len);
    chan_consumed(c, 4 + (size_t)len);
  }
  if (sf->eof && sf->in.len < 4 + (sf->in.len >= 4 ? (size_t)get32(sf->in.p) : 0))
    chan_finish(c, 0);
}

static void sftp_data(Chan *c, const uint8_t *p, size_t n) {
  Sftp *sf = c->app;
  buf_put(&sf->in, p, n);
  if (sf->in.oom) { chan_finish(c, -1); return; }
  sftp_pump(c);
}

static void sftp_eof(Chan *c) {
  Sftp *sf = c->app;
  sf->eof = 1;
  sftp_pump(c);
}

static void sftp_done(Chan *c) {
  Sftp *sf = c->app;
  if (!sf) return;
  for (int i = 0; i < HANDLES; i++)
    if (sf->h[i].kind) {
      xfer(c, &sf->h[i], SSH_XFER_CUT);
      close_handle(&sf->h[i]);
    }
  buf_free(&sf->in);
  free(sf);
  c->app = NULL;
  chan_log(c, "sftp: session ended");
}

static const ChanOps SFTP_OPS = {sftp_data, sftp_eof, sftp_pump, sftp_done, NULL};

int sftp_start(Chan *c) {
  Sftp *sf = calloc(1, sizeof(*sf));
  if (!sf) return -1;
  buf_init(&sf->in);
  c->app = sf;
  c->ops = &SFTP_OPS;
  chan_log(c, "sftp: session started");
  return 0;
}
