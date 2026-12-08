/* The shell: a small set of built-in commands over the SD card, with line
 * editing and history when the client asked for a terminal. AuroraOS apps
 * cannot run programs, so every command lives here. */
#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "chan.h"

#define LINE_MAX_SH 1024
#define HIST 16
#define ARGS 32
#define VP 512
#define RP (VP + 256)

enum { JOB_NONE, JOB_CAT, JOB_CP };

typedef struct {
  char cwd[VP];
  char line[LINE_MAX_SH];
  size_t len;
  int interactive;
  int esc;      /* 0, 1 after ESC, 2 after ESC [ */
  int last_cr;  /* the previous byte was CR: a following LF is the same Enter */
  char hist[HIST][256];
  int hist_n, hist_at;
  int status;   /* of the last command */
  int job;
  FILE *jin, *jout;
  char jname[VP];
  int job_bytes_cr; /* cat: convert LF to CR LF */
} Shell;

/* ---- output ---- */

/* Text for the client: LF becomes CR LF on a terminal. */
static void out(Chan *c, const char *s, size_t n) {
  if (!c->pty) { chan_write(c, s, n); return; }
  size_t i = 0;
  while (i < n) {
    const char *nl = memchr(s + i, '\n', n - i);
    size_t run = nl ? (size_t)(nl - (s + i)) : n - i;
    chan_write(c, s + i, run);
    i += run;
    if (nl) { chan_write(c, "\r\n", 2); i++; }
  }
}

static void outf(Chan *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void outf(Chan *c, const char *fmt, ...) {
  char tmp[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  out(c, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1);
}

static const char *color(Chan *c, const char *code) { return c->pty ? code : ""; }
#define C_RESET "\x1b[0m"
#define C_DIR "\x1b[1;34m"
#define C_ERR "\x1b[31m"
#define C_HOST "\x1b[1;36m"

static void err(Chan *c, const char *cmd, const char *what, const char *why) {
  outf(c, "%s%s: %s%s%s%s\n", color(c, C_ERR), cmd, what ? what : "", what ? ": " : "",
       why, color(c, C_RESET));
}

static void prompt(Chan *c, Shell *sh) {
  const char *user = chan_user(c)[0] ? chan_user(c) : "aurora";
  outf(c, "%s%s@%s%s:%s%s%s$ ", color(c, C_HOST), user, c->cfg->hostname,
       color(c, C_RESET), color(c, C_DIR), sh->cwd, color(c, C_RESET));
}

/* ---- paths ---- */

static int resolve(Chan *c, Shell *sh, const char *arg, char *vpath, char *real) {
  if (vfs_resolve(sh->cwd, arg, vpath, VP)) return -1;
  vfs_real(c->cfg, vpath, real, RP);
  return 0;
}

static const char *base_name(const char *vpath) {
  const char *s = strrchr(vpath, '/');
  return s && s[1] ? s + 1 : vpath;
}

/* ---- commands ---- */

typedef int (*CmdFn)(Chan *c, Shell *sh, int argc, char **argv);

static int name_cmp(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

static void ls_entry(Chan *c, const char *name, const struct stat *st, int lng) {
  int dir = S_ISDIR(st->st_mode);
  if (lng) {
    char when[32] = "";
    time_t t = st->st_mtime;
    struct tm *tm = gmtime(&t);
    if (tm) strftime(when, sizeof(when), "%Y-%m-%d %H:%M", tm);
    outf(c, "%c %10llu  %s  ", dir ? 'd' : '-', (unsigned long long)st->st_size, when);
  }
  outf(c, "%s%s%s%s\n", dir ? color(c, C_DIR) : "", name, dir ? color(c, C_RESET) : "",
       dir ? "/" : "");
}

static int ls_one(Chan *c, Shell *sh, const char *arg, int lng, int header) {
  char vpath[VP], real[RP];
  struct stat st;
  if (resolve(c, sh, arg, vpath, real) || stat(real, &st)) {
    err(c, "ls", arg, strerror(errno ? errno : ENOENT));
    return 1;
  }
  if (!S_ISDIR(st.st_mode)) { ls_entry(c, arg, &st, lng); return 0; }
  DIR *d = opendir(real);
  if (!d) { err(c, "ls", arg, strerror(errno)); return 1; }
  char **names = NULL;
  size_t n = 0, cap = 0;
  struct dirent *e;
  while ((e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    if (n == cap) {
      cap = cap ? cap * 2 : 64;
      char **nn = realloc(names, cap * sizeof(*names));
      if (!nn) break;
      names = nn;
    }
    names[n] = strdup(e->d_name);
    if (names[n]) n++;
  }
  closedir(d);
  qsort(names, n, sizeof(*names), name_cmp);
  if (header) outf(c, "%s:\n", arg);
  for (size_t i = 0; i < n; i++) {
    char vchild[VP], rchild[RP];
    struct stat cs;
    if (!vfs_resolve(vpath, names[i], vchild, sizeof(vchild))) {
      vfs_real(c->cfg, vchild, rchild, sizeof(rchild));
      if (!stat(rchild, &cs)) ls_entry(c, names[i], &cs, lng);
    }
    free(names[i]);
  }
  free(names);
  return 0;
}

static int cmd_ls(Chan *c, Shell *sh, int argc, char **argv) {
  int lng = 0, paths = 0, rc = 0;
  for (int i = 1; i < argc; i++) {
    if (argv[i][0] == '-') { if (strchr(argv[i], 'l')) lng = 1; }
    else paths++;
  }
  if (!paths) return ls_one(c, sh, ".", lng, 0);
  for (int i = 1; i < argc; i++)
    if (argv[i][0] != '-') rc |= ls_one(c, sh, argv[i], lng, paths > 1);
  return rc;
}

static int cmd_cd(Chan *c, Shell *sh, int argc, char **argv) {
  char vpath[VP], real[RP];
  struct stat st;
  const char *to = argc > 1 ? argv[1] : "/";
  if (resolve(c, sh, to, vpath, real) || stat(real, &st)) {
    err(c, "cd", to, "no such folder");
    return 1;
  }
  if (!S_ISDIR(st.st_mode)) { err(c, "cd", to, "not a folder"); return 1; }
  snprintf(sh->cwd, sizeof(sh->cwd), "%s", vpath);
  return 0;
}

static int cmd_pwd(Chan *c, Shell *sh, int argc, char **argv) {
  (void)argc; (void)argv;
  outf(c, "%s\n", sh->cwd);
  return 0;
}

static int cmd_cat(Chan *c, Shell *sh, int argc, char **argv) {
  if (argc < 2) { err(c, "cat", NULL, "usage: cat FILE"); return 1; }
  char vpath[VP], real[RP];
  struct stat st;
  if (resolve(c, sh, argv[1], vpath, real) || stat(real, &st)) {
    err(c, "cat", argv[1], "no such file");
    return 1;
  }
  if (S_ISDIR(st.st_mode)) { err(c, "cat", argv[1], "is a folder"); return 1; }
  FILE *f = fopen(real, "rb");
  if (!f) { err(c, "cat", argv[1], strerror(errno)); return 1; }
  sh->jin = f;
  sh->job = JOB_CAT;
  return 0;
}

static int cmd_head(Chan *c, Shell *sh, int argc, char **argv) {
  long lines = 10;
  const char *file = NULL;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-n") && i + 1 < argc) lines = strtol(argv[++i], NULL, 10);
    else file = argv[i];
  }
  if (!file) { err(c, "head", NULL, "usage: head [-n N] FILE"); return 1; }
  char vpath[VP], real[RP];
  FILE *f = resolve(c, sh, file, vpath, real) ? NULL : fopen(real, "rb");
  if (!f) { err(c, "head", file, "cannot open"); return 1; }
  char buf[512];
  while (lines > 0 && fgets(buf, sizeof(buf), f)) {
    out(c, buf, strlen(buf));
    if (strchr(buf, '\n')) lines--;
  }
  fclose(f);
  return 0;
}

static int cmd_cp(Chan *c, Shell *sh, int argc, char **argv) {
  if (argc != 3) { err(c, "cp", NULL, "usage: cp FROM TO"); return 1; }
  char v1[VP], r1[RP], v2[VP], r2[RP];
  struct stat st;
  if (resolve(c, sh, argv[1], v1, r1) || stat(r1, &st) || S_ISDIR(st.st_mode)) {
    err(c, "cp", argv[1], "no such file (folders are not copied)");
    return 1;
  }
  if (resolve(c, sh, argv[2], v2, r2)) { err(c, "cp", argv[2], "bad path"); return 1; }
  if (!stat(r2, &st) && S_ISDIR(st.st_mode)) {
    char tmp[VP];
    snprintf(tmp, sizeof(tmp), "%s", v2);
    if (vfs_resolve(tmp, base_name(v1), v2, sizeof(v2))) return 1;
    vfs_real(c->cfg, v2, r2, sizeof(r2));
  }
  if (!strcmp(v1, v2)) { err(c, "cp", argv[1], "same file"); return 1; }
  FILE *in = fopen(r1, "rb");
  if (!in) { err(c, "cp", argv[1], strerror(errno)); return 1; }
  FILE *o = fopen(r2, "wb");
  if (!o) { err(c, "cp", argv[2], strerror(errno)); fclose(in); return 1; }
  sh->jin = in;
  sh->jout = o;
  snprintf(sh->jname, sizeof(sh->jname), "%s", v2);
  sh->job = JOB_CP;
  return 0;
}

static int cmd_mv(Chan *c, Shell *sh, int argc, char **argv) {
  if (argc != 3) { err(c, "mv", NULL, "usage: mv FROM TO"); return 1; }
  char v1[VP], r1[RP], v2[VP], r2[RP];
  struct stat st;
  if (resolve(c, sh, argv[1], v1, r1) || resolve(c, sh, argv[2], v2, r2)) return 1;
  if (!stat(r2, &st) && S_ISDIR(st.st_mode)) {
    char tmp[VP];
    snprintf(tmp, sizeof(tmp), "%s", v2);
    if (vfs_resolve(tmp, base_name(v1), v2, sizeof(v2))) return 1;
    vfs_real(c->cfg, v2, r2, sizeof(r2));
  }
  if (rename(r1, r2)) { err(c, "mv", argv[1], strerror(errno)); return 1; }
  return 0;
}

static int rm_tree(const char *real, int depth) {
  struct stat st;
  if (stat(real, &st)) return -1;
  if (!S_ISDIR(st.st_mode)) return remove(real);
  if (depth > 32) { errno = ELOOP; return -1; }
  DIR *d = opendir(real);
  if (!d) return -1;
  struct dirent *e;
  int rc = 0;
  /* Collect first: deleting while reading a FAT folder skips entries. */
  char **names = NULL;
  size_t n = 0, cap = 0;
  while ((e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    if (n == cap) {
      cap = cap ? cap * 2 : 32;
      char **nn = realloc(names, cap * sizeof(*names));
      if (!nn) { rc = -1; break; }
      names = nn;
    }
    if ((names[n] = strdup(e->d_name))) n++;
  }
  closedir(d);
  for (size_t i = 0; i < n; i++) {
    char child[RP];
    snprintf(child, sizeof(child), "%s/%s", real, names[i]);
    if (rc == 0 && rm_tree(child, depth + 1)) rc = -1;
    free(names[i]);
  }
  free(names);
  return rc ? rc : rmdir(real);
}

static int cmd_rm(Chan *c, Shell *sh, int argc, char **argv) {
  int rec = 0, rc = 0, any = 0;
  for (int i = 1; i < argc; i++)
    if (argv[i][0] == '-' && strchr(argv[i], 'r')) rec = 1;
  for (int i = 1; i < argc; i++) {
    if (argv[i][0] == '-') continue;
    any = 1;
    char vpath[VP], real[RP];
    struct stat st;
    if (resolve(c, sh, argv[i], vpath, real) || stat(real, &st)) {
      err(c, "rm", argv[i], "no such file");
      rc = 1;
      continue;
    }
    if (!strcmp(vpath, "/") || !strcmp(vpath, "/Aurora") || !strcmp(vpath, "/luma")) {
      err(c, "rm", argv[i], "refusing to remove a system folder");
      rc = 1;
      continue;
    }
    if (S_ISDIR(st.st_mode) && !rec) {
      err(c, "rm", argv[i], "is a folder (use rm -r)");
      rc = 1;
      continue;
    }
    if (rec ? rm_tree(real, 0) : remove(real)) {
      err(c, "rm", argv[i], strerror(errno));
      rc = 1;
    }
  }
  if (!any) { err(c, "rm", NULL, "usage: rm [-r] PATH..."); return 1; }
  return rc;
}

static int cmd_mkdir(Chan *c, Shell *sh, int argc, char **argv) {
  int parents = 0, rc = 0;
  for (int i = 1; i < argc; i++)
    if (!strcmp(argv[i], "-p")) parents = 1;
  for (int i = 1; i < argc; i++) {
    if (argv[i][0] == '-') continue;
    char vpath[VP], real[RP];
    if (resolve(c, sh, argv[i], vpath, real)) { rc = 1; continue; }
    if (parents) {
      /* Each level in turn; existing ones are fine. */
      for (char *p = vpath + 1;; p++) {
        if (*p == '/' || !*p) {
          char save = *p;
          *p = 0;
          char r[RP];
          struct stat st;
          vfs_real(c->cfg, vpath, r, sizeof(r));
          if (stat(r, &st) && mkdir(r, 0777)) { err(c, "mkdir", vpath, strerror(errno)); rc = 1; break; }
          *p = save;
          if (!save) break;
        }
      }
    } else if (mkdir(real, 0777)) {
      err(c, "mkdir", argv[i], strerror(errno));
      rc = 1;
    }
  }
  return rc;
}

static int cmd_rmdir(Chan *c, Shell *sh, int argc, char **argv) {
  int rc = 0;
  for (int i = 1; i < argc; i++) {
    char vpath[VP], real[RP];
    if (resolve(c, sh, argv[i], vpath, real) || rmdir(real)) {
      err(c, "rmdir", argv[i], strerror(errno));
      rc = 1;
    }
  }
  return rc;
}

static int cmd_touch(Chan *c, Shell *sh, int argc, char **argv) {
  int rc = 0;
  for (int i = 1; i < argc; i++) {
    char vpath[VP], real[RP];
    FILE *f = resolve(c, sh, argv[i], vpath, real) ? NULL : fopen(real, "ab");
    if (!f) { err(c, "touch", argv[i], strerror(errno)); rc = 1; continue; }
    fclose(f);
  }
  return rc;
}

/* echo, with "> FILE" and ">> FILE" at the end. */
static int cmd_echo(Chan *c, Shell *sh, int argc, char **argv) {
  const char *redir = NULL;
  int append = 0, end = argc;
  if (argc >= 3 && (!strcmp(argv[argc - 2], ">") || !strcmp(argv[argc - 2], ">>"))) {
    redir = argv[argc - 1];
    append = argv[argc - 2][1] == '>';
    end = argc - 2;
  }
  Buf b;
  buf_init(&b);
  for (int i = 1; i < end; i++) buf_printf(&b, "%s%s", i > 1 ? " " : "", argv[i]);
  buf_u8(&b, '\n');
  int rc = 0;
  if (redir) {
    char vpath[VP], real[RP];
    FILE *f = resolve(c, sh, redir, vpath, real) ? NULL : fopen(real, append ? "ab" : "wb");
    if (!f || fwrite(b.p, 1, b.len, f) != b.len) { err(c, "echo", redir, strerror(errno)); rc = 1; }
    if (f) fclose(f);
  } else {
    out(c, (const char *)b.p, b.len);
  }
  buf_free(&b);
  return rc;
}

static int cmd_stat(Chan *c, Shell *sh, int argc, char **argv) {
  int rc = 0;
  for (int i = 1; i < argc; i++) {
    char vpath[VP], real[RP], when[32] = "?";
    struct stat st;
    if (resolve(c, sh, argv[i], vpath, real) || stat(real, &st)) {
      err(c, "stat", argv[i], "no such file");
      rc = 1;
      continue;
    }
    time_t t = st.st_mtime;
    struct tm *tm = gmtime(&t);
    if (tm) strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", tm);
    outf(c, "  File: %s\n  Type: %s\n  Size: %llu bytes\nModify: %s\n", vpath,
         S_ISDIR(st.st_mode) ? "folder" : "file", (unsigned long long)st.st_size, when);
  }
  return rc;
}

static int cmd_info(Chan *c, Shell *sh, int argc, char **argv) {
  (void)sh; (void)argc; (void)argv;
  Buf b;
  buf_init(&b);
  buf_printf(&b, "AuroraSSH %s on %s\n", AURORA_SSHD_VERSION, c->cfg->hostname);
  buf_printf(&b, "Host key: %s\n", c->cfg->hostkey->fingerprint);
  if (c->cfg->hooks.info) c->cfg->hooks.info(c->cfg->hooks.ud, &b);
  out(c, (const char *)b.p, b.len);
  buf_free(&b);
  return 0;
}

static int cmd_date(Chan *c, Shell *sh, int argc, char **argv) {
  (void)sh; (void)argc; (void)argv;
  char when[64];
  time_t t = time(NULL);
  struct tm *tm = localtime(&t);
  strftime(when, sizeof(when), "%a %Y-%m-%d %H:%M:%S", tm);
  outf(c, "%s\n", when);
  return 0;
}

static int cmd_whoami(Chan *c, Shell *sh, int argc, char **argv) {
  (void)sh; (void)argc; (void)argv;
  outf(c, "%s\n", chan_user(c));
  return 0;
}

static int cmd_clear(Chan *c, Shell *sh, int argc, char **argv) {
  (void)sh; (void)argc; (void)argv;
  if (c->pty) chan_puts(c, "\x1b[2J\x1b[H");
  return 0;
}

static int cmd_power(Chan *c, Shell *sh, int argc, char **argv) {
  (void)sh; (void)argc;
  int reboot = !strcmp(argv[0], "reboot");
  if (!c->cfg->hooks.power || c->cfg->hooks.power(c->cfg->hooks.ud, reboot)) {
    err(c, argv[0], NULL, "not available here");
    return 1;
  }
  chan_log(c, "%s requested", argv[0]);
  outf(c, "%s once this session closes.\n", reboot ? "Rebooting" : "Powering off");
  chan_finish(c, 0);
  return 0;
}

static int cmd_exit(Chan *c, Shell *sh, int argc, char **argv) {
  int st = argc > 1 ? atoi(argv[1]) : sh->status;
  chan_finish(c, st);
  return st;
}

static int cmd_help(Chan *c, Shell *sh, int argc, char **argv);

/* diag N: N bytes of numbered lines, to find what reply size the network
 * stops carrying. */
static int cmd_diag(Chan *c, Shell *sh, int argc, char **argv) {
  (void)sh;
  long n = argc > 1 ? strtol(argv[1], NULL, 10) : 1000;
  if (n < 1 || n > 1000000) { err(c, "diag", NULL, "usage: diag BYTES (1..1000000)"); return 1; }
  char line[64];
  long done = 0, row = 0;
  while (done < n) {
    int len = snprintf(line, sizeof(line), "%06ld %s\n", row++,
                       "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012");
    if (len > (int)sizeof(line) - 1) len = (int)sizeof(line) - 1;
    line[len - 1] = '\n';
    if (done + len > n) { len = (int)(n - done); if (len > 1) line[len - 1] = '\n'; }
    chan_write(c, line, (size_t)len); /* raw: exactly N bytes on the wire */
    done += len;
  }
  return 0;
}

static const struct {
  const char *name;
  CmdFn fn;
  const char *help;
} CMDS[] = {
    {"ls", cmd_ls, "ls [-l] [PATH...]     list a folder"},
    {"cd", cmd_cd, "cd [PATH]             change folder (/ is the SD card)"},
    {"pwd", cmd_pwd, "pwd                   print the folder"},
    {"cat", cmd_cat, "cat FILE              print a file"},
    {"head", cmd_head, "head [-n N] FILE      first lines of a file"},
    {"cp", cmd_cp, "cp FROM TO            copy a file"},
    {"mv", cmd_mv, "mv FROM TO            move or rename"},
    {"rm", cmd_rm, "rm [-r] PATH...       remove files (-r: folders too)"},
    {"mkdir", cmd_mkdir, "mkdir [-p] PATH...    make folders"},
    {"rmdir", cmd_rmdir, "rmdir PATH...         remove empty folders"},
    {"touch", cmd_touch, "touch FILE...         make empty files"},
    {"echo", cmd_echo, "echo TEXT [> FILE]    print, or write to a file"},
    {"stat", cmd_stat, "stat PATH...          size and date"},
    {"info", cmd_info, "info                  the console and the server"},
    {"date", cmd_date, "date                  the console's clock"},
    {"whoami", cmd_whoami, "whoami                the login name"},
    {"clear", cmd_clear, "clear                 clear the screen"},
    {"reboot", cmd_power, "reboot                restart the console"},
    {"poweroff", cmd_power, "poweroff              turn the console off"},
    {"exit", cmd_exit, "exit                  log out"},
    {"diag", cmd_diag, "diag [BYTES]          print test lines (network check)"},
    {"help", cmd_help, "help                  this list"},
};

static int cmd_help(Chan *c, Shell *sh, int argc, char **argv) {
  (void)sh; (void)argc; (void)argv;
  out(c, "AuroraSSH built-in commands:\n", 29);
  for (size_t i = 0; i < sizeof(CMDS) / sizeof(CMDS[0]); i++) outf(c, "  %s\n", CMDS[i].help);
  out(c, "Files: use sftp or scp from your computer.\n", 43);
  return 0;
}

/* Splits a line into words: quotes ('..', "..") and backslash escapes. */
static int split(char *line, char **argv) {
  int argc = 0;
  char *r = line, *w = line;
  while (*r && argc < ARGS - 1) {
    while (*r == ' ' || *r == '\t') r++;
    if (!*r) break;
    argv[argc++] = w;
    char q = 0;
    while (*r && (q || (*r != ' ' && *r != '\t'))) {
      if (q && *r == q) { q = 0; r++; continue; }
      if (!q && (*r == '"' || *r == '\'')) { q = *r++; continue; }
      if (*r == '\\' && r[1] && q != '\'') r++;
      *w++ = *r++;
    }
    if (*r) r++;
    *w++ = 0;
  }
  argv[argc] = NULL;
  return argc;
}

static void run_line(Chan *c, Shell *sh, char *line) {
  char *argv[ARGS];
  int argc = split(line, argv);
  if (!argc) return;
  for (size_t i = 0; i < sizeof(CMDS) / sizeof(CMDS[0]); i++) {
    if (!strcmp(argv[0], CMDS[i].name)) {
      errno = 0;
      sh->status = CMDS[i].fn(c, sh, argc, argv);
      return;
    }
  }
  err(c, argv[0], NULL, "command not found (try help)");
  sh->status = 127;
}

/* ---- jobs: cat and cp run a piece at a time between frames ---- */

static void job_end(Chan *c, Shell *sh) {
  if (sh->jin) fclose(sh->jin);
  if (sh->jout && fclose(sh->jout) && !sh->status) {
    err(c, "cp", sh->jname, "write error (card full?)");
    sh->status = 1;
  }
  sh->jin = sh->jout = NULL;
  sh->job = JOB_NONE;
  if (!sh->interactive) chan_finish(c, sh->status);
  else if (!c->finishing) prompt(c, sh);
}

static void job_step(Chan *c, Shell *sh) {
  static uint8_t buf[16384];
  if (sh->job == JOB_CAT) {
    size_t n = fread(buf, 1, sizeof(buf), sh->jin);
    if (n) out(c, (const char *)buf, n);
    if (n < sizeof(buf)) job_end(c, sh);
  } else if (sh->job == JOB_CP) {
    for (int i = 0; i < 16; i++) {
      size_t n = fread(buf, 1, sizeof(buf), sh->jin);
      if (n && fwrite(buf, 1, n, sh->jout) != n) {
        err(c, "cp", sh->jname, "write error (card full?)");
        sh->status = 1;
        job_end(c, sh);
        return;
      }
      if (n < sizeof(buf)) { job_end(c, sh); return; }
    }
  }
}

/* ---- input ---- */

static void erase_line(Chan *c, Shell *sh) {
  for (size_t i = 0; i < sh->len; i++) chan_puts(c, "\b \b");
  sh->len = 0;
}

static void set_line(Chan *c, Shell *sh, const char *s) {
  erase_line(c, sh);
  sh->len = strlen(s);
  memcpy(sh->line, s, sh->len);
  chan_write(c, sh->line, sh->len);
}

static void history_add(Shell *sh, const char *line) {
  if (!*line || (sh->hist_n && !strcmp(sh->hist[(sh->hist_n - 1) % HIST], line))) return;
  snprintf(sh->hist[sh->hist_n % HIST], sizeof(sh->hist[0]), "%.255s", line);
  sh->hist_n++;
}

static void enter(Chan *c, Shell *sh) {
  sh->line[sh->len] = 0;
  if (c->pty) chan_puts(c, "\r\n");
  history_add(sh, sh->line);
  sh->hist_at = sh->hist_n;
  char line[LINE_MAX_SH];
  memcpy(line, sh->line, sh->len + 1);
  sh->len = 0;
  run_line(c, sh, line);
  if (!c->finishing && sh->job == JOB_NONE) prompt(c, sh);
}

static void key(Chan *c, Shell *sh, uint8_t ch) {
  if (sh->esc == 1) { sh->esc = ch == '[' || ch == 'O' ? 2 : 0; return; }
  if (sh->esc == 2) {
    if (ch >= 0x40 && ch <= 0x7e) {
      sh->esc = 0;
      int oldest = sh->hist_n > HIST ? sh->hist_n - HIST : 0;
      if (ch == 'A' && sh->hist_at > oldest) {
        sh->hist_at--;
        set_line(c, sh, sh->hist[sh->hist_at % HIST]);
      } else if (ch == 'B' && sh->hist_at < sh->hist_n) {
        sh->hist_at++;
        set_line(c, sh, sh->hist_at == sh->hist_n ? "" : sh->hist[sh->hist_at % HIST]);
      }
    }
    return;
  }
  int was_cr = sh->last_cr;
  sh->last_cr = ch == '\r';
  switch (ch) {
  case 0x1b: sh->esc = 1; return;
  case '\n': if (was_cr) return; /* fall through */
  case '\r': enter(c, sh); return;
  case 0x7f: case 0x08:
    if (sh->len) { sh->len--; chan_puts(c, "\b \b"); }
    return;
  case 0x03:
    chan_puts(c, "^C\r\n");
    sh->len = 0;
    prompt(c, sh);
    return;
  case 0x04:
    if (!sh->len) { chan_puts(c, "logout\r\n"); chan_finish(c, sh->status); }
    return;
  case 0x15: erase_line(c, sh); return;
  case 0x0c:
    chan_puts(c, "\x1b[2J\x1b[H");
    prompt(c, sh);
    chan_write(c, sh->line, sh->len);
    return;
  }
  if (ch >= 0x20 && sh->len < sizeof(sh->line) - 1) {
    sh->line[sh->len++] = (char)ch;
    chan_write(c, &ch, 1);
  }
}

static void shell_data(Chan *c, const uint8_t *p, size_t n) {
  Shell *sh = c->app;
  chan_consumed(c, n);
  for (size_t i = 0; i < n && !c->finishing; i++) {
    if (sh->job != JOB_NONE) {
      if (p[i] == 0x03) {
        if (c->pty) chan_puts(c, "^C\r\n");
        sh->status = 130;
        job_end(c, sh);
      }
      continue; /* typing during cat or cp is dropped */
    }
    if (!sh->interactive) continue;
    if (c->pty) {
      key(c, sh, p[i]);
    } else if (p[i] == '\n') {
      sh->line[sh->len] = 0;
      char line[LINE_MAX_SH];
      memcpy(line, sh->line, sh->len + 1);
      sh->len = 0;
      run_line(c, sh, line);
      if (!c->finishing && sh->job == JOB_NONE) prompt(c, sh);
    } else if (p[i] != '\r' && sh->len < sizeof(sh->line) - 1) {
      sh->line[sh->len++] = (char)p[i];
    }
  }
}

static void shell_eof(Chan *c) {
  Shell *sh = c->app;
  if (sh->job == JOB_NONE) chan_finish(c, sh->status);
}

static void shell_pump(Chan *c) {
  Shell *sh = c->app;
  if (sh->job != JOB_NONE) job_step(c, sh);
  else if (c->got_eof) chan_finish(c, sh->status);
}

static void shell_done(Chan *c) {
  Shell *sh = c->app;
  if (!sh) return;
  if (sh->jin) fclose(sh->jin);
  if (sh->jout) fclose(sh->jout);
  free(sh);
  c->app = NULL;
}

static const ChanOps SHELL_OPS = {shell_data, shell_eof, shell_pump, shell_done, NULL};

int shell_start(Chan *c, const char *command) {
  Shell *sh = calloc(1, sizeof(*sh));
  if (!sh) return -1;
  strcpy(sh->cwd, "/");
  c->app = sh;
  c->ops = &SHELL_OPS;
  if (command) {
    chan_log(c, "exec: %s", command);
    char line[LINE_MAX_SH];
    snprintf(line, sizeof(line), "%s", command);
    run_line(c, sh, line);
    if (sh->job == JOB_NONE) chan_finish(c, sh->status);
    return 0;
  }
  sh->interactive = 1;
  chan_log(c, "shell started");
  if (c->pty)
    outf(c, "Welcome to AuroraSSH on %s. Type 'help' for commands.\n", c->cfg->hostname);
  prompt(c, sh);
  return 0;
}
