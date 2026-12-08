/* Paths as the client sees them: absolute, "/" is the top of the SD card (or
 * of the PC build's folder), and ".." never climbs above it. */
#include <stdio.h>
#include <string.h>

#include "chan.h"

int vfs_resolve(const char *cwd, const char *path, char *out, size_t cap) {
  char tmp[1024];
  size_t o = 0;
  if (cap < 2) return -1;
  if (!path || !*path) path = ".";
  int n = path[0] == '/' ? snprintf(tmp, sizeof(tmp), "%s", path)
                         : snprintf(tmp, sizeof(tmp), "%s/%s", cwd ? cwd : "/", path);
  if (n < 0 || (size_t)n >= sizeof(tmp)) return -1;

  out[0] = 0;
  char *p = tmp;
  while (*p) {
    while (*p == '/') p++;
    if (!*p) break;
    char *e = p;
    while (*e && *e != '/') e++;
    size_t len = (size_t)(e - p);
    if (len == 1 && p[0] == '.') {
      /* stay */
    } else if (len == 2 && p[0] == '.' && p[1] == '.') {
      while (o > 0 && out[o - 1] != '/') o--;
      if (o > 0) o--; /* the slash */
      out[o] = 0;
    } else {
      if (o + 1 + len + 1 > cap) return -1;
      out[o++] = '/';
      memcpy(out + o, p, len);
      o += len;
      out[o] = 0;
    }
    p = e;
  }
  if (!o) { out[0] = '/'; out[1] = 0; }
  return 0;
}

void vfs_real(const SshConfig *cfg, const char *vpath, char *out, size_t cap) {
  const char *root = cfg->fs_root ? cfg->fs_root : "";
  snprintf(out, cap, "%s%s", root, vpath);
}
