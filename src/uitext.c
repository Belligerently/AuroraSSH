#include "uitext.h"

#include <stdio.h>
#include <string.h>

static int starts(const char *s, const char *p) {
  return strncmp(s, p, strlen(p)) == 0;
}

static int ends(const char *s, const char *p) {
  size_t n = strlen(s), m = strlen(p);
  return n >= m && strcmp(s + n - m, p) == 0;
}

/* The last part of a path: the activity list has room for names, and the
 * whole path is in log.txt. */
static const char *base(const char *path) {
  const char *b = strrchr(path, '/');
  return b && b[1] ? b + 1 : path;
}

int uitext_translate(const char *line, char *out, size_t outn, int *kind) {
  *kind = UIT_NORMAL;
  if (!outn) return 0;
  out[0] = '\0';
  /* The session's lines start "[address:port] ". */
  if (line[0] == '[') {
    const char *e = strstr(line, "] ");
    if (e) line = e + 2;
  }

  /* Not worth a line on the screen. */
  static const char *const quiet[] = {
      "client ", "keys exchanged", "keys renewed", "recv: the client closed",
      "sftp: session started", "sftp: session ended", "client disconnected",
      "AuroraSSH ", "Host key ", "On the network as ", "No authorized_keys",
      "~/.ssh/", "/", "in ", "download /", "upload /",
  };
  for (size_t i = 0; i < sizeof(quiet) / sizeof(quiet[0]); i++)
    if (starts(line, quiet[i])) return 0;

  const char *p;
  char word[64];
  if ((p = strstr(line, " has a new key")) != NULL) {
    int n = (int)(p - line);
    snprintf(out, outn, "%.*s is pairing a new key", n > 60 ? 60 : n, line);
  } else if ((p = strstr(line, " paired a new key")) != NULL) {
    int n = (int)(p - line);
    snprintf(out, outn, "Paired %.*s's key", n > 60 ? 60 : n, line);
    *kind = UIT_GOOD;
  } else if (starts(line, "pairing code wrong for ")) {
    snprintf(out, outn, "Wrong pairing code from %s", line + 23);
    *kind = UIT_WARN;
  } else if (starts(line, "pairing: ")) {
    snprintf(out, outn, "Pairing failed: %s", line + 9);
    *kind = UIT_WARN;
  } else if ((p = strstr(line, " logged in")) != NULL) {
    int n = (int)(p - line);
    snprintf(out, outn, "%.*s signed in", n > 60 ? 60 : n, line);
    *kind = UIT_GOOD;
  } else if (starts(line, "sftp: writing ")) {
    snprintf(out, outn, "Upload %s", base(line + 14));
  } else if (starts(line, "sftp: reading ")) {
    snprintf(out, outn, "Download %s", base(line + 14));
  } else if (starts(line, "sftp: removed folder ")) {
    snprintf(out, outn, "Deleted folder %s", base(line + 21));
  } else if (starts(line, "sftp: removed ")) {
    snprintf(out, outn, "Deleted %s", base(line + 14));
  } else if (starts(line, "sftp: made ")) {
    snprintf(out, outn, "New folder %s", base(line + 11));
  } else if (starts(line, "sftp: renamed ")) {
    const char *to = strstr(line + 14, " to ");
    if (to) {
      int n = (int)(to - (line + 14));
      if (n > (int)sizeof(word) - 1) n = (int)sizeof(word) - 1;
      snprintf(word, sizeof(word), "%.*s", n, line + 14);
      snprintf(out, outn, "Renamed %s to %s", base(word), base(to + 4));
    } else {
      snprintf(out, outn, "Renamed %s", line + 14);
    }
  } else if (starts(line, "sftp: ")) {
    snprintf(out, outn, "SFTP: %s", line + 6);
    *kind = UIT_WARN;
  } else if (starts(line, "exec: ")) {
    snprintf(out, outn, "Ran %s", line + 6);
  } else if (strcmp(line, "shell started") == 0) {
    snprintf(out, outn, "Opened a shell");
  } else if (ends(line, " requested")) {
    snprintf(word, sizeof(word), "%.*s", (int)(strlen(line) - 10), line);
    if (word[0] >= 'a' && word[0] <= 'z') word[0] = (char)(word[0] - 32);
    snprintf(out, outn, "%s requested", word);
    *kind = UIT_WARN;
  } else if (starts(line, "disconnecting: ")) {
    snprintf(out, outn, "Disconnected: %s", line + 15);
    *kind = UIT_WARN;
  } else if (starts(line, "bad signature for ")) {
    snprintf(out, outn, "Sign-in failed for %s", line + 18);
    *kind = UIT_WARN;
  } else if (starts(line, "no ") && strstr(line, "add your public key")) {
    snprintf(out, outn, "Sign-in refused: no authorized_keys");
    *kind = UIT_WARN;
  } else if (starts(line, "Connection from ")) {
    const char *colon = strrchr(line, ':');
    int n = colon ? (int)(colon - (line + 16)) : (int)strlen(line + 16);
    snprintf(out, outn, "Connection from %.*s", n > 40 ? 40 : n, line + 16);
  } else if (ends(line, " left")) {
    snprintf(out, outn, "Disconnected");
  } else if (starts(line, "Listening on port ")) {
    snprintf(out, outn, "Ready on port %s", line + 18);
    *kind = UIT_GOOD;
  } else if (starts(line, "recv failed") || starts(line, "send failed")) {
    snprintf(out, outn, "Connection lost");
    *kind = UIT_WARN;
  } else {
    snprintf(out, outn, "%s", line);
  }
  return 1;
}
