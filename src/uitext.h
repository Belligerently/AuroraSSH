/* The activity list's plain-words form of a log line. No SDK calls, so the
 * PC tests cover it. */
#ifndef AURORA_SSH_UITEXT_H
#define AURORA_SSH_UITEXT_H

#include <stddef.h>

enum { UIT_NORMAL = 0, UIT_GOOD = 1, UIT_WARN = 2 };

/* 0 when the line is not worth showing (it stays in log.txt); else 1, with
 * the text in `out` and *kind one of UIT_*. */
int uitext_translate(const char *line, char *out, size_t outn, int *kind);

#endif
