/* AuroraSSH's screens: the top shows how to connect and the session, the
 * bottom an activity list in plain words (the full log goes to log.txt).
 *
 * Drawing is kept light: a screen is redrawn only when something on it
 * changed or is animating, and at most every few frames while data moves,
 * so the frame's time goes to SSH instead. */
#ifndef AURORA_SSH_UI_H
#define AURORA_SSH_UI_H

#include <stdint.h>

typedef enum {
  UI_JOINING,   /* joining Wi-Fi */
  UI_STARTING,  /* making the host key and so on */
  UI_WAITING,   /* listening, nobody connected */
  UI_LOGIN,     /* a client connected, not yet signed in */
  UI_CONNECTED, /* signed in */
  UI_FAILED,    /* cannot go on; the detail says why */
} UiState;

void ui_init(void);
void ui_fingerprint(const char *fp);
void ui_state(UiState st, const char *detail);
/* Who is connected: the user (may be "") and the client's address. */
void ui_session(const char *user, const char *ip);
/* Byte totals of this session, as they grow. */
void ui_traffic(unsigned long in, unsigned long out);
/* A line of the server's log: shown, in plain words, if it is worth it. */
void ui_log(const char *line);
/* An SFTP file transfer (SshHooks.transfer): shown with a progress bar while
 * it moves, and its size added to its activity line when it ends. */
void ui_transfer(int dir, const char *path, unsigned long long done,
                 unsigned long long total, int state);
void ui_keys_missing(int missing);
/* Pairing: the code to show ("" when off) and the seconds left (0: no limit). */
void ui_pairing(const char *code, unsigned secs_left);
void ui_clear_activity(void);
/* Once a frame. `busy`: data moved this frame. */
void ui_frame(int busy);

#endif
