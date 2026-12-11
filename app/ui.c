#include "ui.h"

#include <aurora_app.h>

#include <stdio.h>
#include <string.h>

#include "ssh.h"
#include "uitext.h"

/* ---- look ---- */

#define C_BG    RGB(14, 16, 21)
#define C_CARD  RGB(24, 27, 35)
#define C_LINE  RGB(38, 42, 54)
#define C_FG    RGB(236, 239, 244)
#define C_MUTE  RGB(132, 140, 156)
#define C_DIM   RGB(90, 97, 112)
#define C_GOOD  RGB(88, 214, 141)
#define C_WARN  RGB(245, 176, 65)
#define C_BAD   RGB(240, 96, 96)

#define TOP_W 400
#define BOT_W 320
#define PAD 16

/* ---- icons: 12 x 12 pixel drawings, one string a row ---- */

enum { IC_NONE, IC_DOWN, IC_UP, IC_TRASH, IC_TERM, IC_USER, IC_PLUG,
       IC_FOLDER, IC_WARN, IC_WIFI, IC_LOCK, IC_COUNT };

static const char *const g_icons[IC_COUNT][12] = {
    [IC_DOWN] = {"............", ".....#......", ".....#......", ".....#......",
                 ".....#......", "..#..#..#...", "...#.#.#....", "....###.....",
                 ".....#......", "............", ".#########..", "............"},
    [IC_UP] = {"............", ".....#......", "....###.....", "...#.#.#....",
               "..#..#..#...", ".....#......", ".....#......", ".....#......",
               ".....#......", "............", ".#########..", "............"},
    [IC_TRASH] = {"............", "....###.....", ".#########..", "..#.....#...",
                  "..#.#.#.#...", "..#.#.#.#...", "..#.#.#.#...", "..#.#.#.#...",
                  "..#.....#...", "...#####....", "............", "............"},
    [IC_TERM] = {"............", "###########.", "#.........#.", "#.#.......#.",
                 "#..#......#.", "#...#.....#.", "#..#......#.", "#.#..###..#.",
                 "#.........#.", "###########.", "............", "............"},
    [IC_USER] = {"............", "....###.....", "...#...#....", "...#...#....",
                 "...#...#....", "....###.....", "............", "..#######...",
                 ".#.......#..", ".#.......#..", "............", "............"},
    [IC_PLUG] = {"............", "...#...#....", "...#...#....", ".#########..",
                 ".#.......#..", ".#.......#..", "..#.....#...", "...#####....",
                 ".....#......", ".....#......", "............", "............"},
    [IC_FOLDER] = {"............", "............", ".####.......", ".#...#####..",
                   ".#.......#..", ".#.......#..", ".#.......#..", ".#.......#..",
                   ".#########..", "............", "............", "............"},
    [IC_WARN] = {"............", ".....#......", "....#.#.....", "....#.#.....",
                 "...#.#.#....", "...#.#.#....", "..#..#..#...", "..#.....#...",
                 ".#...#...#..", ".#########..", "............", "............"},
    [IC_WIFI] = {"............", "...######...", ".##......##.", "#...####...#",
                 "..##....##..", "....####....", "...#....#...", "............",
                 ".....##.....", ".....##.....", "............", "............"},
    [IC_LOCK] = {"............", "....####....", "...#....#...", "...#....#...",
                 "..########..", "..#......#..", "..#..##..#..", "..#..##..#..",
                 "..#......#..", "..########..", "............", "............"},
};

static void icon(Screen s, int x, int y, int ic, uint32_t c) {
  if (ic <= IC_NONE || ic >= IC_COUNT) return;
  for (int r = 0; r < 12; r++) {
    const char *row = g_icons[ic][r];
    for (int k = 0; k < 12; k++)
      if (row[k] == '#') gfx_pixel(s, x + k, y + r, c);
  }
}

/* ---- state ---- */

#define ACT_MAX 24
#define ROW_H 19
#define ACT_TEXT 96

typedef struct {
  char time[6];
  char text[ACT_TEXT];
  char meta[16]; /* a finished transfer's size, on the right */
  int kind, ic;
  uint32_t born; /* ms */
} Act;

static Act g_act[ACT_MAX];
static int g_act_n;      /* total ever added; newest is g_act[(n-1) % MAX] */
static uint32_t g_act_t; /* when the newest arrived, for the slide */

/* The file moving now (or that just finished), for the progress card. */
typedef struct {
  int on;            /* shown */
  int dir, state;    /* SSH_XFER_* */
  char name[64];
  uint64_t done, total;
  uint32_t t_end;    /* when it finished, to hide it a moment later */
  int row;           /* its activity row (g_act_n count), or -1 */
  float shown;       /* the bar's drawn fraction, easing toward done/total */
} Xfer;
static Xfer g_x = {.row = -1};
#define XFER_LINGER 2500u

static char g_fp[80];
static UiState g_st = UI_STARTING;
static char g_detail[160];
static char g_user[40], g_ip[40];
static uint32_t g_since;  /* when the session (or state) began */
static uint32_t g_st_t;   /* when the state last changed, for its fade */
static unsigned long g_in, g_out;
static int g_keys_missing;
static uint32_t g_start;  /* app start, for the opening fade */

/* Speed graph: bytes per half second, both ways, last GRAPH_N samples. */
#define GRAPH_N 48
#define GRAPH_MS 500u
static uint32_t g_graph[GRAPH_N];
static float g_bar[GRAPH_N]; /* drawn heights, easing toward the samples */
static int g_graph_at;
static uint32_t g_graph_t;
static unsigned long g_graph_last;
static uint32_t g_rate; /* bytes/s, out + in, over the last sample */

static int g_dirty_top = 1, g_dirty_bot = 1;
static uint32_t g_frame;

/* ---- helpers ---- */

static uint32_t mix(uint32_t a, uint32_t b, float t) {
  if (t <= 0) return a;
  if (t >= 1) return b;
  int ar = (a >> 16) & 255, ag = (a >> 8) & 255, ab = a & 255;
  int br = (b >> 16) & 255, bg = (b >> 8) & 255, bb = b & 255;
  return RGB(ar + (int)((br - ar) * t), ag + (int)((bg - ag) * t),
             ab + (int)((bb - ab) * t));
}

static float ease_out(float t) {
  if (t <= 0) return 0;
  if (t >= 1) return 1;
  float u = 1 - t;
  return 1 - u * u * u;
}

static float ease_io(float t) {
  if (t <= 0) return 0;
  if (t >= 1) return 1;
  return t < 0.5f ? 4 * t * t * t : 1 - 4 * (1 - t) * (1 - t) * (1 - t);
}

/* `text` cut to fit `maxw` pixels, with "..." when it was cut. */
static void fit(GfxFont f, const char *text, int maxw, char *out, size_t outn) {
  snprintf(out, outn, "%s", text);
  if (gfx_text_width(f, out) <= maxw) return;
  size_t n = strlen(out);
  while (n > 0) {
    n--;
    /* Do not cut a UTF-8 sequence in half. */
    while (n > 0 && ((unsigned char)out[n] & 0xC0) == 0x80) n--;
    snprintf(out + n, outn - n, "...");
    if (gfx_text_width(f, out) <= maxw) return;
  }
}

static void bytes_str(unsigned long long b, char *out, size_t n) {
  if (b < 1024ull) snprintf(out, n, "%llu B", b);
  else if (b < 1024ull * 1024ull) snprintf(out, n, "%llu KB", b / 1024ull);
  else snprintf(out, n, "%llu.%llu MB", b / (1024ull * 1024ull),
                (b % (1024ull * 1024ull)) * 10ull / (1024ull * 1024ull));
}

static void now_hhmm(char out[6]) {
  SysTime t;
  if (sys_time(&t)) snprintf(out, 6, "%02u:%02u", (unsigned)t.hour % 24u, (unsigned)t.minute % 60u);
  else snprintf(out, 6, "--:--");
}

static int right_print(Screen s, int xr, int y, GfxFont f, uint32_t c, const char *t) {
  int w = gfx_text_width(f, t);
  gfx_print(s, xr - w, y, f, c, "%s", t);
  return w;
}

static const char *base(const char *path) {
  const char *b = strrchr(path, '/');
  return b && b[1] ? b + 1 : path;
}

/* The icon for an activity line, from its plain words. */
static int icon_for(const char *t, int kind) {
  if (kind == UIT_WARN) return IC_WARN;
  if (!strncmp(t, "Download", 8)) return IC_DOWN;
  if (!strncmp(t, "Upload", 6)) return IC_UP;
  if (!strncmp(t, "Deleted", 7)) return IC_TRASH;
  if (!strncmp(t, "Ran ", 4) || !strcmp(t, "Opened a shell")) return IC_TERM;
  if (strstr(t, " signed in")) return IC_USER;
  if (!strncmp(t, "New folder", 10) || !strncmp(t, "Renamed", 7)) return IC_FOLDER;
  return IC_PLUG;
}

/* A progress bar: `frac` 0..1, or below 0 for "moving, size unknown", which
 * slides a short segment back and forth. */
static void bar(Screen s, int x, int y, int w, int h, float frac, uint32_t c,
                uint32_t now) {
  gfx_round_rect(s, x, y, w, h, h / 2, C_LINE);
  if (frac < 0) {
    int seg = w / 4;
    float p = (float)(now % 1400u) / 1400.0f;
    float t = ease_io(p < 0.5f ? p * 2 : 2 - p * 2);
    gfx_round_rect(s, x + (int)((w - seg) * t), y, seg, h, h / 2, c);
    return;
  }
  int fw = (int)(w * (frac > 1 ? 1 : frac) + 0.5f);
  if (fw >= h) gfx_round_rect(s, x, y, fw, h, h / 2, c);
  else if (fw > 0) gfx_rect(s, x, y, fw, h, c);
}

static float xfer_frac(void) {
  if (!g_x.total) return -1;
  return (float)((double)g_x.done / (double)g_x.total);
}

/* ---- inputs ---- */

void ui_init(void) {
  g_start = sys_millis();
  g_dirty_top = g_dirty_bot = 1;
}

void ui_fingerprint(const char *fp) {
  fit(FONT_SMALL, fp ? fp : "", TOP_W - 2 * PAD, g_fp, sizeof(g_fp));
  g_dirty_top = 1;
}

void ui_state(UiState st, const char *detail) {
  const char *d = detail ? detail : "";
  if (st == g_st && strcmp(d, g_detail) == 0) return;
  if (st != g_st) {
    g_st_t = sys_millis();
    if (st == UI_LOGIN || st == UI_WAITING) g_since = g_st_t;
    if (st == UI_WAITING) g_x.on = 0;
  }
  g_st = st;
  snprintf(g_detail, sizeof(g_detail), "%s", d);
  g_dirty_top = g_dirty_bot = 1;
}

void ui_session(const char *user, const char *ip) {
  if (!user) user = "";
  if (!ip) ip = "";
  if (strcmp(user, g_user) == 0 && strcmp(ip, g_ip) == 0) return;
  snprintf(g_user, sizeof(g_user), "%s", user);
  snprintf(g_ip, sizeof(g_ip), "%s", ip);
  g_dirty_top = 1;
}

void ui_traffic(unsigned long in, unsigned long out) {
  if (in + out < g_in + g_out) g_graph_last = 0; /* a new session */
  g_in = in;
  g_out = out;
}

void ui_log(const char *line) {
  char text[ACT_TEXT];
  int kind;
  if (!uitext_translate(line, text, sizeof(text), &kind)) return;
  Act *a = &g_act[g_act_n % ACT_MAX];
  memset(a, 0, sizeof(*a));
  now_hhmm(a->time);
  a->kind = kind;
  a->ic = icon_for(text, kind);
  /* Room for the time, the icon and a size on the right. */
  fit(FONT_SMALL, text, BOT_W - 72 - 60, a->text, sizeof(a->text));
  a->born = sys_millis();
  g_act_n++;
  g_act_t = a->born;
  g_dirty_bot = 1;
}

void ui_transfer(int dir, const char *path, unsigned long long done,
                 unsigned long long total, int state) {
  const char *name = base(path ? path : "");
  int fresh = !g_x.on || g_x.state != SSH_XFER_MOVING || strcmp(g_x.name, name) != 0 ||
              g_x.dir != dir;
  if (fresh && state == SSH_XFER_MOVING) {
    memset(&g_x, 0, sizeof(g_x));
    g_x.row = -1;
    /* ui_log has just added its "Download x" / "Upload x" line. */
    if (g_act_n > 0) {
      const Act *a = &g_act[(g_act_n - 1) % ACT_MAX];
      if (a->ic == (dir == SSH_XFER_DOWN ? IC_DOWN : IC_UP)) g_x.row = g_act_n - 1;
    }
  }
  g_x.on = 1;
  g_x.dir = dir;
  g_x.state = state;
  snprintf(g_x.name, sizeof(g_x.name), "%s", name);
  g_x.done = done;
  g_x.total = total;
  if (state != SSH_XFER_MOVING) {
    g_x.t_end = sys_millis();
    if (g_x.row >= 0 && g_act_n - g_x.row <= ACT_MAX) {
      Act *a = &g_act[g_x.row % ACT_MAX];
      if (state == SSH_XFER_DONE) bytes_str(done, a->meta, sizeof(a->meta));
      else snprintf(a->meta, sizeof(a->meta), "stopped");
    }
  }
  g_dirty_top = g_dirty_bot = 1;
}

void ui_keys_missing(int missing) {
  g_keys_missing = missing;
  g_dirty_bot = 1;
}

void ui_clear_activity(void) {
  g_act_n = 0;
  g_x.row = -1;
  g_dirty_bot = 1;
}

/* ---- top screen ---- */

static void draw_status_line(Screen s, int cx, int cy, int cw, uint32_t now, uint32_t acc) {
  uint32_t dot;
  char title[64], sub[120] = "";
  switch (g_st) {
  case UI_JOINING: dot = C_WARN; snprintf(title, sizeof(title), "Joining Wi-Fi"); break;
  case UI_STARTING:
    dot = C_WARN;
    snprintf(title, sizeof(title), "%.63s", g_detail[0] ? g_detail : "Starting");
    break;
  case UI_WAITING: dot = acc; snprintf(title, sizeof(title), "Waiting for a connection"); break;
  case UI_LOGIN:
    dot = C_WARN;
    snprintf(title, sizeof(title), "Signing in");
    snprintf(sub, sizeof(sub), "from %s", g_ip);
    break;
  case UI_CONNECTED: {
    dot = C_GOOD;
    snprintf(title, sizeof(title), "%.39s", g_user[0] ? g_user : "Connected");
    uint32_t sec = (now - g_since) / 1000u;
    if (sec >= 3600u)
      snprintf(sub, sizeof(sub), "from %s  %lu:%02lu:%02lu", g_ip, (unsigned long)(sec / 3600u),
               (unsigned long)(sec / 60u % 60u), (unsigned long)(sec % 60u));
    else
      snprintf(sub, sizeof(sub), "from %s  %lu:%02lu", g_ip, (unsigned long)(sec / 60u),
               (unsigned long)(sec % 60u));
    break;
  }
  default:
    dot = C_BAD;
    snprintf(title, sizeof(title), "Stopped");
    snprintf(sub, sizeof(sub), "%.119s", g_detail);
    break;
  }

  /* The dot fades in on a change of state; a ring pulses out of it while
   * waiting, and while data moves. */
  float fade = ease_out((float)(now - g_st_t) / 300.0f);
  int dx = cx + 18, dy = cy + 15;
  int pulse = g_st == UI_WAITING || g_st == UI_JOINING || g_st == UI_LOGIN ||
              (g_st == UI_CONNECTED && g_rate > 0);
  if (pulse) {
    uint32_t period = g_st == UI_CONNECTED ? 900u : 1600u;
    float p = (float)(now % period) / (float)period;
    gfx_circle_outline(s, dx, dy, 5 + (int)(7 * ease_out(p)), mix(dot, C_CARD, p));
  }
  gfx_circle(s, dx, dy, 5, mix(C_CARD, dot, 0.35f + 0.65f * fade));

  /* Speed on the right, then the title and what follows it in the room left. */
  int rw = 0;
  if (g_st == UI_CONNECTED || g_st == UI_LOGIN) {
    char r[24];
    if (g_rate >= 1024u * 1024u)
      snprintf(r, sizeof(r), "%lu.%lu MB/s", (unsigned long)(g_rate >> 20),
               (unsigned long)((g_rate & 0xFFFFFu) * 10u >> 20));
    else snprintf(r, sizeof(r), "%lu KB/s", (unsigned long)(g_rate / 1024u));
    rw = right_print(s, cx + cw - 14, cy + 9, FONT_BOLD, g_rate ? acc : C_MUTE, r);
  }
  int tx = cx + 32;
  char t[64];
  fit(FONT_BOLD, title, cw - 32 - 14 - rw - 12, t, sizeof(t));
  int tw = gfx_print(s, tx, cy + 9, FONT_BOLD, mix(C_CARD, C_FG, 0.4f + 0.6f * fade), "%s", t);
  if (sub[0]) {
    char u[120];
    int room = cx + cw - 14 - rw - 12 - (tx + tw + 8);
    if (room > 40) {
      fit(FONT_SMALL, sub, room, u, sizeof(u));
      gfx_print(s, tx + tw + 8, cy + 12, FONT_SMALL, C_MUTE, "%s", u);
    }
  }
}

static void draw_graph(Screen s, int gx, int gy, int gw, int gh, uint32_t acc) {
  uint32_t peak = 4096;
  for (int i = 0; i < GRAPH_N; i++) if (g_graph[i] > peak) peak = g_graph[i];
  int bw = gw / GRAPH_N;
  for (int i = 0; i < GRAPH_N; i++) {
    int k = (g_graph_at + i) % GRAPH_N; /* oldest first */
    float target = (float)g_graph[k] / (float)peak * gh;
    g_bar[k] += (target - g_bar[k]) * 0.25f;
    int h = (int)(g_bar[k] + 0.5f);
    int x = gx + i * bw;
    gfx_rect(s, x, gy + gh - 1, bw - 1, 1, C_LINE);
    if (h > 0) gfx_rect(s, x, gy + gh - h, bw - 1, h, mix(C_CARD, acc, 0.35f + 0.65f * i / GRAPH_N));
  }
}

static void draw_xfer_card(Screen s, int x, int y, int w, uint32_t now, uint32_t acc) {
  int down = g_x.dir == SSH_XFER_DOWN;
  uint32_t c = g_x.state == SSH_XFER_CUT ? C_WARN : g_x.state == SSH_XFER_DONE ? C_GOOD : acc;
  icon(s, x, y + 1, down ? IC_DOWN : IC_UP, c);

  float frac = xfer_frac();
  char right[24] = "";
  if (g_x.state == SSH_XFER_DONE) snprintf(right, sizeof(right), "Done");
  else if (g_x.state == SSH_XFER_CUT) snprintf(right, sizeof(right), "Stopped");
  else if (frac >= 0) snprintf(right, sizeof(right), "%d%%", (int)(frac * 100));
  int rw = right_print(s, x + w, y, FONT_BOLD, g_x.state == SSH_XFER_MOVING ? C_FG : c, right);
  char n[64];
  fit(FONT_BOLD, g_x.name, w - 18 - rw - 10, n, sizeof(n));
  gfx_print(s, x + 18, y, FONT_BOLD, C_FG, "%s", n);

  /* The bar eases toward the real position, so 32 KB steps look smooth. */
  if (frac >= 0) {
    g_x.shown += (frac - g_x.shown) * 0.3f;
    if (g_x.state == SSH_XFER_DONE) g_x.shown = 1;
  }
  bar(s, x, y + 20, w, 5, frac >= 0 ? g_x.shown : (g_x.state == SSH_XFER_MOVING ? -1 : 1), c, now);

  char a[24], b[24], l[56];
  bytes_str(g_x.done, a, sizeof(a));
  if (g_x.total) {
    bytes_str(g_x.total, b, sizeof(b));
    snprintf(l, sizeof(l), "%s of %s", a, b);
  } else {
    snprintf(l, sizeof(l), "%s %s", a, down ? "sent" : "received");
  }
  gfx_print(s, x, y + 32, FONT_SMALL, C_MUTE, "%s", l);
  if (g_x.state == SSH_XFER_MOVING && g_x.total && g_rate > 0) {
    unsigned long long left = g_x.total > g_x.done ? g_x.total - g_x.done : 0;
    unsigned long secs = (unsigned long)(left / g_rate) + 1ul;
    char e[24];
    if (secs >= 60ul) snprintf(e, sizeof(e), "%lu min left", (secs + 30ul) / 60ul);
    else snprintf(e, sizeof(e), "%lu s left", secs);
    right_print(s, x + w, y + 32, FONT_SMALL, C_MUTE, e);
  }
}

static void draw_top(uint32_t now) {
  Screen s = SCREEN_TOP;
  uint32_t acc = sys_accent();
  gfx_clear(s, C_BG);

  int tw = gfx_print(s, PAD, 10, FONT_TITLE, acc, "AuroraSSH");
  gfx_print(s, PAD + tw + 8, 17, FONT_SMALL, C_MUTE, "v%s", AURORA_SSHD_VERSION);

  /* Wi-Fi and the battery: an outline with its charge, and the percentage. */
  int bx = TOP_W - PAD - 20, lx = bx - 6;
  int bat = sys_battery();
  if (bat >= 0) {
    char b[16];
    snprintf(b, sizeof(b), "%d%%", bat);
    gfx_rect_outline(s, bx, 16, 18, 10, 1, C_MUTE);
    gfx_rect(s, bx + 18, 19, 2, 4, C_MUTE);
    int fill = bat * 14 / 100;
    uint32_t bc = sys_charging() ? C_GOOD : bat <= 15 ? C_BAD : C_FG;
    if (fill > 0) gfx_rect(s, bx + 2, 18, fill, 6, bc);
    lx -= right_print(s, lx, 15, FONT_SMALL, C_MUTE, b) + 10;
  }
  icon(s, lx - 12, 14, IC_WIFI, net_address()[0] ? C_MUTE : C_DIM);
  gfx_rect(s, PAD, 40, TOP_W - 2 * PAD, 1, C_LINE);

  const char *ip = net_address();
  const char *user = sys_user_name()[0] ? sys_user_name() : "user";
  gfx_print(s, PAD, 49, FONT_SMALL, C_MUTE, "Connect with");
  if (ip[0]) gfx_print(s, PAD, 63, FONT_BOLD, C_FG, "ssh %s@%s", user, ip);
  else gfx_print(s, PAD, 63, FONT_BOLD, C_MUTE, "Waiting for an address");
  icon(s, PAD - 1, 88, IC_LOCK, C_MUTE);
  gfx_print(s, PAD + 15, 90, FONT_SMALL, C_MUTE, "Host key");
  gfx_print(s, PAD, 104, FONT_SMALL, C_FG, "%s", g_fp);

  /* The status card: who and how fast, then the file moving now, or the
   * graph of the last 24 seconds. */
  int cx = PAD, cy = 124, cw = TOP_W - 2 * PAD, ch = 88;
  gfx_round_rect(s, cx, cy, cw, ch, 10, C_CARD);
  draw_status_line(s, cx, cy, cw, now, acc);
  gfx_rect(s, cx + 14, cy + 32, cw - 28, 1, C_LINE);
  if (g_x.on && g_st == UI_CONNECTED) draw_xfer_card(s, cx + 14, cy + 41, cw - 28, now, acc);
  else draw_graph(s, cx + 14, cy + 44, cw - 28, 34, acc);

  /* Footer: the totals, and the buttons. */
  char a[24], b[24];
  bytes_str(g_out, a, sizeof(a));
  bytes_str(g_in, b, sizeof(b));
  int x = PAD;
  icon(s, x - 2, 218, IC_UP, C_MUTE);
  x += 12;
  x += gfx_print(s, x, 220, FONT_SMALL, C_MUTE, "%s", a) + 12;
  icon(s, x - 2, 218, IC_DOWN, C_MUTE);
  gfx_print(s, x + 12, 220, FONT_SMALL, C_MUTE, "%s", b);
  right_print(s, TOP_W - PAD, 220, FONT_SMALL, C_MUTE, "SELECT clear   START quit");
}

/* ---- bottom screen ---- */

static void draw_bottom(uint32_t now) {
  Screen s = SCREEN_BOTTOM;
  uint32_t acc = sys_accent();
  gfx_clear(s, C_BG);
  gfx_print(s, 14, 9, FONT_BOLD, C_FG, "Activity");
  right_print(s, BOT_W - 14, 12, FONT_SMALL, C_MUTE, "more in log.txt");
  gfx_rect(s, 14, 31, BOT_W - 28, 1, C_LINE);

  int top = 38;
  if (g_keys_missing) {
    gfx_round_rect(s, 10, 37, BOT_W - 20, 48, 8, C_CARD);
    icon(s, 18, 44, IC_WARN, C_WARN);
    gfx_print(s, 36, 43, FONT_BOLD, C_WARN, "Add your public key");
    gfx_print(s, 36, 61, FONT_SMALL, C_MUTE, "Copy ~/.ssh/id_ed25519.pub to");
    char p[64];
    fit(FONT_SMALL, "Aurora/Apps/C/AuroraSSH/authorized_keys", BOT_W - 52, p, sizeof(p));
    gfx_print(s, 36, 73, FONT_SMALL, C_FG, "%s", p);
    top = 92;
  }

  /* The file moving now, pinned above the list with its own bar. */
  int pinned = g_x.on && g_x.state == SSH_XFER_MOVING;
  if (pinned) {
    gfx_round_rect(s, 10, top - 1, BOT_W - 20, 34, 8, C_CARD);
    char t[6];
    now_hhmm(t);
    gfx_print(s, 18, top + 5, FONT_SMALL, C_MUTE, "%s", t);
    icon(s, 52, top + 4, g_x.dir == SSH_XFER_DOWN ? IC_DOWN : IC_UP, acc);
    char pct[12] = "";
    float frac = xfer_frac();
    if (frac >= 0) snprintf(pct, sizeof(pct), "%d%%", (int)(frac * 100));
    int pw = pct[0] ? right_print(s, BOT_W - 18, top + 5, FONT_SMALL, acc, pct) : 0;
    char line[96], f[96];
    snprintf(line, sizeof(line), "%s %s", g_x.dir == SSH_XFER_DOWN ? "Download" : "Upload", g_x.name);
    fit(FONT_SMALL, line, BOT_W - 18 - pw - 8 - 70, f, sizeof(f));
    gfx_print(s, 70, top + 5, FONT_SMALL, C_FG, "%s", f);
    bar(s, 70, top + 22, BOT_W - 18 - 70, 3, frac >= 0 ? g_x.shown : -1, acc, now);
    top += 39;
  }

  int rows = (236 - top) / ROW_H;
  int avail = g_act_n < ACT_MAX ? g_act_n : ACT_MAX;
  if (!avail && !pinned) {
    const char *a = "No activity yet";
    const char *b = "Connect from your computer to begin";
    int y = top + (232 - top) / 2 - 14;
    gfx_print(s, (BOT_W - gfx_text_width(FONT_REGULAR, a)) / 2, y, FONT_REGULAR, C_MUTE, "%s", a);
    gfx_print(s, (BOT_W - gfx_text_width(FONT_SMALL, b)) / 2, y + 20, FONT_SMALL, C_DIM, "%s", b);
    return;
  }

  /* The older rows glide down a row; the newest fades and slides in once
   * they have made room. The pinned transfer's own row waits until it ends. */
  float slide = 1 - ease_out((float)(now - g_act_t) / 260.0f);
  int drawn = 0;
  for (int i = 0; i < avail && drawn < rows; i++) {
    int n = g_act_n - 1 - i;
    if (pinned && n == g_x.row) continue;
    const Act *a = &g_act[n % ACT_MAX];
    int y = top + drawn * ROW_H - (drawn ? (int)(slide * ROW_H) : 0);
    uint32_t age_ms = now - a->born;
    float in = age_ms < 120u ? 0 : ease_out((float)(age_ms - 120u) / 300.0f);
    float age = drawn < 6 ? 1.0f : 1.0f - (float)(drawn - 5) * 0.13f;
    uint32_t kc = a->kind == UIT_GOOD ? C_GOOD : a->kind == UIT_WARN ? C_WARN
                  : (a->ic == IC_DOWN || a->ic == IC_UP) ? acc : C_MUTE;
    uint32_t tc = a->kind == UIT_WARN ? C_WARN : C_FG;
    gfx_print(s, 18, y + 3, FONT_SMALL, mix(C_BG, C_MUTE, in * age), "%s", a->time);
    icon(s, 52, y + 2, a->ic, mix(C_BG, kc, in * age));
    gfx_print(s, 70 + (int)((1 - in) * 12), y + 3, FONT_SMALL, mix(C_BG, tc, in * age), "%s", a->text);
    if (a->meta[0])
      right_print(s, BOT_W - 18, y + 3, FONT_SMALL,
                  mix(C_BG, strcmp(a->meta, "stopped") ? C_DIM : C_WARN, in * age), a->meta);
    drawn++;
  }
}

/* ---- the frame ---- */

void ui_frame(int busy) {
  uint32_t now = sys_millis();
  g_frame++;

  /* One graph sample every half second. */
  if (now - g_graph_t >= GRAPH_MS) {
    unsigned long tot = g_in + g_out;
    unsigned long d = tot >= g_graph_last ? tot - g_graph_last : tot;
    g_graph_last = tot;
    uint32_t dt = g_graph_t ? now - g_graph_t : GRAPH_MS;
    g_graph_t = now;
    g_graph[g_graph_at] = (uint32_t)d;
    g_graph_at = (g_graph_at + 1) % GRAPH_N;
    g_rate = dt ? (uint32_t)((unsigned long long)d * 1000u / dt) : 0;
    g_dirty_top = 1;
  }

  /* A finished transfer stays a moment, then the graph comes back. */
  if (g_x.on && g_x.state != SSH_XFER_MOVING && now - g_x.t_end > XFER_LINGER) {
    g_x.on = 0;
    g_dirty_top = g_dirty_bot = 1;
  }

  /* What animates now. */
  int moving = g_x.on && g_x.state == SSH_XFER_MOVING;
  int top_anim = now - g_st_t < 400u || now - g_start < 500u ||
                 g_st == UI_WAITING || g_st == UI_JOINING || g_st == UI_LOGIN ||
                 (g_st == UI_CONNECTED && g_rate > 0) || moving;
  int bot_anim = now - g_act_t < 450u || now - g_start < 500u || moving;
  static uint32_t last_sec;
  if (now / 1000u != last_sec) { last_sec = now / 1000u; g_dirty_top = 1; }

  /* While data moves, draw every third frame at most (20 a second), and the
   * two screens on different frames, so most of each frame goes to SSH. */
  static int flip;
  if (top_anim) g_dirty_top = 1;
  if (bot_anim) g_dirty_bot = 1;
  if (busy && g_frame % 3u) return;
  int do_top = g_dirty_top, do_bot = g_dirty_bot;
  if (busy && do_top && do_bot) {
    flip ^= 1;
    if (flip) do_bot = 0;
    else do_top = 0;
  }
  if (do_top) { draw_top(now); g_dirty_top = 0; }
  if (do_bot) { draw_bottom(now); g_dirty_bot = 0; }

  /* The opening: both screens rise out of the background. */
  if (now - g_start < 500u) {
    int alpha = 255 - (int)(255 * ease_out((float)(now - g_start) / 500.0f));
    if (alpha > 0 && do_top) gfx_rect_blend(SCREEN_TOP, 0, 0, TOP_W, 240, C_BG, alpha);
    if (alpha > 0 && do_bot) gfx_rect_blend(SCREEN_BOTTOM, 0, 0, BOT_W, 240, C_BG, alpha);
  }
}
