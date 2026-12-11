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
#define C_GOOD  RGB(88, 214, 141)
#define C_WARN  RGB(245, 176, 65)
#define C_BAD   RGB(240, 96, 96)

#define TOP_W 400
#define BOT_W 320
#define PAD 16

/* ---- state ---- */

#define ACT_MAX 24
#define ACT_ROWS 10
#define ROW_H 18
#define ACT_TEXT 96

typedef struct {
  char time[6];
  char text[ACT_TEXT];
  int kind;
  uint32_t born; /* ms */
} Act;

static Act g_act[ACT_MAX];
static int g_act_n;     /* total ever added; newest is g_act[(n-1) % MAX] */
static uint32_t g_act_t; /* when the newest arrived, for the slide */

static char g_fp[80];
static UiState g_st = UI_STARTING;
static char g_detail[160];
static char g_user[40], g_ip[40];
static uint32_t g_since;    /* when the session (or state) began */
static uint32_t g_st_t;     /* when the state last changed, for its fade */
static unsigned long g_in, g_out;
static int g_keys_missing;
static uint32_t g_start;    /* app start, for the opening fade */

/* Speed graph: bytes per half second, both ways, last GRAPH_N samples. */
#define GRAPH_N 48
#define GRAPH_MS 500u
static uint32_t g_graph[GRAPH_N];
static float g_bar[GRAPH_N];  /* drawn heights, easing toward the samples */
static int g_graph_at;
static uint32_t g_graph_t;
static unsigned long g_graph_last;
static uint32_t g_rate;       /* bytes/s, out + in, over the last sample */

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

static void bytes_str(unsigned long b, char *out, size_t n) {
  if (b < 1024ul) snprintf(out, n, "%lu B", b);
  else if (b < 1024ul * 1024ul) snprintf(out, n, "%lu KB", b / 1024ul);
  else snprintf(out, n, "%lu.%lu MB", b / (1024ul * 1024ul),
                (b % (1024ul * 1024ul)) * 10ul / (1024ul * 1024ul));
}

static void now_hhmm(char out[6]) {
  SysTime t;
  if (sys_time(&t)) snprintf(out, 6, "%02u:%02u", (unsigned)t.hour % 24u, (unsigned)t.minute % 60u);
  else snprintf(out, 6, "--:--");
}

static void right_print(Screen s, int xr, int y, GfxFont f, uint32_t c, const char *t) {
  gfx_print(s, xr - gfx_text_width(f, t), y, f, c, "%s", t);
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
  }
  g_st = st;
  snprintf(g_detail, sizeof(g_detail), "%s", d);
  g_dirty_top = 1;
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
  now_hhmm(a->time);
  fit(FONT_SMALL, text, BOT_W - 70 - 12, a->text, sizeof(a->text));
  a->kind = kind;
  a->born = sys_millis();
  g_act_n++;
  g_act_t = a->born;
  g_dirty_bot = 1;
}

void ui_keys_missing(int missing) {
  g_keys_missing = missing;
  g_dirty_bot = 1;
}

void ui_clear_activity(void) {
  g_act_n = 0;
  g_dirty_bot = 1;
}

/* ---- top screen ---- */

static void draw_top(uint32_t now) {
  Screen s = SCREEN_TOP;
  uint32_t acc = sys_accent();
  gfx_clear(s, C_BG);

  int tw = gfx_print(s, PAD, 10, FONT_TITLE, acc, "AuroraSSH");
  gfx_print(s, PAD + tw + 8, 17, FONT_SMALL, C_MUTE, "v%s", AURORA_SSHD_VERSION);

  /* Battery: an outline with its charge, and the percentage. */
  int bat = sys_battery();
  if (bat >= 0) {
    char b[16];
    snprintf(b, sizeof(b), "%d%%", bat);
    int bx = TOP_W - PAD - 20;
    gfx_rect_outline(s, bx, 16, 18, 10, 1, C_MUTE);
    gfx_rect(s, bx + 18, 19, 2, 4, C_MUTE);
    int fill = bat * 14 / 100;
    uint32_t bc = sys_charging() ? C_GOOD : bat <= 15 ? C_BAD : C_FG;
    if (fill > 0) gfx_rect(s, bx + 2, 18, fill, 6, bc);
    right_print(s, bx - 6, 15, FONT_SMALL, C_MUTE, b);
  }
  gfx_rect(s, PAD, 40, TOP_W - 2 * PAD, 1, C_LINE);

  const char *ip = net_address();
  const char *user = sys_user_name()[0] ? sys_user_name() : "user";
  gfx_print(s, PAD, 49, FONT_SMALL, C_MUTE, "Connect with");
  if (ip[0]) gfx_print(s, PAD, 63, FONT_BOLD, C_FG, "ssh %s@%s", user, ip);
  else gfx_print(s, PAD, 63, FONT_BOLD, C_MUTE, "Waiting for an address");
  gfx_print(s, PAD, 82, FONT_SMALL, C_MUTE, "SFTP works too, on port 22");

  gfx_print(s, PAD, 101, FONT_SMALL, C_MUTE, "Host key");
  gfx_print(s, PAD, 114, FONT_SMALL, C_FG, "%s", g_fp);

  /* The status card. */
  int cx = PAD, cy = 136, cw = TOP_W - 2 * PAD, ch = 74;
  gfx_round_rect(s, cx, cy, cw, ch, 10, C_CARD);

  uint32_t dot;
  const char *title;
  char sub[120] = "";
  switch (g_st) {
  case UI_JOINING: dot = C_WARN; title = "Joining Wi-Fi"; break;
  case UI_STARTING: dot = C_WARN; title = g_detail[0] ? g_detail : "Starting"; break;
  case UI_WAITING: dot = acc; title = "Waiting for a connection"; break;
  case UI_LOGIN:
    dot = C_WARN;
    title = "Signing in";
    snprintf(sub, sizeof(sub), "from %s", g_ip);
    break;
  case UI_CONNECTED: {
    dot = C_GOOD;
    title = "Connected";
    uint32_t sec = (now - g_since) / 1000u;
    if (sec >= 3600u)
      snprintf(sub, sizeof(sub), "%s from %s  %lu:%02lu:%02lu", g_user, g_ip,
               (unsigned long)(sec / 3600u), (unsigned long)(sec / 60u % 60u),
               (unsigned long)(sec % 60u));
    else
      snprintf(sub, sizeof(sub), "%s from %s  %lu:%02lu", g_user, g_ip,
               (unsigned long)(sec / 60u), (unsigned long)(sec % 60u));
    break;
  }
  default: dot = C_BAD; title = "Stopped"; break;
  }
  if (g_st == UI_FAILED) snprintf(sub, sizeof(sub), "%.119s", g_detail);

  /* The dot fades in on a change of state; a ring pulses out of it while
   * waiting, and while data moves. */
  float fade = ease_out((float)(now - g_st_t) / 300.0f);
  uint32_t dc = mix(C_CARD, dot, 0.35f + 0.65f * fade);
  int dx = cx + 18, dy = cy + 18;
  int pulse = g_st == UI_WAITING || g_st == UI_JOINING || g_st == UI_LOGIN ||
              (g_st == UI_CONNECTED && g_rate > 0);
  if (pulse) {
    uint32_t period = g_st == UI_CONNECTED ? 900u : 1600u;
    float p = (float)(now % period) / (float)period;
    int r = 5 + (int)(8 * ease_out(p));
    gfx_circle_outline(s, dx, dy, r, mix(dot, C_CARD, p));
  }
  gfx_circle(s, dx, dy, 5, dc);
  gfx_print(s, cx + 32, cy + 10, FONT_BOLD, mix(C_CARD, C_FG, 0.4f + 0.6f * fade), "%s", title);
  if (sub[0]) {
    char t[120];
    fit(FONT_SMALL, sub, cw - 140, t, sizeof(t));
    gfx_print(s, cx + 32, cy + 29, FONT_SMALL, C_MUTE, "%s", t);
  }

  /* Speed, and a graph of the last half minute. */
  if (g_st == UI_CONNECTED || g_st == UI_LOGIN) {
    char r[24];
    if (g_rate >= 1024u * 1024u)
      snprintf(r, sizeof(r), "%lu.%lu MB/s", (unsigned long)(g_rate >> 20),
               (unsigned long)((g_rate & 0xFFFFFu) * 10u >> 20));
    else snprintf(r, sizeof(r), "%lu KB/s", (unsigned long)(g_rate / 1024u));
    right_print(s, cx + cw - 14, cy + 10, FONT_BOLD, g_rate ? acc : C_MUTE, r);
  }
  int gx = cx + 14, gy = cy + 48, gw = cw - 28, gh = 18;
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

  /* Footer: the totals, and the buttons. */
  char a[16], b[16], t[48];
  bytes_str(g_out, a, sizeof(a));
  bytes_str(g_in, b, sizeof(b));
  snprintf(t, sizeof(t), "Sent %s   Received %s", a, b);
  gfx_print(s, PAD, 218, FONT_SMALL, C_MUTE, "%s", t);
  right_print(s, TOP_W - PAD, 218, FONT_SMALL, C_MUTE, "SELECT clear   START quit");
}

/* ---- bottom screen ---- */

static void draw_bottom(uint32_t now) {
  Screen s = SCREEN_BOTTOM;
  gfx_clear(s, C_BG);
  gfx_print(s, 14, 9, FONT_BOLD, C_FG, "Activity");
  right_print(s, BOT_W - 14, 12, FONT_SMALL, C_MUTE, "more in log.txt");
  gfx_rect(s, 14, 31, BOT_W - 28, 1, C_LINE);

  int top = 38;
  if (g_keys_missing) {
    gfx_round_rect(s, 12, 38, BOT_W - 24, 46, 8, C_CARD);
    gfx_rect(s, 12, 46, 3, 30, C_WARN);
    gfx_print(s, 24, 44, FONT_BOLD, C_WARN, "Add your public key");
    gfx_print(s, 24, 62, FONT_SMALL, C_MUTE, "Copy ~/.ssh/id_ed25519.pub to");
    char p[64];
    fit(FONT_SMALL, "Aurora/Apps/C/AuroraSSH/authorized_keys", BOT_W - 40, p, sizeof(p));
    gfx_print(s, 24, 74, FONT_SMALL, C_FG, "%s", p);
    top = 92;
  }

  int shown = g_act_n < ACT_MAX ? g_act_n : ACT_MAX;
  int rows = (232 - top) / ROW_H;
  if (shown > rows) shown = rows;
  if (!shown) {
    const char *a = "No activity yet";
    const char *b = "Connect from your computer to begin";
    int y = top + (232 - top) / 2 - 14;
    gfx_print(s, (BOT_W - gfx_text_width(FONT_REGULAR, a)) / 2, y, FONT_REGULAR, C_MUTE, "%s", a);
    gfx_print(s, (BOT_W - gfx_text_width(FONT_SMALL, b)) / 2, y + 20, FONT_SMALL, RGB(90, 97, 112), "%s", b);
    return;
  }

  /* The older rows glide down a row; the newest fades and slides in once
   * they have made room. */
  float slide = 1 - ease_out((float)(now - g_act_t) / 260.0f);
  for (int i = 0; i < shown; i++) {
    const Act *a = &g_act[(g_act_n - 1 - i) % ACT_MAX];
    int y = top + i * ROW_H - (i ? (int)(slide * ROW_H) : 0);
    uint32_t age_ms = now - a->born;
    float in = age_ms < 120u ? 0 : ease_out((float)(age_ms - 120u) / 300.0f);
    uint32_t kc = a->kind == UIT_GOOD ? C_GOOD : a->kind == UIT_WARN ? C_WARN : C_MUTE;
    uint32_t tc = a->kind == UIT_WARN ? C_WARN : C_FG;
    /* Older rows dim a little. */
    float age = i < 6 ? 1.0f : 1.0f - (float)(i - 5) * 0.12f;
    gfx_print(s, 14, y + 3, FONT_SMALL, mix(C_BG, C_MUTE, in * age), "%s", a->time);
    gfx_circle(s, 58, y + 9, 3, mix(C_BG, kc, in * age));
    gfx_print(s, 68 + (int)((1 - in) * 12), y + 3, FONT_SMALL, mix(C_BG, tc, in * age), "%s", a->text);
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

  /* What animates now. */
  int top_anim = now - g_st_t < 400u || now - g_start < 500u ||
                 g_st == UI_WAITING || g_st == UI_JOINING || g_st == UI_LOGIN ||
                 (g_st == UI_CONNECTED && g_rate > 0);
  int bot_anim = now - g_act_t < 450u || now - g_start < 500u;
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
