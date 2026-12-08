/* AuroraSSH for AuroraOS: an SSH server on port 22.
 *
 * Top screen: the address to connect to, the host key's fingerprint and who
 * is connected. Bottom screen: the log. START quits.
 *
 * Files, all in the app's data folder (SD:/Aurora/Apps/C/AuroraSSH/):
 *   authorized_keys        your public key(s), one ssh-ed25519 line each
 *   ssh_host_ed25519_key   the server's key, made on first start (keep private)
 *   ssh_host_ed25519_key.pub
 *   random.bin             carries randomness from one run to the next
 *
 * The network allows one TCP connection at a time, listening included, so
 * one client is served at a time; the next can connect once it leaves. */
#include <aurora_app.h>

#include <arpa/inet.h>
#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ssh.h"

#define PORT 22
#define LOG_LINES 64
#define LOG_COLS 52

static char g_log[LOG_LINES][LOG_COLS];
static int g_log_n;
static char g_keys_path[256], g_hostkey_path[256];
static int g_power; /* 1 reboot, 2 power off, after the session */
static HostKey g_hk;
/* Network counters for the top screen: bytes received, bytes handed to the
 * socket, and bytes still waiting to go. They tell apart "nothing arrives"
 * from "replies are stuck". */
static unsigned long g_in, g_out, g_wait;

static char g_logfile[256];

/* AuroraOS's Wi-Fi core sends a frame to the chip with one SDIO CMD53 in byte
 * mode, whose length field holds at most 512 bytes (wifi_cmd53 in
 * src/os/WiFi11.c), so a TCP segment of more than about 442 bytes of data
 * never leaves the console. Until the OS sends big frames in block mode, hand
 * the socket at most SAFE_SEGMENT bytes, and only once everything before has
 * been acknowledged: each write then goes out as one small segment.
 * wifi_tcp_tx_room() is the runtime's (src/os/WiFiTcp.c); the ring is
 * WIFI_TCP_TX bytes. */
#define SAFE_SEGMENT 440u
#define WIFI_TCP_TX_SIZE 0x4000u
extern uint32_t wifi_tcp_tx_room(void);

static ssize_t send_small(int fd, const uint8_t *p, size_t n) {
  if (wifi_tcp_tx_room() != WIFI_TCP_TX_SIZE) {
    errno = EAGAIN; /* earlier bytes not yet acknowledged */
    return -1;
  }
  return send(fd, p, n > SAFE_SEGMENT ? SAFE_SEGMENT : n, 0);
}

static void log_line(void *ud, const char *line) {
  (void)ud;
  if (g_logfile[0]) {
    FILE *lf = fopen(g_logfile, "a");
    if (lf) {
      fprintf(lf, "%8.3f %s\n", sys_millis() / 1000.0, line);
      fclose(lf);
    }
  }
  /* Long lines wrap onto the next rows. */
  size_t n = strlen(line);
  for (size_t at = 0; at < n || at == 0; at += LOG_COLS - 1) {
    snprintf(g_log[g_log_n % LOG_LINES], LOG_COLS, "%s", line + at);
    g_log_n++;
    if (n <= LOG_COLS - 1) break;
  }
}

static void applog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void applog(const char *fmt, ...) {
  char line[256];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  log_line(NULL, line);
}

static uint32_t millis(void *ud) {
  (void)ud;
  return sys_millis();
}

static void info(void *ud, Buf *out) {
  (void)ud;
  int bat = sys_battery_tenths(), temp = sys_battery_temperature();
  buf_printf(out, "Console: %s 3DS\n", sys_is_new3ds() ? "New" : "Old");
  buf_printf(out, "User: %s\n", sys_user_name()[0] ? sys_user_name() : "(not set)");
  buf_printf(out, "Address: %s\n", net_address());
  if (bat >= 0)
    buf_printf(out, "Battery: %d.%d%%%s\n", bat / 10, bat % 10, sys_charging() ? " (charging)" : "");
  if (temp != SYS_TEMP_UNKNOWN) buf_printf(out, "Battery temperature: %d C\n", temp);
  buf_printf(out, "Uptime of this app: %u s\n", (unsigned)(sys_millis() / 1000u));
}

static int power(void *ud, int reboot) {
  (void)ud;
  g_power = reboot ? 1 : 2;
  return 0;
}

/* ---- randomness ---- */

/* The ARM9's hardware generator (the one Boot9 and Process9 seed from) and
 * the free-running timers, as AuroraOS's own TLS code reads them. */
#define PRNG_REGS 0x10011000u
#define TIMER_REGS 0x10003000u

static void gather(void) {
  uint32_t v[16];
  for (int round = 0; round < 8; round++) {
    for (int i = 0; i < 8; i++) v[i] = *(volatile uint32_t *)(uintptr_t)(PRNG_REGS + 4u * i);
    for (int i = 0; i < 4; i++) v[8 + i] = *(volatile uint16_t *)(uintptr_t)(TIMER_REGS + 4u * i);
    uint64_t us = sys_micros();
    v[12] = (uint32_t)us;
    v[13] = (uint32_t)(us >> 32);
    v[14] = (uint32_t)round;
    v[15] = sys_millis();
    rng_seed(v, sizeof(v));
  }
}

static void seed_rng(void) {
  char path[256];
  uint8_t carry[32];
  gather();
  snprintf(path, sizeof(path), "%s/random.bin", app_dir());
  FILE *f = fopen(path, "rb");
  if (f) {
    size_t n = fread(carry, 1, sizeof(carry), f);
    fclose(f);
    if (n) rng_seed(carry, n);
  }
  /* The next run starts from bytes nobody has seen. */
  rng_bytes(carry, sizeof(carry));
  f = fopen(path, "wb");
  if (f) {
    fwrite(carry, 1, sizeof(carry), f);
    fclose(f);
  }
}

/* ---- screens ---- */

static void draw(const char *state, uint32_t state_color, const char *who) {
  uint32_t accent = sys_accent();
  gfx_clear(SCREEN_TOP, RGB(16, 18, 24));
  gfx_print(SCREEN_TOP, 12, 10, FONT_TITLE, accent, "AuroraSSH");
  gfx_print(SCREEN_TOP, 130, 16, FONT_SMALL, COLOR_GRAY, "v%s", AURORA_SSHD_VERSION);

  const char *ip = net_address();
  gfx_print(SCREEN_TOP, 12, 48, FONT_REGULAR, COLOR_GRAY, "Connect with");
  gfx_print(SCREEN_TOP, 12, 66, FONT_BOLD, COLOR_WHITE, "ssh %s@%s", sys_user_name()[0] ? sys_user_name() : "user",
            ip[0] ? ip : "(no address)");
  gfx_print(SCREEN_TOP, 12, 86, FONT_REGULAR, COLOR_GRAY, "sftp works the same way (port %d)", PORT);

  gfx_print(SCREEN_TOP, 12, 116, FONT_REGULAR, COLOR_GRAY, "Host key fingerprint");
  gfx_text(SCREEN_TOP, 0, 136, COLOR_WHITE, "%s", g_hk.fingerprint);

  gfx_round_rect(SCREEN_TOP, 12, 162, 376, 40, 8, RGB(30, 34, 44));
  gfx_circle(SCREEN_TOP, 32, 182, 6, state_color);
  gfx_print(SCREEN_TOP, 48, 168, FONT_BOLD, COLOR_WHITE, "%s", state);
  if (who && *who) gfx_print(SCREEN_TOP, 48, 185, FONT_SMALL, COLOR_GRAY, "%s", who);

  gfx_print(SCREEN_TOP, 12, 216, FONT_SMALL, COLOR_GRAY, "in %lu  out %lu  waiting %lu",
            g_in, g_out, g_wait);
  gfx_print(SCREEN_TOP, 330, 216, FONT_SMALL, COLOR_GRAY, "START: quit");

  gfx_clear(SCREEN_BOTTOM, RGB(10, 11, 14));
  int rows = 28;
  int first = g_log_n > rows ? g_log_n - rows : 0;
  for (int i = first; i < g_log_n; i++)
    gfx_text(SCREEN_BOTTOM, 4, 4 + (i - first) * 8, RGB(190, 200, 210), "%s", g_log[i % LOG_LINES]);
}

static void wait_screen(uint32_t ms) {
  (void)ms;
  draw("Joining Wi-Fi...", COLOR_YELLOW, NULL);
  gfx_present();
}

static void fatal(const char *what) {
  applog("%s", what);
  while (app_loop()) {
    draw(what, COLOR_RED, "START: quit");
    if (hid_keys_down() & KEY_START) app_quit();
  }
  exit(1);
}

/* ---- main ---- */

int main(void) {
  snprintf(g_logfile, sizeof(g_logfile), "%s/log.txt", app_dir());
  remove(g_logfile); /* one run per file */
  applog("AuroraSSH %s", AURORA_SSHD_VERSION);
  seed_rng();

  snprintf(g_hostkey_path, sizeof(g_hostkey_path), "%s/ssh_host_ed25519_key", app_dir());
  snprintf(g_keys_path, sizeof(g_keys_path), "%s/authorized_keys", app_dir());
  if (!fs_exists(g_hostkey_path)) {
    draw("Making the host key...", COLOR_YELLOW, NULL);
    gfx_present();
  }
  if (hostkey_load_or_create(&g_hk, g_hostkey_path)) fatal("Cannot read or save the host key");
  applog("Host key %s", g_hk.fingerprint);
  if (!fs_exists(g_keys_path)) {
    applog("No authorized_keys yet. Copy your");
    applog("~/.ssh/id_ed25519.pub to");
    applog("%s", g_keys_path);
  }

  net_on_wait(wait_screen);
  if (!net_connect()) {
    char why[200];
    snprintf(why, sizeof(why), "No network: %s", net_error());
    fatal(why);
  }
  net_on_wait(NULL);
  applog("On the network as %s", net_address());

  SshConfig cfg = {
      .hostkey = &g_hk,
      .authorized_keys = g_keys_path,
      .fs_root = "",
      .hostname = sys_is_new3ds() ? "n3ds" : "o3ds",
      .hooks = {.log = log_line, .info = info, .power = power, .millis = millis},
  };

  int ls = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(PORT);
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof(a)) || listen(ls, 1)) {
    char why[120];
    snprintf(why, sizeof(why), "Cannot listen on port %d: %s", PORT, strerror(errno));
    fatal(why);
  }
  fcntl(ls, F_SETFL, O_NONBLOCK);
  applog("Listening on port %d", PORT);

  int fd = -1, eof = 0;
  SshSession *s = NULL;
  char peer[32] = "";
  static uint8_t buf[16384];

  while (app_loop()) {
    if (hid_keys_down() & KEY_START) app_quit();

    if (fd < 0) {
      struct sockaddr_in pa;
      socklen_t pl = sizeof(pa);
      fd = accept(ls, (struct sockaddr *)&pa, &pl);
      if (fd >= 0) {
        fcntl(fd, F_SETFL, O_NONBLOCK);
        snprintf(peer, sizeof(peer), "%s:%u", inet_ntoa(pa.sin_addr), ntohs(pa.sin_port));
        applog("Connection from %s", peer);
        s = ssh_session_new(&cfg, peer);
        eof = 0;
        g_in = g_out = g_wait = 0;
        if (!s) { close(fd); fd = -1; applog("Out of memory"); }
      }
    }

    if (s) {
      /* Move data for up to ~12 ms of the frame, while something moves. */
      uint32_t t0 = sys_millis();
      int moved = 1;
      while (moved && sys_millis() - t0 < 12) {
        moved = 0;
        if (!eof && ssh_session_wants_input(s)) {
          ssize_t n = recv(fd, buf, sizeof(buf), 0);
          if (n > 0) { g_in += (unsigned long)n; ssh_session_feed(s, buf, (size_t)n); moved = 1; }
          else if (n == 0) { applog("recv: the client closed"); eof = 1; }
          else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            applog("recv failed: %s (%d)", strerror(errno), errno);
            eof = 1;
          }
        }
        ssh_session_tick(s);
        size_t outn;
        const uint8_t *o = ssh_session_output(s, &outn);
        if (outn) {
          ssize_t n = send_small(fd, o, outn);
          if (n > 0) { g_out += (unsigned long)n; ssh_session_sent(s, (size_t)n); moved = 1; }
          else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            applog("send failed: %s (%d)", strerror(errno), errno);
            eof = 1;
          }
        }
      }
      size_t left;
      ssh_session_output(s, &left);
      g_wait = (unsigned long)left;
      static uint32_t last_stat;
      static unsigned long last_in, last_out, last_wait;
      if (sys_millis() - last_stat >= 2000 &&
          (g_in != last_in || g_out != last_out || g_wait != last_wait)) {
        last_stat = sys_millis();
        last_in = g_in; last_out = g_out; last_wait = g_wait;
        applog("in %lu out %lu waiting %lu", g_in, g_out, g_wait);
      }
      if (eof || (ssh_session_done(s) && !left)) {
        applog("%s left", peer);
        ssh_session_free(s);
        s = NULL;
        close(fd);
        fd = -1;
        if (g_power == 1) sys_reboot();
        if (g_power == 2) sys_power_off();
      }
    }

    char who[96] = "";
    if (s && ssh_session_user(s)[0])
      snprintf(who, sizeof(who), "%s from %s", ssh_session_user(s), peer);
    else if (s)
      snprintf(who, sizeof(who), "%s (logging in)", peer);
    draw(s ? "Connected" : "Waiting for a connection", s ? COLOR_GREEN : sys_accent(), who);
  }

  if (s) ssh_session_free(s);
  if (fd >= 0) close(fd);
  close(ls);
  return 0;
}
