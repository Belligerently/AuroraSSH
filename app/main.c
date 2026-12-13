/* AuroraSSH for AuroraOS: an SSH server on port 22.
 *
 * Top screen: the address to connect to, the host key's fingerprint and the
 * session. Bottom screen: what happened, in plain words (app/ui.c); the whole
 * log is in log.txt. SELECT clears the list, START quits.
 *
 * Files, all in the app's data folder (SD:/Aurora/Apps/C/AuroraSSH/):
 *   authorized_keys        your public key(s), one ssh-ed25519 line each;
 *                          pairing (Y, or on first use) adds them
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
#include "ui.h"

/* AuroraOS's own headers (its include/ folder), for the ARM11 core's command
 * block: the SDK has no call that leaves the Wi-Fi network. */
#include <audio.h>
#include <wifi.h>

#define PORT 22
static char g_keys_path[256], g_hostkey_path[256];
static int g_power; /* 1 reboot, 2 power off, after the session */
static HostKey g_hk;
/* Network counters: bytes received, bytes handed to the socket, and bytes
 * still waiting to go. log.txt has them every two seconds, which tells apart
 * "nothing arrives" from "replies are stuck". */
static unsigned long g_in, g_out, g_wait;

static char g_logfile[256];

/* Before core 156, AuroraOS's Wi-Fi core sent a frame to the chip with one
 * SDIO CMD53 in byte mode, whose length field holds at most 512 bytes, so a
 * TCP segment of more than about 442 bytes of data never left the console
 * (TeamAuroraOS/AuroraOS#58, fixed by #59). On those cores, hand the socket
 * at most SAFE_SEGMENT bytes, and only once everything before has been
 * acknowledged: each write then goes out as one small segment. On core 156
 * and later, send whole. wifi_tcp_tx_room() and appnet_core_version() are
 * the runtime's; the ring is WIFI_TCP_TX bytes. */
#define SAFE_SEGMENT 440u
#define WIFI_TCP_TX_SIZE 0x4000u
#define FIXED_CORE 156u
extern uint32_t wifi_tcp_tx_room(void);
extern uint32_t appnet_core_version(void);
static int g_small_sends;

static ssize_t send_out(int fd, const uint8_t *p, size_t n) {
  if (!g_small_sends) return send(fd, p, n, 0);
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
  ui_log(line);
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

/* ---- pairing ---- */

#define PAIR_MS (5u * 60u * 1000u) /* Y opens pairing for five minutes */
static char g_pair[8];       /* the code, "" when pairing is closed */
static uint32_t g_pair_until; /* when it closes; 0 for never (no keys yet) */
static int g_pair_wrong;

/* Whether authorized_keys holds at least one key. */
static int have_keys(void) {
  FILE *f = fopen(g_keys_path, "r");
  if (!f) return 0;
  char line[160];
  int found = 0;
  while (!found && fgets(line, sizeof(line), f))
    if (line[0] != '#' && strstr(line, "ssh-ed25519 ")) found = 1;
  fclose(f);
  return found;
}

static void pair_new_code(void) {
  uint8_t r[4];
  rng_bytes(r, sizeof(r));
  uint32_t v = ((uint32_t)r[0] << 24 | (uint32_t)r[1] << 16 | (uint32_t)r[2] << 8 | r[3]) % 1000000u;
  snprintf(g_pair, sizeof(g_pair), "%06lu", (unsigned long)v);
  g_pair_wrong = 0;
}

static void pair_open(uint32_t ms) {
  pair_new_code();
  g_pair_until = ms ? sys_millis() + ms : 0;
  if (ms) applog("Pairing on for %lu minutes", (unsigned long)(ms / 60000u));
  else applog("Pairing on until the first key is added");
}

static void pair_close(const char *why) {
  if (!g_pair[0]) return;
  g_pair[0] = 0;
  applog("Pairing off: %s", why);
}

static void paired(void *ud, const char *user, int ok) {
  (void)ud;
  (void)user;
  if (ok) {
    pair_close("a key was added");
  } else if (++g_pair_wrong >= 3) {
    /* A guesser gets three tries a code. */
    pair_new_code();
    applog("Three wrong pairing codes: a new code is shown");
  }
}

static void transfer(void *ud, int dir, const char *path, uint64_t done,
                     uint64_t total, int state) {
  (void)ud;
  if (state != SSH_XFER_MOVING)
    applog("%s %s: %llu of %llu bytes, %s", dir == SSH_XFER_DOWN ? "download" : "upload", path,
           (unsigned long long)done, (unsigned long long)total,
           state == SSH_XFER_DONE ? "done" : "stopped");
  ui_transfer(dir, path, done, total, state);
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

/* While net_connect() joins the network. */
static void wait_screen(uint32_t ms) {
  (void)ms;
  ui_state(UI_JOINING, NULL);
  ui_frame(0);
  gfx_present();
}

static void fatal(const char *what) {
  applog("%s", what);
  ui_state(UI_FAILED, what);
  while (app_loop()) {
    ui_frame(0);
    if (hid_keys_down() & KEY_START) app_quit();
  }
  exit(1);
}

/* Leaves the Wi-Fi network as AuroraSSH quits, by START, HOME or an error.
 * AuroraOS keeps the network joined from one app to the next, and opening
 * AuroraSSH again on what an earlier run left could leave the 3DS taking
 * packets in but sending none until it was turned off (TODO.md). Leaving
 * means the next app to use the network joins from the start, which resets
 * the Wi-Fi chip. The SDK has no call for it, so this posts WIFI_NETOP_LEAVE
 * to the core the way the SDK's own calls post theirs (AuroraOS's
 * src/os/AppNet.c, net_op). The core has had it since Beta 7. */
extern void os_cache_sync(void);
extern void gpu_wait_idle(void);
extern int appnet_launched(void);

static int core_idle(AudioCtrl *c, uint32_t max_ms) {
  uint32_t t0 = sys_millis();
  for (;;) {
    os_cache_sync();
    if (c->ack_seq == c->cmd_seq) return 1;
    if (sys_millis() - t0 > max_ms) return 0;
  }
}

static void wifi_leave(void) {
  AudioCtrl *c = (AudioCtrl *)AUDIO_CTRL_ADDR;
  WifiNetIo *io = (WifiNetIo *)WIFI_NET_ADDR;
  os_cache_sync();
  if (!appnet_launched() || c->magic != AUDIO_MAGIC) return;
  /* The block holds one command, and a GPU present may still be in it. */
  gpu_wait_idle();
  if (!core_idle(c, 3000)) return;
  io->timeout_ms = 1000;
  io->status = WIFI_NETS_NOLINK;
  c->cmd = AUDIO_CMD_WIFI_NET;
  c->arg0 = WIFI_NETOP_LEAVE;
  os_cache_sync();
  c->cmd_seq = c->cmd_seq + 1;
  os_cache_sync();
  /* The core asks the chip to disconnect and waits up to a second for it. */
  core_idle(c, 4000);
}

/* ---- main ---- */

int main(void) {
  snprintf(g_logfile, sizeof(g_logfile), "%s/log.txt", app_dir());
  remove(g_logfile); /* one run per file */
  ui_init();
  applog("AuroraSSH %s", AURORA_SSHD_VERSION);
  seed_rng();

  snprintf(g_hostkey_path, sizeof(g_hostkey_path), "%s/ssh_host_ed25519_key", app_dir());
  snprintf(g_keys_path, sizeof(g_keys_path), "%s/authorized_keys", app_dir());
  /* Pairing codes come from the generator, so seed it first (above). */
  if (!fs_exists(g_hostkey_path)) {
    ui_state(UI_STARTING, "Making the host key");
    ui_frame(0);
    gfx_present();
  }
  if (hostkey_load_or_create(&g_hk, g_hostkey_path)) fatal("Cannot read or save the host key");
  applog("Host key %s", g_hk.fingerprint);
  ui_fingerprint(g_hk.fingerprint);
  ui_keys_missing(!have_keys());

  net_on_wait(wait_screen);
  if (!net_connect()) {
    char why[200];
    snprintf(why, sizeof(why), "No network: %s", net_error());
    fatal(why);
  }
  net_on_wait(NULL);
  atexit(wifi_leave);
  applog("On the network as %s", net_address());
  {
    uint32_t core = appnet_core_version();
    g_small_sends = core < FIXED_CORE;
    applog("Core %lu: %s", (unsigned long)core,
           g_small_sends ? "small sends (before the Wi-Fi fix)" : "full sends");
  }

  SshConfig cfg = {
      .hostkey = &g_hk,
      .authorized_keys = g_keys_path,
      .fs_root = "",
      .hostname = sys_is_new3ds() ? "n3ds" : "o3ds",
      .pair_code = g_pair,
      .hooks = {.log = log_line, .info = info, .power = power, .millis = millis,
                .transfer = transfer, .paired = paired},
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
  if (!have_keys()) pair_open(0);

  int fd = -1, eof = 0;
  SshSession *s = NULL;
  char peer[32] = "", ip[24] = "";
  static uint8_t buf[16384];
  uint32_t keys_check = 0;
  unsigned long last_in_frame = 0, last_out_frame = 0;

  while (app_loop()) {
    uint32_t keys = hid_keys_down();
    if (keys & KEY_START) app_quit();
    if (keys & KEY_SELECT) ui_clear_activity();
    if (keys & KEY_Y) {
      if (g_pair[0]) pair_close("turned off");
      else pair_open(PAIR_MS);
    }
    if (g_pair[0] && g_pair_until && (int32_t)(sys_millis() - g_pair_until) >= 0)
      pair_close("time is up");
    int busy = 0;

    if (fd < 0) {
      struct sockaddr_in pa;
      socklen_t pl = sizeof(pa);
      fd = accept(ls, (struct sockaddr *)&pa, &pl);
      if (fd >= 0) {
        fcntl(fd, F_SETFL, O_NONBLOCK);
        snprintf(ip, sizeof(ip), "%s", inet_ntoa(pa.sin_addr));
        snprintf(peer, sizeof(peer), "%s:%u", ip, ntohs(pa.sin_port));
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
          ssize_t n = send_out(fd, o, outn);
          if (n > 0) { g_out += (unsigned long)n; ssh_session_sent(s, (size_t)n); moved = 1; }
          else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            applog("send failed: %s (%d)", strerror(errno), errno);
            eof = 1;
          }
        }
      }
      if (g_in != last_in_frame || g_out != last_out_frame) busy = 1;
      last_in_frame = g_in;
      last_out_frame = g_out;
      ui_traffic(g_in, g_out);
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

    if (s) {
      ui_session(ssh_session_user(s), ip);
      ui_state(ssh_session_user(s)[0] ? UI_CONNECTED : UI_LOGIN, NULL);
    } else {
      ui_state(UI_WAITING, NULL);
      /* Someone may add authorized_keys from the SD card or a session. */
      if (sys_millis() - keys_check >= 2000u) {
        keys_check = sys_millis();
        int have = have_keys();
        ui_keys_missing(!have);
        if (!have && !g_pair[0]) pair_open(0);
        else if (have && g_pair[0] && !g_pair_until) pair_close("a key was added");
      }
    }
    ui_pairing(g_pair, g_pair[0] && g_pair_until ? (g_pair_until - sys_millis()) / 1000u + 1u : 0u);
    ui_frame(busy);
  }

  if (s) ssh_session_free(s);
  if (fd >= 0) close(fd);
  close(ls);
  return 0;
}
