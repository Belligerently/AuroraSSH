/* The PC build of AuroraSSH, for testing the protocol code against real
 * clients. Like the AuroraOS app it serves one connection at a time from one
 * thread; the folder given with -r stands in for the SD card.
 *
 *   aurora-sshd-host -p 2222 -r ./sdroot -k ./hostkey -a ./authorized_keys
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "ssh.h"

static uint32_t millis(void *ud) {
  (void)ud;
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint32_t)(ts.tv_sec * 1000u + ts.tv_nsec / 1000000u);
}

/* Logs each transfer's end, which tests/test_openssh.sh checks. */
static void transfer(void *ud, int dir, const char *path, uint64_t done,
                     uint64_t total, int state) {
  (void)ud;
  if (state == SSH_XFER_MOVING) return;
  fprintf(stderr, "transfer %s %s %llu/%llu %s\n", dir == SSH_XFER_DOWN ? "down" : "up",
          path, (unsigned long long)done, (unsigned long long)total,
          state == SSH_XFER_DONE ? "done" : "cut");
}

static void log_line(void *ud, const char *line) {
  (void)ud;
  fprintf(stderr, "%s\n", line);
}

static void info(void *ud, Buf *out) {
  (void)ud;
  buf_printf(out, "Platform: PC test build\n");
}

static int power_req;
static int power(void *ud, int reboot) {
  (void)ud;
  power_req = reboot ? 1 : 2;
  return 0;
}

int main(int argc, char **argv) {
  int port = 2222, once = 0;
  const char *root = "./sdroot", *keypath = "./ssh_host_ed25519_key",
             *auth = "./authorized_keys", *pair = NULL;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-p") && i + 1 < argc) port = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-r") && i + 1 < argc) root = argv[++i];
    else if (!strcmp(argv[i], "-k") && i + 1 < argc) keypath = argv[++i];
    else if (!strcmp(argv[i], "-a") && i + 1 < argc) auth = argv[++i];
    else if (!strcmp(argv[i], "-1")) once = 1;
    else if (!strcmp(argv[i], "-P") && i + 1 < argc) pair = argv[++i];
    else {
      fprintf(stderr, "usage: %s [-p port] [-r root] [-k hostkey] [-a authorized_keys] [-P pairing-code] [-1]\n", argv[0]);
      return 2;
    }
  }
  signal(SIGPIPE, SIG_IGN);

  uint8_t seed[64];
  arc4random_buf(seed, sizeof(seed));
  rng_seed(seed, sizeof(seed));

  static HostKey hk;
  if (hostkey_load_or_create(&hk, keypath)) {
    fprintf(stderr, "cannot load or create host key %s\n", keypath);
    return 1;
  }
  SshConfig cfg = {
      .hostkey = &hk, .authorized_keys = auth, .fs_root = root, .hostname = "pc-test",
      .pair_code = pair,
      .hooks = {.log = log_line, .info = info, .power = power, .millis = millis,
                .transfer = transfer},
  };

  int ls = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(ls, (struct sockaddr *)&a, sizeof(a)) || listen(ls, 1)) {
    perror("bind/listen");
    return 1;
  }
  fprintf(stderr, "AuroraSSH %s (PC build) on 127.0.0.1:%d, root %s\nHost key %s\n",
          AURORA_SSHD_VERSION, port, root, hk.fingerprint);

  for (;;) {
    struct sockaddr_in pa;
    socklen_t pl = sizeof(pa);
    int fd = accept(ls, (struct sockaddr *)&pa, &pl);
    if (fd < 0) { if (errno == EINTR) continue; perror("accept"); return 1; }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    char peer[64];
    snprintf(peer, sizeof(peer), "%s:%u", inet_ntoa(pa.sin_addr), ntohs(pa.sin_port));
    SshSession *s = ssh_session_new(&cfg, peer);
    int eof = 0;
    while (s) {
      size_t outn;
      ssh_session_output(s, &outn);
      struct pollfd p = {fd, 0, 0};
      if (!eof && ssh_session_wants_input(s)) p.events |= POLLIN;
      if (outn) p.events |= POLLOUT;
      poll(&p, 1, 10);
      if (p.revents & (POLLIN | POLLHUP | POLLERR)) {
        uint8_t buf[16384];
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n > 0) ssh_session_feed(s, buf, (size_t)n);
        else if (n == 0 || (errno != EAGAIN && errno != EINTR)) eof = 1;
      }
      ssh_session_tick(s);
      const uint8_t *o = ssh_session_output(s, &outn);
      if (outn) {
        ssize_t n = send(fd, o, outn, 0);
        if (n > 0) ssh_session_sent(s, (size_t)n);
        else if (n < 0 && errno != EAGAIN && errno != EINTR) eof = 1;
      }
      ssh_session_output(s, &outn);
      if (eof || (ssh_session_done(s) && !outn)) break;
    }
    fprintf(stderr, "[%s] connection closed\n", peer);
    ssh_session_free(s);
    close(fd);
    if (power_req) {
      fprintf(stderr, "(%s requested; the PC build only logs it)\n", power_req == 1 ? "reboot" : "power off");
      power_req = 0;
    }
    if (once) break;
  }
  close(ls);
  return 0;
}
