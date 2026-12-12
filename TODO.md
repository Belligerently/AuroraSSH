# To do

## 0.2.x (by 0.2.5 at the latest)

- [ ] **Reopening AuroraSSH accepts no connections.** Leave AuroraSSH to run
  another app, then open AuroraSSH again: it looks ready, but connections
  never complete. The Mac's `ssh` and `sftp` time out, a ping says "host is
  down" or "no route to host". It only works again after the 3DS is powered
  off and on, so that AuroraSSH starts fresh. First seen on 2026-12-11 after
  an app (Sb3) ran out of memory and stopped with an error.

  What is known (2026-12-12, AuroraOS Beta 9):
  - No crash is needed. Open AuroraSSH (it works), quit it with START, open
    AuroraFetch and quit it, open AuroraSSH again: broken.
  - **The 3DS still receives but sends nothing.** AuroraSSH lists
    "Connection from" the Mac, so the Mac's SYN arrives and `accept()`
    returns, but no SYN-ACK and no ping reply ever reach the Mac. The 3DS
    keeps its address (192.168.1.113 here) and its MAC.
  - So the fault is below AuroraSSH, in AuroraOS's Wi-Fi on the ARM11 core
    (`src/os/WiFi11.c`), which stays joined between apps
    (`WIFI_OPT_STAY`). The next app's `net_connect()` sees the session as
    fine and does not join again.
  - Ruled out from the code: apps not cleaning up (`exit()`, a Rust panic and
    HOME all close sockets in `app_leave`), and the chip's send credits
    running out (`wifi_session_check` ends the session after 2 s with none,
    and the next app joins again).
  - One loose end: a watcher on the Mac saw the 3DS answer again about a
    minute later. It may have been restarted in between; check whether it
    recovers by itself, and how long that takes.

  Next, while it is broken: on the 3DS, quit AuroraSSH and in the Terminal
  run `systemctl status wifi` (the "Chip:" line has the send credits and
  failed bus commands, "Lost:" how the last session ended), then
  `ping <router>` and `ping <computer>`. If the 3DS cannot ping out either,
  sending is dead for every app, and the fix belongs in AuroraOS (a PR to
  TeamAuroraOS/AuroraOS), with AuroraSSH at most joining again when nothing
  connects.
