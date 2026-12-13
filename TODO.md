# To do

## Done in 0.1.6

- [x] **Reopening AuroraSSH accepted no connections.** AuroraSSH now leaves
  the Wi-Fi network when it quits (`wifi_leave` in `app/main.c`), so the next
  app joins from the start, which resets the Wi-Fi chip. Tested 2026-12-12 on
  an Old 3DS with Beta 9: open AuroraSSH, quit, open and quit AuroraFetch,
  open AuroraSSH again, and it answers.

  What was found: the 3DS still received (AuroraSSH listed "Connection from"
  the Mac) but sent nothing, so no SYN-ACK and no ping reply ever came back.
  The fault is in AuroraOS's Wi-Fi on the ARM11 core, which stays joined
  between apps; the next app's `net_connect()` saw the session as fine and
  did not join again. Apps already close their sockets on exit, and running
  out of send credits already ends the session, so it is neither of those.

  Not covered: another app crashing with the network up. If that ever leaves
  AuroraSSH unreachable, AuroraSSH could also leave and join again when it
  starts on a network an earlier app left joined. The cause itself belongs in
  AuroraOS (TeamAuroraOS/AuroraOS).
