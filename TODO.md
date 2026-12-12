# To do

## 0.1.6

- [ ] **Reopening AuroraSSH accepts no connections.** Leave AuroraSSH to run
  another app, then open AuroraSSH again: it looks ready, but connections
  never reach it. The Mac's `ssh` and `sftp` time out, a ping says "host is
  down" or "no route to host", and the activity list stays empty. It only
  works again after the 3DS is powered off and on, so that AuroraSSH starts
  fresh. Seen on 2026-12-11 after an app (Sb3) ran out of memory and stopped
  with an error. Not yet tried after an app that quits normally.
