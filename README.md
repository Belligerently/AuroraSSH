# AuroraSSH

An SSH server for [AuroraOS](https://github.com/TeamAuroraOS/AuroraOS) on the
Nintendo 3DS, as a C SDK app. Connect from a computer with `ssh`, `sftp` or
`scp` to reach the SD card and a small built-in shell.

## What it does

- **SFTP** (version 3): upload, download, list, rename, delete, make folders.
  Works with OpenSSH `sftp`/`scp`, WinSCP, FileZilla and similar.
- **Shell** with built-in commands: `ls cd pwd cat head cp mv rm mkdir rmdir
  touch echo stat info date whoami clear reboot poweroff exit help`. It has
  line editing and history when the client opens a terminal (`ssh host`), and
  runs one command for `ssh host 'ls /'`. AuroraOS apps can't run other
  programs, so these commands are all there is.
- **Security:** public-key logins only, from `authorized_keys`, and no
  passwords. Key exchange is `curve25519-sha256` with OpenSSH's strict-kex
  countermeasure against Terrapin. Host and user keys are `ssh-ed25519`, and
  the cipher is `chacha20-poly1305@openssh.com`. The server rekeys when the
  client asks. A login times out after 2 minutes, and the connection drops
  after 10 failed attempts.
- **One client at a time.** The AuroraOS network gives an app one TCP
  connection, and a listening socket counts as that connection.

## Layout

| Path | |
|------|--|
| `src/ssh.c` | transport, key exchange, authentication, channels. It does no I/O itself: the caller feeds it bytes and sends what it outputs |
| `src/sftp.c`, `src/shell.c` | the two things a session can run |
| `src/vfs.c` | client paths: `/` is the SD card root, and `..` never climbs above it |
| `src/sha256.c`, `src/util.c`, `src/buf.c` | SHA-256, base64, the random generator, the host key, buffers |
| `third_party/monocypher` | [Monocypher](https://monocypher.org) 4.0.2 (BSD-2 / CC0): X25519, Ed25519, ChaCha20, Poly1305 |
| `app/main.c` | the AuroraOS app: Wi-Fi, port 22, the screens, entropy |
| `host/main.c` | the same server for macOS/Linux, for testing |
| `tests/` | unit tests and an end-to-end test using the real OpenSSH tools |

## Installing

Download `AuroraSSH.bin` from the
[latest release](https://github.com/Belligerently/AuroraSSH/releases/latest)
and copy it to `SD:/Aurora/Apps/C/`. To build it yourself, see below.

## Building the 3DS app

You need devkitPro/devkitARM (see the AuroraOS README) and an AuroraOS
checkout:

```sh
make app AURORA=/path/to/AuroraOS
```

This gives you `build/AuroraSSH.bin`. Copy it to `SD:/Aurora/Apps/C/`.

## Setting it up

1. Start AuroraSSH once from the Home Menu. It joins the saved Wi-Fi network,
   generates its host key, and creates its data folder
   `SD:/Aurora/Apps/C/AuroraSSH/`.
2. Put your public key in `SD:/Aurora/Apps/C/AuroraSSH/authorized_keys`, one
   `ssh-ed25519 AAAA...` line per key. If you don't have a key yet, run
   `ssh-keygen -t ed25519`. RSA and ECDSA keys are skipped.
3. Connect using the address shown on the top screen:

   ```sh
   ssh user@192.168.1.20
   sftp user@192.168.1.20
   scp photo.png user@192.168.1.20:/Pictures/
   ```

   Any user name works; the key is what's checked. The first time, compare
   the fingerprint `ssh` shows with the one on the top screen.

## Testing on a computer

```sh
make test
```

`make test` builds the PC version, runs the unit tests, and then runs
`tests/test_openssh.sh`. That script uses your `ssh`, `sftp` and `scp`
against a temporary folder and checks:

- running commands and their exit codes, and the interactive shell
- that an unknown user key is refused, and that the client notices a changed
  host key
- a 3 MB SFTP upload and download, compared byte for byte
- scp in both directions
- that paths can't climb above `/`
- a transfer that rekeys several times along the way
- that strict kex is in use

To try it by hand:

```sh
mkdir -p /tmp/sd && ./build/aurora-sshd-host -r /tmp/sd -a ~/.ssh/authorized_keys
ssh -p 2222 localhost
```

## Not done yet / not checked

- **Works on an Old 3DS** (0.1.2): logins, the shell, SFTP uploads and
  downloads. The protocol code is also tested against OpenSSH on a Mac,
  including under AddressSanitizer/UBSan and a fuzz pass with garbage input.
- **Downloads from the 3DS are slow (about 8 KB/s).** AuroraOS's Wi-Fi core
  cannot send a frame over 512 bytes: `wifi_cmd53` in `src/os/WiFi11.c`
  writes it in SDIO byte mode, whose length field is 9 bits. AuroraSSH works
  around it by sending 440 bytes at a time and waiting for each to be
  acknowledged. Uploads to the 3DS are not affected (about 50 KB/s). Once
  AuroraOS sends big frames in block mode, the workaround in `app/main.c`
  (`send_small`) can go.
- **AuroraOS socket support:** the AuroraOS README says the sockets have only
  been tested on a PC so far. Listening needs ARM11 core 127 or later.
- **Speed:** the app runs on the ARM9 (134 MHz), so a login takes a noticeable
  moment and transfers are limited by Wi-Fi and the 16 KB send ring.
- **Not supported:** RSA/ECDSA keys, port forwarding, agent forwarding, X11,
  SFTP symlinks, and setting file times or permissions (FAT has neither, so
  these requests succeed without doing anything).

## License

GPL-3.0, the same as AuroraOS, whose SDK runtime the app links (see
`LICENSE`). Monocypher in `third_party/monocypher` is BSD-2-Clause or CC0
(`third_party/monocypher/LICENCE.md`).
