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
- **Pairing:** a new computer adds its own key by typing a 6-digit code
  shown on the 3DS, so there is no need to copy `authorized_keys` by hand.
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
| `app/main.c` | the AuroraOS app: Wi-Fi, port 22, entropy |
| `app/ui.c`, `src/uitext.c` | the screens, and the activity list's plain-words lines |
| `tools/mkicon.py`, `icon/` | the app's icon (`make app` puts it in the app), and a 48 x 48 PNG for aShop |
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
AuroraSSH uses a few of AuroraOS's own headers (its `include/` folder) to
leave the Wi-Fi network when it quits, which the SDK has no call for.

## Setting it up

1. Start AuroraSSH from the Home Menu. It joins the saved Wi-Fi network,
   generates its host key, and creates its data folder
   `SD:/Aurora/Apps/C/AuroraSSH/`.
2. If you don't have a key yet, run `ssh-keygen -t ed25519` on your computer
   (RSA and ECDSA keys are skipped).
3. Connect using the address shown on the top screen:

   ```sh
   ssh user@192.168.1.20
   ```

   The first time, compare the fingerprint `ssh` shows with the one on the
   top screen. Any user name works; the key is what's checked.
4. `ssh` asks for a pairing code. Type the 6 digits shown on the top screen.
   Your key is saved, and from then on you sign in without a code:

   ```sh
   sftp user@192.168.1.20
   scp photo.png user@192.168.1.20:/Pictures/
   ```

### Pairing

While no key is saved, pairing is on and the code stays on the top screen
until the first key is added. To add another computer later, press **Y**:
pairing stays on for 5 minutes (press Y again to stop it). Before it asks for
the code, the server checks that the computer holds the private key it
offers, so only that key can be paired. After three wrong codes a new one is
shown. Paired keys are added to
`SD:/Aurora/Apps/C/AuroraSSH/authorized_keys`, one `ssh-ed25519 AAAA...` line
per key, and you can still edit that file by hand.

On the console, the top screen shows how to connect, the host key, and the
session: who is connected, for how long, and a graph of the speed over the
last 24 seconds. The bottom screen lists what happens in plain words, each
with an icon (sign-ins, pairings, downloads, uploads, commands), with each
finished file's size; the full log is in
`SD:/Aurora/Apps/C/AuroraSSH/log.txt`. Y pairs, SELECT clears the list,
START quits.

## Testing on a computer

```sh
make test
```

`make test` builds the PC version, runs the unit tests, and then runs
`tests/test_openssh.sh`. That script uses your `ssh`, `sftp` and `scp`
against a temporary folder and checks:

- running commands and their exit codes, and the interactive shell
- pairing: a wrong code is refused, the right code saves the key, the saved
  key then works on its own, and there is no pairing when it is off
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

- **Works on an Old 3DS** (0.1.6, AuroraOS Beta 9): logins, pairing, the shell,
  SFTP uploads and downloads, at about 100 KB/s both ways. The protocol code is also tested against OpenSSH on a Mac,
  including under AddressSanitizer/UBSan and a fuzz pass with garbage input.
- **Update AuroraOS for fast downloads.** Before core 156 (AuroraOS Beta 8
  and older), the Wi-Fi core could not send a frame over 512 bytes
  ([TeamAuroraOS/AuroraOS#58](https://github.com/TeamAuroraOS/AuroraOS/issues/58),
  fixed by [#59](https://github.com/TeamAuroraOS/AuroraOS/pull/59)). On those
  cores AuroraSSH still sends 440 bytes at a time, so downloads from the 3DS
  run at about 7 KB/s; on core 156 and later it sends whole.
- **Leaves Wi-Fi when it quits.** AuroraOS keeps the network joined from one
  app to the next, and on what an earlier run left the 3DS could end up
  taking packets in but sending none, so AuroraSSH looked ready but nothing
  could connect until the console was restarted. Since 0.1.6 AuroraSSH leaves
  the network as it quits (START, HOME or an error), and the next app joins
  from the start. Another app that crashes with the network up is not
  covered; restart the console if AuroraSSH stops answering after one.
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
