#!/bin/sh
# Runs the PC build of AuroraSSH and talks to it with OpenSSH's ssh, sftp and
# scp. Uses a temporary folder; needs nothing but OpenSSH and a C compiler.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BIN="$HERE/build/aurora-sshd-host"
PORT=${PORT:-22922}
T=$(mktemp -d "${TMPDIR:-/tmp}/aurorassh.XXXXXX")
trap 'kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
mkdir -p "$T/root/Aurora" "$T/root/notes"
echo "hello from the card" > "$T/root/notes/readme.txt"

ssh-keygen -q -t ed25519 -N '' -C tester -f "$T/id" >/dev/null
ssh-keygen -q -t ed25519 -N '' -C stranger -f "$T/other" >/dev/null
cp "$T/id.pub" "$T/authorized_keys"

"$BIN" -p "$PORT" -r "$T/root" -k "$T/hostkey" -a "$T/authorized_keys" 2>"$T/server.log" &
SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -f "$T/hostkey.pub" ] && break; sleep 0.2; done
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 "$T/hostkey.pub")" > "$T/known_hosts"

OPTS="-F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$T/known_hosts -o LogLevel=ERROR"
SSH="ssh $OPTS -p $PORT -i $T/id tester@127.0.0.1"
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; [ $# -gt 1 ] && printf '%s\n' "$2" | sed 's/^/     /'; }

out=$($SSH 'echo hello world' 2>&1)
[ "$out" = "hello world" ] && ok "exec echo" || bad "exec echo" "$out"

out=$($SSH 'cat /notes/readme.txt' 2>&1)
[ "$out" = "hello from the card" ] && ok "exec cat" || bad "exec cat" "$out"

$SSH 'nosuchcommand' >/dev/null 2>&1; rc=$?
[ $rc -eq 127 ] && ok "exit status 127 for unknown command" || bad "exit status" "got $rc"

out=$($SSH 'ls /' 2>&1)
printf '%s' "$out" | grep -q '^notes/$' && ok "exec ls" || bad "exec ls" "$out"

out=$(ssh $OPTS -p $PORT -i $T/other tester@127.0.0.1 'echo in' 2>&1); rc=$?
[ $rc -ne 0 ] && ! printf '%s' "$out" | grep -q '^in$' && ok "unknown key refused" || bad "unknown key refused" "$out"

echo "[127.0.0.1]:$PORT ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ" > "$T/wrong_hosts"
out=$(ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$T/wrong_hosts -p $PORT -i $T/id tester@127.0.0.1 true 2>&1); rc=$?
[ $rc -ne 0 ] && ok "client notices a different host key" || bad "host key check" "$out"

# Interactive shell with a terminal.
out=$(printf 'cd notes\npwd\nls\nexit\n' | $SSH -tt 2>&1 | tr -d '\r')
printf '%s' "$out" | grep -q '^/notes$' && printf '%s' "$out" | grep -q 'readme.txt' && ok "interactive shell (pty)" || bad "interactive shell (pty)" "$out"

# SFTP: upload, download, compare; folders, rename, remove.
head -c 3000000 /dev/urandom > "$T/big.bin"
cat > "$T/batch" <<EOF
mkdir /up
cd /up
put $T/big.bin big.bin
ls -l
rename big.bin moved.bin
get moved.bin $T/back.bin
put $T/id.pub key.pub
rm key.pub
EOF
out=$(sftp $OPTS -P $PORT -i $T/id -b "$T/batch" tester@127.0.0.1 2>&1); rc=$?
[ $rc -eq 0 ] && ok "sftp batch" || bad "sftp batch" "$out"
cmp -s "$T/big.bin" "$T/back.bin" && ok "sftp 3 MB round trip intact" || bad "sftp round trip"
cmp -s "$T/big.bin" "$T/root/up/moved.bin" && ok "file on the card intact" || bad "file on card"
grep -q 'transfer up /up/big.bin 3000000/0 done' "$T/server.log" &&
  grep -q 'transfer down /up/moved.bin 3000000/3000000 done' "$T/server.log" &&
  ok "transfer progress reported" || bad "transfer progress" "$(grep transfer "$T/server.log")"
[ ! -e "$T/root/up/key.pub" ] && ok "sftp rm" || bad "sftp rm"

# scp (OpenSSH 9+ uses SFTP underneath).
echo "scp payload" > "$T/small.txt"
scp $OPTS -P $PORT -i $T/id "$T/small.txt" tester@127.0.0.1:/notes/ >/dev/null 2>&1 &&
  cmp -s "$T/small.txt" "$T/root/notes/small.txt" && ok "scp upload" || bad "scp upload"
scp $OPTS -P $PORT -i $T/id tester@127.0.0.1:/notes/readme.txt "$T/r.txt" >/dev/null 2>&1 &&
  cmp -s "$T/root/notes/readme.txt" "$T/r.txt" && ok "scp download" || bad "scp download"

# Escaping the root must not work.
out=$($SSH 'cat ../../../../etc/hosts' 2>&1)
printf '%s' "$out" | grep -q 'localhost' && bad "root escape" "$out" || ok "cannot climb above /"

# Rekeying mid-transfer (every 256 KB here).
out=$(sftp $OPTS -o RekeyLimit=256K -P $PORT -i $T/id -b - tester@127.0.0.1 2>&1 <<EOF
get /up/moved.bin $T/rekeyed.bin
EOF
)
n=$(grep -c 'keys renewed' "$T/server.log")
cmp -s "$T/big.bin" "$T/rekeyed.bin" && [ "$n" -ge 5 ] && ok "transfer across $n rekeys" || bad "rekey ($n rekeys)" "$out"
grep -q 'keys exchanged (strict)' "$T/server.log" && ok "strict kex (Terrapin fix) in use" || bad "strict kex"

# Shell commands that write.
$SSH 'mkdir -p /a/b/c' && $SSH 'echo some text > /a/b/c/f.txt' && $SSH 'cp /a/b/c/f.txt /a/g.txt' >/dev/null 2>&1
[ "$(cat "$T/root/a/g.txt" 2>/dev/null)" = "some text" ] && ok "mkdir -p, echo >, cp" || bad "mkdir/echo/cp"
$SSH 'rm -r /a' >/dev/null 2>&1; [ ! -e "$T/root/a" ] && ok "rm -r" || bad "rm -r"
$SSH 'rm -r /' >/dev/null 2>&1; [ -d "$T/root/notes" ] && ok "rm -r / refused" || bad "rm -r / refused"

# Pairing: a second server with a code, and a keys file of its own. A new key
# is added only with the right code, and then works without one.
cp "$T/id.pub" "$T/keys2"
PPORT=$((PORT + 1))
"$BIN" -p "$PPORT" -r "$T/root" -k "$T/hostkey" -a "$T/keys2" -P 482915 2>"$T/pair.log" &
SRV2=$!
trap 'kill $SRV $SRV2 2>/dev/null; rm -rf "$T"' EXIT
sleep 0.5
echo "[127.0.0.1]:$PPORT $(cut -d' ' -f1,2 "$T/hostkey.pub")" >> "$T/known_hosts"
printf '#!/bin/sh\necho 111111\n' > "$T/wrong"; printf '#!/bin/sh\necho 482915\n' > "$T/right"
chmod +x "$T/wrong" "$T/right"
POPTS="-F /dev/null -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$T/known_hosts -o LogLevel=ERROR -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=publickey,keyboard-interactive"
out=$(SSH_ASKPASS="$T/wrong" SSH_ASKPASS_REQUIRE=force ssh $POPTS -p $PPORT -i "$T/other" stranger@127.0.0.1 'echo in' </dev/null 2>&1)
! printf '%s' "$out" | grep -q '^in$' && ! grep -q stranger "$T/keys2" && ok "pairing: wrong code refused" || bad "pairing wrong code" "$out"
out=$(SSH_ASKPASS="$T/right" SSH_ASKPASS_REQUIRE=force ssh $POPTS -p $PPORT -i "$T/other" stranger@127.0.0.1 'echo in' </dev/null 2>/dev/null)
[ "$out" = "in" ] && grep -q "^ssh-ed25519 $(cut -d' ' -f2 "$T/other.pub") stranger@127.0.0.1 paired" "$T/keys2" &&
  ok "pairing: right code signs in and saves the key" || bad "pairing right code" "$out
$(cat "$T/keys2")"
out=$(ssh $OPTS -p $PPORT -i "$T/other" stranger@127.0.0.1 'echo in' 2>&1)
[ "$out" = "in" ] && ok "pairing: the paired key works on its own" || bad "paired key" "$out"
out=$(SSH_ASKPASS="$T/right" SSH_ASKPASS_REQUIRE=force ssh $POPTS -p $PORT -i "$T/other" stranger@127.0.0.1 'echo in' </dev/null 2>&1)
[ "$out" != "in" ] && ! grep -q stranger "$T/authorized_keys" && ok "no pairing without a code" || bad "pairing closed" "$out"

echo
echo "$pass passed, $fail failed"
if [ $fail -ne 0 ]; then echo "--- server log ---"; tail -40 "$T/server.log"; echo "--- pairing log ---"; tail -20 "$T/pair.log"; fi
[ $fail -eq 0 ]
