#!/usr/bin/env bash
# Run the host defender against a real sshd and the real firewall.
# Needs root, nft, sshd and sshpass. Use a disposable host: this adds a user,
# listens on 127.0.0.1:2222 and replaces the nftables table "homefield".
set -euo pipefail
homefield=$(realpath "${1:?usage: scripts/test-defender.sh <homefield-binary>}")
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }
# Homefield never ends a session that it runs in, and the test sessions would
# share the login that started this script.
if [ -d /run/systemd/system ] && grep -q 'session-.*\.scope' /proc/self/cgroup; then
  exec systemd-run --quiet --pipe --wait --collect bash "$(realpath "$0")" "$homefield"
fi
if nft list table inet homefield >/dev/null 2>&1; then
  echo "this host already has a homefield table" >&2
  exit 2
fi
work=$(mktemp -d)
chmod 711 "$work" # The test user reads the decoy in it.
user=homefield-test
password=$(head -c 18 /dev/urandom | base64)
pids=()
finish() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  pkill -u "$user" 2>/dev/null || true
  nft delete table inet homefield 2>/dev/null || true
  userdel -r "$user" 2>/dev/null || true
  rm -rf "$work"
}
trap finish EXIT
fail() { echo "FAIL: $1" >&2; cat "$work/events" "$work/errors" >&2; exit 1; }

useradd -m -s /bin/sh "$user"
echo "$user:$password" | chpasswd
ssh-keygen -q -t ed25519 -N '' -f "$work/owner"
ssh-keygen -q -t ed25519 -N '' -f "$work/host"
printf '%s\n' "Port 2222" "ListenAddress 127.0.0.1" "HostKey $work/host" \
  "PasswordAuthentication yes" "KbdInteractiveAuthentication no" "UsePAM no" \
  "PidFile none" > "$work/sshd_config"
mkdir -p /run/sshd
: > "$work/auth.log"
: > "$work/events"
: > "$work/errors"
# sshd writes bare messages to stderr. Add the prefix that syslog would.
/usr/sbin/sshd -D -e -f "$work/sshd_config" 2> >(
  while IFS= read -r message; do
    printf '%s host sshd[1]: %s\n' "$(date '+%b %e %H:%M:%S')" "${message%$'\r'}"
  done >> "$work/auth.log"
) &
pids+=($!)

connect() { # address, user, password, command
  timeout 5 sshpass -p "$3" ssh -b "$1" -p 2222 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o ConnectTimeout=2 \
    -o NumberOfPasswordPrompts=1 "$2@127.0.0.1" "$4" >/dev/null 2>&1 </dev/null
}
enters() { connect "$1" "$user" "$password" true; }
guess() { for _ in 1 2 3 4 5; do connect "$1" root wrong true || true; done; }
wait_for() { # pattern
  for _ in $(seq 50); do
    if grep -q "$1" "$work/events"; then return; fi
    sleep 0.2
  done
  fail "no event matched $1"
}

attacker=127.0.0.5 second=127.0.0.6 kept=127.0.0.7 intruder=127.0.0.8 admin=127.0.0.9 bastion=127.0.0.10 jump=127.0.0.11
"$homefield" up "$work/homefield" --key "$work/owner" --log "$work/auth.log" --keep "$kept" --internal "$bastion/32" --internal "$jump" --decoy "$work/backup.env" --yes
"$homefield" defend "$work/homefield" >> "$work/events" 2>> "$work/errors" &
defender=$!
pids+=("$defender")
for _ in $(seq 50); do grep -q defending "$work/errors" && break; sleep 0.1; done

enters "$attacker" || fail "the attacker could not log in before the test"
# Each session starts its own copy of sleep in the background. Its process name
# tells it from the commands that mention it. A killed process that its parent has
# not collected yet does not count.
tool() { ps -u "$user" -o stat=,comm= | grep -q "^[^Z].* tool-$1\$"; }
open_session() { # address, output
  cp "$(command -v sleep)" "/home/$user/tool-$1"
  timeout 60 sshpass -p "$password" ssh -b "$1" -p 2222 \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no \
    "$user@127.0.0.1" "/home/$user/tool-$1 60 & while :; do echo open; sleep 0.2; done" \
    > "$2" 2>/dev/null </dev/null &
  pids+=($!)
  for _ in $(seq 50); do [ -s "$2" ] && tool "$1" && return; sleep 0.1; done
  fail "the session from $1 or its background process did not start"
}
open_session "$attacker" "$work/session"

guess "$attacker"
wait_for "\"blocked\",\"address\":\"$attacker\".*\"verified\":true"
sleep 0.5
before=$(wc -l < "$work/session")
! enters "$attacker" || fail "a blocked address got in with the right password"
[ "$(wc -l < "$work/session")" = "$before" ] || fail "the open session still works"
echo "ok: the address is blocked and its open session is cut off"
enters "$admin" || fail "another address was locked out"
echo "ok: another address still gets in"

guess "$kept"
wait_for "\"held\",\"address\":\"$kept\",\"action\":\"block_ip\",\"outcome\":\"require_approval\""
enters "$kept" || fail "the kept address was blocked"
echo "ok: the kept address is left alone"

"$homefield" undo "$work/homefield" "$attacker" > /dev/null
enters "$attacker" || fail "undo did not let the address back in"
echo "ok: undo lifts the block while the defender runs"

guess "$second"
wait_for "\"blocked\",\"address\":\"$second\""
kill -9 "$defender"
! enters "$second" || fail "the block ended with the defender"
"$homefield" defend "$work/homefield" >> "$work/events" 2>> "$work/errors" &
pids+=($!)
sleep 1
! enters "$second" || fail "the block did not survive a restart"
echo "ok: a block outlives a crash and a restart"

open_session "$admin" "$work/admin"
open_session "$intruder" "$work/intruder"
. "$work/backup.env"
start=$(date +%s%N)
connect "$intruder" "$BACKUP_SSH_USER" "$BACKUP_SSH_PASSWORD" true || true
wait_for "\"blocked\",\"address\":\"$intruder\""
wait_for "\"sessions_ended\",\"address\":\"$intruder\",\"action\":\"end_sessions\",\"verified\":true"
echo "ok: one use of the decoy is answered in $((($(date +%s%N) - start) / 1000000)) ms"
! tool "$intruder" || fail "the intruder's background process survived"
tool "$admin" || fail "the administrator's background process was killed"
before=$(wc -l < "$work/admin")
sleep 1
[ "$(wc -l < "$work/admin")" -gt "$before" ] || fail "the administrator's session stopped"
enters "$admin" || fail "the SSH server no longer accepts logins"
echo "ok: the intruder's session and processes are gone, and the administrator's continue"

open_session "$bastion" "$work/bastion"
connect "$bastion" "$BACKUP_SSH_USER" "$BACKUP_SSH_PASSWORD" true || true
wait_for "\"blocked\",\"address\":\"$bastion\""
wait_for "\"held\",\"address\":\"$bastion\",\"action\":\"end_sessions\",\"outcome\":\"require_approval\""
tool "$bastion" || fail "a program started from an internal address was killed"
"$homefield" undo "$work/homefield" "$bastion" > /dev/null
before=$(wc -l < "$work/bastion")
sleep 3
[ "$(wc -l < "$work/bastion")" -gt "$before" ] || fail "the internal session did not resume after undo"
echo "ok: an internal address is blocked, and its sessions survive"

# Two people come from the same machine. One of them reads the decoy first.
open_session "$jump" "$work/colleague"
cp "$(command -v sleep)" "/home/$user/tool-reader"
timeout 60 sshpass -p "$password" ssh -b "$jump" -p 2222 \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no \
  "$user@127.0.0.1" "cat $work/backup.env; exec /home/$user/tool-reader 50" > "$work/reader" 2>/dev/null </dev/null &
pids+=($!)
for _ in $(seq 50); do grep -q PASSWORD "$work/reader" && break; sleep 0.1; done
grep -q PASSWORD "$work/reader" || fail "the decoy could not be read while it is watched"
tool reader || fail "the reader's session is not open"
connect "$jump" "$BACKUP_SSH_USER" "$BACKUP_SSH_PASSWORD" true || true
wait_for "\"sessions_ended\",\"address\":\"$jump\",\"action\":\"end_decoy_session\",\"verified\":true"
wait_for "\"held\",\"address\":\"$jump\",\"action\":\"end_sessions\""
! tool reader || fail "the reader's session survived"
tool "$jump" || fail "a colleague's session from the same address was ended"
echo "ok: only the session that read the decoy is ended"
