#!/usr/bin/env bash
# Exercise the kernel shield actuator against a real Linux kernel.
# Needs root, /sys/kernel/btf/vmlinux, mounted bpffs at /sys/fs/bpf, and
# AF_ALG support (modprobe af_alg algif_hash sha256_generic if built as modules).
# Use a disposable Ubuntu 22.04 or 24.04 host.
set -euo pipefail
homefield=$(realpath "${1:?usage: scripts/test-shield.sh <homefield-binary>}")
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }
work=$(mktemp -d)
pids=()
finish() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  rm -f /sys/fs/bpf/homefield/copy-fail-splice /sys/fs/bpf/homefield/copy-fail-sockets 2>/dev/null || true
  rm -rf "$work"
}
trap finish EXIT
fail() { echo "FAIL: $1" >&2; cat "$work/out" "$work/err" 2>/dev/null >&2 || true; exit 1; }

ssh-keygen -q -t ed25519 -N '' -f "$work/owner"
: > "$work/auth.log"
: > "$work/out"
: > "$work/err"

"$homefield" up "$work/homefield" --key "$work/owner" --log "$work/auth.log" --yes
"$homefield" shield "$work/homefield" --list > "$work/list"
grep -q "copy-fail-splice" "$work/list" || fail "catalog missing copy-fail-splice"
grep -q "copy-fail-sockets" "$work/list" || fail "catalog missing copy-fail-sockets"
echo "ok: catalog lists both reviewed Copy Fail shields"

probe_before=$("$homefield" shield "$work/homefield" --probe CVE-2026-31431)
echo "$probe_before" | grep -q '"status": "allowed"' \
  || fail "expected probe to be allowed before shielding, got: $probe_before"
echo "ok: probe is allowed before loading the shield"

loaded=$("$homefield" shield "$work/homefield" CVE-2026-31431)
echo "$loaded" | grep -q '"event":"shielded"' || fail "shield did not load: $loaded"
echo "$loaded" | grep -q '"verified":true' || fail "shield was not verified: $loaded"
echo "ok: Cedar gate approved and shield loaded ($loaded)"

probe_during=$("$homefield" shield "$work/homefield" --probe CVE-2026-31431)
echo "$probe_during" | grep -q '"status": "refused"' \
  || fail "expected probe to be refused while shielded, got: $probe_during"
echo "ok: harmless probe confirms the shielded operation is refused"

if echo "$loaded" | grep -q '"shield":"copy-fail-splice"'; then
  # Confirm ordinary copying AF_ALG use still works under the narrow shield.
  python3 - <<'PY' || fail "ordinary copying AF_ALG hash failed under narrow shield"
import socket, struct
s = socket.socket(38, socket.SOCK_SEQPACKET, 0)
s.bind(struct.pack("H14sII64s", 38, b"hash", 0, 0, b"sha256"))
op, _ = s.accept()
op.sendall(b"ordinary-copy-works")
assert len(op.recv(32)) == 32
op.close()
s.close()
PY
  echo "ok: ordinary copying AF_ALG crypto sockets still work under copy-fail-splice"
fi

"$homefield" undo "$work/homefield" CVE-2026-31431 > "$work/out"
grep -q '"result": "applied"' "$work/out" || fail "undo did not apply"
grep -q '"verified": true' "$work/out" || fail "undo did not verify"
probe_after=$("$homefield" shield "$work/homefield" --probe CVE-2026-31431)
echo "$probe_after" | grep -q '"status": "allowed"' \
  || fail "expected probe to be allowed after undo, got: $probe_after"
echo "ok: undo removes the shield and restores normal behavior"

"$homefield" pause "$work/homefield" r-test-pause > /dev/null
held=$("$homefield" shield "$work/homefield" CVE-2026-31431)
echo "$held" | grep -q '"event":"shield_held"' || fail "pause did not hold shield: $held"
echo "ok: pause holds new shield requests without modifying the kernel"
