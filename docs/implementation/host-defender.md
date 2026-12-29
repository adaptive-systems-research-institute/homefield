# Host defender

The host defender protects one Linux host from SSH password guessing and known kernel exploits. It is built on Linux only. It is part of the first two slices in the [roadmap](../roadmap.md). No model takes part.

```sh
sudo homefield up /var/lib/homefield --key ~/.ssh/id_ed25519
sudo homefield defend /var/lib/homefield
sudo homefield shield /var/lib/homefield CVE-2026-31431
sudo homefield undo /var/lib/homefield 192.0.2.4
sudo homefield undo /var/lib/homefield CVE-2026-31431
```

`up` shows what the defender will do, asks once, and signs the starting policy with your SSH key through `ssh-keygen`. Homefield never reads the private key. If you run it over SSH, it adds the address you connect from to the kept addresses. Add others with `--keep`, and name a log with `--log` if yours is not `/var/log/auth.log` or `/var/log/secure`.

`defend` runs in the foreground and prints one JSON line for each event.

`homefield undo` is the owner's own direct action. The specification lets a person end an action directly without going through the Cedar gate, so an active pause cannot stop the owner from lifting a block or removing a shield. The Cedar gate still decides every action Homefield takes on its own.

## SSH brute-force blocking

1. The defender follows the SSH log. Five failed logins from one address within 10 minutes raise an `auth.bruteforce` finding.
2. The Cedar gate decides on a `block_ip` request. It allows the block, holds it for a person or refuses it. The defender has no other way to act.
3. An allowed block adds the address to a set in the nftables table `inet homefield`. The kernel then drops all traffic from it, including sessions that are already open.
4. The defender reads the rule back from the kernel and records the result in the ledger.
5. The block ends after 10 minutes, or earlier with `undo`.

The host's own addresses, loopback included, are always kept. A block on a kept address needs approval, and so does every block after the 30th in an hour. The defender reports these as `held` and does nothing. It does not yet carry out a held block after an approval.

If the defender stops, its blocks stay in the kernel. When it starts again it records any block that it had not recorded yet, and ends those whose time is up. While it is stopped, nothing ends a block.

## Kernel exploit shields

A kernel shield loads a small reviewed eBPF program from Homefield's embedded catalog (`src/defend/shields/`, adapted from [Shirudo](https://github.com/shirudo-dev/shirudo) under its BSD-2-Clause license) that refuses the single kernel operation a known vulnerability depends on, until the vendor kernel patch is installed.

The first catalog covers **Copy Fail (`CVE-2026-31431`)**:

- `copy-fail-splice` (Linux 6.5 and later): refuses only zero-copy splices (`MSG_SPLICE_PAGES`) into `AF_ALG` sockets. Ordinary copying `AF_ALG` crypto sockets keep working.
- `copy-fail-sockets` (kernels before 6.5): refuses every new `AF_ALG` socket.

Inspect the catalog or probe the kernel harmlessly without loading anything:

```sh
sudo homefield shield /var/lib/homefield --list
sudo homefield shield /var/lib/homefield --probe CVE-2026-31431
sudo homefield shield /var/lib/homefield CVE-2026-31431
```

### What happens

1. Homefield resolves the reviewed shield from its catalog (picking `copy-fail-splice` on Linux 6.5+ or `copy-fail-sockets` on older kernels when given `CVE-2026-31431`) and raises a `kernel.vulnerability` finding.
2. The Cedar gate decides on a `load_shield` request against `host:local`. It allows the shield with a 24-hour lease, holds it for a person (when paused or past 10 shields in an hour), or refuses it.
3. The actuator selects the attachment method:
   - **Standard (`lsm/<hook>`):** used when `bpf` is listed in `/sys/kernel/security/lsm`.
   - **Substitute (`fmod_ret/security_<hook>`):** used as a stopgap when BPF LSM is built in but off, so protection works without a reboot. Homefield reports an advisory recommending adding `bpf` to the kernel's `lsm=` boot parameter for the next reboot.
4. Homefield writes a receipt, loads and pins the eBPF link under `/sys/fs/bpf/homefield/`, and runs a harmless probe (creating an `AF_ALG` SHA-256 hash socket and splicing 16 bytes from a pipe). A shield can load without error and have no effect when BPF LSM is off, so Homefield trusts only the probe: if the probe is not refused, it immediately removes the shield and reports failure.
5. The shield is removed when its lease expires (while `homefield defend` is running) or earlier with `homefield undo <dir> <shield|cve>`. Because bpffs pins vanish across a reboot, `homefield defend` rechecks authorization through the Cedar gate on startup before reapplying any still-active shield, and verifies each with the probe.

## Limits

### SSH blocking
- It reads log files. A host that keeps SSH logs only in the systemd journal is not supported yet.
- A local user who can write to the system log can forge failures and have an address blocked. Kept addresses are safe from this.
- It counts addresses, so guessing spread over many addresses stays below the threshold.
- If the defender is suspended for more than a minute, it skips the log lines written in between.
- `undo` works during a pause, because you end the block yourself and no agent asks for it.
- After an `undo`, the same address is blocked again if it fails five more times.
- It does not end a session on the host or disable a stolen credential. The block stops the attacker from using the session from that address.

### Kernel shields
- An attacker who is already root can remove a shield. Intruder removal covers that case.
- Some kernel bugs do not pass through a hook and cannot be shielded this way.
- The broad `copy-fail-sockets` shield disables the kernel's `AF_ALG` crypto socket interface while in force.
- `fmod_ret` is weaker than BPF LSM, because the kernel can sometimes skip it and an attacker may be able to cause that. Enable `bpf` in the kernel `lsm=` boot setting on the next reboot.
- Requires `/sys/kernel/btf/vmlinux` and mounted bpffs at `/sys/fs/bpf`. TPM sealing and on-the-fly model-generated shields are not part of this version.

## Tests

Unit tests in `src/defend` replace `nft` and the kernel BPF/probe layer with stand-ins, and `src/actuation/adapters/shield` tests ELF/BTF parsing and CO-RE relocation against the embedded shield objects.

`scripts/test-defender.sh` exercises SSH blocking against a real `sshd` and `nftables`, and `scripts/test-shield.sh` exercises the shield actuator against a real Linux kernel. Run them as root on a disposable host:

```sh
cargo build --locked --no-default-features
sudo scripts/test-defender.sh target/debug/homefield
sudo scripts/test-shield.sh target/debug/homefield
```
