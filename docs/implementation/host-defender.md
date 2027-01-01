# Host defender

The host defender protects one Linux host from SSH password guessing and known kernel exploits, and removes an intruder who tries a decoy login. It is built on Linux only. It is part of the first two slices in the [roadmap](../roadmap.md). No model takes part.

```sh
sudo homefield up /var/lib/homefield --key ~/.ssh/id_ed25519
sudo homefield defend /var/lib/homefield
sudo homefield shield /var/lib/homefield CVE-2026-31431
sudo homefield undo /var/lib/homefield 192.0.2.4
sudo homefield undo /var/lib/homefield CVE-2026-31431
```

`up` shows what the defender will do, asks once, and signs the starting policy with your SSH key through `ssh-keygen`. Homefield never reads the private key. If you run it over SSH, it adds the address you connect from to the kept addresses. Add others with `--keep`, and name a log with `--log` if yours is not `/var/log/auth.log` or `/var/log/secure`.

Once the policy is signed, `up` also plants a decoy: an SSH user name and password in `/opt/backup.env`. Choose another file with `--decoy`, or leave it out with `--no-decoy`. If signing fails or you decline, no decoy is written and the defender does not start. The user does not exist, so the login opens nothing. Any account on the host can read the file. Running `up` again with `--no-decoy` stops watching for the login and leaves the file in place, and a later `up` uses the same file again.

`defend` runs in the foreground and prints one JSON line for each event.

`homefield undo` is the owner's own direct action. The specification lets a person end an action directly without going through the Cedar gate, so an active pause cannot stop the owner from lifting a block or removing a shield. The Cedar gate still decides every action Homefield takes on its own.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/host-defender-dark.png">
  <img alt="Five failed SSH logins from one address lead to a ten-minute block. One try of the decoy login leads to a block and to the end of that address's SSH sessions. When you name a vulnerability, a kernel shield is loaded for 24 hours. The gate decides each action, and undo ends a block or a shield early." src="../diagrams/host-defender-light.png">
</picture>

## SSH brute-force blocking

1. The defender follows the SSH log. Five failed logins from one address within 10 minutes raise an `auth.bruteforce` finding.
2. The Cedar gate decides on a `block_ip` request. It allows the block, holds it for a person or refuses it. The defender has no other way to act.
3. An allowed block adds the address to a set in the nftables table `inet homefield`. The kernel then drops all traffic from it, including sessions that are already open.
4. The defender reads the rule back from the kernel and records the result in the ledger.
5. The block ends after 10 minutes, or earlier with `undo`.

## The decoy

Nobody has a reason to use the decoy login. One attempt raises a `decoy.credential` finding, and the defender asks the gate for two actions:

1. `block_ip`, as above, so that the address cannot come back.
2. `end_sessions`, if the address has SSH sessions open. The gate allows it for an outside address. It stops every process of those sessions and then kills them. On a systemd host this includes processes that detached from the session, and those it started through `systemd-run --user` if the user has no other login open. Elsewhere, a process that detached itself survives.

Ending a session cannot be undone, and unsaved work in it is lost. The signed policy says so, and names the decoy tried from outside as the only finding on which the gate allows it without a person. If other people share that outside address, their sessions end too.

An internal address is different. A bastion or another machine in your network can carry the sessions of many people and services, and an intruder there could use the decoy to throw them all out. The attempt then raises `decoy.internal`. The address is still blocked for 10 minutes. Of its sessions, only one in which someone opened the decoy file is ended, with a request of its own, `end_decoy_session`. The others are reported as `held` and left open. Internal are the private IPv4 and IPv6 ranges, link-local addresses and `100.64.0.0/10`. If your network uses public addresses, name them with `--internal`, as in `--internal 203.0.113.0/24`. The block still cuts off every connection from the machine, so protect a bastion with `--keep` if you want neither.

To know who opened the file, the defender asks the kernel (`fanotify`) to hold each opening until it has noted the session, which takes a moment, and then lets it through. Opening the file alone leads to nothing, so a backup or a search that reads it does no harm unless someone at the same address also tries the login.

## Approval and recovery

The host's own addresses, loopback included, are always kept. Any action against a kept address needs approval. So does every block or ended session after the 30th of its kind in an hour, and every shield after the 10th. The defender reports these as `held` and does nothing. It does not yet carry out a held action after an approval.

If the defender stops, its blocks stay in the kernel. When it starts again it records any block that it had not recorded yet, and ends those whose time is up. While it is stopped, nothing ends a block. If it stops while it is ending a session, it asks the gate again when it starts and ends what is left of that session.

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
- It does not disable a stolen credential. After the block ends, an intruder with a working password or key can log in again.
- An intruder on an internal machine who learned the decoy login in another way, or before the defender started, keeps their session here. So does one whose process had left the session before it opened the file, on a host without systemd.
- On a systemd host, all logins of one user share the manager behind `systemd-run --user`. While that user has a login open from another address, what the manager started is left running, because it may belong to the other login. A service that ran before the intruder logged in is also left alone. Ending the manager itself makes `systemctl` list `user@<uid>.service` as failed until that user logs in again.
- An ended session can leave work behind that starts later: a cron job, a user service that restarts itself, or a program from an earlier login.
- Someone who tries the decoy from the host itself is reported and not removed, because the attempt comes from the host's own address. Process events will cover it.
- Someone who knows the decoy login can get an address they connect from blocked, and nobody else's.

### Kernel shields
- An attacker who is already root can remove a shield. Intruder removal covers that case.
- Some kernel bugs do not pass through a hook and cannot be shielded this way.
- The broad `copy-fail-sockets` shield disables the kernel's `AF_ALG` crypto socket interface while in force.
- `fmod_ret` is weaker than BPF LSM, because the kernel can sometimes skip it and an attacker may be able to cause that. Enable `bpf` in the kernel `lsm=` boot setting on the next reboot.
- Requires `/sys/kernel/btf/vmlinux` and mounted bpffs at `/sys/fs/bpf`. TPM sealing and on-the-fly model-generated shields are not part of this version.

## Tests

Unit tests in `src/defend` replace `nft` and the kernel BPF/probe layer with stand-ins, and `src/actuation/adapters/shield` tests ELF/BTF parsing and CO-RE relocation against the embedded shield objects.

`scripts/test-defender.sh` exercises SSH blocking against a real `sshd` and `nftables`, and `scripts/test-shield.sh` exercises the shield actuator against a real Linux kernel. CI runs neither, because both need root. Run them on a disposable host:

```sh
cargo build --locked --no-default-features
sudo scripts/test-defender.sh target/debug/homefield
sudo scripts/test-shield.sh target/debug/homefield
```
