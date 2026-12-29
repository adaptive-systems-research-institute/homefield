# Host defender

The host defender protects one Linux host from SSH password guessing, and removes an intruder who tries a decoy login. It is built on Linux only. It is the first part of the first slice in the [roadmap](../roadmap.md). No model takes part.

```sh
sudo homefield up /var/lib/homefield --key ~/.ssh/id_ed25519
sudo homefield defend /var/lib/homefield
sudo homefield undo /var/lib/homefield 192.0.2.4
```

`up` shows what the defender will do, asks once, and signs the starting policy with your SSH key through `ssh-keygen`. Homefield never reads the private key. If you run it over SSH, it adds the address you connect from to the kept addresses. Add others with `--keep`, and name a log with `--log` if yours is not `/var/log/auth.log` or `/var/log/secure`.

`up` also plants a decoy: an SSH user name and password in `/opt/backup.env`. Choose another file with `--decoy`, or leave it out with `--no-decoy`. The user does not exist, so the login opens nothing. Any account on the host can read the file.

`defend` runs in the foreground and prints one JSON line for each event.

## What happens

1. The defender follows the SSH log. Five failed logins from one address within 10 minutes raise an `auth.bruteforce` finding.
2. The Cedar gate decides on a `block_ip` request. It allows the block, holds it for a person or refuses it. The defender has no other way to act.
3. An allowed block adds the address to a set in the nftables table `inet homefield`. The kernel then drops all traffic from it, including sessions that are already open.
4. The defender reads the rule back from the kernel and records the result in the ledger.
5. The block ends after 10 minutes, or earlier with `undo`.

## The decoy

Nobody has a reason to use the decoy login. One attempt raises a `decoy.credential` finding, and the defender asks the gate for two actions:

1. `block_ip`, as above, so that the address cannot come back.
2. `end_sessions`, if the address has SSH sessions open. It stops every process of those sessions and then kills them. On a systemd host this includes processes that detached from the session. Elsewhere, a process that detached itself survives.

Ending a session cannot be undone, and unsaved work in it is lost. The signed policy says so, and names the decoy as the only finding on which the gate allows it without a person. If other people share the intruder's address, their sessions end too.

## Approval and recovery

The host's own addresses, loopback included, are always kept. Any action against a kept address needs approval, and so does every action of one type after the 30th in an hour. The defender reports these as `held` and does nothing. It does not yet carry out a held action after an approval.

If the defender stops, its blocks stay in the kernel. When it starts again it records any block that it had not recorded yet, and ends those whose time is up. While it is stopped, nothing ends a block.

## Limits

- It reads log files. A host that keeps SSH logs only in the systemd journal is not supported yet.
- A local user who can write to the system log can forge failures and have an address blocked. Kept addresses are safe from this.
- It counts addresses, so guessing spread over many addresses stays below the threshold.
- If the defender is suspended for more than a minute, it skips the log lines written in between.
- `undo` works during a pause, because you end the block yourself and no agent asks for it.
- After an `undo`, the same address is blocked again if it fails five more times.
- It does not disable a stolen credential. After the block ends, an intruder with a working password or key can log in again.
- Someone who tries the decoy from the host itself is reported and not removed, because the attempt comes from the host's own address. Reading the file raises nothing. Process events will cover both.
- Someone who knows the decoy login can get an address they connect from blocked, and nobody else's.

## Tests

Unit tests in `src/defend` replace `nft` with a stand-in. `scripts/test-defender.sh` uses a real sshd and the real firewall. Run it as root on a disposable host:

```sh
cargo build --locked --no-default-features
sudo scripts/test-defender.sh target/debug/homefield
```
