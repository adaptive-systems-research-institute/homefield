use std::{
    fs::OpenOptions, io::Write, os::unix::fs::PermissionsExt, path::PathBuf, process::Command,
};

use tempfile::TempDir;

use super::*;
use crate::cli::defend::{open, up};

const KEPT: &str = "192.0.2.200";

struct Host {
    dir: TempDir,
    root: PathBuf,
    now: DateTime<Utc>,
}

impl Host {
    fn new() -> (Self, Defender) {
        let host = Self::unsigned();
        host.up().unwrap();
        let defender = Defender::open(&host.root).unwrap();
        let now = crate::cli::now();
        (Self { now, ..host }, defender)
    }

    fn up(&self) -> Result<(), Box<dyn std::error::Error>> {
        let path = |name: &str| self.dir.path().join(name).into();
        let args = [
            "--key".into(),
            path("owner"),
            "--log".into(),
            path("auth.log"),
            "--keep".into(),
            KEPT.into(),
            "--decoy".into(),
            path("decoy.env"),
            "--yes".into(),
        ];
        up(&self.root, &args)
    }

    fn unsigned() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let nft = dir.path().join("nft");
        fs::write(&nft, include_str!("nft-stand-in.py")).unwrap();
        fs::set_permissions(&nft, fs::Permissions::from_mode(0o755)).unwrap();
        firewall::PROGRAM.set(nft);
        let key = dir.path().join("owner");
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(made.success());
        let log = dir.path().join("auth.log");
        fs::write(&log, "").unwrap();
        let root = dir.path().join("homefield");
        let now = crate::cli::now();
        Self { dir, root, now }
    }

    fn fail_logins(&self, address: &str, times: usize) {
        let mut log = OpenOptions::new()
            .append(true)
            .open(self.dir.path().join("auth.log"))
            .unwrap();
        for _ in 0..times {
            writeln!(
                log,
                "Dec 29 04:30:00 host sshd[1]: Failed password for root from {address} port 22 ssh2"
            )
            .unwrap();
        }
    }

    fn tick(&self, defender: &mut Defender, now: DateTime<Utc>) -> Vec<Event> {
        defender.tick(|| now, || open(&self.root)).unwrap()
    }

    fn blocked(&self, address: &str) -> bool {
        firewall(&self.root)
            .unwrap()
            .read(address.parse().unwrap())
            .unwrap()
            .is_some()
    }
}

fn is_block(event: &Event) -> bool {
    matches!(event, Event::Blocked { verified, .. } if *verified == true)
}

#[test]
fn blocks_an_address_until_its_lease_ends() {
    let (host, mut defender) = Host::new();
    host.fail_logins("192.0.2.4", 4);
    assert!(host.tick(&mut defender, host.now).is_empty());
    assert!(!host.blocked("192.0.2.4"));

    host.fail_logins("192.0.2.4", 1);
    let events = host.tick(&mut defender, host.now);
    assert!(events.len() == 1 && is_block(&events[0]), "{events:?}");
    assert!(host.blocked("192.0.2.4"));

    let early = host.now + Duration::minutes(9);
    assert!(host.tick(&mut defender, early).is_empty());
    // A defender that starts again still knows when the lease ends.
    let mut defender = Defender::open(&host.root).unwrap();
    assert!(host.tick(&mut defender, early).is_empty());
    let events = host.tick(&mut defender, host.now + Duration::minutes(11));
    assert!(
        matches!(&events[..], [Event::Released { address, result }]
            if address == "192.0.2.4" && *result == "applied"),
        "{events:?}"
    );
    assert!(!host.blocked("192.0.2.4"));
}

#[test]
fn releases_an_address_that_the_map_names() {
    let (host, mut defender) = Host::new();
    assert!(host.tick(&mut defender, host.now).is_empty());
    let now = host.now + Duration::seconds(1);
    let mut inventory = defender.settings.inventory(now).unwrap();
    let assets = inventory["assets"].as_array_mut().unwrap();
    let mut known = assets
        .iter()
        .find(|asset| asset["type"] == "outside_address")
        .unwrap()
        .clone();
    known["id"] = json!("outside_address:known");
    known["address"] = json!("192.0.2.4");
    known["criticality"] = json!(1);
    assets.push(known);
    EstateStore::open(host.root.join("estate"))
        .unwrap()
        .import(&inventory.to_string())
        .unwrap();
    host.fail_logins("192.0.2.4", 5);
    std::thread::sleep(std::time::Duration::from_secs(1));
    let events = host.tick(&mut defender, crate::cli::now());
    assert!(events.len() == 1 && is_block(&events[0]), "{events:?}");
    let events = host.tick(&mut defender, host.now + Duration::minutes(11));
    assert!(
        matches!(&events[..], [Event::Released { result, .. }] if *result == "applied"),
        "{events:?}"
    );
    assert!(!host.blocked("192.0.2.4"));
}

#[test]
fn does_not_treat_a_backlog_as_one_burst() {
    let (host, mut defender) = Host::new();
    assert!(host.tick(&mut defender, host.now).is_empty());
    host.fail_logins("192.0.2.4", 5);
    defender.read = Some(host.now - Duration::minutes(20));
    assert!(host.tick(&mut defender, host.now).is_empty());
    host.fail_logins("192.0.2.4", 5);
    assert!(is_block(&host.tick(&mut defender, host.now)[0]));
}

#[test]
fn never_blocks_a_kept_address() {
    let (host, mut defender) = Host::new();
    host.fail_logins(KEPT, 5);
    // The IPv4-mapped form is the same address.
    host.fail_logins(&format!("::ffff:{KEPT}"), 5);
    let events = host.tick(&mut defender, host.now);
    assert!(
        matches!(&events[..], [Event::Held { outcome, .. }] if *outcome == "require_approval"),
        "{events:?}"
    );
    assert!(!host.blocked(KEPT));
}

#[test]
fn never_blocks_the_host_itself() {
    let (host, mut defender) = Host::new();
    for address in ["127.0.0.1", "::1"] {
        host.fail_logins(address, 5);
        let events = host.tick(&mut defender, host.now);
        assert!(matches!(&events[..], [Event::Held { .. }]), "{events:?}");
        assert!(!host.blocked(address));
    }
}

#[test]
fn undo_lifts_only_a_block_in_force() {
    let (host, mut defender) = Host::new();
    host.fail_logins("2001:db8::4", 5);
    assert!(is_block(&host.tick(&mut defender, host.now)[0]));
    let mut store = open(&host.root).unwrap();
    let address = "2001:db8::4".parse().unwrap();
    let now = crate::cli::now();
    let end = undo(&host.root, &mut store, address, "person:owner", now).unwrap();
    assert_eq!(end.value()["result"], "applied");
    assert!(!host.blocked("2001:db8::4"));
    assert!(undo(&host.root, &mut store, address, "person:owner", now).is_err());
    drop(store);
    assert!(
        host.tick(&mut defender, host.now + Duration::minutes(11))
            .is_empty()
    );
}

#[test]
fn recovers_a_block_that_was_not_recorded() {
    let (host, mut defender) = Host::new();
    fs::write(host.dir.path().join("fail-after-change"), "").unwrap();
    host.fail_logins("192.0.2.4", 5);
    let events = host.tick(&mut defender, host.now);
    assert!(matches!(&events[..], [Event::Failed { .. }]), "{events:?}");
    assert!(host.blocked("192.0.2.4"));

    let mut defender = Defender::open(&host.root).unwrap();
    assert!(host.tick(&mut defender, host.now).is_empty());
    let events = host.tick(&mut defender, host.now + Duration::minutes(11));
    assert!(
        matches!(&events[..], [Event::Released { .. }]),
        "{events:?}"
    );
    assert!(!host.blocked("192.0.2.4"));
}

#[test]
fn a_pause_stops_new_blocks() {
    let (host, mut defender) = Host::new();
    open(&host.root)
        .unwrap()
        .restrict(
            "r-pause",
            json!({"pause_switch": true}),
            "component:local-owner-cli",
            crate::cli::now(),
        )
        .unwrap();
    host.fail_logins("192.0.2.4", 5);
    let events = host.tick(&mut defender, crate::cli::now());
    assert!(matches!(&events[..], [Event::Held { .. }]), "{events:?}");
    assert!(!host.blocked("192.0.2.4"));
}

#[test]
fn stops_at_the_hourly_limit() {
    let (host, mut defender) = Host::new();
    for last in 1..=31 {
        host.fail_logins(&format!("198.51.100.{last}"), 5);
    }
    let events = defender.tick(crate::cli::now, || open(&host.root)).unwrap();
    assert_eq!(events.iter().filter(|event| is_block(event)).count(), 30);
    assert!(matches!(events.last(), Some(Event::Held { .. })));
}

#[test]
fn one_use_of_the_decoy_is_enough() {
    let (host, mut defender) = Host::new();
    let planted = fs::read_to_string(host.dir.path().join("decoy.env")).unwrap();
    let user = planted
        .lines()
        .find_map(|line| line.strip_prefix("BACKUP_SSH_USER="))
        .unwrap();
    let attempt = |address: &str| {
        let mut log = OpenOptions::new()
            .append(true)
            .open(host.dir.path().join("auth.log"))
            .unwrap();
        writeln!(
            log,
            "Dec 29 04:30:00 host sshd[1]: Invalid user {user} from {address} port 22"
        )
        .unwrap();
    };
    attempt("192.0.2.4");
    // Unlike failed logins, an attempt read late still counts.
    defender.read = Some(host.now - Duration::minutes(20));
    let events = host.tick(&mut defender, host.now);
    assert!(events.len() == 1 && is_block(&events[0]), "{events:?}");
    assert!(host.blocked("192.0.2.4"));
    attempt(KEPT);
    let events = defender.tick(crate::cli::now, || open(&host.root)).unwrap();
    assert!(matches!(&events[..], [Event::Held { .. }]), "{events:?}");
    assert!(!host.blocked(KEPT));
}

#[test]
fn only_the_decoy_ends_sessions_without_a_person() {
    let (host, mut defender) = Host::new();
    let address: IpAddr = "192.0.2.4".parse().unwrap();
    assert!(host.tick(&mut defender, host.now).is_empty());
    for _ in 0..5 {
        defender.failures.record(address, 1, crate::cli::now());
    }
    defender.decoyed.insert(address);
    let mut store = open(&host.root).unwrap();
    let estate = EstateStore::open(host.root.join("estate")).unwrap();
    let mut ask = |signal| {
        let raised = defender.raise(address, signal, crate::cli::now()).unwrap();
        defender
            .act(
                &mut store,
                &estate,
                address,
                END,
                &raised,
                crate::cli::now(),
            )
            .unwrap()
    };
    let event = ask(Signal::FailedLogins);
    assert!(
        matches!(&event, Event::Held { outcome, .. } if *outcome == "require_approval"),
        "{event:?}"
    );
    let event = ask(Signal::DecoyUsed);
    assert!(matches!(event, Event::SessionsEnded { .. }), "{event:?}");
}

#[test]
fn setup_continues_after_a_failed_signature() {
    let host = Host::unsigned();
    let key = host.dir.path().join("owner");
    let away = host.dir.path().join("away");
    fs::rename(&key, &away).unwrap();
    assert!(host.up().is_err());
    let decoy = host.dir.path().join("decoy.env");
    let planted = fs::read_to_string(&decoy).unwrap();
    fs::rename(&away, &key).unwrap();
    host.up().unwrap();
    assert_eq!(fs::read_to_string(&decoy).unwrap(), planted);
    let user = Settings::read(&host.root).unwrap().decoy.unwrap().user;
    assert!(planted.contains(&user));
}

#[test]
fn follows_a_log_across_rotation_and_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    fs::write(&path, "before\n").unwrap();
    let mut tail = Tail::open(&path).unwrap();
    let append = |path: &Path, text: &str| {
        let mut log = OpenOptions::new().append(true).open(path).unwrap();
        log.write_all(text.as_bytes()).unwrap();
    };
    append(&path, "one\ntw");
    assert_eq!(tail.lines().unwrap(), ["one"]);
    append(&path, "o\n");
    let old = dir.path().join("log.1");
    fs::rename(&path, &old).unwrap();
    append(&old, "three\n");
    fs::write(&path, "four\n").unwrap();
    assert_eq!(tail.lines().unwrap(), ["two", "three", "four"]);
    fs::write(&path, "x\n").unwrap();
    assert_eq!(tail.lines().unwrap(), ["x"]);
}
