use std::{
    ffi::OsString, fs::OpenOptions, io::Write, os::unix::fs::PermissionsExt, path::PathBuf,
    process::Command,
};

use tempfile::TempDir;

use super::{
    shield::mock::{self, MockKernel, ProbeBehavior},
    *,
};
use crate::cli::{
    defend::{activate, open, ssh_client, up},
    install::install_with,
};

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
        self.up_with(&["--decoy".into(), self.dir.path().join("decoy.env").into()])
    }

    fn up_with(&self, decoy: &[OsString]) -> Result<(), Box<dyn std::error::Error>> {
        let path = |name: &str| self.dir.path().join(name).into();
        let mut args = vec![
            "--key".into(),
            path("owner"),
            "--log".into(),
            path("auth.log"),
            "--keep".into(),
            KEPT.into(),
            "--yes".into(),
        ];
        args.extend_from_slice(decoy);
        up(&self.root, &args)
    }

    fn unsigned() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let nft = dir.path().join("nft");
        fs::write(&nft, include_str!("nft-stand-in.py")).unwrap();
        fs::set_permissions(&nft, fs::Permissions::from_mode(0o755)).unwrap();
        firewall::PROGRAM.set(nft);
        mock::install(MockKernel::default());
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

    fn shielded(&self, name: &str) -> bool {
        shields(&self.root).unwrap().read(name).unwrap().is_some()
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
    let store = open(&host.root).unwrap();
    let ended = store
        .records()
        .iter()
        .map(Document::value)
        .find(|record| record["event"] == "ended")
        .expect("expiry record");
    assert_eq!(ended["verified"], true);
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
    let mut ask = |action, signal| {
        let raised = defender.raise(address, signal, crate::cli::now()).unwrap();
        defender
            .act(
                &mut store,
                &estate,
                address,
                action,
                &raised,
                crate::cli::now(),
            )
            .unwrap()
    };
    let event = ask(END, Signal::FailedLogins);
    assert!(
        matches!(&event, Event::Held { outcome, .. } if *outcome == "require_approval"),
        "{event:?}"
    );
    let event = ask(END, Signal::DecoyUsedInside);
    assert!(
        matches!(&event, Event::Held { outcome, .. } if *outcome == "require_approval"),
        "{event:?}"
    );
    let event = ask(END, Signal::DecoyUsed);
    assert!(matches!(event, Event::SessionsEnded { .. }), "{event:?}");

    // The session that read the decoy may end only for an internal address.
    let event = ask(END_READER, Signal::DecoyUsed);
    assert!(matches!(event, Event::Held { .. }), "{event:?}");
    let event = ask(END_READER, Signal::DecoyUsedInside);
    assert!(
        matches!(&event, Event::SessionsEnded { action, .. } if *action == END_READER),
        "{event:?}"
    );
}

#[test]
fn asks_again_to_finish_an_interrupted_end() {
    let (host, mut defender) = Host::new();
    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    let stat = fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
    let started: u64 = stat.split(' ').nth(21).unwrap().parse().unwrap();
    let stopping = host.root.join("sessions/stopping");
    fs::create_dir_all(&stopping).unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let left = json!([boot, {child.id().to_string(): started}]);
    fs::write(stopping.join("192.0.2.4"), left.to_string()).unwrap();
    let events = defender.tick(crate::cli::now, || open(&host.root)).unwrap();
    assert!(
        matches!(&events[..], [block, Event::SessionsEnded { verified, .. }]
            if is_block(block) && *verified == true),
        "{events:?}"
    );
    assert!(!child.wait().unwrap().success());
    assert!(host.tick(&mut defender, crate::cli::now()).is_empty());
}

#[test]
fn a_failed_signature_changes_nothing_on_the_host() {
    let host = Host::unsigned();
    let key = host.dir.path().join("owner");
    let away = host.dir.path().join("away");
    fs::rename(&key, &away).unwrap();
    assert!(host.up().is_err());
    let decoy = host.dir.path().join("decoy.env");
    assert!(!decoy.exists());
    assert!(Defender::open(&host.root).is_err());

    // Setup continues once the key is back.
    fs::rename(&away, &key).unwrap();
    host.up().unwrap();
    let planted = fs::read_to_string(&decoy).unwrap();
    let user = Settings::read(&host.root).unwrap().decoy.unwrap().user;
    assert!(planted.contains(&user));
    assert!(Defender::open(&host.root).is_ok());
}

#[test]
fn finds_the_ssh_client_behind_sudo() {
    // Like sudo, the inner command starts without the variable.
    let mut shell = Command::new("sh")
        .args(["-c", "env -u SSH_CONNECTION sleep 60 & echo $!; wait"])
        .env("SSH_CONNECTION", "::ffff:192.0.2.7 50000 192.0.2.1 22")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    io::BufRead::read_line(
        &mut io::BufReader::new(shell.stdout.take().unwrap()),
        &mut line,
    )
    .unwrap();
    let inner: u32 = line.trim().parse().unwrap();
    let found = ssh_client(inner);
    Command::new("kill").arg(line.trim()).status().unwrap();
    shell.wait().unwrap();
    assert_eq!(found, Some("192.0.2.7".parse().unwrap()));
}

#[test]
fn setup_refuses_a_file_that_is_not_a_decoy_before_it_signs() {
    let host = Host::unsigned();
    let file = host.dir.path().join("decoy.env");
    fs::write(&file, "KEY=value\n").unwrap();
    assert!(host.up().is_err());
    assert!(!host.root.exists());
    assert_eq!(fs::read_to_string(&file).unwrap(), "KEY=value\n");
}

#[test]
fn a_decoy_can_be_left_out_and_used_again() {
    let (host, _) = Host::new();
    let decoy = host.dir.path().join("decoy.env");
    let planted = fs::read_to_string(&decoy).unwrap();
    let user = Settings::read(&host.root).unwrap().decoy.unwrap().user;
    host.up_with(&["--no-decoy".into()]).unwrap();
    assert!(Settings::read(&host.root).unwrap().decoy.is_none());
    host.up().unwrap();
    assert_eq!(fs::read_to_string(&decoy).unwrap(), planted);
    assert_eq!(
        Settings::read(&host.root).unwrap().decoy.unwrap().user,
        user
    );

    // A file that setup did not write is never taken for a decoy.
    host.up_with(&["--no-decoy".into()]).unwrap();
    fs::write(&decoy, "BACKUP_SSH_USER=root\nBACKUP_SSH_PASSWORD=real\n").unwrap();
    assert!(host.up().is_err());
}

#[test]
fn setup_adds_what_an_earlier_version_left_out() {
    let host = Host::unsigned();
    let mut settings = Settings {
        log: host.dir.path().join("auth.log"),
        failures: 5,
        window_minutes: 10,
        keep: vec![KEPT.parse().unwrap()],
        decoy: None,
        internal: Vec::new(),
    };
    // The first version knew only how to block an address.
    let earlier: Vec<Document> = proposals()
        .unwrap()
        .into_iter()
        .filter(|draft| {
            ["auth.bruteforce", "block_ip", "unblock_ip"]
                .contains(&draft.value()["id"].as_str().unwrap())
        })
        .collect();
    let mut inventory = settings.inventory(host.now - Duration::minutes(1)).unwrap();
    inventory["assets"]
        .as_array_mut()
        .unwrap()
        .retain(|asset| !asset["id"].as_str().unwrap().contains("shield"));
    let snapshot = host.dir.path().join("inventory.json");
    fs::write(&snapshot, inventory.to_string()).unwrap();
    let key = host.dir.path().join("owner");
    assert!(install_with(&host.root, &key.with_extension("pub"), &snapshot, &earlier).unwrap());
    settings.write(&host.root).unwrap();
    activate(&host.root, &key).unwrap();
    let active = |kind, id| open(&host.root).unwrap().version(kind, id).is_some();
    assert!(active(Kind::ActionType, "block_ip"));
    assert!(!active(Kind::ActionType, END));

    host.up().unwrap();
    assert!(active(Kind::ActionType, END));
    assert!(active(Kind::ActionType, "load_shield"));
    assert!(active(Kind::FindingClass, "decoy.credential"));
    settings = Settings::read(&host.root).unwrap();
    assert!(settings.decoy.is_some());
    host.up().unwrap();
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

#[test]
fn shields_copy_fail_until_lease_ends() {
    let (host, mut defender) = Host::new();
    let mut store = open(&host.root).unwrap();
    let event = apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap();
    drop(store);
    assert!(
        matches!(
            &event,
            Event::Shielded {
                shield,
                cve,
                attachment: Attachment::FmodRet,
                advice: Some(_),
                verified,
                ..
            } if shield == "copy-fail-splice" && cve == "CVE-2026-31431" && *verified == true
        ),
        "{event:?}"
    );
    assert!(host.shielded("copy-fail-splice"));

    let early = host.now + Duration::hours(23);
    assert!(host.tick(&mut defender, early).is_empty());
    assert!(host.shielded("copy-fail-splice"));

    let mut defender = Defender::open(&host.root).unwrap();
    assert!(host.tick(&mut defender, early).is_empty());
    let events = host.tick(&mut defender, host.now + Duration::hours(25));
    assert!(
        matches!(&events[..], [Event::ShieldRemoved { shield, result }]
            if shield == "copy-fail-splice" && *result == "applied"),
        "{events:?}"
    );
    assert!(!host.shielded("copy-fail-splice"));
}

#[test]
fn selects_broad_shield_on_5_15_and_lsm_when_bpf_is_active() {
    let (host, _defender) = Host::new();
    mock::with(|kernel| {
        kernel.release = "5.15.0-25-generic".into();
        kernel.active_lsms = "lockdown,capability,landlock,yama,apparmor,bpf".into();
    });
    let mut store = open(&host.root).unwrap();
    let event = apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap();
    assert!(
        matches!(
            &event,
            Event::Shielded {
                shield,
                attachment: Attachment::Lsm,
                advice: None,
                verified,
                ..
            } if shield == "copy-fail-sockets" && *verified == true
        ),
        "{event:?}"
    );
    assert!(host.shielded("copy-fail-sockets"));
}

#[test]
fn removes_shield_when_probe_is_not_refused() {
    for behavior in [ProbeBehavior::SilentNoop, ProbeBehavior::Unsupported] {
        let (host, _defender) = Host::new();
        mock::with(|kernel| kernel.probe = behavior);
        let mut store = open(&host.root).unwrap();
        let error =
            apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap_err();
        assert!(!error.to_string().is_empty());
        assert!(!host.shielded("copy-fail-splice"));
        mock::with(|kernel| assert!(kernel.pins.is_empty()));
    }
}

#[test]
fn undo_removes_active_shield_even_during_pause() {
    let (host, mut defender) = Host::new();
    let mut store = open(&host.root).unwrap();
    let event = apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap();
    assert!(matches!(event, Event::Shielded { .. }));
    assert!(host.shielded("copy-fail-splice"));

    store
        .restrict(
            "r-pause",
            json!({"pause_switch": true}),
            "component:local-owner-cli",
            crate::cli::now(),
        )
        .unwrap();
    let end = undo_shield(
        &host.root,
        &mut store,
        "CVE-2026-31431",
        "person:owner",
        crate::cli::now(),
    )
    .unwrap();
    assert_eq!(end.value()["result"], "applied");
    assert_eq!(end.value()["verified"], true);
    assert!(!host.shielded("copy-fail-splice"));
    assert!(
        undo_shield(
            &host.root,
            &mut store,
            "CVE-2026-31431",
            "person:owner",
            crate::cli::now()
        )
        .is_err()
    );
    drop(store);
    assert!(
        host.tick(&mut defender, host.now + Duration::hours(25))
            .is_empty()
    );
}

#[test]
fn recovers_a_shield_that_was_not_recorded() {
    let (host, _defender) = Host::new();
    mock::with(|kernel| kernel.fail_after_pin = true);
    let mut store = open(&host.root).unwrap();
    assert!(apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).is_err());
    drop(store);
    assert!(host.shielded("copy-fail-splice"));

    let mut defender = Defender::open(&host.root).unwrap();
    assert!(host.tick(&mut defender, host.now).is_empty());
    let events = host.tick(&mut defender, host.now + Duration::hours(25));
    assert!(
        matches!(&events[..], [Event::ShieldRemoved { shield, result }]
            if shield == "copy-fail-splice" && *result == "applied"),
        "{events:?}"
    );
    assert!(!host.shielded("copy-fail-splice"));
}

#[test]
fn running_defender_reconciles_crashed_shield_command() {
    let (host, mut defender) = Host::new();
    // Complete startup recovery so `defender` is already running with recover=false.
    assert!(host.tick(&mut defender, host.now).is_empty());

    // Simulate `homefield shield` crashing after pinning but before recording carried_out.
    mock::with(|kernel| kernel.fail_after_pin = true);
    let mut store = open(&host.root).unwrap();
    assert!(apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).is_err());
    drop(store);
    assert!(host.shielded("copy-fail-splice"));

    // Without restarting, the running defender notices the receipt change,
    // reconciles the unfinished shield, and schedules its lease expiry.
    assert!(host.tick(&mut defender, crate::cli::now()).is_empty());
    let events = host.tick(&mut defender, host.now + Duration::hours(25));
    assert!(
        matches!(&events[..], [Event::ShieldRemoved { shield, result }]
            if shield == "copy-fail-splice" && *result == "applied"),
        "{events:?}"
    );
    assert!(!host.shielded("copy-fail-splice"));
}

#[test]
fn reapplies_active_shield_after_reboot_and_expires_stale_one() {
    let (host, _defender) = Host::new();
    let mut store = open(&host.root).unwrap();
    let event = apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap();
    drop(store);
    assert!(matches!(event, Event::Shielded { .. }));

    // Simulate reboot: bpffs pins vanish and boot_id changes.
    mock::with(|kernel| {
        kernel.boot_id = "boot-2".into();
        kernel.pins.clear();
    });
    assert!(!host.shielded("copy-fail-splice"));

    let mut defender = Defender::open(&host.root).unwrap();
    let events = host.tick(&mut defender, host.now + Duration::hours(1));
    assert!(
        matches!(&events[..], [Event::ShieldReapplied { shield, .. }] if shield == "copy-fail-splice"),
        "{events:?}"
    );
    assert!(host.shielded("copy-fail-splice"));

    // Simulate a second reboot after the lease has already expired.
    mock::with(|kernel| {
        kernel.boot_id = "boot-3".into();
        kernel.pins.clear();
    });
    let mut defender = Defender::open(&host.root).unwrap();
    let events = host.tick(&mut defender, host.now + Duration::hours(26));
    assert!(
        matches!(&events[..], [Event::ShieldRemoved { shield, result }]
            if shield == "copy-fail-splice" && *result == "left"),
        "{events:?}"
    );
    assert!(!host.shielded("copy-fail-splice"));
}

#[test]
fn reboot_reapply_respects_pause() {
    let (host, _defender) = Host::new();
    let mut store = open(&host.root).unwrap();
    let event = apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap();
    assert!(matches!(event, Event::Shielded { .. }));

    store
        .restrict(
            "r-pause-reboot",
            json!({"pause_switch": true}),
            "component:local-owner-cli",
            crate::cli::now(),
        )
        .unwrap();
    drop(store);

    // Simulate reboot while paused: startup must recheck authority and hold.
    mock::with(|kernel| {
        kernel.boot_id = "boot-paused".into();
        kernel.pins.clear();
    });
    let mut defender = Defender::open(&host.root).unwrap();
    let events = host.tick(&mut defender, host.now + Duration::hours(1));
    assert!(
        matches!(&events[..], [Event::ShieldHeld { shield, .. }] if shield == "copy-fail-splice"),
        "{events:?}"
    );
    assert!(!host.shielded("copy-fail-splice"));
}

#[test]
fn refresh_preserves_imported_critical_assets() {
    let (host, mut defender) = Host::new();
    assert!(host.tick(&mut defender, host.now).is_empty());
    let imported_at = host.now + Duration::seconds(1);
    let mut inventory = defender.settings.inventory(imported_at).unwrap();
    let assets = inventory["assets"].as_array_mut().unwrap();
    let mut critical = assets
        .iter()
        .find(|asset| asset["type"] == "outside_address")
        .unwrap()
        .clone();
    critical["id"] = json!("outside_address:critical-peer");
    critical["address"] = json!("198.51.100.77");
    critical["criticality"] = json!(3);
    critical["source"] = json!("source:owner-map");
    assets.push(critical);
    EstateStore::open(host.root.join("estate"))
        .unwrap()
        .import(&inventory.to_string())
        .unwrap();

    // Restart and trigger an inventory refresh two hours later.
    let mut defender = Defender::open(&host.root).unwrap();
    let later = host.now + Duration::hours(2);
    assert!(host.tick(&mut defender, later).is_empty());

    host.fail_logins("198.51.100.77", 5);
    let events = host.tick(&mut defender, later);
    assert!(
        matches!(&events[..], [Event::Held { outcome, .. }] if *outcome == "require_approval"),
        "{events:?}"
    );
    assert!(!host.blocked("198.51.100.77"));
}

#[test]
fn a_pause_stops_new_shields_and_rejects_unreviewed_ones() {
    let (host, _defender) = Host::new();
    let mut store = open(&host.root).unwrap();
    assert!(apply_shield(&host.root, &mut store, "CVE-1999-9999", crate::cli::now).is_err());

    store
        .restrict(
            "r-pause",
            json!({"pause_switch": true}),
            "component:local-owner-cli",
            crate::cli::now(),
        )
        .unwrap();
    let event = apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap();
    assert!(matches!(event, Event::ShieldHeld { .. }), "{event:?}");
    assert!(!host.shielded("copy-fail-splice"));
}

#[test]
fn shield_stops_at_hourly_limit() {
    let (host, _defender) = Host::new();
    let mut store = open(&host.root).unwrap();
    for _ in 0..10 {
        let event =
            apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap();
        assert!(matches!(event, Event::Shielded { .. }), "{event:?}");
        undo_shield(
            &host.root,
            &mut store,
            "CVE-2026-31431",
            "person:owner",
            crate::cli::now(),
        )
        .unwrap();
    }
    let event = apply_shield(&host.root, &mut store, "CVE-2026-31431", crate::cli::now).unwrap();
    assert!(matches!(event, Event::ShieldHeld { .. }), "{event:?}");
    assert!(!host.shielded("copy-fail-splice"));
}
