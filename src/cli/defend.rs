//! Set up and run the host defender, load kernel shields, and undo actions.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

use serde_json::json;

use crate::{
    actuation::adapters::shield::{CATALOG, select_for_target},
    authority::{candidate::WitnessSeed, canonical::canonical_document, store::AuthorityStore},
    defend::{self, Decoy, Defender, Range, Settings, shield::KernelShields},
    formats::{Document, Kind, parse_document},
    properties::first_estate,
};

use super::{
    CliResult,
    install::{self, Installation, OWNER},
    invalid,
    owner::{now, print_json},
    shadow,
};

const DECOY: &str = "/opt/backup.env";
const LOGS: [&str; 2] = ["/var/log/auth.log", "/var/log/secure"];

struct Options {
    key: PathBuf,
    settings: Settings,
    decoy: Option<PathBuf>,
    yes: bool,
}

fn options(args: &[OsString]) -> CliResult<Options> {
    let (mut key, mut log, mut keep, mut yes) = (None, None, Vec::new(), false);
    let (mut decoy, mut plant) = (None, true);
    let mut internal = Vec::new();
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        if flag == "--yes" {
            yes = true;
            continue;
        }
        if flag == "--no-decoy" {
            plant = false;
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| invalid(format!("{} needs a value", flag.display())))?;
        match flag.to_str() {
            Some("--key") => key = Some(value.into()),
            Some("--log") => log = Some(value.into()),
            Some("--decoy") => decoy = Some(std::path::absolute(value)?),
            Some("--keep") => keep.push(address(value)?),
            Some("--internal") => internal.push(
                value
                    .to_str()
                    .ok_or_else(|| invalid("expected a network"))?
                    .parse::<Range>()
                    .map_err(invalid)?,
            ),
            _ => return Err(invalid(format!("unknown option {}", flag.display())).into()),
        }
    }
    // The person setting this up over SSH must not lose that connection.
    keep.extend(ssh_client(std::process::id()));
    keep.sort_unstable();
    keep.dedup();
    let log = log
        .or_else(|| LOGS.iter().map(PathBuf::from).find(|path| path.is_file()))
        .ok_or_else(|| invalid("no SSH log found. Name it with --log"))?;
    Ok(Options {
        key: key.ok_or_else(|| invalid("name your SSH key with --key"))?,
        settings: Settings {
            log: fs::canonicalize(log)?,
            failures: 5,
            window_minutes: 10,
            keep,
            decoy: None,
            internal,
        },
        decoy: plant.then(|| decoy.unwrap_or_else(|| DECOY.into())),
        yes,
    })
}

/// The address that the person running this process connected from. `sudo`
/// removes the variable that holds it, so look at the processes above too.
pub(crate) fn ssh_client(mut process: u32) -> Option<IpAddr> {
    while process > 1 {
        let environment = fs::read(format!("/proc/{process}/environ")).ok()?;
        if let Some(client) = String::from_utf8_lossy(&environment)
            .split('\0')
            .find_map(|entry| entry.strip_prefix("SSH_CONNECTION=")?.split(' ').next())
        {
            return Some(client.parse::<IpAddr>().ok()?.to_canonical());
        }
        let status = fs::read_to_string(format!("/proc/{process}/status")).ok()?;
        process = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))?
            .trim()
            .parse()
            .ok()?;
    }
    None
}

fn address(text: &OsString) -> CliResult<IpAddr> {
    let address: IpAddr = text
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| invalid("expected an IP address"))?;
    Ok(address.to_canonical())
}

pub(crate) fn up(root: &Path, args: &[OsString]) -> CliResult<()> {
    let Options {
        key,
        mut settings,
        decoy,
        yes,
    } = options(args)?;
    println!("Homefield will watch {}.", settings.log.display());
    println!(
        "After {} failed SSH logins from one address in {} minutes, it drops all traffic from that address for 10 minutes.",
        settings.failures, settings.window_minutes
    );
    if let Some(path) = &decoy {
        println!(
            "It plants a decoy SSH login in {}. The login opens nothing. An address that tries it is blocked at once.",
            path.display()
        );
        println!(
            "If the address is outside your network, every SSH session open from it is ended too. That includes sessions of other people behind the address, and unsaved work in them is lost."
        );
        println!(
            "From an internal address, only a session that opened the decoy file is ended. The others are reported and left open. Internal are the private ranges{}. Add networks with --internal.",
            settings
                .internal
                .iter()
                .map(|range| format!(", {range}"))
                .collect::<String>()
        );
    }
    match settings.keep.as_slice() {
        [] => println!("No address is protected. Add yours with --keep if you connect remotely."),
        keep => println!(
            "It never acts against these on its own: {}.",
            keep.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
    println!(
        "After 30 blocks in an hour, or after ending the sessions of 30 addresses, it does no more of that on its own until the hour has passed."
    );
    println!("If the defender stops, its blocks stay until it runs again or you undo them.");
    println!(
        "It may also load reviewed kernel exploit shields on this host for 24 hours at a time, up to 10 in an hour."
    );
    if !yes {
        print!("Sign this policy with {} and start? [y/N] ", key.display());
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if !answer.trim().eq_ignore_ascii_case("y") {
            return Err(invalid("nothing was installed").into());
        }
    }
    let planted = match &decoy {
        Some(path) => Decoy::planted(root, path)?,
        None => None,
    };
    if let Some(path) = &decoy
        && planted.is_none()
        && path.exists()
    {
        return Err(invalid(format!(
            "{} exists and is not a decoy. Name another file with --decoy",
            path.display()
        ))
        .into());
    }
    let inventory = tempfile::NamedTempFile::new()?;
    fs::write(&inventory, settings.inventory(now())?.to_string())?;
    let policy = defend::proposals()?;
    if !install::install_with(root, &public_key(&key)?, inventory.path(), &policy)? {
        // The policy may name assets that an earlier version did not record.
        settings.refresh_inventory(&Installation::read(root)?.estate()?, now())?;
    }
    // Without the signed policy nothing on the host changes, and the defender
    // does not start without the settings.
    let signed = activate(root, &key)?;
    settings.decoy = match (planted, decoy) {
        (None, Some(path)) => Some(Decoy::plant(path)?),
        (planted, _) => planted,
    };
    settings.write(root)?;
    println!(
        "Signed {signed} policy documents. Run: homefield defend {}",
        root.display()
    );
    Ok(())
}

fn public_key(key: &Path) -> CliResult<PathBuf> {
    if key.extension().is_some_and(|extension| extension == "pub") {
        return Ok(key.into());
    }
    let mut public = key.as_os_str().to_owned();
    public.push(".pub");
    Ok(public.into())
}

/// Activate the reviewed drafts, each signed through the owner's own
/// `ssh-keygen`. A repeated call continues where an interrupted one stopped.
pub(crate) fn activate(root: &Path, key: &Path) -> CliResult<usize> {
    let installation = Installation::read(root)?;
    let mut store = installation.open_store()?;
    let schema = first_estate::fact_schema()?;
    let mut signed = 0;
    if store.version(Kind::Signers, "").is_none() {
        let signers = sign(&installation.signer_draft()?, key)?;
        store.bootstrap(&schema, &signers, now())?;
        signed += 1;
    }
    shadow::first_run(&installation, &mut store, &schema, now())?;
    let (_, estate) = installation
        .estate()?
        .snapshot_at(now())?
        .ok_or_else(|| invalid("the host map is missing"))?;
    // A rate limit takes effect only with a request that shows it can bind.
    // The address is reserved for documentation, and nothing is carried out.
    let example = "192.0.2.1".parse().expect("fixed address");
    let requests = [
        Document::from_value(
            defend::request("unblock_ip", example, &[], now()),
            Kind::ActionRequest,
        ),
        Document::from_value(
            defend::request("block_ip", example, &[], now()),
            Kind::ActionRequest,
        ),
        Document::from_value(
            defend::request("end_sessions", example, &[], now()),
            Kind::ActionRequest,
        ),
        Document::from_value(
            defend::request("end_decoy_session", example, &[], now()),
            Kind::ActionRequest,
        ),
        Document::from_value(
            defend::shield_request("remove_shield", "shield:copy-fail-splice", &[], now()),
            Kind::ActionRequest,
        ),
        Document::from_value(
            defend::shield_request("load_shield", "shield:copy-fail-splice", &[], now()),
            Kind::ActionRequest,
        ),
    ];
    let mut witnesses = Vec::new();
    let rechecks = BTreeMap::new();
    for request in &requests {
        let request = request.as_ref().map_err(Clone::clone)?;
        witnesses.push(WitnessSeed {
            id: request.value()["action_type"]
                .as_str()
                .expect("fixed action"),
            request,
            estate: Some(&estate),
            findings: &[],
            rechecks: &rechecks,
        });
    }
    // Sign everything first, so that a failure leaves the policy as it was.
    let mut documents = Vec::new();
    for draft in ordered(installation.proposals(&store)?) {
        let id = draft.value()["id"].as_str().unwrap_or_default();
        if store.version(draft.kind(), id).is_none() {
            documents.push(sign(&draft, key)?);
        }
    }
    for document in documents {
        let id = document.value()["id"].as_str().unwrap_or_default();
        let ready: Vec<_> = witnesses
            .iter()
            .filter(|witness| {
                witness.id == id || store.version(Kind::ActionType, witness.id).is_some()
            })
            .cloned()
            .collect();
        store.activate_version(&schema, &document, now(), &ready)?;
        signed += 1;
    }
    Ok(signed)
}

/// Defaults come first, and an action follows the one that undoes it.
fn ordered(mut drafts: Vec<Document>) -> Vec<Document> {
    drafts.sort_by_key(|draft| match draft.kind() {
        Kind::Defaults => 0,
        Kind::FindingClass => 1,
        Kind::ActionType if draft.value()["reversibility"]["undo"].is_null() => 2,
        Kind::ActionType => 3,
        _ => 4,
    });
    drafts
}

/// The private key stays with `ssh-keygen` or the agent it talks to.
fn sign(draft: &Document, key: &Path) -> CliResult<Document> {
    let mut child = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", "adf", "-f"])
        .arg(key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("piped input")
        .write_all(canonical_document(draft.value())?.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(invalid(format!(
            "ssh-keygen could not sign: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
        .into());
    }
    let mut value = draft.value().clone();
    value["signatures"] = json!([{
        "signer": OWNER, "signature": String::from_utf8(output.stdout)?
    }]);
    Ok(parse_document(&value.to_string())?)
}

pub(crate) fn open(root: &Path) -> io::Result<AuthorityStore> {
    Installation::read(root)
        .and_then(|installation| installation.open_store())
        .map_err(|error| io::Error::other(error.to_string()))
}

fn open_with_retry(root: &Path) -> CliResult<AuthorityStore> {
    // The defender holds the ledger for a moment while it acts.
    let mut tries = 0;
    loop {
        match Installation::read(root)?.open_store() {
            Err(error) if tries < 50 && busy(&*error) => {
                tries += 1;
                thread::sleep(Duration::from_millis(100));
            }
            store => return store,
        }
    }
}

pub(super) fn run(root: &Path) -> CliResult<()> {
    Installation::read(root)?;
    let mut defender = Defender::open(root)?;
    eprintln!("homefield: defending this host");
    loop {
        match defender.tick(now, || open(root)) {
            Ok(events) => {
                for event in events {
                    println!("{}", serde_json::to_string(&event)?);
                }
            }
            // Another command may hold the ledger. The next pass retries.
            Err(error) => eprintln!("homefield: {error}"),
        }
        thread::sleep(Duration::from_secs(1));
    }
}

pub(super) fn shield(root: &Path, args: &[OsString]) -> CliResult<()> {
    match args {
        [flag] if flag == "--list" => {
            let attachment = KernelShields::attachment();
            let kernel = KernelShields::kernel_release().ok();
            let items: Vec<_> = CATALOG
                .iter()
                .map(|entry| {
                    json!({
                        "id": entry.id,
                        "name": entry.name,
                        "cve": entry.cve,
                        "min_kernel": entry.min_kernel.map(|(maj, min)| format!("{maj}.{min}")),
                        "turns_off": entry.turns_off,
                    })
                })
                .collect();
            print_json(&json!({
                "kernel": kernel,
                "attachment": attachment,
                "advice": attachment.advice(),
                "shields": items,
            }));
            Ok(())
        }
        [flag, target] if flag == "--probe" => {
            let selector = target
                .to_str()
                .ok_or_else(|| invalid("expected a shield or CVE name"))?;
            let entry = select_for_target(selector, KernelShields::kernel_version())
                .ok_or_else(|| invalid(format!("no reviewed shield matches {selector}")))?;
            let attachment = KernelShields::attachment();
            let probe = KernelShields::probe(entry);
            print_json(&json!({
                "shield": entry.name,
                "cve": entry.cve,
                "attachment": attachment,
                "probe": probe,
            }));
            Ok(())
        }
        [target] => {
            let selector = target
                .to_str()
                .ok_or_else(|| invalid("expected a shield or CVE name"))?;
            let mut store = open_with_retry(root)?;
            let event = defend::apply_shield(root, &mut store, selector, now)?;
            println!("{}", serde_json::to_string(&event)?);
            Ok(())
        }
        _ => Err(invalid(
            "usage: homefield shield <dir> <cve|shield> | --list | --probe <cve|shield>",
        )
        .into()),
    }
}

pub(super) fn undo(root: &Path, target: &OsString) -> CliResult<()> {
    let mut store = open_with_retry(root)?;
    let record = if let Ok(address) = address(target) {
        defend::undo(root, &mut store, address, OWNER, now())?
    } else {
        let selector = target
            .to_str()
            .ok_or_else(|| invalid("expected an IP address, shield name or CVE"))?;
        defend::undo_shield(root, &mut store, selector, OWNER, now())?
    };
    print_json(record.value());
    Ok(())
}

fn busy(error: &(dyn std::error::Error + 'static)) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::WouldBlock)
}
