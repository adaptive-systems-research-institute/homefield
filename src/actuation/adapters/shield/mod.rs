//! Bind a signed kernel shield operation to one host and reviewed catalog.

pub mod ebpf;

use std::{collections::BTreeSet, io};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        dispatch::{Attempt, Effect},
        leases::{ExpiryUndo, LeaseTarget, UndoAttempt},
    },
    authority::broker::LocalEstate,
    estate::snapshot::Snapshot,
    ledger::ResultKind,
};

pub const LOAD: &str = "load_shield";
pub const REMOVE: &str = "remove_shield";

const STATE_KEY: &str = "kernel_shield";

pub struct Shield;

impl Adapter for Shield {
    const ID: &'static str = "kernel-shield";
    const ACTION_TYPE: &'static str = LOAD;

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Attachment {
    Lsm,
    FmodRet,
}

impl Attachment {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lsm => "lsm",
            Self::FmodRet => "fmod_ret",
        }
    }

    /// Operational guidance when using the weaker substitute attachment.
    pub fn advice(self) -> Option<&'static str> {
        match self {
            Self::Lsm => None,
            Self::FmodRet => Some(
                "BPF LSM is not enabled; using fmod_ret as a stopgap. Add bpf to the kernel lsm= boot parameter for the next reboot.",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeKind {
    AfAlgSocketCreate,
    AfAlgSplice,
}

/// One reviewed, pre-built eBPF shield entry in Homefield's catalog.
pub struct ReviewedShield {
    pub id: &'static str,
    pub name: &'static str,
    pub cve: &'static str,
    pub min_kernel: Option<(u32, u32)>,
    pub turns_off: &'static str,
    pub probe: ProbeKind,
    lsm_object: &'static [u8],
    fmod_ret_object: &'static [u8],
}

impl ReviewedShield {
    pub fn object(&self, attachment: Attachment) -> &'static [u8] {
        match attachment {
            Attachment::Lsm => self.lsm_object,
            Attachment::FmodRet => self.fmod_ret_object,
        }
    }
}

/// Reviewed shields embedded in Homefield. Agents may propose only entries
/// from this table; Homefield never compiles or loads unreviewed BPF programs.
pub const CATALOG: &[ReviewedShield] = &[
    ReviewedShield {
        id: "shield:copy-fail-splice",
        name: "copy-fail-splice",
        cve: "CVE-2026-31431",
        min_kernel: Some((6, 5)),
        turns_off: "Zero-copy splice into AF_ALG crypto sockets. Ordinary copying AF_ALG crypto sockets keep working.",
        probe: ProbeKind::AfAlgSplice,
        lsm_object: include_bytes!("../../../defend/shields/copy-fail-splice.bpf.o"),
        fmod_ret_object: include_bytes!("../../../defend/shields/copy-fail-splice-fmod-ret.bpf.o"),
    },
    ReviewedShield {
        id: "shield:copy-fail-sockets",
        name: "copy-fail-sockets",
        cve: "CVE-2026-31431",
        min_kernel: None,
        turns_off: "All new AF_ALG kernel crypto sockets.",
        probe: ProbeKind::AfAlgSocketCreate,
        lsm_object: include_bytes!("../../../defend/shields/copy-fail-sockets.bpf.o"),
        fmod_ret_object: include_bytes!("../../../defend/shields/copy-fail-sockets-fmod-ret.bpf.o"),
    },
];

pub fn all_shield_ids() -> BTreeSet<String> {
    CATALOG.iter().map(|entry| entry.id.to_owned()).collect()
}

pub fn find_shield(id_or_name: &str) -> Option<&'static ReviewedShield> {
    CATALOG
        .iter()
        .find(|entry| entry.id == id_or_name || entry.name == id_or_name)
}

/// Resolve a shield name, typed shield ID, or CVE identifier for the host's
/// kernel version. For CVE-2026-31431, picks the narrow splice shield on
/// Linux 6.5 or later and the broad AF_ALG socket shield on older kernels.
pub fn select_for_target(
    selector: &str,
    kernel: Option<(u32, u32)>,
) -> Option<&'static ReviewedShield> {
    if let Some(exact) = find_shield(selector) {
        return Some(exact);
    }
    let normalized = selector.trim().to_ascii_lowercase();
    if normalized == "cve-2026-31431" || normalized == "copy-fail" {
        return if kernel.is_some_and(|version| version >= (6, 5)) {
            find_shield("copy-fail-splice")
        } else {
            find_shield("copy-fail-sockets")
        };
    }
    None
}

/// Pick standard `lsm/` attachment when `bpf` is listed in
/// `/sys/kernel/security/lsm`, otherwise fall back to `fmod_ret/`.
pub fn select_attachment(active_lsms: &str) -> Attachment {
    if active_lsms
        .trim()
        .split(',')
        .any(|name| name.trim() == "bpf")
    {
        Attachment::Lsm
    } else {
        Attachment::FmodRet
    }
}

/// Parse `(major, minor)` from a Linux kernel release such as `6.8.0-31-generic`.
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

#[derive(Debug, Eq, PartialEq)]
pub enum ShieldUpdate {
    Applied,
    Mismatch(Option<String>),
}

/// One host's kernel shields. An absent shield is None. An active shield
/// carries the decision hash that installed it.
pub trait ShieldControl {
    fn read(&mut self, shield: &str) -> io::Result<Option<String>>;

    /// Load, attach, pin, and probe the shield. Must remove the shield and
    /// return an error if the probe is not refused. Write the receipt before
    /// modifying the kernel so crash recovery can establish ownership.
    fn install(&mut self, shield: &str, decision: &str, at: DateTime<Utc>) -> io::Result<()>;

    /// Return the install time from durable evidence for this exact shield and
    /// decision. Retain the receipt if the shield is subsequently changed.
    fn installed_at(&mut self, shield: &str, decision: &str) -> io::Result<Option<DateTime<Utc>>>;

    fn remove(&mut self, shield: &str, expected: &str) -> io::Result<ShieldUpdate>;

    /// Probe the kernel operation independently of receipts and report the
    /// host asset with its `shielded` fact.
    fn observe(&mut self, shield: &str, now: DateTime<Utc>) -> io::Result<Snapshot>;
}

/// One host's reviewed shield scope. Only the named host and exact catalog
/// shield identifiers are accepted.
pub struct ShieldEstate<B> {
    host: String,
    allowed: BTreeSet<String>,
    backend: B,
}

impl<B: ShieldControl> ShieldEstate<B> {
    pub fn new(host: String, allowed: BTreeSet<String>, backend: B) -> Self {
        Self {
            host,
            allowed,
            backend,
        }
    }

    fn shield_id<'a>(&self, requested: &str, resolved: &str, args: &'a Value) -> Option<&'a str> {
        if requested != self.host || resolved != self.host {
            return None;
        }
        let arguments = args.as_object()?;
        if arguments.len() != 1 {
            return None;
        }
        let shield = arguments.get("shield")?.as_str()?;
        self.allowed.contains(shield).then_some(shield)
    }

    fn load_shield<'a>(&self, operation: Operation<'a>) -> Option<&'a str> {
        if operation.adapter != Shield::ID
            || operation.action_type != LOAD
            || operation.verb != "deny"
        {
            return None;
        }
        self.shield_id(
            operation.requested_target,
            operation.target,
            operation.arguments,
        )
    }

    fn remove_shield<'a>(&self, undo: ExpiryUndo<'a>) -> io::Result<&'a str> {
        let shield = self.shield_id(undo.requested_target, undo.target, undo.arguments);
        if undo.action_type == REMOVE
            && undo.verb == Some("allow")
            && undo.expected.len() == 1
            && undo.expected.get(STATE_KEY).and_then(Value::as_str) == Some(undo.decision)
            && undo.restore.len() == 1
            && undo.restore.get(STATE_KEY) == Some(&Value::Null)
            && let Some(shield) = shield
        {
            Ok(shield)
        } else {
            Err(out_of_scope())
        }
    }

    fn install_shield<'a>(&self, attempt: Attempt<'a>) -> io::Result<&'a str> {
        if attempt.undo_of.is_some() {
            return Err(out_of_scope());
        }
        self.load_shield(attempt.operation).ok_or_else(out_of_scope)
    }
}

impl<B: ShieldControl> LocalEstate for ShieldEstate<B> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        self.load_shield(operation).is_some()
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        let shield = self.install_shield(attempt)?;
        self.backend.install(shield, attempt.decision, attempt.at)?;
        Ok(installed_effect(attempt.decision, attempt.at))
    }

    fn recover(&mut self, attempt: Attempt<'_>) -> io::Result<Option<Effect>> {
        let shield = self.install_shield(attempt)?;
        Ok(self
            .backend
            .installed_at(shield, attempt.decision)?
            .map(|at| installed_effect(attempt.decision, at)))
    }
}

impl<B: ShieldControl> LeaseTarget for ShieldEstate<B> {
    fn read(&mut self, undo: ExpiryUndo<'_>) -> io::Result<Map<String, Value>> {
        let shield = self.remove_shield(undo)?;
        Ok(state(self.backend.read(shield)?.as_deref()))
    }

    fn undo_if_unchanged(&mut self, undo: ExpiryUndo<'_>) -> io::Result<UndoAttempt> {
        let shield = self.remove_shield(undo)?;
        Ok(match self.backend.remove(shield, undo.decision)? {
            ShieldUpdate::Applied => UndoAttempt::Executed(ResultKind::Applied),
            ShieldUpdate::Mismatch(current) => UndoAttempt::Changed(state(current.as_deref())),
        })
    }

    fn observe(&mut self, undo: ExpiryUndo<'_>, now: DateTime<Utc>) -> io::Result<Snapshot> {
        let shield = self.remove_shield(undo)?;
        self.backend.observe(shield, now)
    }
}

fn installed_effect(decision: &str, at: DateTime<Utc>) -> Effect {
    Effect {
        at,
        result: ResultKind::Applied,
        before: state(None),
        after: state(Some(decision)),
    }
}

fn state(owner: Option<&str>) -> Map<String, Value> {
    Map::from_iter([(STATE_KEY.into(), Value::from(owner))])
}

fn out_of_scope() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "shield operation outside host scope",
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::{
        formats::{Document, Kind},
        ledger::timestamp,
    };

    #[derive(Default)]
    struct MemoryShields {
        active: BTreeMap<String, String>,
        receipts: BTreeMap<(String, String), DateTime<Utc>>,
    }

    impl ShieldControl for MemoryShields {
        fn read(&mut self, shield: &str) -> io::Result<Option<String>> {
            Ok(self.active.get(shield).cloned())
        }

        fn install(&mut self, shield: &str, decision: &str, at: DateTime<Utc>) -> io::Result<()> {
            if self.active.contains_key(shield) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "shield already loaded",
                ));
            }
            self.active.insert(shield.into(), decision.into());
            self.receipts.insert((shield.into(), decision.into()), at);
            Ok(())
        }

        fn installed_at(
            &mut self,
            shield: &str,
            decision: &str,
        ) -> io::Result<Option<DateTime<Utc>>> {
            Ok(self
                .receipts
                .get(&(shield.into(), decision.into()))
                .copied())
        }

        fn remove(&mut self, shield: &str, expected: &str) -> io::Result<ShieldUpdate> {
            match self.active.get(shield) {
                Some(owner) if owner == expected => {
                    self.active.remove(shield);
                    Ok(ShieldUpdate::Applied)
                }
                current => Ok(ShieldUpdate::Mismatch(current.cloned())),
            }
        }

        fn observe(&mut self, shield: &str, now: DateTime<Utc>) -> io::Result<Snapshot> {
            let now = timestamp(now);
            let observed = json!({
                "kind": "asset", "spec": "adf/0.1", "id": "host:local",
                "type": "server", "owner": "person:owner", "criticality": 1,
                "depends_on": [], "dependents": [], "reachable_by": [],
                "tags": [], "shared_writable": false, "source": "source:kernel-shield",
                "confirmed": now, "fresh_for": "1m",
                "facts": [{
                    "name": "shielded", "value": self.active.contains_key(shield),
                    "source": "source:kernel-shield", "confirmed": now, "fresh_for": "1m"
                }]
            });
            let observed = Document::from_value(observed, Kind::Asset).map_err(io::Error::other)?;
            Snapshot::new([observed]).map_err(io::Error::other)
        }
    }

    #[test]
    fn selects_narrow_on_6_5_and_broad_on_older_kernels() {
        assert_eq!(
            select_for_target("CVE-2026-31431", Some((6, 8)))
                .unwrap()
                .name,
            "copy-fail-splice"
        );
        assert_eq!(
            select_for_target("cve-2026-31431", Some((6, 5)))
                .unwrap()
                .name,
            "copy-fail-splice"
        );
        assert_eq!(
            select_for_target("CVE-2026-31431", Some((5, 15)))
                .unwrap()
                .name,
            "copy-fail-sockets"
        );
        assert_eq!(
            select_for_target("copy-fail-sockets", Some((6, 8)))
                .unwrap()
                .name,
            "copy-fail-sockets"
        );
        assert!(select_for_target("CVE-1999-0001", Some((6, 8))).is_none());
    }

    #[test]
    fn selects_lsm_only_when_bpf_is_active() {
        assert_eq!(
            select_attachment("lockdown,capability,landlock,yama,apparmor,bpf"),
            Attachment::Lsm
        );
        assert_eq!(
            select_attachment("lockdown,capability,landlock,yama,apparmor"),
            Attachment::FmodRet
        );
        assert!(Attachment::Lsm.advice().is_none());
        assert!(Attachment::FmodRet.advice().is_some());
    }

    #[test]
    fn parses_kernel_releases() {
        assert_eq!(parse_kernel_version("5.15.0-25-generic"), Some((5, 15)));
        assert_eq!(parse_kernel_version("6.8.0-31-generic\n"), Some((6, 8)));
        assert_eq!(parse_kernel_version("7.3.0-23-generic"), Some((7, 3)));
        assert_eq!(parse_kernel_version("not-a-version"), None);
    }

    #[test]
    fn estate_enforces_host_and_catalog_scope() {
        let mut estate = ShieldEstate::new(
            "host:local".into(),
            all_shield_ids(),
            MemoryShields::default(),
        );
        let valid_args = json!({"shield": "shield:copy-fail-splice"});
        let unknown_args = json!({"shield": "shield:unreviewed"});
        let valid_op = Operation {
            adapter: Shield::ID,
            action_type: LOAD,
            verb: "deny",
            requested_target: "host:local",
            target: "host:local",
            arguments: &valid_args,
        };
        assert!(estate.accepts(valid_op));
        assert!(!estate.accepts(Operation {
            arguments: &unknown_args,
            ..valid_op
        }));
        assert!(!estate.accepts(Operation {
            target: "host:other",
            ..valid_op
        }));

        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let decision = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
        let effect = estate
            .apply(Attempt {
                decision,
                undo_of: None,
                operation: valid_op,
                at: now,
            })
            .unwrap();
        assert_eq!(effect.before, state(None));
        assert_eq!(effect.after, state(Some(decision)));

        let expected = state(Some(decision));
        let restore = state(None);
        let undo = ExpiryUndo {
            now,
            decision,
            requested_target: "host:local",
            target: "host:local",
            action_type: REMOVE,
            verb: Some("allow"),
            arguments: &valid_args,
            expected: &expected,
            restore: &restore,
        };
        assert_eq!(estate.read(undo).unwrap(), expected);
        assert!(matches!(
            estate.undo_if_unchanged(undo).unwrap(),
            UndoAttempt::Executed(ResultKind::Applied)
        ));
        assert_eq!(estate.read(undo).unwrap(), restore);
    }

    #[test]
    fn host_policy_yaml_declares_valid_shield_documents() {
        use crate::{catalog::Catalog, formats::decode_signing_draft};

        let drafts = decode_signing_draft(include_str!("../../../defend/policy.yaml")).unwrap();
        let documents: Vec<Document> = drafts
            .as_array()
            .unwrap()
            .iter()
            .map(|draft| {
                let kind = if draft["kind"] == "action_type" {
                    Kind::ActionType
                } else {
                    Kind::FindingClass
                };
                Document::from_value(draft.clone(), kind).unwrap()
            })
            .collect();
        let catalog = Catalog::from_authenticated(documents).unwrap();
        assert!(catalog.action(LOAD).is_some());
        assert!(catalog.action(REMOVE).is_some());
    }
}
