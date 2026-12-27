#![cfg(unix)]

#[path = "mcp/agents.rs"]
mod agents;
#[cfg(feature = "l4")]
#[path = "mcp/l4.rs"]
mod l4;
#[cfg(feature = "l8")]
#[path = "mcp/l8.rs"]
mod l8;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufRead, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime},
};

use chrono::{DateTime, SecondsFormat, Utc};
use homefield::{
    authority::{
        candidate::WitnessSeed,
        canonical::{canonical_document, document_hash, sha256},
        signatures::LedgerKey,
        store::{AuthorityStore, PolicyRequest},
    },
    estate::store::EstateStore,
    formats::{Document, decode_signing_draft, parse_document},
    gate::decide::{RequestInput, RuntimeSnapshot},
    ledger::Attribution,
    properties::first_estate::fact_schema,
};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey, private::Ed25519Keypair};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::{sleep, timeout},
};

const OWNER: &str = "person:owner";
const READER: &str = "agent:producer-marker";
const PLANNER: &str = "agent:planner";
const TARGET: &str = "host:asset-id-marker";
const SOURCE: &str = "source:source-id-marker";
const SECOND_SOURCE: &str = "source:independent";
const FINDING: &str = "finding-id-marker";
const ACTION: &str = "collect_process_list";
const MARKERS: &[&str] = &[
    "asset-id-marker",
    "source-id-marker",
    "approver-marker",
    "person:owner",
    "producer-marker",
    "finding-id-marker",
    "property-id-marker",
    "inventory-label-marker",
    "raw-evidence-marker",
    "secret-log-marker",
    "assigned_identity",
    "fact-value-marker",
    "action-title-marker",
    "protected-text-marker",
    "argument-name-marker",
    "argument-value-marker",
    "request-time-marker",
    "unknown-tool-marker",
    "unknown-action-marker",
    "store-error-marker",
    "192.0.2.41",
];

fn timestamp(now: DateTime<Utc>) -> String {
    now.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap()
}

fn signature(value: &Value) -> Value {
    key(7)
        .sign(
            "adf",
            HashAlg::Sha512,
            canonical_document(value).unwrap().as_bytes(),
        )
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into()
}

fn document(value: &Value) -> Document {
    parse_document(&value.to_string()).unwrap()
}

fn sign(mut value: Value) -> Document {
    value["signatures"] = json!([{"signer": OWNER, "signature": signature(&value)}]);
    document(&value)
}

fn token(index: u8) -> String {
    format!("{index:02x}").repeat(32)
}

struct Fixture {
    parent: tempfile::TempDir,
    root: PathBuf,
    socket: PathBuf,
    now: DateTime<Utc>,
    defaults: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with_assets(|_| Vec::new())
    }

    fn with_assets(extra_assets: impl FnOnce(DateTime<Utc>) -> Vec<Value>) -> Self {
        Self::with_defaults(extra_assets, |_| {})
    }

    fn with_defaults(
        extra_assets: impl FnOnce(DateTime<Utc>) -> Vec<Value>,
        adjust: impl FnOnce(&mut Value),
    ) -> Self {
        let parent = tempfile::tempdir_in("target").unwrap();
        let root = parent.path().join("store-error-marker");
        let socket = parent.path().join("api");
        let now = DateTime::<Utc>::from(SystemTime::now());
        let time = timestamp(now);
        let asset = |id, ty, criticality, tags: Value, facts: Value| {
            json!({
                "kind":"asset","spec":"adf/0.1","id":id,"type":ty,"owner":"person:approver-marker",
                "criticality":criticality,"depends_on":[],"dependents":[],"reachable_by":[],
                "tags":tags,"shared_writable":false,"source":"source:inventory-label-marker",
                "confirmed":time,"fresh_for":"7d","facts":facts,
            })
        };
        let mut assets = vec![
            asset(
                TARGET,
                "server",
                3,
                json!(["inventory-label-marker", "protected-text-marker"]),
                json!([
                    {"name":"assigned_identity","value":"fact-value-marker","source":SOURCE,"confirmed":time,"fresh_for":"1d"}
                ]),
            ),
            asset(SOURCE, "source", 1, json!([]), json!([])),
            asset(SECOND_SOURCE, "source", 1, json!([]), json!([])),
        ];
        assets[0]["address"] = json!("192.0.2.41");
        assets[0]["depends_on"] = json!([SOURCE]);
        assets.extend(extra_assets(now));
        let owner_public_key = parent.path().join("owner.pub");
        fs::write(&owner_public_key, key(7).public_key().to_openssh().unwrap()).unwrap();
        let inventory = parent.path().join("inventory.json");
        fs::write(
            &inventory,
            json!({"format":1,"observed":time,"assets":assets}).to_string(),
        )
        .unwrap();
        let installed = Command::new(env!("CARGO_BIN_EXE_homefield"))
            .arg("install")
            .arg(&root)
            .arg(owner_public_key)
            .arg(inventory)
            .output()
            .unwrap();
        assert!(
            installed.status.success(),
            "{}",
            String::from_utf8_lossy(&installed.stderr)
        );
        let uid = rustix::process::geteuid().as_raw();
        fs::write(root.join("mcp.json"), json!({
            "reference_key":"aa".repeat(32),
            "principals":[
                {"role":"reader","identity":READER,"uid":uid,"token_digest":sha256(token(1).as_bytes())},
                {"role":"planner","identity":PLANNER,"uid":uid,"token_digest":sha256(token(2).as_bytes())},
                {"role":"planner","identity":"agent:other-planner","uid":uid,"token_digest":sha256(token(3).as_bytes())},
                {"role":"reader","identity":"agent:unregistered","uid":uid,"token_digest":sha256(token(4).as_bytes())},
                {"role":"planner","identity":"agent:wrong-uid","uid":uid ^ 1,"token_digest":sha256(token(5).as_bytes())},
            ],
        }).to_string()).unwrap();
        let schema = fact_schema().unwrap();
        let mut authority = open_store(&root);
        authority.bootstrap(&schema, &sign(json!({
            "kind":"signers","spec":"adf/0.1","replaces":null,
            "people":[{"id":OWNER,"key":key(7).public_key().to_openssh().unwrap(),"signs":["rules","approvals"]}],
        })), now).unwrap();
        let vector = decode_signing_draft(
            &fs::read_to_string(".adf-spec/spec/conformance/core/read-on-critical-host.yaml")
                .unwrap(),
        )
        .unwrap();
        let mut action = vector["catalog"][0].clone();
        action["arguments"] = json!({"size":"count","where":"asset"});
        action["technique"] = json!("action-title-marker");
        action["effect"] = json!("action-title-marker");
        action["unverifiable"] = json!("action-title-marker");
        let mut class = vector["finding_classes"][0].clone();
        class["subject"] = json!(["host", "property"]);
        class["producers"] = json!([{"id":READER,"deterministic":false}]);
        let mut defaults = vector["defaults"].clone();
        defaults["protected"] = json!(["resource.tags.contains(\"protected-text-marker\")"]);
        for band in ["low", "moderate", "high"] {
            defaults["approval"][band]["approvers"] = json!([OWNER]);
        }
        adjust(&mut defaults);
        let defaults = sign(defaults);
        for doc in [sign(action), sign(class)] {
            authority.activate_version(&schema, &doc, now, &[]).unwrap();
        }
        let estate = EstateStore::open(root.join("estate"))
            .unwrap()
            .snapshot_at(now)
            .unwrap()
            .unwrap()
            .1;
        let request = document(&json!({
            "kind":"action_request","spec":"adf/0.1","action_type":ACTION,"target":TARGET,
            "arguments":{"size":1,"where":TARGET},"findings":[],"requested_by":PLANNER,"requested":time,
        }));
        authority
            .activate_version(
                &schema,
                &defaults,
                now,
                &[WitnessSeed {
                    id: "tagged-server",
                    request: &request,
                    estate: Some(&estate),
                    findings: &[],
                    rechecks: &BTreeMap::new(),
                }],
            )
            .unwrap();
        let hash = document_hash(defaults.value()).unwrap();
        let defaults = root.join("documents").join(format!("{}.json", &hash[7..]));
        Self {
            parent,
            root,
            socket,
            now,
            defaults,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_homefield"));
        command
            .args(["mcp-serve"])
            .arg(&self.root)
            .arg(&self.socket);
        command
    }

    async fn start(&self) -> Server {
        self.start_command(self.command()).await
    }

    async fn start_command(&self, mut command: Command) -> Server {
        let mut server = Server(command.stdout(Stdio::null()).spawn().unwrap());
        timeout(Duration::from_secs(5), async {
            while UnixStream::connect(&self.socket).await.is_err() {
                assert!(
                    server.0.try_wait().unwrap().is_none(),
                    "MCP server exited before binding"
                );
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("MCP server did not bind its socket");
        server
    }

    fn request(&self, target: &str, findings: &[String]) -> Value {
        json!({
            "action_type":ACTION, "target":target, "arguments":{"size":1,"where":target},
            "findings":findings, "requested":timestamp(self.now),
        })
    }

    fn finding(&self, id: &str, subject: &str, source: &str) -> Value {
        json!({
            "kind":"finding","spec":"adf/0.1","id":id,"class":"host.intrusion","subject":subject,
            "assets":[],"property":subject.strip_prefix("property:"),"produced_by":READER,
            "sources":[source],"observed":timestamp(self.now),
            "evidence_ref":sha256(b"raw-evidence-marker"),
        })
    }
}

#[cfg(feature = "l11")]
#[tokio::test]
async fn planner_map_and_requests_exclude_decoys_from_routine_work() {
    const MARKER: &str = "host:decoy";
    for marked in [false, true] {
        let fixture = Fixture::with_assets(|now| {
            vec![json!({
                "kind":"asset", "spec":"adf/0.1", "id":MARKER, "type":"server",
                "owner":OWNER, "criticality":0, "shared_writable":false, "tags":[],
                "depends_on":[], "dependents":[], "reachable_by":[], "facts":[],
                "source":SOURCE, "confirmed":timestamp(now), "fresh_for":"1d",
                "address":"192.0.2.42", "decoy":marked,
            })]
        });
        let _server = fixture.start().await;
        let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
        let map = planner.success("read_map", json!({})).await;
        assert_eq!(
            map["assets"].as_array().unwrap().len(),
            if marked { 3 } else { 4 }
        );
        let real = planner
            .success("request_action", fixture.request(TARGET, &[]))
            .await;
        assert_eq!(real["outcome"], "require_approval");

        let direct = planner
            .success("request_action", fixture.request(MARKER, &[]))
            .await;
        assert_eq!(direct["outcome"], if marked { "refuse" } else { "allow" });
        if marked {
            assert_eq!(direct["refusal"], "facts");
            let mut request = fixture.request(TARGET, &[]);
            request["arguments"]["where"] = json!(MARKER);
            let through_argument = planner.success("preview_action", request).await;
            assert_eq!(through_argument["refusal"], "facts");

            let mut invalid = fixture.request(MARKER, &[]);
            invalid["requested"] = json!("bad time");
            assert_eq!(
                planner.success("request_action", invalid).await["refusal"],
                "invalid_request"
            );
        }
    }
}

#[cfg(not(feature = "l11"))]
#[tokio::test]
async fn unsupported_decoy_revision_is_unreadable_for_a_gate_asset_argument() {
    let fixture = Fixture::new();
    let estate = fixture.root.join("estate");
    let revision = estate.join(format!("{}.json", timestamp(fixture.now)));
    let mut content: Value = serde_json::from_slice(&fs::read(&revision).unwrap()).unwrap();
    content["assets"][0]["decoy"] = json!(true);
    fs::write(revision, content.to_string()).unwrap();

    let server = fixture.start().await;
    let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
    planner
        .rejected("read_map", json!({}), "map_unavailable")
        .await;
    let decision = planner
        .success("request_action", fixture.request(TARGET, &[]))
        .await;
    assert_eq!(decision["refusal"], "facts");
    drop(planner);
    drop(server);
    let authority = open_store(&fixture.root);
    let recorded = authority.records().last().unwrap().value();
    assert_eq!(
        recorded["document"]["reasons"],
        json!([format!("argument where names unreadable asset {TARGET}")])
    );
}

#[tokio::test]
async fn shadow_socket_records_the_configured_harness_and_cost() {
    let fixture = Fixture::new();
    let mut proposal = open_store(&fixture.root)
        .version(homefield::formats::Kind::ActionType, ACTION)
        .unwrap()
        .value()
        .clone();
    proposal["id"] = json!("draft_inspection");
    proposal["signatures"] = json!([]);
    fs::write(
        fixture
            .root
            .join("drafts/action_type-draft_inspection.json"),
        proposal.to_string(),
    )
    .unwrap();
    let mut finding = fixture.finding(FINDING, TARGET, SOURCE);
    finding["class"] = json!("host.shadow");
    fs::write(
        fixture.root.join("drafts/finding_class-host.shadow.json"),
        json!({
            "kind": "finding_class", "spec": "adf/0.1", "id": "host.shadow",
            "subject": ["host"], "producers": [{"id": READER, "deterministic": false}],
            "replaces": null, "signatures": []
        })
        .to_string(),
    )
    .unwrap();
    let mut previous = None;
    for (model, version) in [
        ("fixture-local", "replay 1"),
        ("fixture-hosted", "replay 2"),
    ] {
        let settings = sha256(version.as_bytes());
        let harness = fixture.parent.path().join("harness.json");
        fs::write(
            &harness,
            json!({"agent": PLANNER, "model": model, "harness": version, "settings_digest": settings})
                .to_string(),
        )
        .unwrap();
        let mut command = fixture.command();
        command.arg("--shadow").arg(harness);
        let server = fixture.start_command(command).await;
        let mut reader = Client::connect(&fixture.socket, 1).await.unwrap();
        let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
        let mut other = Client::connect(&fixture.socket, 3).await.unwrap();
        let receipt = reader.success("submit_finding", finding.clone()).await;
        let findings = planner.success("read_findings", json!({})).await;
        assert_eq!(findings["findings"][0]["id"], receipt["id"]);
        assert_eq!(findings["findings"][0]["class"], "host.shadow");
        let id = receipt["id"].as_str().unwrap().to_owned();
        let mut request = fixture.request(TARGET, &[id]);
        request["action_type"] = json!("draft_inspection");
        planner
            .rejected("request_action", request.clone(), "missing_shadow_cost")
            .await;
        request["cost"] = json!({"tokens": 7, "seconds": 2});
        other
            .rejected(
                "request_action",
                request.clone(),
                "shadow_harness_identity_mismatch",
            )
            .await;
        let preview = planner.success("preview_action", request.clone()).await;
        let shadow = planner.success("request_action", request).await;
        assert_eq!(shadow["shadow"], true);
        assert_eq!(preview["shadow"], true);
        assert_eq!(preview["computed"]["band"], "low");
        assert_eq!(preview["request_hash"], shadow["request_hash"]);
        assert_eq!(preview["policy_digest"], shadow["policy_digest"]);
        drop(planner);
        drop(other);
        drop(reader);
        drop(server);
        let store = open_store(&fixture.root);
        let record = store.records().last().unwrap().value();
        let preview_record = store.records()[store.records().len() - 2].value();
        assert_eq!(preview["id"], preview_record["document"]["id"]);
        assert_eq!(preview_record["agent"], record["agent"]);
        assert_eq!(preview_record["cost"], record["cost"]);
        assert!(
            store
                .version(homefield::formats::Kind::ActionType, "draft_inspection")
                .is_none()
        );
        assert_eq!(shadow["id"], record["document"]["id"]);
        assert_eq!(record["agent"]["model"], model);
        assert_eq!(record["agent"]["harness"], version);
        assert_eq!(record["agent"]["settings_digest"], settings);
        assert_eq!(record["cost"], json!({"tokens": 7, "seconds": 2}));
        assert!(
            store
                .records()
                .iter()
                .all(|record| record.value()["event"] != "carried_out")
        );
        let reference = record["document"]["reasons"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        assert_ne!(previous.as_ref(), Some(reference));
        previous = Some(reference.clone());
    }
    let _server = fixture.start().await;
    let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
    let mut reader = Client::connect(&fixture.socket, 1).await.unwrap();
    reader
        .rejected("submit_finding", finding, "invalid_finding")
        .await;
    assert_eq!(
        planner.success("read_findings", json!({})).await["findings"],
        json!([])
    );
}

fn open_store(path: &Path) -> AuthorityStore {
    let ledger = PrivateKey::read_openssh_file(path.join("ledger")).unwrap();
    let public = LedgerKey::from_openssh(&ledger.public_key().to_openssh().unwrap()).unwrap();
    AuthorityStore::open(path, OWNER, [], &public, ledger).unwrap()
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Client {
    stream: BufReader<UnixStream>,
    id: u64,
}

impl Client {
    async fn connect(path: &Path, credential: u8) -> io::Result<Self> {
        let mut stream = UnixStream::connect(path).await?;
        stream
            .write_all(format!("{}\n", token(credential)).as_bytes())
            .await?;
        if stream.read_u8().await? != 1 {
            return Err(io::Error::other("authentication refused"));
        }
        let mut client = Self {
            stream: BufReader::new(stream),
            id: 0,
        };
        let init = client
            .rpc(
                "initialize",
                json!({
                    "protocolVersion":"2025-11-25","capabilities":{},
                    "clientInfo":{"name":"socket-test","version":"1"},
                }),
            )
            .await;
        assert!(
            init["result"]["capabilities"]["tools"].is_object(),
            "{init}"
        );
        client
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        Ok(client)
    }

    async fn send(&mut self, value: Value) {
        let bytes = format!("{value}\n");
        self.stream
            .get_mut()
            .write_all(bytes.as_bytes())
            .await
            .unwrap();
    }

    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
            .await;
        let mut received = String::new();
        timeout(Duration::from_secs(5), self.stream.read_line(&mut received))
            .await
            .unwrap()
            .unwrap();
        safe(&received);
        let value: Value = serde_json::from_str(&received).unwrap();
        assert_eq!(value["id"], self.id, "{value}");
        value
    }

    async fn call(&mut self, tool: &str, args: Value) -> Value {
        self.rpc("tools/call", json!({"name":tool,"arguments":args}))
            .await["result"]
            .clone()
    }

    async fn success(&mut self, tool: &str, args: Value) -> Value {
        let result = self.call(tool, args).await;
        assert_eq!(result["isError"], false, "{result}");
        assert!(result["structuredContent"].is_object(), "{result}");
        result["structuredContent"].clone()
    }

    async fn rejected(&mut self, tool: &str, args: Value, code: &str) {
        let result = self.call(tool, args).await;
        assert_eq!(result["isError"], true, "{result}");
        assert_eq!(result["content"][0]["text"], code);
    }

    async fn tools(&mut self) -> Vec<String> {
        self.rpc("tools/list", json!({})).await["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .collect()
    }
}

fn safe(wire: &str) {
    for marker in MARKERS {
        assert!(!wire.contains(marker), "leaked {marker}: {wire}");
    }
}

#[tokio::test]
async fn roles_project_safe_data_and_grade_only_readable_related_findings() {
    let fixture = Fixture::new();
    let server = fixture.start().await;
    for invalid in [5, 6] {
        assert!(
            timeout(
                Duration::from_secs(5),
                Client::connect(&fixture.socket, invalid)
            )
            .await
            .unwrap()
            .is_err()
        );
    }
    let mut reader = Client::connect(&fixture.socket, 1).await.unwrap();
    let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
    let mut unauthorized_reader = Client::connect(&fixture.socket, 4).await.unwrap();
    assert_eq!(reader.tools().await, ["submit_finding"]);
    assert_eq!(
        planner.tools().await,
        [
            "read_map",
            "read_findings",
            "preview_action",
            "request_action",
            "read_decision",
            #[cfg(feature = "l8")]
            "propose_grant",
        ]
    );

    let mut first = fixture.finding(FINDING, TARGET, SOURCE);
    first["assets"] = json!([TARGET]);
    #[cfg(feature = "l5")]
    {
        first["confidence"] = json!(100);
        for invalid in [json!(-1), json!(50.5), json!(101)] {
            let mut finding = first.clone();
            finding["confidence"] = invalid;
            reader
                .rejected("submit_finding", finding, "invalid_finding")
                .await;
        }
    }
    unauthorized_reader
        .rejected("submit_finding", first.clone(), "invalid_finding")
        .await;
    for (field, value) in [
        ("strength", json!("mechanical")),
        ("produced_by", json!("agent:other")),
        ("subject", json!("store:asset-id-marker")),
        ("class", json!("unregistered")),
        ("evidence_ref", json!("raw-evidence-marker")),
        ("observed", json!("secret-log-marker")),
        ("title", json!("secret-log-marker")),
    ] {
        let mut invalid = first.clone();
        invalid[field] = value;
        reader
            .rejected("submit_finding", invalid, "invalid_finding")
            .await;
    }
    let mut unlisted = first.clone();
    unlisted["produced_by"] = json!("agent:unregistered");
    unauthorized_reader
        .rejected("submit_finding", unlisted, "invalid_finding")
        .await;
    reader
        .rejected("read_map", json!({}), "tool_unavailable")
        .await;
    reader
        .rejected("read_findings", json!({}), "tool_unavailable")
        .await;
    reader
        .rejected("read_decision", json!({"id":"d-0"}), "tool_unavailable")
        .await;
    reader
        .rejected(
            "request_action",
            fixture.request(TARGET, &[]),
            "tool_unavailable",
        )
        .await;
    reader
        .rejected("approve", json!({}), "tool_unavailable")
        .await;
    planner
        .rejected("approve", json!({}), "tool_unavailable")
        .await;
    planner
        .rejected("submit_finding", first.clone(), "tool_unavailable")
        .await;
    planner
        .rejected(
            "unknown-tool-marker",
            json!({"title":"secret-log-marker"}),
            "tool_unavailable",
        )
        .await;

    let receipt = reader.success("submit_finding", first.clone()).await;
    assert_eq!(
        reader.success("submit_finding", first.clone()).await,
        receipt
    );
    let mut conflict = first;
    conflict["sources"] = json!([SECOND_SOURCE]);
    reader
        .rejected("submit_finding", conflict, "finding_conflict")
        .await;
    let mut ids = vec![receipt["id"].as_str().unwrap().to_owned()];
    for (id, subject) in [
        ("complement", TARGET),
        ("unrelated", "host:elsewhere"),
        ("property", "property:property-id-marker"),
    ] {
        let finding = fixture.finding(id, subject, SECOND_SOURCE);
        ids.push(
            reader.success("submit_finding", finding).await["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let findings = planner.success("read_findings", json!({})).await;
    assert_eq!(findings["findings"].as_array().unwrap().len(), 4);
    #[cfg(feature = "l5")]
    assert!(
        findings["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| { finding["id"] == ids[0] && finding["confidence"] == 100 })
    );
    assert!(
        findings["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["id"] == ids[0]
                    && finding["evidence_ref"]
                        .as_str()
                        .is_some_and(|reference| reference.starts_with("detail-"))
            })
    );
    let map = planner.success("read_map", json!({})).await;
    let node = map["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|asset| asset["type"] == "server")
        .unwrap();
    assert_eq!(node["depends_on"].as_array().unwrap().len(), 1);
    let target = node["id"].as_str().unwrap();
    let decision = planner
        .success("request_action", fixture.request(target, &ids[..2]))
        .await;
    assert_eq!(decision["outcome"], "require_approval");
    assert_eq!(decision["computed"]["target"], target);
    assert_eq!(decision["computed"]["strength"], "corroborated");
    assert_eq!(decision["arguments"]["where"], target);
    assert!(
        decision["lowered_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["protected"].is_string())
    );
    assert_eq!(decision["approval"]["needed"], 1);
    assert_eq!(decision["approvals"], json!([]));
    let definitions: Value =
        serde_json::from_str(include_str!("../schemas/core/documents.schema.json")).unwrap();
    let required: BTreeSet<_> = definitions["$defs"]["decision"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field.as_str().unwrap())
        .collect();
    assert_eq!(
        decision
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        required
    );
    assert_eq!(
        planner
            .success("read_decision", json!({"id":decision["id"]}))
            .await,
        decision
    );

    let file_key = sha256(b"complement");
    let path = fixture
        .root
        .join("findings")
        .join(format!("{}.json", &file_key[7..]));
    #[cfg(feature = "l5")]
    fs::write(&path, "secret-log-marker").unwrap();
    #[cfg(not(feature = "l5"))]
    {
        let mut entry: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        entry["finding"]["confidence"] = json!(100);
        fs::write(&path, entry.to_string()).unwrap();
    }
    let unrelated = planner
        .success("request_action", fixture.request(target, &ids))
        .await;
    assert_eq!(unrelated["computed"]["strength"], "single");
    assert_eq!(unrelated["errors"], json!([]));

    let mut forged = fixture.request(target, &[]);
    forged["requested_by"] = json!("agent:other-planner");
    let refused = planner.success("request_action", forged).await;
    assert_eq!(refused["refusal"], "invalid_request");

    let mut unknown = fixture.request(target, &[]);
    unknown["action_type"] = json!("unknown-action-marker");
    let refused = planner.success("request_action", unknown).await;
    assert_eq!(refused["refusal"], "unknown_action_type");

    let mut malformed = fixture.request(target, &[]);
    malformed["arguments"]["argument-name-marker"] =
        json!({"argument-value-marker":"secret-log-marker"});
    let refused = planner.success("request_action", malformed).await;
    assert_eq!(refused["refusal"], "invalid_request");

    drop(server);
    let store = open_store(&fixture.root);
    assert_eq!(
        store
            .records()
            .iter()
            .filter(|record| record.value()["event"] == "decided")
            .count(),
        5
    );
    assert!(
        store
            .records()
            .iter()
            .filter(|record| record.value()["event"] == "decided")
            .all(|record| { record.value()["document"]["requested_by"] == PLANNER })
    );
}

#[tokio::test]
async fn parallel_decisions_and_policy_validation_pause_precedence() {
    let fixture = Fixture::new();
    let server = fixture.start().await;
    let mut one = Client::connect(&fixture.socket, 2).await.unwrap();
    let mut two = Client::connect(&fixture.socket, 3).await.unwrap();
    let request = fixture.request(TARGET, &[]);
    let (first, second) = tokio::join!(
        one.success("request_action", request.clone()),
        two.success("request_action", request.clone()),
    );
    assert_ne!(first["id"], second["id"]);
    assert_eq!(first["request_hash"], second["request_hash"]);
    for (client, own, other) in [(&mut one, &first, &second), (&mut two, &second, &first)] {
        assert_eq!(
            client
                .success("read_decision", json!({"id":own["id"]}))
                .await,
            *own
        );
        client
            .rejected(
                "read_decision",
                json!({"id":other["id"]}),
                "decision_unavailable",
            )
            .await;
        client
            .rejected(
                "read_decision",
                json!({"id":own["request_hash"]}),
                "decision_unavailable",
            )
            .await;
    }

    // This asset reference is syntactically valid but has no map entry. It
    // fails only at step 3 and must remain unresolved while paused.
    let mut unresolvable = request.clone();
    unresolvable["arguments"]["where"] = json!("host:absent");
    let mut omitted = unresolvable.clone();
    omitted["arguments"]
        .as_object_mut()
        .unwrap()
        .remove("where");
    let mut negative = unresolvable.clone();
    negative["arguments"]["size"] = json!(-1);
    let mut wrong_type = request.clone();
    wrong_type["target"] = json!("store:asset-id-marker");
    let mut bad_time = request.clone();
    bad_time["requested"] = json!("request-time-marker");
    assert_eq!(
        one.success("request_action", unresolvable.clone()).await["refusal"],
        "facts"
    );

    drop(one);
    drop(two);
    drop(server);
    let paused = Command::new(env!("CARGO_BIN_EXE_homefield"))
        .arg("pause")
        .arg(&fixture.root)
        .arg("socket-test-pause")
        .output()
        .unwrap();
    assert!(
        paused.status.success(),
        "{}",
        String::from_utf8_lossy(&paused.stderr)
    );
    let server = fixture.start().await;
    let mut one = Client::connect(&fixture.socket, 2).await.unwrap();
    let payloads = [
        (omitted, json!("invalid_request")),
        (negative, json!("invalid_request")),
        (wrong_type, json!("invalid_request")),
        (bad_time, json!("invalid_request")),
        (unresolvable, Value::Null),
        (request, Value::Null),
    ];
    let mut ids = BTreeSet::new();
    for (tool, shadow) in [("request_action", false), ("preview_action", true)] {
        for (request, refusal) in &payloads {
            let decision = one.success(tool, request.clone()).await;
            assert_eq!(decision["shadow"], shadow);
            assert_eq!(&decision["refusal"], refusal, "{decision}");
            if refusal.is_null() {
                assert_eq!(decision["outcome"], "advise");
                assert_eq!(decision["autonomy"], "A0");
                assert_eq!(
                    decision["lowered_by"],
                    json!([{"pause_switch":true,"highest":"A0"}])
                );
            }
            assert!(decision["computed"].is_null());
            assert!(ids.insert(decision["id"].as_str().unwrap().to_owned()));
        }
    }

    fs::write(&fixture.defaults, "secret-log-marker").unwrap();
    for (tool, shadow) in [("request_action", false), ("preview_action", true)] {
        for (request, _) in &payloads {
            let decision = one.success(tool, request.clone()).await;
            assert_eq!(decision["shadow"], shadow);
            assert_eq!(decision["refusal"], "policy_unreadable");
            assert!(decision["policy_digest"].is_null());
            assert!(decision["compiled_digest"].is_null());
            assert_eq!(decision["lowered_by"], json!([]));
            assert!(ids.insert(decision["id"].as_str().unwrap().to_owned()));
        }
    }
    drop(server);
    let store = open_store(&fixture.root);
    let records: Vec<_> = store
        .records()
        .iter()
        .map(Document::value)
        .filter(|record| record["event"] == "decided")
        .collect();
    assert_eq!(records.len(), 3 + 4 * payloads.len());
    assert_ne!(records[0]["decision"], records[1]["decision"]);
    assert!(records.iter().all(|record| {
        record["document"].get("requested").is_none() && record["signature"].is_string()
    }));
    assert!(
        ids.iter()
            .all(|id| records.iter().any(|record| record["document"]["id"] == *id))
    );
}

#[tokio::test]
async fn service_restarts_after_signals_and_preserves_an_active_listener() {
    let mut fixture = Fixture::new();
    // A service using an owner-private socket can put it in the installation.
    fixture.socket = fixture.root.join("api");
    for signal in [Signal::INT, Signal::TERM] {
        let mut server = fixture.start().await;
        let _client = Client::connect(&fixture.socket, 2).await.unwrap();
        let pid = Pid::from_raw(server.0.id().try_into().unwrap()).unwrap();
        kill_process(pid, signal).unwrap();
        let status = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = server.0.try_wait().unwrap() {
                    break status;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(status.success());
        assert!(!fixture.socket.exists());
    }

    let server = fixture.start().await;
    let _client = Client::connect(&fixture.socket, 2).await.unwrap();
    drop(server);
    assert!(fixture.socket.exists());
    let server = fixture.start().await;
    let mut client = Client::connect(&fixture.socket, 2).await.unwrap();
    assert!(client.success("read_map", json!({})).await["assets"].is_array());
    drop(server);
    fs::remove_file(&fixture.socket).unwrap();

    // An unrelated Unix listener owns this path without the Homefield lock.
    let listener = UnixListener::bind(&fixture.socket).unwrap();
    let attempt = fixture.command().output().unwrap();
    assert!(!attempt.status.success());
    assert!(String::from_utf8_lossy(&attempt.stderr).contains("socket path is in use"));
    let _client = UnixStream::connect(&fixture.socket).await.unwrap();
    listener.accept().await.unwrap();
}

#[test]
fn writable_or_linked_stores_refuse_to_bind() {
    let fixture = Fixture::new();
    fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(!fixture.command().status().unwrap().success());
    assert!(!fixture.socket.exists());
    fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o700)).unwrap();
    #[cfg(target_os = "macos")]
    {
        let acl = exacl::AclEntry::allow_user("nobody", exacl::Perm::WRITE, None);
        exacl::setfacl(&[&fixture.root], &[acl], None).unwrap();
        assert!(!fixture.command().status().unwrap().success());
        exacl::setfacl(&[&fixture.root], &[], None).unwrap();
    }
    let findings = fixture.root.join("findings");
    fs::create_dir(&findings).unwrap();
    fs::set_permissions(&findings, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(!fixture.command().status().unwrap().success());
    fs::remove_dir(findings).unwrap();
    let shared = fixture.parent.path().join("shared");
    fs::create_dir(&shared).unwrap();
    symlink(
        shared.canonicalize().unwrap(),
        fixture.root.join("findings"),
    )
    .unwrap();
    assert!(!fixture.command().status().unwrap().success());
    assert!(!fixture.socket.exists());
}

#[tokio::test]
async fn stdio_child_authenticates_and_relays_mcp() {
    let fixture = Fixture::new();
    let _server = fixture.start().await;
    let token_file = fixture.parent.path().join("reader-token");
    fs::write(&token_file, format!("{}\n", token(1))).unwrap();
    fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_homefield"));
    command
        .arg("mcp-connect")
        .arg(&fixture.socket)
        .arg(token_file)
        .arg(rustix::process::geteuid().as_raw().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut bridge = Server(command.spawn().unwrap());
    let mut input = bridge.0.stdin.take().unwrap();
    let output = bridge.0.stdout.take().unwrap();
    let reply = tokio::task::spawn_blocking(move || {
        let mut output = io::BufReader::new(output);
        let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":"bridge","version":"1"}
        }});
        writeln!(input, "{init}").unwrap();
        let mut response = String::new();
        output.read_line(&mut response).unwrap();
        serde_json::from_str::<Value>(&response).unwrap()
    });
    let response = timeout(Duration::from_secs(5), reply)
        .await
        .unwrap()
        .unwrap();
    assert!(
        response["result"]["capabilities"]["tools"].is_object(),
        "{response}"
    );
}

#[tokio::test]
async fn decision_read_includes_the_counted_human_approval() {
    let fixture = Fixture::new();
    let schema = fact_schema().unwrap();
    let mut store = open_store(&fixture.root);
    let now = fixture.now;
    let estate = EstateStore::open(fixture.root.join("estate"))
        .unwrap()
        .snapshot_at(now)
        .unwrap()
        .unwrap()
        .1;
    let mut request = fixture.request(TARGET, &[]);
    request["kind"] = json!("action_request");
    request["spec"] = json!("adf/0.1");
    request["requested_by"] = json!(PLANNER);
    let attribution = Attribution {
        agent: PLANNER,
        model: "test",
        harness: "test",
        settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        tokens: 0,
        seconds: 0,
    };
    let decide = |store: &mut AuthorityStore, asking| {
        store
            .decide(
                &schema,
                PolicyRequest {
                    now,
                    request: RequestInput::Decoded(&request),
                    runtime: RuntimeSnapshot {
                        pause: Some(false),
                        hourly_count: None,
                        ledger_writable: true,
                        rechecks: &BTreeMap::new(),
                    },
                    asking,
                },
                &attribution,
                || Ok(Some(&estate)),
                |_| None,
            )
            .unwrap()
    };
    let asked = decide(&mut store, None);
    let asking = asked.value()["decision"].as_str().unwrap();
    assert_eq!(asked.value()["document"]["outcome"], "require_approval");
    let mut answer = json!({
        "kind":"approval","spec":"adf/0.1","decision":asking,"request_hash":asked.value()["document"]["request_hash"],
        "approver":OWNER,"answer":"approve","decided":timestamp(now),
    });
    answer["signature"] = signature(&answer);
    let approval_hash = document_hash(&answer).unwrap();
    store.answer(&document(&answer), now).unwrap();
    let allowed = decide(&mut store, Some(asking));
    assert_eq!(allowed.value()["document"]["outcome"], "allow");
    assert_eq!(
        allowed.value()["document"]["approvals"],
        json!([approval_hash])
    );
    drop(store);
    let _server = fixture.start().await;
    let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
    let read = planner
        .success(
            "read_decision",
            json!({"id":allowed.value()["document"]["id"]}),
        )
        .await;
    assert_eq!(read["outcome"], "allow");
    assert_eq!(read["approvals"], json!([approval_hash]));
}
