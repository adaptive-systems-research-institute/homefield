//! Local MCP knowledge-plane interface. Connection authentication binds a
//! principal before MCP initialization, and each tool dispatch checks its role.

mod findings;
mod local;
mod projection;
mod tools;

use std::{
    cell::OnceCell,
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use chrono::{DateTime, Utc};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig,
    },
    service::RequestContext,
};
use serde_json::{Map, json};
use ssh_key::PrivateKey;

use crate::{
    authority::{
        canonical::sha256,
        signatures::LedgerKey,
        store::{AuthorityStore, PolicyRequest},
    },
    estate::{snapshot::Snapshot, store::EstateStore},
    formats::{Document, FormatError, Kind, Problem, Value},
    gate::{
        decide::{RequestInput, RuntimeSnapshot},
        facts::FactSchema,
    },
    ledger::Attribution,
};

use self::{
    findings::Findings,
    local::{Config, Principal, Role, Socket},
    projection::{Projector, References},
    tools::Operation,
};

/// Bind the local socket over an existing service-owned installation. This
/// interface exposes the decision service and has no execution callback.
pub async fn serve(root: &Path, socket: &Path, schema: FactSchema) -> io::Result<()> {
    let root = local::private_root(root)?;
    let config = Arc::new(Config::load(&root)?);
    let public = LedgerKey::from_openssh(&fs::read_to_string(root.join("ledger-key.pub"))?)
        .map_err(io::Error::other)?;
    let private =
        PrivateKey::read_openssh_file(root.join("ledger-key")).map_err(io::Error::other)?;
    let authority = AuthorityStore::open(&root, &config.installer, [], &public, private)?;
    let state = Arc::new(State {
        schema,
        authority: Mutex::new(authority),
        estate: EstateStore::open(root.join("estate"))?,
        findings: Findings::open(&root)?,
        projector: Projector::new(config.reference_key.as_bytes()),
        pause: root.join("pause"),
    });
    Socket::bind(socket)?.serve(config, state).await
}

/// Adapt a local Unix socket to an MCP harness that launches a stdio child.
pub async fn connect(socket: &Path, token_file: &Path, server_uid: u32) -> io::Result<()> {
    local::bridge(socket, token_file, server_uid).await
}

struct Session {
    state: Arc<State>,
    role: Role,
    identity: Arc<str>,
    references: Arc<Mutex<References>>,
}

impl Session {
    fn new(principal: &Principal, state: Arc<State>) -> Self {
        Self {
            state,
            role: principal.role,
            identity: Arc::from(principal.identity.as_str()),
            references: Arc::default(),
        }
    }
}

impl ServerHandler for Session {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(
            Operation::for_role(self.role)
                .iter()
                .map(|operation| operation.schema())
                .collect(),
        ))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(&operation) = Operation::for_role(self.role)
            .iter()
            .find(|operation| operation.name() == request.name)
        else {
            return Ok(CallToolResponse::Complete(tool_error("tool_unavailable")));
        };
        let state = self.state.clone();
        let references = self.references.clone();
        let identity = self.identity.clone();
        let result = tokio::task::spawn_blocking(move || {
            let mut references = references.lock().map_err(|_| "service_unavailable")?;
            state.call(
                operation,
                request.arguments.unwrap_or_default(),
                &identity,
                &mut references,
            )
        })
        .await;
        Ok(CallToolResponse::Complete(match result {
            Ok(Ok(value)) => CallToolResult::structured(value),
            Ok(Err(code)) => tool_error(code),
            Err(_) => tool_error("service_unavailable"),
        }))
    }
}

fn tool_error(code: &'static str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(code)])
}

struct State {
    schema: FactSchema,
    authority: Mutex<AuthorityStore>,
    estate: EstateStore,
    findings: Findings,
    projector: Projector,
    pause: PathBuf,
}

type ToolOutput = Result<Value, &'static str>;

impl State {
    fn call(
        &self,
        operation: Operation,
        arguments: Map<String, Value>,
        identity: &str,
        refs: &mut References,
    ) -> ToolOutput {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "service_unavailable")?;
        let now = DateTime::<Utc>::from_timestamp(duration.as_secs() as i64, 0)
            .ok_or("service_unavailable")?;
        match operation {
            Operation::SubmitFinding => {
                let finding = Document::from_value(Value::Object(arguments), Kind::Finding)
                    .map_err(|_| "invalid_finding")?;
                let authority = self.authority.lock().map_err(|_| "service_unavailable")?;
                authority
                    .admit_finding(&finding, identity)
                    .map_err(|_| "invalid_finding")?;
                self.findings
                    .submit(&finding, identity)
                    .map_err(|error| match error.kind() {
                        io::ErrorKind::AlreadyExists => "finding_conflict",
                        _ => "service_unavailable",
                    })?;
                let id = finding.value()["id"].as_str().expect("finding ID");
                Ok(json!({"id": self.projector.finding_id(id)}))
            }
            Operation::ReadMap if arguments.is_empty() => {
                let snapshot = self
                    .estate
                    .snapshot_at(now)
                    .map_err(|_| "map_unavailable")?
                    .map_or_else(Snapshot::default, |(_, snapshot)| snapshot);
                Ok(self.projector.map(&snapshot, now, refs))
            }
            Operation::ReadFindings if arguments.is_empty() => {
                let authority = self.authority.lock().map_err(|_| "service_unavailable")?;
                let entries = self.findings.list().map_err(|_| "findings_unavailable")?;
                refs.clear_findings();
                let findings: Vec<_> = entries
                    .iter()
                    .filter(|entry| {
                        authority
                            .admit_finding(&entry.document, &entry.producer)
                            .is_ok()
                    })
                    .map(|entry| self.projector.finding(entry.document.value(), refs))
                    .collect();
                Ok(json!({"findings":findings}))
            }
            Operation::RequestAction => self.request_action(now, arguments, identity, refs),
            Operation::ReadDecision => {
                let id = arguments
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|_| arguments.len() == 1)
                    .ok_or("invalid_arguments")?;
                let authority = self.authority.lock().map_err(|_| "service_unavailable")?;
                let records = authority.records();
                let position = records
                    .iter()
                    .rposition(|record| {
                        let record = record.value();
                        let decision = &record["document"];
                        record["event"] == "decided"
                            && decision["id"] == id
                            && decision["requested_by"] == identity
                    })
                    .ok_or("decision_unavailable")?;
                let decision = &records[position].value()["document"];
                let action = records[..position].iter().rev().find_map(|record| {
                    let record = record.value();
                    let action = &record["document"];
                    (record["event"] == "activated"
                        && action["kind"] == "action_type"
                        && action["id"] == decision["action_type"])
                        .then_some(action)
                });
                Ok(self.projector.decision(decision, action))
            }
            _ => Err("invalid_arguments"),
        }
    }

    fn request_action(
        &self,
        now: DateTime<Utc>,
        mut arguments: Map<String, Value>,
        identity: &str,
        refs: &References,
    ) -> ToolOutput {
        // The transport only adds identity and translates references it already
        // issued. Policy, document validation and fact lookup belong to the gate.
        let unexpected = arguments.keys().any(|key| {
            !matches!(
                key.as_str(),
                "action_type" | "target" | "arguments" | "findings" | "requested"
            )
        });
        if unexpected {
            arguments.insert("unexpected_transport_field".into(), Value::Bool(true));
        }
        arguments.insert("kind".into(), json!("action_request"));
        arguments.insert("spec".into(), json!("adf/0.1"));
        arguments.insert("requested_by".into(), json!(identity));
        refs.resolve_request(&mut arguments);
        let request = Value::Object(arguments);
        let readings = OnceCell::new();
        let citations = OnceCell::new();
        let mut authority = self.authority.lock().map_err(|_| "service_unavailable")?;
        let settings_digest = sha256(b"homefield local MCP");
        let record = authority
            .decide(
                &self.schema,
                PolicyRequest {
                    now,
                    request: RequestInput::Decoded(&request),
                    runtime: RuntimeSnapshot {
                        pause: fs::read_to_string(&self.pause).ok().and_then(|value| {
                            match value.trim() {
                                "true" => Some(true),
                                "false" => Some(false),
                                _ => None,
                            }
                        }),
                        // The rate counter and deterministic verifier own these inputs.
                        hourly_count: None,
                        ledger_writable: true,
                        rechecks: &BTreeMap::new(),
                    },
                    asking: None,
                },
                &Attribution {
                    agent: identity,
                    model: "unreported",
                    harness: "local-mcp",
                    settings_digest: &settings_digest,
                    tokens: 0,
                    seconds: 0,
                },
                || {
                    readings
                        .get_or_init(|| {
                            self.estate
                                .snapshot_at(now)
                                .map(|entry| entry.map(|(_, snapshot)| snapshot))
                                .map_err(|_| {
                                    FormatError::new(
                                        Some(Kind::Asset),
                                        "",
                                        Problem::Invalid,
                                        "estate snapshot unreadable",
                                    )
                                })
                        })
                        .as_ref()
                        .map(Option::as_ref)
                        .map_err(Clone::clone)
                },
                |id| {
                    let entry = citations
                        .get_or_init(|| self.findings.cited(&request))
                        .get(id)?;
                    Some((&entry.document, entry.producer.as_str()))
                },
            )
            .map_err(|_| "decision_unavailable")?;
        Ok(self.project_decision(&authority, &record.value()["document"]))
    }

    fn project_decision(&self, authority: &AuthorityStore, decision: &Value) -> Value {
        let action = decision["action_type"]
            .as_str()
            .and_then(|id| authority.version(Kind::ActionType, id));
        self.projector
            .decision(decision, action.map(Document::value))
    }
}
