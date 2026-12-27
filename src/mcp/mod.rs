//! Local MCP knowledge-plane interface. Connection authentication binds a
//! principal before MCP initialization, and each tool dispatch checks its role.

pub(crate) mod findings;
mod local;
mod projection;
mod tools;

use std::{
    cell::OnceCell,
    collections::BTreeMap,
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    authority::{
        canonical::sha256,
        store::{AuthorityStore, PolicyRequest},
    },
    cli::install::Installation,
    estate::{snapshot::Snapshot, store::EstateStore},
    formats::{Document, FormatError, Kind, Problem, Value},
    gate::{
        compiler::CompiledPolicy,
        decide::{PolicyUnavailable, RequestInput, RuntimeSnapshot},
        facts::FactSchema,
    },
    ledger::{ACTION_PREVIEW_HARNESS, ACTION_PREVIEW_REASON, Attribution, GateRequest},
    shadow::{Cost, Evaluation, Harness},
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

use self::{
    findings::Findings,
    local::{Config, Principal, Role, Socket},
    projection::{Projector, References},
    tools::Operation,
};

/// Bind the local socket over an existing service-owned installation. This
/// interface exposes the decision service and has no execution callback.
pub async fn serve(root: &Path, socket: &Path, schema: FactSchema) -> io::Result<()> {
    serve_with_harness(root, socket, schema, None).await
}

pub async fn serve_shadow(
    root: &Path,
    socket: &Path,
    schema: FactSchema,
    harness: Harness,
) -> io::Result<()> {
    serve_with_harness(root, socket, schema, Some(harness)).await
}

async fn serve_with_harness(
    root: &Path,
    socket: &Path,
    schema: FactSchema,
    harness: Option<Harness>,
) -> io::Result<()> {
    let (root, socket) = local::service_paths(root, socket)?;
    let config = Arc::new(Config::load(&root)?);
    let installation =
        Installation::read(&root).map_err(|error| io::Error::other(error.to_string()))?;
    let authority = installation
        .open_store()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let estate = installation
        .estate()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let shadow = if let Some(harness) = harness {
        let proposals = installation
            .proposals(&authority)
            .map_err(|error| io::Error::other(error.to_string()))?;
        Some(ShadowMode {
            harness,
            proposals,
            provenance: format!(
                "Shadow MCP run from sequence {}",
                authority.records().len() + 1
            ),
            evaluation: Mutex::default(),
        })
    } else {
        None
    };
    let state = Arc::new(State {
        schema,
        authority: Mutex::new(authority),
        estate,
        findings: Findings::open(&root, shadow.is_some())?,
        #[cfg(feature = "l8")]
        grant_proposals: crate::later::l8::Proposals::open(&root, shadow.is_some())?,
        projector: Projector::new(config.reference_key.as_bytes()),
        shadow,
    });
    let socket = Socket::bind(&socket).await?;
    #[cfg(feature = "l1")]
    {
        tokio::select! {
            result = socket.serve(config, state.clone()) => result,
            result = check_promotions(state) => result,
        }
    }
    #[cfg(not(feature = "l1"))]
    {
        socket.serve(config, state).await
    }
}

#[cfg(feature = "l1")]
async fn check_promotions(state: Arc<State>) -> io::Result<()> {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_error = None;
    loop {
        tick.tick().await;
        let state = state.clone();
        let result = tokio::task::spawn_blocking(move || {
            let mut authority = state
                .authority
                .lock()
                .map_err(|_| io::Error::other("authority lock poisoned"))?;
            let now = decision_time().map_err(io::Error::other)?;
            authority
                .recheck_promotions(now)
                .map_err(io::Error::other)?;
            Ok::<_, io::Error>(())
        })
        .await
        .map_err(io::Error::other)?;
        let error = result.err().map(|error| error.to_string());
        if error != last_error {
            if let Some(error) = &error {
                eprintln!("homefield promotion check: {error}");
            }
            last_error = error;
        }
    }
}

/// Adapt a local Unix socket to an MCP harness that launches a stdio child.
pub async fn connect(socket: &Path, token_file: &Path, server_uid: u32) -> io::Result<()> {
    local::bridge(socket, token_file, server_uid).await
}

struct Session {
    state: Arc<State>,
    role: Role,
    caller: Caller,
    references: Arc<Mutex<References>>,
}

#[derive(Clone)]
struct Caller {
    identity: Arc<str>,
    #[cfg(feature = "l4")]
    origin: Option<crate::later::l4::Origin>,
}

impl Session {
    fn new(principal: &Principal, state: Arc<State>) -> Self {
        Self {
            state,
            role: principal.role,
            caller: Caller {
                identity: Arc::from(principal.identity.as_str()),
                #[cfg(feature = "l4")]
                origin: principal.origin,
            },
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
                .map(|operation| operation.schema(self.state.shadow.is_some()))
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
        let caller = self.caller.clone();
        let result = tokio::task::spawn_blocking(move || {
            let mut references = references.lock().map_err(|_| "service_unavailable")?;
            state.call(
                operation,
                request.arguments.unwrap_or_default(),
                &caller,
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
    #[cfg(feature = "l8")]
    grant_proposals: crate::later::l8::Proposals,
    projector: Projector,
    shadow: Option<ShadowMode>,
}

struct ShadowMode {
    harness: Harness,
    proposals: Vec<Document>,
    provenance: String,
    evaluation: Mutex<Evaluation>,
}

impl ShadowMode {
    fn compile<'a>(
        &self,
        authority: &AuthorityStore,
        schema: &'a FactSchema,
        now: DateTime<Utc>,
    ) -> Result<CompiledPolicy<'a, true>, PolicyUnavailable> {
        let proposals: Vec<_> = self.proposals.iter().collect();
        authority.compile_shadow(schema, now, &proposals)
    }
}

type ToolOutput = Result<Value, &'static str>;

fn decision_time() -> Result<DateTime<Utc>, &'static str> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "service_unavailable")?;
    DateTime::<Utc>::from_timestamp(duration.as_secs() as i64, 0).ok_or("service_unavailable")
}

impl State {
    fn call(
        &self,
        operation: Operation,
        arguments: Map<String, Value>,
        caller: &Caller,
        refs: &mut References,
    ) -> ToolOutput {
        let identity = caller.identity.as_ref();
        match operation {
            Operation::SubmitFinding => {
                let finding = Document::from_value(Value::Object(arguments), Kind::Finding)
                    .map_err(|_| "invalid_finding")?;
                let authority = self.authority.lock().map_err(|_| "service_unavailable")?;
                let policy = self.finding_policy(&authority)?;
                if !Self::admits(&authority, policy.as_ref(), &finding, identity) {
                    return Err("invalid_finding");
                }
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
                let now = decision_time()?;
                let snapshot = self
                    .estate
                    .snapshot_at(now)
                    .map_err(|_| "map_unavailable")?
                    .map_or_else(Snapshot::default, |(_, snapshot)| snapshot);
                Ok(self.projector.map(&snapshot, now, refs))
            }
            Operation::ReadFindings if arguments.is_empty() => {
                let authority = self.authority.lock().map_err(|_| "service_unavailable")?;
                let policy = self.finding_policy(&authority)?;
                let entries = self.findings.list().map_err(|_| "findings_unavailable")?;
                #[cfg(feature = "l9")]
                let dispositions =
                    crate::later::l9::View::new(authority.records(), decision_time()?);
                refs.clear_findings();
                let findings: Vec<_> = entries
                    .iter()
                    .filter(|entry| {
                        #[cfg(feature = "l9")]
                        if self.shadow.is_none()
                            && dispositions.hides(&entry.document, |id| {
                                self.findings.read(id).map(|entry| entry.document)
                            })
                        {
                            return false;
                        }
                        Self::admits(
                            &authority,
                            policy.as_ref(),
                            &entry.document,
                            &entry.producer,
                        )
                    })
                    .map(|entry| self.projector.finding(entry.document.value(), refs))
                    .collect();
                Ok(json!({"findings":findings}))
            }
            Operation::PreviewAction | Operation::RequestAction => self.request_action(
                arguments,
                caller,
                refs,
                matches!(operation, Operation::PreviewAction),
            ),
            #[cfg(feature = "l8")]
            Operation::ProposeGrant => self.propose_grant(arguments, identity, refs),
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

    #[cfg(feature = "l8")]
    fn propose_grant(
        &self,
        arguments: Map<String, Value>,
        identity: &str,
        refs: &References,
    ) -> ToolOutput {
        let proposal = Document::from_value(Value::Object(arguments), Kind::GrantProposal)
            .map_err(|_| "invalid_grant_proposal")?;
        if proposal.value()["proposed_by"] != identity {
            return Err("invalid_grant_proposal");
        }
        if self
            .shadow
            .as_ref()
            .is_some_and(|mode| mode.harness.agent != identity)
        {
            return Err("shadow_harness_identity_mismatch");
        }
        let mut proposal = proposal.into_value();
        let citations = proposal["findings"]
            .as_array_mut()
            .expect("proposal findings");
        for citation in citations.iter_mut() {
            let id = citation
                .as_str()
                .and_then(|reference| refs.resolve_finding(reference))
                .ok_or("invalid_proposal_evidence")?;
            *citation = id.into();
        }
        let authority = self.authority.lock().map_err(|_| "service_unavailable")?;
        let now = decision_time()?;
        let policy = self.finding_policy(&authority)?;
        let findings = self.findings.cited(&proposal);
        for id in proposal["findings"].as_array().expect("proposal findings") {
            let entry = findings
                .get(id.as_str().expect("finding ID"))
                .ok_or("invalid_proposal_evidence")?;
            let earlier = entry.document.value()["observed"]
                .as_str()
                .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
                .is_some_and(|observed| observed < now);
            if !earlier
                || !Self::admits(
                    &authority,
                    policy.as_ref(),
                    &entry.document,
                    &entry.producer,
                )
            {
                return Err("invalid_proposal_evidence");
            }
        }
        let proposal = Document::from_value(proposal, Kind::GrantProposal)
            .map_err(|_| "invalid_grant_proposal")?;
        self.grant_proposals
            .submit(&proposal, now)
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => "proposal_conflict",
                _ => "service_unavailable",
            })?;
        Ok(json!({"id": proposal.value()["id"], "state": "proposed"}))
    }

    fn finding_policy(
        &self,
        authority: &AuthorityStore,
    ) -> Result<Option<CompiledPolicy<'_, true>>, &'static str> {
        self.shadow
            .as_ref()
            .map(|mode| {
                mode.compile(authority, &self.schema, decision_time()?)
                    .map_err(|_| "findings_unavailable")
            })
            .transpose()
    }

    fn admits(
        authority: &AuthorityStore,
        shadow: Option<&CompiledPolicy<'_, true>>,
        finding: &Document,
        producer: &str,
    ) -> bool {
        match shadow {
            Some(policy) => policy.catalog().bind_finding(finding, producer).is_ok(),
            None => authority.admit_finding(finding, producer).is_ok(),
        }
    }

    fn request_action(
        &self,
        mut arguments: Map<String, Value>,
        caller: &Caller,
        refs: &References,
        preview: bool,
    ) -> ToolOutput {
        let identity = caller.identity.as_ref();
        let shadow = if let Some(shadow) = &self.shadow {
            if shadow.harness.agent != identity {
                return Err("shadow_harness_identity_mismatch");
            }
            let cost = arguments.remove("cost").ok_or("missing_shadow_cost")?;
            let cost = serde_json::from_value::<Cost>(cost).map_err(|_| "invalid_shadow_cost")?;
            Some((shadow, cost))
        } else {
            None
        };
        // Translate references already issued to this session. Policy and
        // request validation belong to the gate.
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
        let now = decision_time()?;
        let harness = if preview {
            ACTION_PREVIEW_HARNESS
        } else {
            "local-mcp"
        };
        let settings_digest = sha256(b"homefield local MCP");
        let attribution = shadow
            .map(|(mode, cost)| mode.harness.attribution(cost))
            .unwrap_or(Attribution {
                agent: identity,
                model: "unreported",
                harness,
                settings_digest: &settings_digest,
                tokens: 0,
                seconds: 0,
            });
        let runtime = RuntimeSnapshot {
            // Owner pause and lift are committed authority records.
            pause: Some(false),
            // The live ledger or shadow evaluation supplies the count.
            hourly_count: None,
            ledger_writable: true,
            rechecks: &BTreeMap::new(),
        };
        let read_snapshot = || {
            let snapshot = readings
                .get_or_init(|| {
                    self.estate
                        .snapshot_at(now)
                        .map(|entry| entry.map(|(_, snapshot)| snapshot))
                        .or_else(|error| {
                            if crate::estate::store::unsupported_asset(&error) {
                                // B.6 treats an unsupported document as unreadable.
                                return Ok(None);
                            }
                            Err(FormatError::new(
                                Some(Kind::Asset),
                                "",
                                Problem::Invalid,
                                "estate snapshot unreadable",
                            ))
                        })
                })
                .as_ref()
                .map(Option::as_ref)
                .map_err(Clone::clone)?;
            #[cfg(feature = "l11")]
            if let Some(snapshot) = snapshot {
                let is_decoy = |value: &Value| {
                    value
                        .as_str()
                        .is_some_and(|target| snapshot.is_decoy_target(target, now))
                };
                if is_decoy(&request["target"])
                    || request["arguments"]
                        .as_object()
                        .is_some_and(|arguments| arguments.values().any(is_decoy))
                {
                    // The routine planner's estate view excludes these
                    // targets. B.3 loads that view after policy and pause.
                    return Err(FormatError::new(
                        Some(Kind::Asset),
                        "",
                        Problem::Invalid,
                        "asset is excluded from routine work",
                    ));
                }
            }
            Ok(snapshot)
        };
        let read_finding = |id: &str| {
            let entry = citations
                .get_or_init(|| self.findings.cited(&request))
                .get(id)?;
            Some((&entry.document, entry.producer.as_str()))
        };
        #[cfg(feature = "l4")]
        let request = RequestInput::bind(&request, caller.origin);
        #[cfg(not(feature = "l4"))]
        let request = RequestInput::Decoded(&request);
        let record = if preview || shadow.is_some() {
            let policy = match &self.shadow {
                Some(mode) => mode.compile(&authority, &self.schema, now),
                None => authority.compile_shadow(&self.schema, now, &[]),
            };
            let policy = match policy {
                Ok(ref policy) => Ok(policy),
                Err(error) => Err(error),
            };
            let input = GateRequest {
                now,
                policy,
                request,
                runtime,
                asking: None,
            };
            if preview {
                Evaluation::default().decide(
                    &mut authority,
                    input,
                    &attribution,
                    read_snapshot,
                    read_finding,
                    Some(ACTION_PREVIEW_REASON),
                )
            } else {
                let (mode, _) = shadow.expect("configured shadow request");
                mode.evaluation
                    .lock()
                    .map_err(|_| "service_unavailable")?
                    .decide(
                        &mut authority,
                        input,
                        &attribution,
                        read_snapshot,
                        read_finding,
                        Some(&mode.provenance),
                    )
            }
        } else {
            authority.decide(
                &self.schema,
                PolicyRequest {
                    now,
                    request,
                    runtime,
                    asking: None,
                },
                &attribution,
                read_snapshot,
                read_finding,
            )
        }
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
