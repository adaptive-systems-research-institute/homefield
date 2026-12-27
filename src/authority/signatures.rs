//! OpenSSH verification against the public keys authorized by Appendix B.4.

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
};

use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

use crate::formats::{Document, Kind, Value};

use super::canonical::{CanonicalError, canonical_document};

const NAMESPACE: &str = "adf";

#[derive(Debug, Eq, PartialEq)]
pub enum SignatureError {
    WrongDocumentKind(Kind),
    Canonical(CanonicalError),
    NotFirstSignerList,
    DuplicateSigner(String),
    DuplicatePerson(String),
    SharedSignerKey(String),
    InvalidPublicKey,
    LedgerKeyInSignerList,
    LedgerKeyMismatch,
    UnauthorizedSigner(String),
    MissingSignature(String),
    InvalidSignature,
    InvalidThreshold,
    BelowThreshold { valid: usize, needed: usize },
}

impl fmt::Display for SignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongDocumentKind(kind) => write!(formatter, "unexpected document kind {kind}"),
            Self::Canonical(error) => error.fmt(formatter),
            Self::NotFirstSignerList => {
                formatter.write_str("first signer list must have null replaces")
            }
            Self::DuplicateSigner(id) => write!(formatter, "multiple signatures from {id}"),
            Self::DuplicatePerson(id) => write!(formatter, "multiple signer entries for {id}"),
            Self::SharedSignerKey(id) => {
                write!(formatter, "another person shares the key for {id}")
            }
            Self::InvalidPublicKey => {
                formatter.write_str("invalid or unsupported OpenSSH public key")
            }
            Self::LedgerKeyInSignerList => {
                formatter.write_str("ledger key appears in the signer list")
            }
            Self::LedgerKeyMismatch => {
                formatter.write_str("private key does not match the configured evidence key")
            }
            Self::UnauthorizedSigner(id) => write!(formatter, "{id} lacks the required authority"),
            Self::MissingSignature(id) => write!(formatter, "missing signature from {id}"),
            Self::InvalidSignature => {
                formatter.write_str("OpenSSH signature did not verify in namespace adf")
            }
            Self::InvalidThreshold => {
                formatter.write_str("invalid or unattainable signature threshold")
            }
            Self::BelowThreshold { valid, needed } => {
                write!(
                    formatter,
                    "found {valid} valid rules signatures, need {needed}"
                )
            }
        }
    }
}

impl std::error::Error for SignatureError {}

impl From<CanonicalError> for SignatureError {
    fn from(error: CanonicalError) -> Self {
        Self::Canonical(error)
    }
}

/// A configured evidence-only public key, separate from human authority.
#[derive(Clone, Debug)]
pub struct LedgerKey(PublicKey);

impl LedgerKey {
    pub fn from_openssh(key: &str) -> Result<Self, SignatureError> {
        Ok(Self(public_key(key)?))
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.0.key_data() == other.0.key_data()
    }

    #[cfg(feature = "l9")]
    pub fn disposition_scope(&self) -> String {
        self.0.fingerprint(HashAlg::Sha256).to_string()
    }

    pub fn verify_evidence(&self, evidence: &Document) -> Result<(), SignatureError> {
        require_kind(evidence, Kind::Evidence)?;
        let content = canonical_document(evidence.value())?;
        verify(&self.0, &content, text(evidence.value(), "signature"))
    }

    pub(crate) fn check_signer_separation(&self, list: &Document) -> Result<(), SignatureError> {
        require_kind(list, Kind::Signers)?;
        SignerList::read(list, self).map(|_| ())
    }

    pub(crate) fn check_private_key(&self, key: &PrivateKey) -> Result<(), SignatureError> {
        if self.0.key_data() != key.public_key().key_data() {
            return Err(SignatureError::LedgerKeyMismatch);
        }
        Ok(())
    }

    pub(crate) fn sign_evidence(
        &self,
        key: &PrivateKey,
        evidence: &Value,
    ) -> Result<String, SignatureError> {
        self.check_private_key(key)?;
        let kind = evidence["kind"]
            .as_str()
            .and_then(|kind| kind.parse().ok())
            .ok_or(SignatureError::InvalidSignature)?;
        if kind != Kind::Evidence {
            return Err(SignatureError::WrongDocumentKind(kind));
        }
        let content = canonical_document(evidence)?;
        key.sign(NAMESPACE, HashAlg::Sha512, content.as_bytes())
            .and_then(|signature| signature.to_pem(LineEnding::LF))
            .map_err(|_| SignatureError::InvalidSignature)
    }
}

#[derive(Clone, Debug)]
struct Person {
    key: PublicKey,
    rules: bool,
    approvals: bool,
}

/// A verified rules document. An admitted proposal may still be below quorum
/// and is only eligible for policy evaluation after activation.
#[derive(Clone, Copy, Debug)]
pub struct AuthenticatedDocument<'a> {
    document: &'a Document,
    #[cfg(feature = "l7")]
    layer: Option<&'a str>,
    #[cfg(feature = "l7")]
    signer_list: Option<&'a SignerList>,
}

impl<'a> AuthenticatedDocument<'a> {
    pub(crate) fn from_store(document: &'a Document) -> Self {
        Self {
            document,
            #[cfg(feature = "l7")]
            layer: None,
            #[cfg(feature = "l7")]
            signer_list: None,
        }
    }

    #[cfg(feature = "l7")]
    pub(crate) fn with_layer(mut self, layer: Option<&'a str>) -> Self {
        self.layer = layer;
        self
    }

    #[cfg(feature = "l7")]
    pub(crate) fn layer(self) -> Option<&'a str> {
        self.layer
    }

    #[cfg(feature = "l7")]
    pub(crate) fn signer_list(self) -> Option<&'a SignerList> {
        self.signer_list
    }

    pub fn document(self) -> &'a Document {
        self.document
    }
}

/// An authenticated A.10 signer list. The installer or the preceding list
/// must authorize it before its keys are usable.
#[derive(Clone, Debug)]
pub struct SignerList {
    people: BTreeMap<String, Person>,
    ledger_key: LedgerKey,
    source: Document,
}

impl SignerList {
    /// The installer identity comes from the installation context.
    pub fn verify_first(
        candidate: &Document,
        installer: &str,
        ledger_key: &LedgerKey,
    ) -> Result<Self, SignatureError> {
        require_kind(candidate, Kind::Signers)?;
        if !candidate.value()["replaces"].is_null() {
            return Err(SignatureError::NotFirstSignerList);
        }
        let list = Self::read(candidate, ledger_key)?;
        let person = list
            .people
            .get(installer)
            .filter(|person| person.rules)
            .ok_or_else(|| SignatureError::UnauthorizedSigner(installer.into()))?;
        let signatures = signature_entries(candidate)?;
        let armored = signatures
            .get(installer)
            .ok_or_else(|| SignatureError::MissingSignature(installer.into()))?;
        verify(
            &person.key,
            &canonical_document(candidate.value())?,
            armored,
        )?;
        Ok(list)
    }

    /// Check a successor against this list and the defaults in force before
    /// the change. The policy store checks the version link before activation.
    pub fn verify_successor(
        &self,
        candidate: &Document,
        current_defaults: Option<&Document>,
    ) -> Result<Self, SignatureError> {
        require_kind(candidate, Kind::Signers)?;
        self.verify_rules(candidate, current_defaults)?;
        Self::read(candidate, &self.ledger_key)
    }

    pub fn authenticated_document(&self) -> AuthenticatedDocument<'_> {
        let document = AuthenticatedDocument::from_store(&self.source);
        #[cfg(feature = "l7")]
        let document = AuthenticatedDocument {
            signer_list: Some(self),
            ..document
        };
        document
    }

    pub fn ledger_key(&self) -> &LedgerKey {
        &self.ledger_key
    }

    pub(crate) fn contains_person(&self, id: &str) -> bool {
        self.people.contains_key(id)
    }

    /// Retain proof of the signature check for a later candidate compilation.
    /// Use the defaults in force at admission, including for a replacement.
    pub fn authenticate_rules<'a>(
        &self,
        candidate: &'a Document,
        current_defaults: Option<AuthenticatedDocument<'_>>,
    ) -> Result<AuthenticatedDocument<'a>, SignatureError> {
        if candidate.kind() == Kind::Signers {
            return Err(SignatureError::WrongDocumentKind(Kind::Signers));
        }
        self.verify_rules(
            candidate,
            current_defaults.map(AuthenticatedDocument::document),
        )?;
        Ok(AuthenticatedDocument::from_store(candidate))
    }

    /// Verify a rules document using the defaults in force before the change.
    /// Without defaults, bootstrap requires one valid signature.
    pub fn verify_rules(
        &self,
        document: &Document,
        current_defaults: Option<&Document>,
    ) -> Result<(), SignatureError> {
        let needed = signatures_needed(current_defaults)?;
        let valid = self.count_rule_signatures(document)?;
        if valid < needed {
            return Err(SignatureError::BelowThreshold { valid, needed });
        }
        Ok(())
    }

    /// A partially signed grant can have a valid signature below quorum.
    pub fn count_rule_signatures(&self, document: &Document) -> Result<usize, SignatureError> {
        self.valid_rule_signatures(document)
            .map(|entries| entries.len())
    }

    pub(crate) fn valid_rule_signatures<'a>(
        &self,
        document: &'a Document,
    ) -> Result<BTreeMap<&'a str, &'a str>, SignatureError> {
        let kind = document.kind();
        let signed = matches!(
            kind,
            Kind::ActionType
                | Kind::FindingClass
                | Kind::Grant
                | Kind::Property
                | Kind::Defaults
                | Kind::Signers
                | Kind::Lift
        );
        #[cfg(feature = "l1")]
        let signed = signed || kind == Kind::Promotion;
        if !signed {
            return Err(SignatureError::WrongDocumentKind(kind));
        }
        self.check_signatures(document, None)
    }

    #[cfg(feature = "l7")]
    pub(crate) fn valid_signatures<'a>(
        &self,
        document: &'a Document,
        delegated: Option<&[Value]>,
    ) -> Result<BTreeMap<&'a str, &'a str>, SignatureError> {
        self.check_signatures(document, delegated)
    }

    fn check_signatures<'a>(
        &self,
        document: &'a Document,
        delegated: Option<&[Value]>,
    ) -> Result<BTreeMap<&'a str, &'a str>, SignatureError> {
        let candidates = signature_entries(document)?;
        let content = canonical_document(document.value())?;
        let named = (document.kind() == Kind::Grant).then(|| array(document.value(), "signers"));
        let mut valid = BTreeMap::new();
        for (id, armored) in candidates {
            let Some(person) = self.people.get(id).filter(|person| {
                delegated.map_or(person.rules, |people| {
                    people.iter().any(|person| person.as_str() == Some(id))
                })
            }) else {
                continue;
            };
            if named.is_none_or(|names| names.iter().any(|name| name.as_str() == Some(id)))
                && verify(&person.key, &content, armored).is_ok()
            {
                valid.insert(id, armored);
            }
        }
        Ok(valid)
    }

    /// Check identity and signature against the approvers the current band
    /// names. The gate separately checks decision binding, timing and quorum.
    pub fn verify_approval<'a>(
        &self,
        approval: &Document,
        named_approvers: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), SignatureError> {
        require_kind(approval, Kind::Approval)?;
        let document = approval.value();
        let id = text(document, "approver");
        let person = self
            .people
            .get(id)
            .filter(|person| person.approvals && named_approvers.into_iter().any(|name| name == id))
            .ok_or_else(|| SignatureError::UnauthorizedSigner(id.into()))?;
        verify(
            &person.key,
            &canonical_document(document)?,
            text(document, "signature"),
        )
    }

    #[cfg(feature = "l9")]
    pub(crate) fn verify_disposition_confirmation(
        &self,
        confirmation: &crate::later::l9::Confirmation,
    ) -> Result<(), SignatureError> {
        if confirmation.estate != self.ledger_key.disposition_scope() {
            return Err(SignatureError::InvalidSignature);
        }
        let person = self
            .people
            .get(&confirmation.person)
            .ok_or_else(|| SignatureError::UnauthorizedSigner(confirmation.person.clone()))?;
        verify(
            &person.key,
            &confirmation.signing_text()?,
            &confirmation.signature,
        )
    }

    fn read(document: &Document, ledger_key: &LedgerKey) -> Result<Self, SignatureError> {
        let mut people = BTreeMap::new();
        let mut keys = HashSet::new();
        for entry in array(document.value(), "people") {
            let id = text(entry, "id");
            if people.contains_key(id) {
                return Err(SignatureError::DuplicatePerson(id.into()));
            }
            let key = public_key(text(entry, "key"))?;
            if key.key_data() == ledger_key.0.key_data() {
                return Err(SignatureError::LedgerKeyInSignerList);
            }
            if !keys.insert(key.fingerprint(HashAlg::Sha256)) {
                return Err(SignatureError::SharedSignerKey(id.into()));
            }
            let roles = array(entry, "signs");
            people.insert(
                id.to_owned(),
                Person {
                    key,
                    rules: roles.iter().any(|role| role == "rules"),
                    approvals: roles.iter().any(|role| role == "approvals"),
                },
            );
        }
        Ok(Self {
            people,
            ledger_key: ledger_key.clone(),
            source: document.clone(),
        })
    }
}

pub(crate) fn signatures_needed(
    current_defaults: Option<&Document>,
) -> Result<usize, SignatureError> {
    if let Some(defaults) = current_defaults {
        require_kind(defaults, Kind::Defaults)?;
        defaults.value()["signatures_needed"]
            .as_u64()
            .and_then(|number| usize::try_from(number).ok())
            .filter(|number| *number > 0)
            .ok_or(SignatureError::InvalidThreshold)
    } else {
        Ok(1)
    }
}

fn require_kind(document: &Document, kind: Kind) -> Result<(), SignatureError> {
    if document.kind() != kind {
        return Err(SignatureError::WrongDocumentKind(document.kind()));
    }
    Ok(())
}

fn signature_entries(document: &Document) -> Result<BTreeMap<&str, &str>, SignatureError> {
    let mut entries = BTreeMap::new();
    for entry in array(document.value(), "signatures") {
        let signer = text(entry, "signer");
        if entries.insert(signer, text(entry, "signature")).is_some() {
            return Err(SignatureError::DuplicateSigner(signer.into()));
        }
    }
    Ok(entries)
}

fn array<'a>(value: &'a Value, field: &str) -> &'a [Value] {
    value[field].as_array().expect("validated Appendix A array")
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().expect("validated Appendix A string")
}

fn public_key(key: &str) -> Result<PublicKey, SignatureError> {
    PublicKey::from_openssh(key.trim()).map_err(|_| SignatureError::InvalidPublicKey)
}

fn verify(key: &PublicKey, canonical: &str, armored: &str) -> Result<(), SignatureError> {
    let signature = SshSig::from_pem(armored).map_err(|_| SignatureError::InvalidSignature)?;
    key.verify(NAMESPACE, canonical.as_bytes(), &signature)
        .map_err(|_| SignatureError::InvalidSignature)
}
