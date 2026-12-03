//! Strict installer record decoding and binding. No I/O or cryptography occurs
//! here: callers authenticate the exact input bytes and invoke a pinned verifier
//! successfully before applying the certificate-output checks below.
use serde::{de, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(any(target_os = "linux", test))]
#[path = "../operator_product_inputs.rs"]
mod operator_product_inputs;
#[cfg(any(target_os = "linux", test))]
use operator_product_inputs::{product_paths, KUBERNETES_BOOTSTRAP_REQUIRED};

pub type Result<T> = std::result::Result<T, String>;
pub const REPOSITORY: &str = "ElevenID/marty-ui";
pub(crate) const APPLICATION_REPOSITORY: &str = "ElevenID/application";
pub(crate) const APPLICATION_STABLE_WORKFLOW: &str = ".github/workflows/cd.yml";
pub(crate) const APPLICATION_NIGHTLY_WORKFLOW: &str = ".github/workflows/nightly-release.yml";
pub(crate) const PLATFORM_REPOSITORY: &str = "ElevenID/platform";
pub(crate) const PLATFORM_OPERATOR_WORKFLOW: &str = ".github/workflows/operator-release.yml";
pub const REF: &str = "refs/heads/main";
pub const ISSUER: &str = "https://token.actions.githubusercontent.com";
pub const PROMOTION_WORKFLOW: &str = ".github/workflows/installer-promote.yml";
pub const ACCEPTANCE_WORKFLOW: &str = ".github/workflows/installer-acceptance.yml";
pub const MAX_RECORD: usize = 65536;
pub const MAX_CANDIDATE_HOSTING: usize = 8192;
const SAFE_INTEGER: u64 = 1 << 53;

fn require(value: bool, error: &str) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(error.into())
    }
}
fn pattern(value: &str, expression: &str) -> bool {
    regex::Regex::new(expression)
        .expect("static policy regex")
        .is_match(value)
}
fn sha(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn positive(value: u64) -> bool {
    value > 0 && value < SAFE_INTEGER
}
pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Return the release tier after exact syntax and calendar-date validation.
pub fn release_tier(tag: &str) -> Result<&'static str> {
    let regex = regex::Regex::new(r"\Av(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-nightly\.(20[0-9]{6})\.([1-9][0-9]*))?\z").unwrap();
    let captures = regex.captures(tag).ok_or("invalid installer release tag")?;
    if let Some(date) = captures.get(4) {
        // The regex already restricts the capture to eight ASCII digits.
        let date = date.as_str();
        let error = "invalid nightly calendar date";
        let year = date[..4].parse().map_err(|_| error)?;
        let month = date[4..6].parse::<u8>().map_err(|_| error)?;
        let day = date[6..].parse().map_err(|_| error)?;
        let month = time::Month::try_from(month).map_err(|_| error)?;
        time::Date::from_calendar_date(year, month, day).map_err(|_| error)?;
        Ok("nightly")
    } else {
        Ok("stable")
    }
}
pub fn build_workflow(tag: &str) -> Result<&'static str> {
    Ok(if release_tier(tag)? == "nightly" {
        APPLICATION_NIGHTLY_WORKFLOW
    } else {
        APPLICATION_STABLE_WORKFLOW
    })
}

// serde's typed structs reject duplicate fields, but ordinary maps do not.
// Decode recursively once so duplicate image names and verifier fields fail too.

fn decode(bytes: &[u8], limit: usize) -> Result<Value> {
    require(
        !bytes.is_empty() && bytes.len() <= limit,
        "installer JSON size exceeds bounds",
    )?;
    crate::installer_json::decode(bytes).map_err(|_| "invalid or ambiguous installer JSON".into())
}
fn typed<T: de::DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|_| "installer record fields or types differ".into())
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub schema: String,
    pub repository: String,
    pub source_sha: String,
    pub release_tag: String,
    pub platform: String,
    pub build_run_id: u64,
    pub build_run_attempt: u64,
    pub artifacts: Vec<Artifact>,
    pub images: BTreeMap<String, String>,
}
impl Inventory {
    pub fn artifact(&self, name: &str) -> Result<&Artifact> {
        self.artifacts
            .iter()
            .find(|a| a.name == name)
            .ok_or_else(|| "required installer artifact absent".into())
    }
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub sha256: String,
    pub run_id: u64,
    pub run_attempt: u64,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub staged: Evidence,
    pub published: Evidence,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub schema: String,
    pub repository: String,
    pub source_sha: String,
    pub release_tag: String,
    pub platform: String,
    pub status: String,
    pub inventory_sha256: String,
    pub operator_sha256: String,
    pub build_run_id: u64,
    pub build_run_attempt: u64,
    pub promotion_source_sha: String,
    pub promotion_run_id: u64,
    pub promotion_run_attempt: u64,
    pub acceptance: Acceptance,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlatformAdmission {
    schema: String,
    repository: String,
    platform: String,
    status: String,
    operator_inventory_sha256: String,
    product_admission_sha256: String,
    pub promotion_source_sha: String,
    pub promotion_run_id: u64,
    pub promotion_run_attempt: u64,
    acceptance: Acceptance,
}

/// Bind promotion to the exact Platform inventory and selected product admission.
/// Callers must independently authenticate each subject and its signing role.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn bind_platform_admission(
    admission_bytes: &[u8],
    operator_inventory_bytes: &[u8],
    product_admission_bytes: &[u8],
) -> Result<PlatformAdmission> {
    let record: PlatformAdmission = typed(decode(admission_bytes, MAX_RECORD)?)?;
    require(
        record.schema == "elevenid.platform-installer-admission/v1"
            && record.repository == PLATFORM_REPOSITORY
            && record.platform == "linux/amd64"
            && record.status == "accepted"
            && record.operator_inventory_sha256 == sha256(operator_inventory_bytes)
            && record.product_admission_sha256 == sha256(product_admission_bytes)
            && sha(&record.promotion_source_sha, 40)
            && positive(record.promotion_run_id)
            && positive(record.promotion_run_attempt)
            && record.acceptance.staged.sha256 != record.acceptance.published.sha256,
        "platform admission differs from the selected release or its promotion",
    )?;
    validate_acceptance(&record.acceptance)?;
    let product = decode(product_admission_bytes, MAX_RECORD)?;
    if product.get("schema").and_then(serde_json::Value::as_str)
        == Some(INDEPENDENT_PRODUCT_ADMISSION_SCHEMA)
    {
        let product: IndependentProductAdmission = typed(product)?;
        require(
            record.acceptance == product.acceptance,
            "Platform admission does not match the application installed report references",
        )?;
    }
    Ok(record)
}

fn validate_acceptance(acceptance: &Acceptance) -> Result<()> {
    for evidence in [&acceptance.staged, &acceptance.published] {
        require(
            sha(&evidence.sha256, 64)
                && positive(evidence.run_id)
                && positive(evidence.run_attempt),
            "invalid acceptance reference",
        )?;
    }
    Ok(())
}
/// A bounded authorization to exercise a candidate, never consumer admission.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CandidatePhase {
    Staged,
    Published,
}

/// Public configuration authority derived from exact customer-owned input.
/// A v1 grant has no such authority, including when a caller adds a null field.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateHosting {
    pub input_sha256: String,
    pub input_size_bytes: u64,
    pub public_origin: String,
    pub public_entry_origin: Option<String>,
    pub certificate_source: String,
    pub acme_environment: Option<String>,
    pub acme_terms_url: Option<String>,
    pub staging_trust: Option<CandidateStagingTrust>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateStagingTrust {
    pub sha256: String,
    pub size_bytes: u64,
}

impl CandidateHosting {
    pub fn validate(&self) -> Result<()> {
        use marty_selfhost_identity::origin::PublicOrigin;
        require(
            sha(&self.input_sha256, 64)
                && (1..=MAX_CANDIDATE_HOSTING as u64).contains(&self.input_size_bytes),
            "candidate hosting input binding differs",
        )?;
        let origin = PublicOrigin::parse(&self.public_origin)?;
        require(
            origin.dns_name().is_some() && !origin.is_loopback(),
            "candidate hosting identity differs",
        )?;
        origin.did_web_authority()?;
        if let Some(alias) = &self.public_entry_origin {
            let alias = PublicOrigin::parse(alias)?;
            require(
                alias.ip_address().is_some() && !alias.is_loopback(),
                "candidate hosting entry differs",
            )?;
        }
        require(
            self.staging_trust.is_some()
                == (self.certificate_source == "acme"
                    && self.acme_environment.as_deref() == Some("staging")),
            "candidate staging trust scope differs",
        )?;
        if let Some(trust) = &self.staging_trust {
            require(
                sha(&trust.sha256, 64) && (1..=65_536).contains(&trust.size_bytes),
                "candidate staging trust binding differs",
            )?;
        }
        match self.certificate_source.as_str() {
            "managed-ca" => require(
                self.acme_environment.is_none() && self.acme_terms_url.is_none(),
                "candidate managed CA parameters differ",
            ),
            "acme" => {
                require(
                    matches!(
                        self.acme_environment.as_deref(),
                        Some("staging" | "production")
                    ),
                    "candidate ACME environment differs",
                )?;
                let raw = self
                    .acme_terms_url
                    .as_deref()
                    .ok_or("candidate ACME terms missing")?;
                require(
                    raw.is_ascii() && raw.len() <= 2048,
                    "candidate ACME terms differ",
                )?;
                let url = reqwest::Url::parse(raw).map_err(|_| "candidate ACME terms differ")?;
                require(
                    url.as_str() == raw
                        && url.scheme() == "https"
                        && url.host_str() == Some("letsencrypt.org")
                        && url.port().is_none()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                        && url.path().starts_with("/documents/")
                        && url.path().ends_with(".pdf"),
                    "candidate ACME terms differ",
                )
            }
            _ => Err("candidate certificate source differs".into()),
        }
    }

    fn context_value(&self) -> Result<Value> {
        self.validate()?;
        // The cross-language context hash sorts nested keys as well as its
        // outer map. Do not depend on serde struct declaration ordering.
        let sorted: BTreeMap<String, Value> = serde_json::from_value(
            serde_json::to_value(self).map_err(|_| "candidate hosting encoding failed")?,
        )
        .map_err(|_| "candidate hosting encoding failed")?;
        serde_json::to_value(sorted).map_err(|_| "candidate hosting encoding failed".into())
    }
}

fn candidate_version(value: &Value, family: &str) -> Result<()> {
    let schema = value
        .get("schema")
        .and_then(Value::as_str)
        .ok_or("candidate schema missing")?;
    if schema == format!("elevenid.installer-{family}/v1") {
        return require(
            value.get("hosting").is_none(),
            "legacy candidate cannot authorize hosting input",
        );
    }
    require(
        schema == format!("elevenid.installer-{family}/v2"),
        "candidate schema differs",
    )?;
    let hosting = value
        .get("hosting")
        .and_then(Value::as_object)
        .ok_or("candidate hosting binding missing")?;
    let expected: BTreeSet<_> = [
        "input_sha256",
        "input_size_bytes",
        "public_origin",
        "public_entry_origin",
        "certificate_source",
        "acme_environment",
        "acme_terms_url",
        "staging_trust",
    ]
    .into_iter()
    .collect();
    require(
        hosting.keys().map(String::as_str).collect::<BTreeSet<_>>() == expected,
        "candidate hosting fields differ",
    )?;
    let binding: CandidateHosting = typed(Value::Object(hosting.clone()))?;
    binding.validate()
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateAuthorization {
    pub schema: String,
    pub repository: String,
    pub scope: String,
    pub source_ref: String,
    pub source_sha: String,
    pub release_tag: String,
    pub platform: String,
    pub inventory_sha256: String,
    pub operator_sha256: String,
    pub build_run_id: u64,
    pub build_run_attempt: u64,
    pub phase: CandidatePhase,
    pub harness_source_sha: String,
    pub workflow: String,
    pub run_id: u64,
    pub run_attempt: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
    #[serde(default)]
    pub hosting: Option<CandidateHosting>,
}
/// Independently selected harness invocation and candidate, never populated by
/// copying claims from the authorization under verification.
#[derive(Clone, Debug)]
pub struct CandidateContext {
    pub operator_sha: String,
    pub source_sha: String,
    pub release_tag: String,
    pub phase: CandidatePhase,
    pub nonce: String,
    pub harness_source_sha: String,
    pub run_id: u64,
    pub run_attempt: u64,
    pub hosting: Option<CandidateHosting>,
}

/// Parse only. The caller must authenticate these exact bytes against the
/// harness workflow/source/run certificate and enforce nonce consumption.
pub fn parse_candidate_authorization(bytes: &[u8], now: u64) -> Result<CandidateAuthorization> {
    let value = decode(bytes, MAX_RECORD)?;
    candidate_version(&value, "candidate-authorization")?;
    let a: CandidateAuthorization = typed(value)?;
    require(
        matches!(a.repository.as_str(), REPOSITORY | APPLICATION_REPOSITORY)
            && a.scope == "acceptance-only"
            && a.source_ref == REF
            && a.platform == "linux/amd64"
            && a.workflow == ACCEPTANCE_WORKFLOW,
        "candidate authorization identity differs",
    )?;
    candidate(
        &a.source_sha,
        &a.release_tag,
        a.build_run_id,
        a.build_run_attempt,
    )?;
    require(
        sha(&a.inventory_sha256, 64)
            && sha(&a.operator_sha256, 64)
            && sha(&a.harness_source_sha, 40)
            && sha(&a.nonce, 64)
            && positive(a.run_id)
            && positive(a.run_attempt),
        "invalid candidate authorization binding",
    )?;
    require(
        positive(now)
            && positive(a.issued_at)
            && a.issued_at <= now
            && a.expires_at < SAFE_INTEGER
            && a.expires_at > now
            && a.expires_at > a.issued_at
            && a.expires_at - a.issued_at <= 3600,
        "candidate authorization is expired or has invalid lifetime",
    )?;
    Ok(a)
}

/// Bind an authenticated acceptance-only authorization to exact candidate
/// bytes and the independently observed running operator. This performs no
/// cryptographic verification, execution, or durable replay prevention.
pub fn bind_candidate_authorization(
    authorization_bytes: &[u8],
    inventory_bytes: &[u8],
    expected: &CandidateContext,
    now: u64,
) -> Result<(CandidateAuthorization, Inventory)> {
    let a = parse_candidate_authorization(authorization_bytes, now)?;
    let inv = parse_inventory_for(inventory_bytes, &a.repository)?;
    require(
        a.source_sha == expected.source_sha
            && a.release_tag == expected.release_tag
            && a.phase == expected.phase
            && a.nonce == expected.nonce
            && a.harness_source_sha == expected.harness_source_sha
            && a.run_id == expected.run_id
            && a.run_attempt == expected.run_attempt
            && inv.source_sha == a.source_sha
            && inv.release_tag == a.release_tag
            && inv.build_run_id == a.build_run_id
            && inv.build_run_attempt == a.build_run_attempt
            && sha256(inventory_bytes) == a.inventory_sha256
            && inv.artifact("marty-deploy-linux-amd64")?.sha256 == a.operator_sha256
            && a.operator_sha256 == expected.operator_sha,
        "candidate authorization bytes, phase or producer differ",
    )?;
    require(
        a.hosting == expected.hosting,
        "candidate hosting authority differs",
    )?;
    Ok((a, inv))
}

/// Stable cross-language context digest: sorted compact JSON, no trailing LF,
/// and the wire field `operator_sha256` (not the Rust member name).
pub fn candidate_context_sha256(expected: &CandidateContext) -> Result<String> {
    require(
        sha(&expected.source_sha, 40)
            && sha(&expected.operator_sha, 64)
            && sha(&expected.harness_source_sha, 40)
            && sha(&expected.nonce, 64)
            && positive(expected.run_id)
            && positive(expected.run_attempt),
        "invalid controller context",
    )?;
    release_tier(&expected.release_tag)?;
    let phase = match expected.phase {
        CandidatePhase::Staged => "staged",
        CandidatePhase::Published => "published",
    };
    let mut values: BTreeMap<&str, Value> = [
        ("source_sha", Value::from(expected.source_sha.clone())),
        ("release_tag", Value::from(expected.release_tag.clone())),
        (
            "operator_sha256",
            Value::from(expected.operator_sha.clone()),
        ),
        (
            "harness_source_sha",
            Value::from(expected.harness_source_sha.clone()),
        ),
        ("nonce", Value::from(expected.nonce.clone())),
        ("phase", Value::from(phase)),
        ("run_id", Value::from(expected.run_id)),
        ("run_attempt", Value::from(expected.run_attempt)),
    ]
    .into_iter()
    .collect();
    if let Some(hosting) = &expected.hosting {
        values.insert("hosting", hosting.context_value()?);
    }
    Ok(sha256(
        &serde_json::to_vec(&values).map_err(|_| "cannot encode controller context")?,
    ))
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControllerConsumption {
    pub schema: String,
    pub repository: String,
    pub scope: String,
    pub source_ref: String,
    pub workflow: String,
    pub authorization_sha256: String,
    pub context_sha256: String,
    pub nonce: String,
    pub source_sha: String,
    pub release_tag: String,
    pub operator_sha256: String,
    pub inventory_sha256: String,
    pub build_run_id: u64,
    pub build_run_attempt: u64,
    pub harness_source_sha: String,
    pub run_id: u64,
    pub run_attempt: u64,
    pub phase: CandidatePhase,
    pub guest_id: String,
    pub disk_id: String,
    pub engine_id: String,
    pub installation_id: String,
    pub consumed_at: u64,
    #[serde(default)]
    pub hosting: Option<CandidateHosting>,
}

fn canonical_v4(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| {
        id.to_string() == value
            && id.get_version_num() == 4
            && id.get_variant() == uuid::Variant::RFC4122
    })
}

/// Structural validation only. The exact bytes require the acceptance workflow's
/// signature/provenance. A receipt claims a controller dispatch was durably
/// consumed outside the guest; this module cannot prove persistence or global
/// one-use semantics. Guest/disk identity must be established by the controller.
pub fn parse_controller_consumption(bytes: &[u8], now: u64) -> Result<ControllerConsumption> {
    let value = decode(bytes, MAX_RECORD)?;
    candidate_version(&value, "controller-consumption")?;
    let c: ControllerConsumption = typed(value)?;
    require(
        matches!(c.repository.as_str(), REPOSITORY | APPLICATION_REPOSITORY)
            && c.scope == "controller-dispatch-consumed"
            && c.source_ref == REF
            && c.workflow == ACCEPTANCE_WORKFLOW,
        "controller consumption identity differs",
    )?;
    candidate(
        &c.source_sha,
        &c.release_tag,
        c.build_run_id,
        c.build_run_attempt,
    )?;
    require(
        [
            &c.authorization_sha256,
            &c.context_sha256,
            &c.nonce,
            &c.operator_sha256,
            &c.inventory_sha256,
            &c.disk_id,
        ]
        .into_iter()
        .all(|s| sha(s, 64))
            && sha(&c.harness_source_sha, 40)
            && positive(c.run_id)
            && positive(c.run_attempt)
            && positive(now)
            && positive(c.consumed_at)
            && c.consumed_at <= now
            && canonical_v4(&c.guest_id)
            && canonical_v4(&c.installation_id)
            && pattern(&c.engine_id, r"\A[A-Za-z0-9][A-Za-z0-9:-]{7,127}\z"),
        "invalid controller consumption binding",
    )?;
    Ok(c)
}

/// Bind only, never authenticate or consume. The caller verifies this exact
/// receipt against expected harness workflow/source/run/attempt and independently
/// authenticates controller/guest identity before applying runtime mutations.
pub fn bind_controller_consumption(
    bytes: &[u8],
    authorization_bytes: &[u8],
    inventory_bytes: &[u8],
    expected: &CandidateContext,
    expected_engine: &str,
    now: u64,
) -> Result<ControllerConsumption> {
    let (a, _) = bind_candidate_authorization(authorization_bytes, inventory_bytes, expected, now)?;
    let c = parse_controller_consumption(bytes, now)?;
    require(
        c.repository == a.repository
            && c.authorization_sha256 == sha256(authorization_bytes)
            && c.context_sha256 == candidate_context_sha256(expected)?
            && c.inventory_sha256 == sha256(inventory_bytes)
            && c.source_sha == a.source_sha
            && c.release_tag == a.release_tag
            && c.operator_sha256 == a.operator_sha256
            && c.nonce == a.nonce
            && c.build_run_id == a.build_run_id
            && c.build_run_attempt == a.build_run_attempt
            && c.workflow == a.workflow
            && c.harness_source_sha == a.harness_source_sha
            && c.run_id == a.run_id
            && c.run_attempt == a.run_attempt
            && c.phase == a.phase
            && c.hosting == a.hosting
            && c.engine_id == expected_engine
            && c.consumed_at >= a.issued_at
            && c.consumed_at < a.expires_at,
        "controller consumption differs from candidate or target",
    )?;
    Ok(c)
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    pub schema: String,
    pub repository: String,
    pub channel: String,
    pub generation: u64,
    pub previous_sha256: Option<String>,
    pub source_sha: String,
    pub release_tag: String,
    pub admission_sha256: String,
    pub promotion_source_sha: String,
    pub promotion_run_id: u64,
    pub promotion_run_attempt: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}
pub fn artifact_limit(name: &str) -> Option<u64> {
    match name {
        "install.sh" | "prepared-selfhost-images.json" => Some(65536),
        "marty-deploy-linux-amd64" => Some(512 * 1024 * 1024),
        "prepared-selfhost-bundle.zip" => Some(256 * 1024 * 1024),
        _ => None,
    }
}
fn candidate(source: &str, tag: &str, run: u64, attempt: u64) -> Result<()> {
    require(
        sha(source, 40) && positive(run) && positive(attempt),
        "invalid release source or producer",
    )?;
    release_tier(tag)?;
    Ok(())
}
const INSTALLER_INVENTORY_SCHEMA: &str = "elevenid.installer-inventory/v1";
const OPERATOR_PRODUCT_INVENTORY_SCHEMA: &str = "elevenid.operator-product-inventory/v1";
const OPERATOR_PRODUCT_RECEIPT_V2: &str = "elevenid.operator-product-inputs/v2";

pub fn parse_inventory(bytes: &[u8]) -> Result<Inventory> {
    parse_inventory_for(bytes, REPOSITORY)
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_platform_product_inventory(bytes: &[u8]) -> Result<Inventory> {
    let inventory: Inventory = typed(decode(bytes, MAX_RECORD)?)?;
    let repository = match inventory.repository.as_str() {
        REPOSITORY => REPOSITORY,
        APPLICATION_REPOSITORY => APPLICATION_REPOSITORY,
        _ => return Err("unsupported platform product repository".into()),
    };
    let product_only = inventory.schema == OPERATOR_PRODUCT_INVENTORY_SCHEMA;
    validate_inventory(inventory, repository, product_only)
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_nightly_inventory(bytes: &[u8]) -> Result<Inventory> {
    let inventory = parse_platform_product_inventory(bytes)?;
    require(
        release_tier(&inventory.release_tag)? == "nightly",
        "candidate testing requires a nightly release",
    )?;
    Ok(inventory)
}

pub(crate) fn parse_inventory_for(bytes: &[u8], repository: &str) -> Result<Inventory> {
    validate_inventory(typed(decode(bytes, MAX_RECORD)?)?, repository, false)
}

fn validate_inventory(inv: Inventory, repository: &str, product_only: bool) -> Result<Inventory> {
    let (schema, subjects) = if product_only {
        (OPERATOR_PRODUCT_INVENTORY_SCHEMA, 2)
    } else {
        (INSTALLER_INVENTORY_SCHEMA, 4)
    };
    require(
        inv.schema == schema && inv.repository == repository && inv.platform == "linux/amd64",
        "inventory identity differs",
    )?;
    candidate(
        &inv.source_sha,
        &inv.release_tag,
        inv.build_run_id,
        inv.build_run_attempt,
    )?;
    if product_only {
        require(
            release_tier(&inv.release_tag)? == "stable",
            "stable operator product required",
        )?;
    }
    require(
        inv.artifacts.len() == subjects,
        "installer artifact count differs",
    )?;
    let mut seen = BTreeSet::new();
    for entry in &inv.artifacts {
        let limit = artifact_limit(&entry.name)
            .filter(|_| {
                !product_only
                    || matches!(
                        entry.name.as_str(),
                        "prepared-selfhost-bundle.zip" | "prepared-selfhost-images.json"
                    )
            })
            .ok_or("unexpected installer artifact")?;
        require(
            seen.insert(&entry.name)
                && sha(&entry.sha256, 64)
                && positive(entry.size)
                && entry.size <= limit,
            "invalid or duplicate installer artifact",
        )?;
    }
    require(
        inv.images.len() > 1 && inv.images.contains_key("openbao_didcomm_image"),
        "incomplete image inventory",
    )?;
    for (name, image) in &inv.images {
        require(
            pattern(name, r"\A[a-z0-9][a-z0-9_-]*\z")
                && pattern(image, r"\A[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}\z"),
            "image is not digest pinned",
        )?;
    }
    Ok(inv)
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorProductInput {
    path: String,
    sha256: String,
    size: u64,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorProductReceipt {
    schema: String,
    producer_repository: String,
    source_sha: String,
    release_tag: String,
    build_run_id: u64,
    build_run_attempt: u64,
    inventory_sha256: String,
    bundle_sha256: String,
    inputs: Vec<OperatorProductInput>,
}

/// Bind the staged product receipt to the selected inventory bytes. The caller
/// must verify the inventory's provenance with the returned producer identity.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn bind_operator_product(
    receipt_bytes: &[u8],
    expected_receipt_digest: &str,
    inventory_bytes: &[u8],
) -> Result<Inventory> {
    let receipt: OperatorProductReceipt = typed(decode(receipt_bytes, MAX_RECORD)?)?;
    let bootstrap = receipt
        .inputs
        .iter()
        .any(|input| input.path == KUBERNETES_BOOTSTRAP_REQUIRED);
    let paths = product_paths(&receipt.schema, bootstrap)
        .ok_or("unknown operator product receipt schema")?;
    require(
        matches!(
            receipt.producer_repository.as_str(),
            REPOSITORY | APPLICATION_REPOSITORY
        ) && sha256(receipt_bytes) == expected_receipt_digest
            && sha256(inventory_bytes) == receipt.inventory_sha256,
        "operator product receipt or inventory digest differs",
    )?;
    let inventory = validate_inventory(
        typed(decode(inventory_bytes, MAX_RECORD)?)?,
        &receipt.producer_repository,
        receipt.schema == OPERATOR_PRODUCT_RECEIPT_V2,
    )?;
    require(
        release_tier(&inventory.release_tag)? == "stable"
            && receipt.source_sha == inventory.source_sha
            && receipt.release_tag == inventory.release_tag
            && receipt.build_run_id == inventory.build_run_id
            && receipt.build_run_attempt == inventory.build_run_attempt
            && receipt.bundle_sha256 == inventory.artifact("prepared-selfhost-bundle.zip")?.sha256,
        "operator product receipt differs from stable application inventory",
    )?;
    let mut seen = BTreeSet::new();
    require(
        receipt.inputs.len() == paths.len()
            && receipt.inputs.iter().all(|input| {
                paths.contains(input.path.as_str())
                    && seen.insert(input.path.as_str())
                    && sha(&input.sha256, 64)
                    && (1..=1024 * 1024).contains(&input.size)
            }),
        "operator product receipt inputs differ",
    )?;
    Ok(inventory)
}

pub fn parse_admission(bytes: &[u8]) -> Result<Admission> {
    let a: Admission = typed(decode(bytes, MAX_RECORD)?)?;
    require(
        a.schema == "elevenid.installer-admission/v1"
            && matches!(a.repository.as_str(), REPOSITORY | APPLICATION_REPOSITORY)
            && a.platform == "linux/amd64"
            && a.status == "accepted",
        "admission identity differs",
    )?;
    candidate(
        &a.source_sha,
        &a.release_tag,
        a.build_run_id,
        a.build_run_attempt,
    )?;
    require(
        sha(&a.inventory_sha256, 64)
            && sha(&a.operator_sha256, 64)
            && sha(&a.promotion_source_sha, 40)
            && positive(a.promotion_run_id)
            && positive(a.promotion_run_attempt),
        "invalid admission binding",
    )?;
    validate_acceptance(&a.acceptance)?;
    Ok(a)
}

#[cfg(any(target_os = "linux", test))]
fn parse_admission_for(bytes: &[u8], repository: &str) -> Result<Admission> {
    let admission = parse_admission(bytes)?;
    require(
        admission.repository == repository,
        "admission repository differs",
    )?;
    Ok(admission)
}

pub fn parse_channel(bytes: &[u8], now: u64) -> Result<Channel> {
    let raw = decode(bytes, MAX_RECORD)?;
    require(
        raw.get("previous_sha256").is_some(),
        "channel predecessor field missing",
    )?;
    let c: Channel = typed(raw)?;
    require(
        c.schema == "elevenid.installer-channel/v1"
            && matches!(c.repository.as_str(), REPOSITORY | APPLICATION_REPOSITORY)
            && release_tier(&c.release_tag)? == c.channel,
        "channel identity differs",
    )?;
    require(
        sha(&c.source_sha, 40)
            && sha(&c.promotion_source_sha, 40)
            && sha(&c.admission_sha256, 64)
            && positive(c.generation)
            && positive(c.promotion_run_id)
            && positive(c.promotion_run_attempt),
        "invalid channel binding",
    )?;
    require(
        if c.generation == 1 {
            c.previous_sha256.is_none()
        } else {
            c.previous_sha256.as_deref().is_some_and(|v| sha(v, 64))
        },
        "invalid predecessor",
    )?;
    require(
        now < SAFE_INTEGER
            && c.issued_at <= now
            && c.expires_at < SAFE_INTEGER
            && c.expires_at > now
            && c.expires_at > c.issued_at
            && c.expires_at - c.issued_at <= 604800,
        "channel is expired or has invalid lifetime",
    )?;
    Ok(c)
}

/// Bind authenticated records to exact inventory bytes and observed operator
/// digest. Expected source/tag come from the independently admitted selection.
pub fn bind_release(
    admission_bytes: &[u8],
    inventory_bytes: &[u8],
    operator_sha: &str,
    expected_source: &str,
    expected_tag: &str,
) -> Result<(Admission, Inventory)> {
    let a = parse_admission(admission_bytes)?;
    let inv = parse_inventory_for(inventory_bytes, &a.repository)?;
    require(
        a.source_sha == expected_source
            && a.release_tag == expected_tag
            && a.operator_sha256 == operator_sha,
        "admitted release bytes or producer differ",
    )?;
    bind_admission_inventory(&a, &inv, inventory_bytes)?;
    Ok((a, inv))
}

fn bind_admission_inventory(a: &Admission, inv: &Inventory, inventory_bytes: &[u8]) -> Result<()> {
    require(
        inv.repository == a.repository
            && inv.source_sha == a.source_sha
            && inv.release_tag == a.release_tag
            && inv.build_run_id == a.build_run_id
            && inv.build_run_attempt == a.build_run_attempt
            && sha256(inventory_bytes) == a.inventory_sha256
            && inv.artifact("marty-deploy-linux-amd64")?.sha256 == a.operator_sha256,
        "admitted release bytes or producer differ",
    )
}

#[cfg(any(target_os = "linux", test))]
const INDEPENDENT_PRODUCT_ADMISSION_SCHEMA: &str = "elevenid.operator-product-admission/v1";

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IndependentProductAdmission {
    schema: String,
    repository: String,
    source_sha: String,
    release_tag: String,
    status: String,
    inventory_sha256: String,
    platform_operator_inventory_sha256: String,
    build_run_id: u64,
    build_run_attempt: u64,
    promotion_source_sha: String,
    promotion_run_id: u64,
    promotion_run_attempt: u64,
    acceptance: Acceptance,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) struct ProductAdmissionSigner {
    pub promotion_source_sha: String,
    pub promotion_run_id: u64,
    pub promotion_run_attempt: u64,
}

/// Bind either stable product admission format to its authenticated inventory.
/// Historical application installer admission retains its exact operator binding.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn bind_product_admission(
    admission_bytes: &[u8],
    inventory: &Inventory,
    inventory_bytes: &[u8],
    platform_operator_inventory_bytes: &[u8],
) -> Result<ProductAdmissionSigner> {
    require(
        matches!(
            inventory.repository.as_str(),
            REPOSITORY | APPLICATION_REPOSITORY
        ) && release_tier(&inventory.release_tag)? == "stable",
        "platform installation requires a stable application release",
    )?;
    if inventory.schema == OPERATOR_PRODUCT_INVENTORY_SCHEMA {
        let admission: IndependentProductAdmission = typed(decode(admission_bytes, MAX_RECORD)?)?;
        require(
            admission.schema == INDEPENDENT_PRODUCT_ADMISSION_SCHEMA
                && admission.status == "accepted"
                && admission.repository == inventory.repository
                && admission.source_sha == inventory.source_sha
                && admission.release_tag == inventory.release_tag
                && admission.build_run_id == inventory.build_run_id
                && admission.build_run_attempt == inventory.build_run_attempt
                && admission.inventory_sha256 == sha256(inventory_bytes)
                && sha(&admission.promotion_source_sha, 40)
                && positive(admission.promotion_run_id)
                && positive(admission.promotion_run_attempt)
                && admission.acceptance.staged.sha256 != admission.acceptance.published.sha256,
            "independent product admission differs from the selected stable inventory",
        )?;
        require(
            admission.platform_operator_inventory_sha256 == sha256(platform_operator_inventory_bytes),
            "independent product admission differs from the selected Platform operator inventory",
        )?;
        validate_acceptance(&admission.acceptance)?;
        return Ok(ProductAdmissionSigner {
            promotion_source_sha: admission.promotion_source_sha,
            promotion_run_id: admission.promotion_run_id,
            promotion_run_attempt: admission.promotion_run_attempt,
        });
    }

    let admission = parse_admission_for(admission_bytes, &inventory.repository)?;
    bind_admission_inventory(&admission, inventory, inventory_bytes)?;
    Ok(ProductAdmissionSigner {
        promotion_source_sha: admission.promotion_source_sha,
        promotion_run_id: admission.promotion_run_id,
        promotion_run_attempt: admission.promotion_run_attempt,
    })
}
pub fn bind_channel(
    channel_bytes: &[u8],
    admission_bytes: &[u8],
    expected_channel: &str,
    now: u64,
) -> Result<Channel> {
    let c = parse_channel(channel_bytes, now)?;
    let a = parse_admission(admission_bytes)?;
    require(
        c.channel == expected_channel
            && c.repository == a.repository
            && c.admission_sha256 == sha256(admission_bytes)
            && c.source_sha == a.source_sha
            && c.release_tag == a.release_tag,
        "channel admission differs",
    )?;
    Ok(c)
}

/// Validate JSON emitted by a SUCCESSFUL pinned gh attestation verifier. This
/// cannot establish signature validity by itself. Official extra verifier and
/// certificate metadata is permitted; duplicate keys and conflicting legacy
/// identity fields are not. Record producers above have closed schemas.
pub fn verify_gh_certificate(
    output: &[u8],
    workflow: &str,
    source_sha: &str,
    run_id: u64,
    attempt: u64,
) -> Result<()> {
    verify_gh_certificate_for(output, REPOSITORY, workflow, source_sha, run_id, attempt)
}

pub(crate) fn verify_gh_certificate_for(
    output: &[u8],
    repository: &str,
    workflow: &str,
    source_sha: &str,
    run_id: u64,
    attempt: u64,
) -> Result<()> {
    let repository_id = match (repository, workflow) {
        (PLATFORM_REPOSITORY, PLATFORM_OPERATOR_WORKFLOW | PROMOTION_WORKFLOW) => "1459541945",
        (
            APPLICATION_REPOSITORY,
            APPLICATION_STABLE_WORKFLOW
            | APPLICATION_NIGHTLY_WORKFLOW
            | PROMOTION_WORKFLOW
            | ACCEPTANCE_WORKFLOW,
        ) => "1140864197",
        (REPOSITORY, name) if name != PLATFORM_OPERATOR_WORKFLOW => "1140864197",
        _ => return Err("invalid expected certificate producer".into()),
    };
    require(
        pattern(workflow, r"\A\.github/workflows/[A-Za-z0-9_-]+\.ya?ml\z")
            && sha(source_sha, 40)
            && positive(run_id)
            && positive(attempt),
        "invalid expected certificate identity",
    )?;
    let result = decode(output, 4 * 1024 * 1024)?;
    let items = result
        .as_array()
        .ok_or("expected verified attestation array")?;
    require(
        items.len() == 1 && items[0].get("attestation").is_some_and(Value::is_object),
        "expected one verified attestation",
    )?;
    let cert = items[0]
        .pointer("/verificationResult/signature/certificate")
        .and_then(Value::as_object)
        .ok_or("verified certificate missing")?;
    let invocation =
        format!("https://github.com/{repository}/actions/runs/{run_id}/attempts/{attempt}");
    let signer = format!("https://github.com/{repository}/{workflow}@{REF}");
    let repository_uri = format!("https://github.com/{repository}");
    for (key, expected) in [
        ("issuer", ISSUER),
        ("runnerEnvironment", "github-hosted"),
        ("sourceRepositoryURI", repository_uri.as_str()),
        ("sourceRepositoryIdentifier", repository_id),
        ("sourceRepositoryDigest", source_sha),
        ("sourceRepositoryRef", REF),
        ("buildSignerURI", signer.as_str()),
        ("runInvocationURI", invocation.as_str()),
    ] {
        require(
            cert.get(key).and_then(Value::as_str) == Some(expected),
            "verified certificate identity differs",
        )?;
    }
    for (key, expected) in [
        ("githubWorkflowRepository", repository),
        ("githubWorkflowSHA", source_sha),
        ("githubWorkflowRef", REF),
    ] {
        if let Some(value) = cert.get(key) {
            require(
                value.as_str() == Some(expected),
                "legacy certificate identity differs",
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn bytes(v: &Value) -> Vec<u8> {
        serde_json::to_vec(v).unwrap()
    }
    fn inventory() -> Value {
        json!({"schema":"elevenid.installer-inventory/v1","repository":REPOSITORY,"platform":"linux/amd64",
          "source_sha":"a".repeat(40),"release_tag":"v1.2.3-nightly.20261025.42","build_run_id":42,"build_run_attempt":1,
          "artifacts":[
            {"name":"install.sh","sha256":"b".repeat(64),"size":10},
            {"name":"marty-deploy-linux-amd64","sha256":"c".repeat(64),"size":20},
            {"name":"prepared-selfhost-bundle.zip","sha256":"d".repeat(64),"size":30},
            {"name":"prepared-selfhost-images.json","sha256":"e".repeat(64),"size":40}],
          "images":{"gateway":format!("ghcr.io/elevenid/app@sha256:{}","f".repeat(64)),
          "openbao_didcomm_image":format!("ghcr.io/elevenid/plugin@sha256:{}","f".repeat(64))}})
    }
    fn operator_receipt(inventory: &Value, inventory_bytes: &[u8]) -> Value {
        json!({
            "schema": "elevenid.operator-product-inputs/v1",
            "producer_repository": inventory["repository"],
            "source_sha": inventory["source_sha"],
            "release_tag": inventory["release_tag"],
            "build_run_id": inventory["build_run_id"],
            "build_run_attempt": inventory["build_run_attempt"],
            "inventory_sha256": sha256(inventory_bytes),
            "bundle_sha256": "d".repeat(64),
            "inputs": operator_product_inputs::PRODUCT_INPUT_PATHS.iter().map(|path| {
                json!({"path": path, "sha256": "e".repeat(64), "size": 20})
            }).collect::<Vec<_>>(),
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nightly_candidate_inventory_requires_an_approved_application_repository() {
        let mut record = inventory();
        for producer in [REPOSITORY, APPLICATION_REPOSITORY] {
            record["repository"] = json!(producer);
            assert_eq!(
                parse_nightly_inventory(&bytes(&record)).unwrap().repository,
                producer
            );
        }
        record["repository"] = json!(PLATFORM_REPOSITORY);
        assert!(parse_nightly_inventory(&bytes(&record)).is_err());

        for producer in [REPOSITORY, APPLICATION_REPOSITORY] {
            record["repository"] = json!(producer);
            record["release_tag"] = json!("v1.2.3");
            assert!(parse_nightly_inventory(&bytes(&record)).is_err());
        }
    }

    #[test]
    fn operator_product_binds_exact_stable_inventory_across_application_names() {
        let mut inventory = inventory();
        inventory["release_tag"] = json!("v1.2.3");
        for repository in [REPOSITORY, APPLICATION_REPOSITORY, PLATFORM_REPOSITORY] {
            inventory["repository"] = json!(repository);
            let inventory_bytes = bytes(&inventory);
            let receipt = bytes(&operator_receipt(&inventory, &inventory_bytes));
            let digest = sha256(&receipt);
            let selected = bind_operator_product(&receipt, &digest, &inventory_bytes);
            if repository == PLATFORM_REPOSITORY {
                assert!(selected.is_err());
            } else {
                assert_eq!(selected.unwrap().repository, repository);
            }
            assert_eq!(
                parse_inventory(&inventory_bytes).is_ok(),
                repository == REPOSITORY
            );
        }
    }

    #[test]
    fn independent_product_receipt_accepts_only_the_independent_stable_inventory() {
        let mut inventory = inventory();
        inventory["release_tag"] = json!("v1.2.3");
        let legacy = bytes(&inventory);
        inventory["schema"] = json!(OPERATOR_PRODUCT_INVENTORY_SCHEMA);
        inventory["artifacts"].as_array_mut().unwrap().drain(..2);

        for repository in [REPOSITORY, APPLICATION_REPOSITORY] {
            inventory["repository"] = json!(repository);
            let independent = bytes(&inventory);
            let mut receipt = operator_receipt(&inventory, &independent);
            let legacy_receipt = bytes(&receipt);
            assert!(
                bind_operator_product(&legacy_receipt, &sha256(&legacy_receipt), &independent)
                    .is_err()
            );
            receipt["schema"] = json!(OPERATOR_PRODUCT_RECEIPT_V2);
            let selected = bytes(&receipt);
            let verified =
                bind_operator_product(&selected, &sha256(&selected), &independent).unwrap();
            assert_eq!(verified.repository, repository);
            assert_eq!(verified.artifacts.len(), 2);
            assert!(parse_inventory_for(&independent, repository).is_err());

            receipt["inventory_sha256"] = json!(sha256(&legacy));
            let incorrect = bytes(&receipt);
            assert!(bind_operator_product(&incorrect, &sha256(&incorrect), &legacy).is_err());

            let mut wrong_subject = inventory.clone();
            wrong_subject["artifacts"][1]["name"] = json!("marty-deploy-linux-amd64");
            let wrong_subject = bytes(&wrong_subject);
            receipt["inventory_sha256"] = json!(sha256(&wrong_subject));
            let incorrect = bytes(&receipt);
            assert!(
                bind_operator_product(&incorrect, &sha256(&incorrect), &wrong_subject).is_err()
            );
        }
    }

    #[test]
    fn bootstrap_contract_does_not_change_the_receipt_inventory_format() {
        for independent in [false, true] {
            let mut inventory = inventory();
            inventory["release_tag"] = json!("v1.2.3");
            if independent {
                inventory["schema"] = json!(OPERATOR_PRODUCT_INVENTORY_SCHEMA);
                inventory["artifacts"].as_array_mut().unwrap().drain(..2);
            }
            let inventory_bytes = bytes(&inventory);
            let mut receipt = operator_receipt(&inventory, &inventory_bytes);
            if independent {
                receipt["schema"] = json!(OPERATOR_PRODUCT_RECEIPT_V2);
            }
            let bootstrap = json!({
                "path": KUBERNETES_BOOTSTRAP_REQUIRED, "sha256": "a".repeat(64), "size": 23
            });
            receipt["inputs"]
                .as_array_mut()
                .unwrap()
                .push(bootstrap.clone());
            let selected = bytes(&receipt);
            assert!(bind_operator_product(&selected, &sha256(&selected), &inventory_bytes).is_ok());

            let mut changed = receipt.clone();
            changed["inputs"].as_array_mut().unwrap()[0]["path"] = json!("unexpected.json");
            let changed = bytes(&changed);
            assert!(bind_operator_product(&changed, &sha256(&changed), &inventory_bytes).is_err());

            receipt["inputs"].as_array_mut().unwrap()[0] = bootstrap;
            let duplicated = bytes(&receipt);
            assert!(
                bind_operator_product(&duplicated, &sha256(&duplicated), &inventory_bytes).is_err()
            );
        }
    }

    #[test]
    fn operator_product_rejects_substitution_and_inconsistent_receipts() {
        let mut inventory = inventory();
        let nightly = bytes(&inventory);
        let receipt = bytes(&operator_receipt(&inventory, &nightly));
        assert!(bind_operator_product(&receipt, &sha256(&receipt), &nightly).is_err());

        inventory["release_tag"] = json!("v1.2.3");
        let inventory_bytes = bytes(&inventory);
        let receipt = operator_receipt(&inventory, &inventory_bytes);
        let exact = bytes(&receipt);
        let digest = sha256(&exact);
        inventory["images"]["gateway"] =
            json!(format!("ghcr.io/elevenid/app@sha256:{}", "a".repeat(64)));
        assert!(bind_operator_product(&exact, &digest, &bytes(&inventory)).is_err());

        for (key, replacement) in [
            ("producer_repository", json!(APPLICATION_REPOSITORY)),
            ("source_sha", json!("b".repeat(40))),
            ("release_tag", json!("v1.2.4")),
            ("build_run_id", json!(43)),
            ("build_run_attempt", json!(2)),
            ("bundle_sha256", json!("a".repeat(64))),
        ] {
            let mut changed = receipt.clone();
            changed[key] = replacement;
            let changed = bytes(&changed);
            assert!(bind_operator_product(&changed, &digest, &inventory_bytes).is_err());
            assert!(bind_operator_product(&changed, &sha256(&changed), &inventory_bytes).is_err());
        }
        let mut changed = receipt;
        changed["inputs"][1] = changed["inputs"][0].clone();
        let changed = bytes(&changed);
        assert!(bind_operator_product(&changed, &sha256(&changed), &inventory_bytes).is_err());
    }

    #[test]
    fn independent_product_admission_binds_inventory_and_separate_acceptance() {
        let mut stable = inventory();
        stable["release_tag"] = json!("v1.2.3");
        let legacy_bytes = bytes(&stable);
        let legacy = parse_inventory(&legacy_bytes).unwrap();
        stable["schema"] = json!(OPERATOR_PRODUCT_INVENTORY_SCHEMA);
        stable["artifacts"].as_array_mut().unwrap().retain(|entry| {
            entry["name"]
                .as_str()
                .unwrap()
                .starts_with("prepared-selfhost-")
        });

        let platform_inventory = b"selected signed Platform inventory";
        for repository in [REPOSITORY, APPLICATION_REPOSITORY] {
            stable["repository"] = json!(repository);
            let independent_bytes = bytes(&stable);
            let independent = validate_inventory(
                typed(decode(&independent_bytes, MAX_RECORD).unwrap()).unwrap(),
                repository,
                true,
            )
            .unwrap();
            let bind = |admission: &Value, operator: &[u8]| {
                bind_product_admission(&bytes(admission), &independent, &independent_bytes, operator)
            };
            let mut accepted = admission(&independent_bytes);
            accepted["repository"] = json!(repository);
            accepted["release_tag"] = json!("v1.2.3");
            assert!(bind(&accepted, platform_inventory).is_err());
            accepted["schema"] = json!("elevenid.operator-product-admission/v1");
            let fields = accepted.as_object_mut().unwrap();
            fields.remove("operator_sha256");
            fields.remove("platform");
            assert!(bind(&accepted, platform_inventory).is_err());
            accepted["platform_operator_inventory_sha256"] = json!(sha256(platform_inventory));
            assert!(bind(&accepted, b"another signed Platform inventory").is_err());

            let signer = bind(&accepted, platform_inventory).unwrap();
            assert_eq!(signer.promotion_run_id, 99);
            let product_admission = bytes(&accepted);
            let mut platform_admission = json!({
                "schema": "elevenid.platform-installer-admission/v1",
                "repository": PLATFORM_REPOSITORY,
                "platform": "linux/amd64",
                "status": "accepted",
                "operator_inventory_sha256": sha256(platform_inventory),
                "product_admission_sha256": sha256(&product_admission),
                "promotion_source_sha": "e".repeat(40),
                "promotion_run_id": 120,
                "promotion_run_attempt": 2,
                "acceptance": accepted["acceptance"],
            });
            bind_platform_admission(&bytes(&platform_admission), platform_inventory, &product_admission)
                .unwrap();
            platform_admission["acceptance"]["published"]["run_attempt"] = json!(3);
            assert!(
                bind_platform_admission(&bytes(&platform_admission), platform_inventory, &product_admission)
                    .is_err()
            );
            assert!(parse_admission(&bytes(&accepted)).is_err());
            assert!(
                bind_product_admission(&bytes(&accepted), &legacy, &legacy_bytes, platform_inventory)
                    .is_err()
            );

            let mut changed = accepted.clone();
            changed["acceptance"]["published"] = changed["acceptance"]["staged"].clone();
            assert!(bind(&changed, platform_inventory).is_err());
            accepted["inventory_sha256"] = json!("c".repeat(64));
            assert!(bind(&accepted, platform_inventory).is_err());
        }
    }

    fn admission(inv: &[u8]) -> Value {
        json!({"schema":"elevenid.installer-admission/v1","repository":REPOSITORY,"platform":"linux/amd64","status":"accepted",
         "source_sha":"a".repeat(40),"release_tag":"v1.2.3-nightly.20261025.42","inventory_sha256":sha256(inv),
         "operator_sha256":"c".repeat(64),"build_run_id":42,"build_run_attempt":1,
         "promotion_source_sha":"b".repeat(40),"promotion_run_id":99,"promotion_run_attempt":2,
         "acceptance":{"staged":{"sha256":"d".repeat(64),"run_id":90,"run_attempt":1},
         "published":{"sha256":"e".repeat(64),"run_id":91,"run_attempt":2}}})
    }

    #[test]
    fn platform_promotion_binds_distinct_operator_and_product_admissions() {
        let mut inventory = inventory();
        inventory["release_tag"] = json!("v1.2.3");
        inventory["repository"] = json!(APPLICATION_REPOSITORY);
        let product_inventory = bytes(&inventory);
        let mut product = admission(&product_inventory);
        product["release_tag"] = inventory["release_tag"].clone();
        product["repository"] = inventory["repository"].clone();
        let product_bytes = bytes(&product);
        let selected = parse_inventory_for(&product_inventory, APPLICATION_REPOSITORY).unwrap();
        let operator_inventory = br#"{"source_sha":"independent platform commit"}"#;
        bind_product_admission(&product_bytes, &selected, &product_inventory, operator_inventory)
            .unwrap();

        let admission = json!({
            "schema": "elevenid.platform-installer-admission/v1",
            "repository": PLATFORM_REPOSITORY,
            "platform": "linux/amd64",
            "status": "accepted",
            "operator_inventory_sha256": sha256(operator_inventory),
            "product_admission_sha256": sha256(&product_bytes),
            "promotion_source_sha": "e".repeat(40),
            "promotion_run_id": 120,
            "promotion_run_attempt": 2,
            "acceptance": product["acceptance"],
        });
        let admitted = bytes(&admission);
        bind_platform_admission(&admitted, operator_inventory, &product_bytes).unwrap();
        assert!(parse_admission(&admitted).is_err());
        assert!(
            bind_platform_admission(&admitted, b"another platform inventory", &product_bytes)
                .is_err()
        );

        product["operator_sha256"] = json!("f".repeat(64));
        let changed_product = bytes(&product);
        assert!(
            bind_product_admission(&changed_product, &selected, &product_inventory, operator_inventory)
                .is_err()
        );
        assert!(bind_platform_admission(&admitted, operator_inventory, &changed_product).is_err());

        let mut repeated = admission;
        // Existing promotion can collect both distinct phase reports in one run.
        repeated["acceptance"]["published"]["run_id"] =
            repeated["acceptance"]["staged"]["run_id"].clone();
        assert!(
            bind_platform_admission(&bytes(&repeated), operator_inventory, &product_bytes).is_ok()
        );
        repeated["acceptance"]["published"] = repeated["acceptance"]["staged"].clone();
        assert!(
            bind_platform_admission(&bytes(&repeated), operator_inventory, &product_bytes).is_err()
        );
    }
    fn channel(a: &[u8]) -> Value {
        json!({"schema":"elevenid.installer-channel/v1","repository":REPOSITORY,"channel":"nightly","generation":1,
         "previous_sha256":null,"source_sha":"a".repeat(40),"release_tag":"v1.2.3-nightly.20261025.42",
         "admission_sha256":sha256(a),"promotion_source_sha":"f".repeat(40),"promotion_run_id":100,
         "promotion_run_attempt":1,"issued_at":1000,"expires_at":2000})
    }
    fn authorization(inv: &[u8]) -> Value {
        json!({"schema":"elevenid.installer-candidate-authorization/v1",
            "repository":REPOSITORY,"scope":"acceptance-only","source_ref":REF,"platform":"linux/amd64",
            "source_sha":"a".repeat(40),"release_tag":"v1.2.3-nightly.20261025.42",
            "inventory_sha256":sha256(inv),"operator_sha256":"c".repeat(64),
            "build_run_id":42,"build_run_attempt":1,"phase":"staged",
            "harness_source_sha":"b".repeat(40),"workflow":ACCEPTANCE_WORKFLOW,
            "run_id":90,"run_attempt":2,"issued_at":1000,"expires_at":4600,
            "nonce":"d".repeat(64)})
    }
    fn candidate_context() -> CandidateContext {
        CandidateContext {
            operator_sha: "c".repeat(64),
            source_sha: "a".repeat(40),
            release_tag: "v1.2.3-nightly.20261025.42".into(),
            phase: CandidatePhase::Staged,
            nonce: "d".repeat(64),
            harness_source_sha: "b".repeat(40),
            run_id: 90,
            run_attempt: 2,
            hosting: None,
        }
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn python_candidate_v2_fixture_binds_hosting_trust_and_exact_context() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../tests/fixtures/installer-candidate-hosting-v2.json"
        ))
        .unwrap();
        for case in cases {
            let raw = case["hosting_input"].as_str().unwrap().as_bytes();
            let roots = case["staging_roots"].as_str().map(str::as_bytes);
            let binding = crate::installer_hosting::candidate_binding(raw, roots).unwrap();
            let auth_bytes = case["authorization"].as_str().unwrap().as_bytes();
            let inventory = case["inventory"].as_str().unwrap().as_bytes();
            let receipt = case["controller"].as_str().unwrap().as_bytes();
            let now = case["now"].as_u64().unwrap();
            let authorization = parse_candidate_authorization(auth_bytes, now).unwrap();
            assert_eq!(authorization.hosting.as_ref(), Some(&binding));
            let context = CandidateContext {
                operator_sha: authorization.operator_sha256.clone(),
                source_sha: authorization.source_sha.clone(),
                release_tag: authorization.release_tag.clone(),
                phase: authorization.phase,
                nonce: authorization.nonce.clone(),
                harness_source_sha: authorization.harness_source_sha.clone(),
                run_id: authorization.run_id,
                run_attempt: authorization.run_attempt,
                hosting: Some(binding.clone()),
            };
            assert_eq!(
                candidate_context_sha256(&context).unwrap(),
                case["context_sha256"].as_str().unwrap()
            );
            bind_controller_consumption(
                receipt,
                auth_bytes,
                inventory,
                &context,
                "test-engine-12345678",
                now,
            )
            .unwrap();
            let mut changed = raw.to_vec();
            changed.push(b' ');
            assert_ne!(
                crate::installer_hosting::candidate_binding(&changed, roots).unwrap(),
                binding
            );
            for mutation in [
                "v1-added", "v1-null", "missing", "summary", "extra", "trust",
            ] {
                let mut value: Value = serde_json::from_slice(auth_bytes).unwrap();
                match mutation {
                    "v1-added" => {
                        value["schema"] = json!("elevenid.installer-candidate-authorization/v1")
                    }
                    "v1-null" => {
                        value["schema"] = json!("elevenid.installer-candidate-authorization/v1");
                        value["hosting"] = Value::Null;
                    }
                    "missing" => {
                        value.as_object_mut().unwrap().remove("hosting");
                    }
                    "summary" => {
                        value["hosting"]["public_entry_origin"] = json!("https://192.0.2.21")
                    }
                    "extra" => value["hosting"]["extra"] = json!(true),
                    "trust" => {
                        value["hosting"]["staging_trust"] =
                            json!({"sha256":"e".repeat(64),"size_bytes":5})
                    }
                    _ => unreachable!(),
                }
                assert!(
                    bind_candidate_authorization(&bytes(&value), inventory, &context, now).is_err(),
                    "accepted {mutation}"
                );
            }
        }
    }
    #[test]
    fn python_candidate_fixture_binds_exact_serialized_bytes() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/installer-candidate-records.json"
        ))
        .unwrap();
        let inventory = fixture["inventory"].as_str().unwrap().as_bytes();
        let authorization = fixture["authorization"].as_str().unwrap().as_bytes();
        let expected = CandidateContext {
            operator_sha: "a085d8a20cddaa36a743b4016b4e1f135cc0c25b7d5abf69285c68c054a5aed8".into(),
            source_sha: "a".repeat(40),
            release_tag: "v1.2.3".into(),
            phase: CandidatePhase::Staged,
            nonce: "e".repeat(64),
            harness_source_sha: "c".repeat(40),
            run_id: 99,
            run_attempt: 3,
            hosting: None,
        };
        assert_eq!(
            candidate_context_sha256(&expected).unwrap(),
            "fea75ea294741f68adcde307b631428cc7884016123abd4324462426fabbba6e"
        );
        let a: Value = serde_json::from_slice(authorization).unwrap();
        let mut receipt = json!({
            "schema":"elevenid.installer-controller-consumption/v1", "repository":REPOSITORY,
            "scope":"controller-dispatch-consumed", "source_ref":REF, "workflow":ACCEPTANCE_WORKFLOW,
            "authorization_sha256":sha256(authorization), "context_sha256":candidate_context_sha256(&expected).unwrap(),
            "inventory_sha256":sha256(inventory), "guest_id":"12345678-1234-4234-8234-123456789abc",
            "disk_id":"d".repeat(64), "engine_id":"test-engine-12345678",
            "installation_id":"22345678-1234-4234-8234-123456789abc", "consumed_at":100000
        });
        for field in [
            "nonce",
            "source_sha",
            "release_tag",
            "operator_sha256",
            "build_run_id",
            "build_run_attempt",
            "harness_source_sha",
            "run_id",
            "run_attempt",
            "phase",
        ] {
            receipt[field] = a[field].clone();
        }
        let bind = |r: &Value| {
            bind_controller_consumption(
                &bytes(r),
                authorization,
                inventory,
                &expected,
                "test-engine-12345678",
                100000,
            )
        };
        bind(&receipt).unwrap();
        for (field, value) in [
            ("schema", json!("bad")),
            ("scope", json!("acceptance-only")),
            ("authorization_sha256", json!("b".repeat(64))),
            ("context_sha256", json!("b".repeat(64))),
            ("inventory_sha256", json!("b".repeat(64))),
            ("source_sha", json!("b".repeat(40))),
            ("nonce", json!("b".repeat(64))),
            ("operator_sha256", json!("b".repeat(64))),
            ("build_run_id", json!(43)),
            ("build_run_attempt", json!(3)),
            ("harness_source_sha", json!("b".repeat(40))),
            ("run_id", json!(100)),
            ("run_attempt", json!(4)),
            ("phase", json!("published")),
            ("engine_id", json!("different-engine")),
            ("guest_id", json!("12345678-1234-1234-8234-123456789abc")),
            (
                "installation_id",
                json!("22345678-1234-4234-0234-123456789abc"),
            ),
            ("disk_id", json!("bad")),
            ("consumed_at", json!(99999)),
            ("consumed_at", json!(100001)),
            ("consumed_at", json!(true)),
            ("run_id", json!(SAFE_INTEGER)),
            ("extra", json!(1)),
        ] {
            let mut changed = receipt.clone();
            changed[field] = value;
            assert!(bind(&changed).is_err(), "{field}");
        }
        let raw = String::from_utf8(bytes(&receipt)).unwrap();
        let duplicate = raw.replacen('{', "{\"scope\":\"bad\",", 1);
        assert!(parse_controller_consumption(duplicate.as_bytes(), 100000).is_err());
        assert!(parse_admission(&bytes(&receipt)).is_err());
        assert!(parse_channel(&bytes(&receipt), 100000).is_err());
        assert!(bind_controller_consumption(
            &bytes(&receipt),
            authorization,
            inventory,
            &expected,
            "test-engine-12345678",
            103600
        )
        .is_err());
        assert_eq!(fixture["now"], json!(100000));
        let (a, inv) =
            bind_candidate_authorization(authorization, inventory, &expected, 100000).unwrap();
        assert_eq!(
            a.inventory_sha256,
            "57728fd27d81cf3523b3aef77d3e072cf50c64e7a6ea44fdf8060da6858d6b56"
        );
        assert_eq!((inv.build_run_id, inv.build_run_attempt), (42, 2));
        assert!(parse_admission(authorization).is_err());
        assert!(parse_channel(authorization, 100000).is_err());
        let mut reformatted = inventory.to_vec();
        reformatted.push(b' ');
        assert!(
            bind_candidate_authorization(authorization, &reformatted, &expected, 100000).is_err()
        );
    }
    #[test]
    fn candidate_authorization_is_separate_and_binds_exact_candidate() {
        let inv = bytes(&inventory());
        let original = authorization(&inv);
        let bind = |a: &Value, inv: &[u8], phase| {
            let context = CandidateContext {
                phase,
                ..candidate_context()
            };
            bind_candidate_authorization(&bytes(a), inv, &context, 1500)
        };
        let (a, _) = bind(&original, &inv, CandidatePhase::Staged).unwrap();
        assert_eq!(a.harness_source_sha, "b".repeat(40));
        let mut published = original.clone();
        published["phase"] = json!("published");
        bind(&published, &inv, CandidatePhase::Published).unwrap();
        assert!(bind(&original, &inv, CandidatePhase::Published).is_err());
        assert!(parse_admission(&bytes(&original)).is_err());
        assert!(parse_channel(&bytes(&original), 1500).is_err());
        assert!(parse_candidate_authorization(&bytes(&admission(&inv)), 1500).is_err());
        let mut changed = inv.clone();
        changed.push(b' ');
        assert!(bind(&original, &changed, CandidatePhase::Staged).is_err());
        for (field, value) in [
            ("source_sha", json!("e".repeat(40))),
            ("release_tag", json!("v1.2.4")),
            ("build_run_id", json!(43)),
            ("build_run_attempt", json!(2)),
            ("inventory_sha256", json!("e".repeat(64))),
            ("operator_sha256", json!("e".repeat(64))),
            ("nonce", json!("e".repeat(64))),
            ("harness_source_sha", json!("e".repeat(40))),
            ("run_id", json!(91)),
            ("run_attempt", json!(3)),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            assert!(
                bind(&changed, &inv, CandidatePhase::Staged).is_err(),
                "{field}"
            );
        }
        for (operator, source, tag) in [
            ("f".repeat(64), "a".repeat(40), "v1.2.3-nightly.20261025.42"),
            ("c".repeat(64), "f".repeat(40), "v1.2.3-nightly.20261025.42"),
            ("c".repeat(64), "a".repeat(40), "v1.2.4"),
        ] {
            let context = CandidateContext {
                operator_sha: operator,
                source_sha: source,
                release_tag: tag.into(),
                ..candidate_context()
            };
            assert!(bind_candidate_authorization(&bytes(&original), &inv, &context, 1500).is_err());
        }
        for field in ["nonce", "harness", "run", "attempt"] {
            let mut context = candidate_context();
            match field {
                "nonce" => context.nonce = "e".repeat(64),
                "harness" => context.harness_source_sha = "e".repeat(40),
                "run" => context.run_id += 1,
                _ => context.run_attempt += 1,
            }
            assert!(bind_candidate_authorization(&bytes(&original), &inv, &context, 1500).is_err());
        }
    }
    #[test]
    fn renamed_candidate_binds_one_signer_across_grant_receipt_and_inventory() {
        let mut product = inventory();
        product["repository"] = json!(APPLICATION_REPOSITORY);
        let product = bytes(&product);
        let mut grant = authorization(&product);
        let context = candidate_context();
        assert!(bind_candidate_authorization(&bytes(&grant), &product, &context, 1500).is_err());
        grant["repository"] = json!(APPLICATION_REPOSITORY);
        let raw_grant = bytes(&grant);
        let (parsed, inv) =
            bind_candidate_authorization(&raw_grant, &product, &context, 1500).unwrap();
        assert_eq!(parsed.repository, APPLICATION_REPOSITORY);
        assert_eq!(inv.repository, APPLICATION_REPOSITORY);
        let mut receipt = json!({
            "schema": "elevenid.installer-controller-consumption/v1",
            "repository": APPLICATION_REPOSITORY,
            "scope": "controller-dispatch-consumed",
            "source_ref": REF,
            "workflow": ACCEPTANCE_WORKFLOW,
            "authorization_sha256": sha256(&raw_grant),
            "context_sha256": candidate_context_sha256(&context).unwrap(),
            "inventory_sha256": sha256(&product),
            "guest_id": "12345678-1234-4234-8234-123456789abc",
            "disk_id": "d".repeat(64),
            "engine_id": "test-engine-12345678",
            "installation_id": "22345678-1234-4234-8234-123456789abc",
            "consumed_at": 1500
        });
        for field in [
            "nonce",
            "source_sha",
            "release_tag",
            "operator_sha256",
            "build_run_id",
            "build_run_attempt",
            "harness_source_sha",
            "run_id",
            "run_attempt",
            "phase",
        ] {
            receipt[field] = grant[field].clone();
        }
        let bind = |receipt: &Value| {
            bind_controller_consumption(
                &bytes(receipt),
                &raw_grant,
                &product,
                &context,
                "test-engine-12345678",
                1500,
            )
        };
        assert_eq!(bind(&receipt).unwrap().repository, APPLICATION_REPOSITORY);
        receipt["repository"] = json!(REPOSITORY);
        assert!(bind(&receipt).is_err());
    }

    #[test]
    fn renamed_acceptance_certificate_requires_exact_signer_and_repository_id() {
        let mut value = verified_output();
        let certificate = &mut value[0]["verificationResult"]["signature"]["certificate"];
        certificate["sourceRepositoryURI"] =
            json!(format!("https://github.com/{APPLICATION_REPOSITORY}"));
        certificate["buildSignerURI"] = json!(format!(
            "https://github.com/{APPLICATION_REPOSITORY}/{ACCEPTANCE_WORKFLOW}@{REF}"
        ));
        certificate["runInvocationURI"] = json!(format!(
            "https://github.com/{APPLICATION_REPOSITORY}/actions/runs/42/attempts/2"
        ));
        let verify = |value: &Value, repository| {
            verify_gh_certificate_for(
                &bytes(value),
                repository,
                ACCEPTANCE_WORKFLOW,
                &"a".repeat(40),
                42,
                2,
            )
        };
        verify(&value, APPLICATION_REPOSITORY).unwrap();
        assert!(verify(&value, REPOSITORY).is_err());
        value[0]["verificationResult"]["signature"]["certificate"]["sourceRepositoryIdentifier"] =
            json!("1");
        assert!(verify(&value, APPLICATION_REPOSITORY).is_err());
    }

    #[test]
    fn candidate_authorization_rejects_identity_time_and_ambiguous_records() {
        let original = authorization(&bytes(&inventory()));
        for (field, value) in [
            ("schema", json!("elevenid.installer-admission/v1")),
            ("repository", json!("other/repo")),
            ("scope", json!("accepted")),
            ("source_ref", json!("refs/heads/other")),
            ("platform", json!("linux/arm64")),
            ("workflow", json!(PROMOTION_WORKFLOW)),
            ("source_sha", json!("A".repeat(40))),
            ("release_tag", json!("latest")),
            ("harness_source_sha", json!("bad")),
            ("inventory_sha256", json!("bad")),
            ("operator_sha256", json!("bad")),
            ("nonce", json!("D".repeat(64))),
            ("phase", json!("accepted")),
            ("run_id", json!(0)),
            ("run_attempt", json!(SAFE_INTEGER)),
            ("build_run_id", json!(true)),
            ("build_run_attempt", json!(1.0)),
            ("issued_at", json!(1501)),
            ("issued_at", json!(-1)),
            ("issued_at", json!(0)),
            ("expires_at", json!(1500)),
            ("expires_at", json!(4601)),
            ("expires_at", json!(SAFE_INTEGER)),
            ("extra", json!(false)),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            assert!(
                parse_candidate_authorization(&bytes(&changed), 1500).is_err(),
                "{field}"
            );
        }
        assert!(parse_candidate_authorization(&bytes(&original), 1000).is_ok());
        assert!(parse_candidate_authorization(&bytes(&original), 4599).is_ok());
        assert!(parse_candidate_authorization(&bytes(&original), 999).is_err());
        assert!(parse_candidate_authorization(&bytes(&original), 4600).is_err());
        assert!(parse_candidate_authorization(&bytes(&original), SAFE_INTEGER).is_err());
        assert!(parse_candidate_authorization(&bytes(&original), 0).is_err());
        let mut zero_epoch = original.clone();
        zero_epoch["issued_at"] = json!(0);
        zero_epoch["expires_at"] = json!(3600);
        for now in [0, 1] {
            assert!(parse_candidate_authorization(&bytes(&zero_epoch), now).is_err());
        }
        for key in original.as_object().unwrap().keys() {
            let mut missing = original.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(
                parse_candidate_authorization(&bytes(&missing), 1500).is_err(),
                "{key}"
            );
        }
        let duplicate = String::from_utf8(bytes(&original)).unwrap().replacen(
            '{',
            "{\"nonce\":\"duplicate\",",
            1,
        );
        assert!(parse_candidate_authorization(duplicate.as_bytes(), 1500).is_err());
        assert!(parse_candidate_authorization(&vec![b' '; MAX_RECORD + 1], 1500).is_err());
    }
    #[test]
    fn exact_records_bind_without_conflating_promotion_source() {
        let inv = bytes(&inventory());
        let a = bytes(&admission(&inv));
        let (accepted, _) = bind_release(
            &a,
            &inv,
            &"c".repeat(64),
            &"a".repeat(40),
            "v1.2.3-nightly.20261025.42",
        )
        .unwrap();
        assert_eq!(accepted.promotion_source_sha, "b".repeat(40));
        let c = bind_channel(&bytes(&channel(&a)), &a, "nightly", 1500).unwrap();
        assert_eq!(c.promotion_source_sha, "f".repeat(40));
        let mut changed = inv.clone();
        changed.push(b' ');
        assert!(bind_release(
            &a,
            &changed,
            &"c".repeat(64),
            &"a".repeat(40),
            "v1.2.3-nightly.20261025.42"
        )
        .is_err());
        assert!(bind_release(
            &a,
            &inv,
            &"f".repeat(64),
            &"a".repeat(40),
            "v1.2.3-nightly.20261025.42"
        )
        .is_err());
        assert!(bind_channel(&bytes(&channel(&a)), &a, "stable", 1500).is_err());
    }
    #[test]
    fn renamed_admission_inventory_and_channel_must_share_the_exact_repository() {
        let mut inventory_value = inventory();
        inventory_value["repository"] = json!(APPLICATION_REPOSITORY);
        let inventory_bytes = bytes(&inventory_value);
        let mut admission_value = admission(&inventory_bytes);
        admission_value["repository"] = json!(APPLICATION_REPOSITORY);
        let admission_bytes = bytes(&admission_value);
        let bind = |inventory_bytes: &[u8]| {
            bind_release(
                &admission_bytes,
                inventory_bytes,
                &"c".repeat(64),
                &"a".repeat(40),
                "v1.2.3-nightly.20261025.42",
            )
        };
        assert!(bind(&inventory_bytes).is_ok());
        inventory_value["repository"] = json!(REPOSITORY);
        assert!(bind(&bytes(&inventory_value)).is_err());

        let mut channel_value = channel(&admission_bytes);
        assert!(bind_channel(&bytes(&channel_value), &admission_bytes, "nightly", 1500).is_err());
        channel_value["repository"] = json!(APPLICATION_REPOSITORY);
        assert!(bind_channel(&bytes(&channel_value), &admission_bytes, "nightly", 1500).is_ok());
    }

    #[test]
    fn closed_records_reject_types_duplicates_unknowns_and_limits() {
        for value in [
            json!(true),
            json!(1.0),
            json!(0),
            json!(-1),
            json!(SAFE_INTEGER),
        ] {
            let mut inv = inventory();
            inv["build_run_id"] = value;
            assert!(parse_inventory(&bytes(&inv)).is_err());
        }
        let inv = inventory();
        let mut bad = inv.clone();
        bad["artifacts"][0] = bad["artifacts"][1].clone();
        assert!(parse_inventory(&bytes(&bad)).is_err());
        bad = inv.clone();
        bad["artifacts"][0]["size"] = json!(65537);
        assert!(parse_inventory(&bytes(&bad)).is_err());
        bad = inv.clone();
        bad["artifacts"][0]["extra"] = json!(true);
        assert!(parse_inventory(&bytes(&bad)).is_err());
        bad = inv.clone();
        bad["images"]["gateway"] = json!("image:latest");
        assert!(parse_inventory(&bytes(&bad)).is_err());
        let raw = String::from_utf8(bytes(&inv)).unwrap();
        let duplicate = raw.replace("\"images\":{", "\"images\":{\"gateway\":\"bad\",");
        assert!(parse_inventory(duplicate.as_bytes()).is_err());
        let duplicate = raw.replacen('{', "{\"schema\":\"bad\",", 1);
        assert!(parse_inventory(duplicate.as_bytes()).is_err());
        assert!(parse_inventory(&vec![b' '; MAX_RECORD + 1]).is_err());
    }
    #[test]
    fn admission_and_channel_mutations_are_refused() {
        let inv = bytes(&inventory());
        let original = admission(&inv);
        for (key, value) in [
            ("status", json!("failed")),
            ("promotion_source_sha", json!("bad")),
            ("platform", json!("linux/arm64")),
            ("surprise", json!(1)),
        ] {
            let mut a = original.clone();
            a[key] = value;
            assert!(parse_admission(&bytes(&a)).is_err());
        }
        let mut a = original.clone();
        a["acceptance"]["published"]["run_attempt"] = json!(true);
        assert!(parse_admission(&bytes(&a)).is_err());
        let original = channel(&bytes(&original));
        for (key, value) in [
            ("channel", json!("stable")),
            ("issued_at", json!(1501)),
            ("expires_at", json!(1500)),
            ("expires_at", json!(605801)),
            ("generation", json!(2)),
            ("generation", json!(SAFE_INTEGER)),
        ] {
            let mut c = original.clone();
            c[key] = value;
            assert!(parse_channel(&bytes(&c), 1500).is_err());
        }
        let mut c = original;
        c.as_object_mut().unwrap().remove("previous_sha256");
        assert!(parse_channel(&bytes(&c), 1500).is_err());
        assert!(release_tier("v1.2.3-nightly.20260230.1").is_err());
        assert!(release_tier("v01.2.3").is_err());
    }
    fn verified_output() -> Value {
        json!([{"attestation":{},"verificationResult":{"signature":{"certificate":{
          "issuer":ISSUER,"runnerEnvironment":"github-hosted","sourceRepositoryURI":"https://github.com/ElevenID/marty-ui",
          "sourceRepositoryIdentifier":"1140864197","sourceRepositoryDigest":"a".repeat(40),"sourceRepositoryRef":REF,
          "buildSignerURI":format!("https://github.com/{REPOSITORY}/{PROMOTION_WORKFLOW}@{REF}"),
          "runInvocationURI":format!("https://github.com/{REPOSITORY}/actions/runs/42/attempts/2")}}}}])
    }
    #[test]
    fn verifies_actual_invocation_fields_and_refuses_wrong_run_or_certificate() {
        let original = verified_output();
        let verify = |v: &Value| {
            verify_gh_certificate(&bytes(v), PROMOTION_WORKFLOW, &"a".repeat(40), 42, 2)
        };
        verify(&original).unwrap();
        for field in [
            "issuer",
            "runnerEnvironment",
            "sourceRepositoryURI",
            "sourceRepositoryIdentifier",
            "sourceRepositoryDigest",
            "sourceRepositoryRef",
            "buildSignerURI",
            "runInvocationURI",
        ] {
            let mut value = original.clone();
            value[0]["verificationResult"]["signature"]["certificate"][field] = json!("wrong");
            assert!(verify(&value).is_err());
        }
        assert!(verify_gh_certificate(
            &bytes(&original),
            PROMOTION_WORKFLOW,
            &"a".repeat(40),
            42,
            1
        )
        .is_err());
        let mut bad = original.clone();
        bad[0]["verificationResult"]["signature"]["certificate"]["githubWorkflowSHA"] =
            json!("b".repeat(40));
        assert!(verify(&bad).is_err());
        assert!(verify(&json!([original[0], original[0]])).is_err());
        assert!(verify(&json!([{"verificationResult":{}}])).is_err());
        let raw = String::from_utf8(bytes(&original))
            .unwrap()
            .replace("\"certificate\":{", "\"certificate\":{\"issuer\":\"bad\",");
        assert!(
            verify_gh_certificate(raw.as_bytes(), PROMOTION_WORKFLOW, &"a".repeat(40), 42, 2)
                .is_err()
        );
    }
}

#[cfg(test)]
mod release_calendar_tests {
    use super::release_tier;

    #[test]
    fn validates_nightly_calendar_dates_and_keeps_stable_tags() {
        assert_eq!(release_tier("v1.2.3"), Ok("stable"));
        assert_eq!(release_tier("v1.2.3-nightly.20000229.1"), Ok("nightly"));
        assert_eq!(release_tier("v1.2.3-nightly.20240229.1"), Ok("nightly"));
        for date in ["20260229", "20261131", "20261301", "20260001", "20260100"] {
            assert!(release_tier(&format!("v1.2.3-nightly.{date}.1")).is_err());
        }
    }
}
