//! Provider-neutral hosting inputs for the signed installer. Selection is
//! journal-bound before ingress provisioning; it never provisions DNS, firewall
//! rules, cloud resources, or a different key-custody implementation.
#![cfg(target_os = "linux")]

use crate::{
    installer_acme_configuration::AcmeParameters,
    installer_compose::{BoundFile, ComposeInputs},
    installer_host_fs as fs,
    installer_state::{InstallerState, LockedInspection, LockedMaintenance, Phase},
};
use marty_selfhost_identity::origin::PublicOrigin;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Component, Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;
const REFUSED: &str =
    "hosting inputs are absent, changed or unsupported; preserve installation evidence";
pub(crate) const RECORD: &str = "hosting-selection.json";
pub(crate) const SOURCE: &str = "hosting-input.json";
pub(crate) const EXTERNAL_APPLICATION_LAYER: &str =
    "deploy-config/compose/selfhost-installer/compose.external-application.yml";
pub(crate) const EXTERNAL_OIDC_APPLICATION_LAYER: &str =
    "deploy-config/compose/selfhost-installer/compose.external-application-oidc.yml";
pub(crate) const CONNECTOR_TOKEN: &str = "cloudflare_tunnel_token";
const SCHEMA: &str = "elevenid.installation-hosting/v1";
const SELECTION_SCHEMA: &str = "elevenid.installation-hosting-selection/v1";

#[path = "installer_external_origin_activation.rs"]
pub(crate) mod origin_activation;
pub use origin_activation::{activate_external_origin, rollback_external_origin};

#[cfg(feature = "installer-development")]
#[path = "installer_external_origin_rehearsal.rs"]
pub(crate) mod origin_rehearsal;

#[cfg(feature = "installer-development")]
pub use origin_rehearsal::rehearse_paused_external_origin;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Local,
    Direct,
    ExternalProxy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub bind_address: IpAddr,
    pub port: u16,
}

impl Listener {
    pub fn socket_address(self) -> SocketAddr {
        SocketAddr::new(self.bind_address, self.port)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificateSource {
    ManagedCa,
    FoundationImport,
    Acme,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Termination {
    MartyKeyless,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tls {
    termination: Termination,
    certificate_source: CertificateSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acme: Option<AcmeParameters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http01_host_port: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectorKind {
    CloudflareTunnel,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connector {
    pub kind: ConnectorKind,
    pub token_file: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum WebSection {
    Public,
    Console,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Web {
    enabled_sections: Vec<WebSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_application_origin: Option<PublicOrigin>,
}

impl Web {
    fn validate(&self) -> Result<()> {
        require(
            self.external_application_origin
                .as_ref()
                .is_none_or(|origin| {
                    self.enabled_sections.is_empty()
                        && origin.dns_name().is_some()
                        && !origin.is_loopback()
                })
                && self.enabled_sections.len() <= 2
                && self
                    .enabled_sections
                    .iter()
                    .enumerate()
                    .all(|(i, section)| !self.enabled_sections[..i].contains(section)),
        )
    }

    fn environment_value(&self) -> &'static str {
        match (
            self.enabled_sections.contains(&WebSection::Public),
            self.enabled_sections.contains(&WebSection::Console),
        ) {
            (true, true) => "public,console",
            (true, false) => "public",
            (false, true) => "console",
            (false, false) => "none",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    schema: String,
    mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_origin: Option<PublicOrigin>,
    /// An optional IP transport alias for the public entry page. It never
    /// changes the canonical application origin or the issuer identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_entry_origin: Option<PublicOrigin>,
    listener: Listener,
    tls: Tls,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connector: Option<Connector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web: Option<Web>,
}

/// Private input bytes stay here until the authenticated installer records the
/// selected configuration. No token bytes are retained or serialized.
pub(crate) struct Prepared {
    raw: Vec<u8>,
    configuration: Configuration,
    connector_token_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    schema: String,
    installation_id: uuid::Uuid,
    source_sha256: String,
    configuration: Configuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connector_token_sha256: Option<String>,
    #[serde(skip)]
    recorded: bool,
}

fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(REFUSED.into())
    }
}

fn digest(bytes: &[u8]) -> String {
    crate::installer_release::sha256(bytes)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn path_is_safe(path: &Path) -> bool {
    path.is_absolute()
        && path != Path::new("/")
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && path.to_str().is_some_and(|text| {
            !text.ends_with('/')
                && !text
                    .chars()
                    .any(|c| c.is_control() || c == '\'' || c == '\\')
                && text
                    .split('/')
                    .skip(1)
                    .all(|part| !part.is_empty() && part != "." && part != "..")
        })
}

fn private_bytes(path: &Path) -> Result<Vec<u8>> {
    require(path_is_safe(path))?;
    let parent = fs::directory(path.parent().ok_or(REFUSED)?, REFUSED)?;
    let value = fs::read_entry(
        &parent,
        path.file_name().and_then(|s| s.to_str()).ok_or(REFUSED)?,
        0o600,
        false,
        REFUSED,
    )?;
    fs::require_directory_binding(path.parent().ok_or(REFUSED)?, &parent, REFUSED)?;
    Ok(value)
}

fn decode<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
    require(!raw.is_empty() && raw.len() <= 65_536)?;
    serde_json::from_value(crate::installer_json::decode(raw).map_err(|_| REFUSED)?)
        .map_err(|_| REFUSED.into())
}

fn token(path: &Path) -> Result<Vec<u8>> {
    let bytes = private_bytes(path)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| REFUSED)?
        .trim_end_matches(['\r', '\n']);
    require(
        (16..=16_384).contains(&bytes.len())
            && text.len() >= 16
            && text
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_=+./".contains(&c)),
    )?;
    Ok(bytes)
}

impl Configuration {
    fn local(foundation_origin: Option<PublicOrigin>) -> Result<Self> {
        if let Some(origin) = &foundation_origin {
            require(origin.is_loopback() && origin.port() >= 1024)?;
        }
        Ok(Self {
            schema: SCHEMA.into(),
            mode: Mode::Local,
            listener: Listener {
                bind_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: foundation_origin.as_ref().map_or(0, PublicOrigin::port),
            },
            tls: Tls {
                termination: Termination::MartyKeyless,
                certificate_source: if foundation_origin.is_some() {
                    CertificateSource::FoundationImport
                } else {
                    CertificateSource::ManagedCa
                },
                acme: None,
                http01_host_port: None,
            },
            public_origin: foundation_origin,
            public_entry_origin: None,
            connector: None,
            web: None,
        })
    }

    fn validate(&self) -> Result<()> {
        if let Some(web) = &self.web {
            web.validate()?;
            if let Some(application) = &web.external_application_origin {
                require(
                    self.mode != Mode::Local
                        && self.public_entry_origin.is_none()
                        && self.public_origin.as_ref().is_some_and(|api| {
                            api.dns_name().is_some() && !api.is_loopback() && api != application
                        }),
                )?;
            }
        }
        // The transport/SAN parser supports IPv6, but the application's current
        // did:web authority contract does not. Refuse that public identity here
        // before provisioning rather than accepting an origin the gateway will
        // reject at startup. DNS origins may still use an IPv6 listener.
        if matches!(
            self.public_origin
                .as_ref()
                .and_then(PublicOrigin::ip_address),
            Some(IpAddr::V6(_))
        ) {
            return Err("public IPv6 literal origins are not supported by the installer application identity contract; use a DNS origin with an IPv6 listener".into());
        }
        require(
            self.schema == SCHEMA
                && !self.listener.bind_address.is_multicast()
                && self.listener.bind_address != IpAddr::V4(Ipv4Addr::BROADCAST)
                && !matches!(self.listener.bind_address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()),
        )?;
        match self.mode {
            Mode::Local => {
                require(self.listener.bind_address.is_loopback() && self.connector.is_none())?;
                match &self.public_origin {
                    None => require(self.listener.port == 0)?,
                    Some(origin) => require(
                        origin.is_loopback()
                            && origin.port() == self.listener.port
                            && self.listener.port >= 1024
                            && origin
                                .ip_address()
                                .is_none_or(|ip| ip == self.listener.bind_address),
                    )?,
                }
            }
            Mode::Direct => require(
                self.listener.port >= 1024
                    && !self.listener.bind_address.is_loopback()
                    && self
                        .public_origin
                        .as_ref()
                        .is_some_and(|origin| !origin.is_loopback())
                    && self.connector.is_none(),
            )?,
            Mode::ExternalProxy => require(
                self.listener.port >= 1024
                    && self
                        .public_origin
                        .as_ref()
                        .is_some_and(|origin| !origin.is_loopback()),
            )?,
        }
        if let Some(connector) = &self.connector {
            require(self.mode == Mode::ExternalProxy && path_is_safe(&connector.token_file))?;
        }
        match self.tls.certificate_source {
            CertificateSource::Acme => {
                let parameters = self.tls.acme.as_ref().ok_or(REFUSED)?;
                parameters.validate()?;
                let http01 = self.tls.http01_host_port.ok_or(REFUSED)?;
                require(
                    self.mode == Mode::Direct
                        && self.connector.is_none()
                        && self.public_origin.as_ref().is_some_and(|origin| {
                            origin.dns_name().is_some() && !origin.is_loopback()
                        })
                        && http01 >= 1024
                        && http01 != self.listener.port,
                )?;
            }
            CertificateSource::ManagedCa | CertificateSource::FoundationImport => {
                require(self.tls.acme.is_none() && self.tls.http01_host_port.is_none())?;
            }
        }
        if let Some(alias) = &self.public_entry_origin {
            if self.tls.certificate_source == CertificateSource::FoundationImport {
                return Err("public_entry_origin requires managed-ca or acme certificate issuance with exact DNS and IP SAN coverage; foundation-import does not support an IP entry alias".into());
            }
            require(
                self.mode == Mode::Direct
                    && self
                        .public_origin
                        .as_ref()
                        .is_some_and(|origin| origin.dns_name().is_some() && !origin.is_loopback())
                    && alias.ip_address().is_some()
                    && !alias.is_loopback(),
            )?;
        }
        Ok(())
    }

    /// Only new installations apply this identity guard. Recorded legacy
    /// selections remain inspectable without silently rewriting their origin.
    fn validate_installation(&self) -> Result<()> {
        self.validate()?;
        if let Some(origin) = &self.public_origin {
            origin.did_web_authority().map_err(|_| {
                "new installations require a DNS canonical origin for did:web; configure a direct public_entry_origin for IP page access, and preserve an existing installation for a separately supported identity migration".to_string()
            })?;
        }
        Ok(())
    }

    fn require_foundation(&self, foundation_origin: Option<&PublicOrigin>) -> Result<()> {
        match (self.tls.certificate_source, foundation_origin) {
            (CertificateSource::ManagedCa | CertificateSource::Acme, None) => Ok(()),
            (CertificateSource::FoundationImport, Some(origin)) => {
                require(self.public_origin.as_ref() == Some(origin))
            }
            _ => Err("hosting certificate source must match the selected managed OpenBao or imported foundation; ACME requires the managed OpenBao setup".into()),
        }
    }
}

/// Validate user files before confirmation or runtime side effects. Foundation
/// origin is read by its existing owner; hosting never creates KMS resources.
pub(crate) fn candidate_binding(
    raw: &[u8],
    staging_roots: Option<&[u8]>,
) -> Result<crate::installer_release::CandidateHosting> {
    require(!raw.is_empty() && raw.len() <= crate::installer_release::MAX_CANDIDATE_HOSTING)?;
    let configuration: Configuration = decode(raw)?;
    configuration.validate_installation()?;
    configuration.require_foundation(None)?;
    require(configuration.mode == Mode::Direct && configuration.connector.is_none())?;
    let binding = crate::installer_release::CandidateHosting {
        input_sha256: digest(raw),
        input_size_bytes: raw.len() as u64,
        public_origin: configuration
            .public_origin
            .as_ref()
            .ok_or(REFUSED)?
            .as_str()
            .into(),
        public_entry_origin: configuration
            .public_entry_origin
            .as_ref()
            .map(|origin| origin.as_str().into()),
        certificate_source: match configuration.tls.certificate_source {
            CertificateSource::ManagedCa => "managed-ca",
            CertificateSource::Acme => "acme",
            CertificateSource::FoundationImport => return Err(REFUSED.into()),
        }
        .into(),
        acme_environment: configuration
            .tls
            .acme
            .as_ref()
            .map(|p| p.environment().as_str().into()),
        acme_terms_url: configuration
            .tls
            .acme
            .as_ref()
            .map(|p| p.terms_url().into()),
        staging_trust: staging_roots.map(|bytes| crate::installer_release::CandidateStagingTrust {
            sha256: digest(bytes),
            size_bytes: bytes.len() as u64,
        }),
    };
    binding.validate()?;
    if let Some(bytes) = staging_roots {
        crate::installer_acme_certificates::validate_staging_roots(bytes)?;
    }
    Ok(binding)
}

pub(crate) fn prepare(
    path: Option<&Path>,
    foundation_origin: Option<PublicOrigin>,
) -> Result<Prepared> {
    let (raw, configuration) = if let Some(path) = path {
        let raw = private_bytes(path)?;
        let configuration: Configuration = decode(&raw)?;
        (raw, configuration)
    } else {
        let configuration = Configuration::local(foundation_origin.clone())?;
        let raw = serde_json::to_vec(&configuration).map_err(|_| REFUSED)?;
        (raw, configuration)
    };
    configuration.validate_installation()?;
    configuration.require_foundation(foundation_origin.as_ref())?;
    let connector_token_sha256 = configuration
        .connector
        .as_ref()
        .map(|connector| token(&connector.token_file).map(|bytes| digest(&bytes)))
        .transpose()?;
    Ok(Prepared {
        raw,
        configuration,
        connector_token_sha256,
    })
}

impl Prepared {
    pub(crate) fn input_sha256(&self) -> String {
        digest(&self.raw)
    }
    pub(crate) fn acme_parameters(&self) -> Option<&AcmeParameters> {
        self.configuration.tls.acme.as_ref()
    }
    pub(crate) fn host_impact(&self) -> String {
        let origin = self
            .configuration
            .public_origin
            .as_ref()
            .map(PublicOrigin::as_str)
            .unwrap_or("https://localhost:<selected-port>");
        format!(
            "public origin {origin}; public entry origin {}; ingress listener {}; public TLS owner {}; connector {}; webpage sections {}; external application {}",
            self.configuration
                .public_entry_origin
                .as_ref()
                .map(PublicOrigin::as_str)
                .unwrap_or("none"),
            self.configuration.listener.socket_address(),
            if self.configuration.mode == Mode::ExternalProxy {
                "external proxy"
            } else {
                "Marty keyless edge"
            },
            if self.configuration.connector.is_some() {
                "Cloudflare Tunnel (explicit selection)"
            } else {
                "none"
            },
            self.configuration.web.as_ref().map_or("public,console", Web::environment_value),
            self.configuration.web.as_ref().and_then(|web| web.external_application_origin.as_ref())
                .map_or("none", PublicOrigin::as_str)
        )
    }
}

pub(crate) fn select(prepared: Prepared, state: &mut InstallerState) -> Result<Selection> {
    state.require_live_phase(Phase::Verified)?;
    prepared.configuration.validate_installation()?;
    let foundation = state.with_inspection(crate::installer_foundation::load)?;
    let foundation_origin = foundation
        .as_ref()
        .map(|v| PublicOrigin::parse(&v.configuration.public_origin))
        .transpose()?;
    prepared
        .configuration
        .require_foundation(foundation_origin.as_ref())?;
    let selection = Selection {
        schema: SELECTION_SCHEMA.into(),
        installation_id: state.journal().installation_id(),
        source_sha256: digest(&prepared.raw),
        configuration: prepared.configuration,
        connector_token_sha256: prepared.connector_token_sha256,
        recorded: true,
    };
    let raw = serde_json::to_vec(&selection).map_err(|_| REFUSED)?;
    state.write_evidence(SOURCE, &prepared.raw)?;
    state.write_evidence(RECORD, &raw)?;
    state.bind_hosting_selection(&digest(&raw))?;
    state.with_inspection(|view| {
        let confirmed = load(view)?.ok_or(REFUSED)?;
        require(confirmed.source_sha256 == selection.source_sha256)
    })?;
    Ok(selection)
}

pub(crate) fn load(state: &LockedInspection) -> Result<Option<Selection>> {
    let raw = state.diagnostic_record(RECORD, true)?;
    let source = state.diagnostic_record(SOURCE, true)?;
    let Some(expected) = state.journal().hosting_selection_sha256() else {
        require(raw.is_none() && source.is_none())?;
        return Ok(None);
    };
    let raw = raw.ok_or(REFUSED)?;
    let source = source.ok_or(REFUSED)?;
    let selection = decode_selection(&raw, &source, state.journal().installation_id(), expected)?;
    let foundation = crate::installer_foundation::load(state)?;
    let origin = foundation
        .as_ref()
        .map(|v| PublicOrigin::parse(&v.configuration.public_origin))
        .transpose()?;
    selection
        .configuration
        .require_foundation(origin.as_ref())?;
    Ok(Some(selection))
}

fn decode_selection(
    raw: &[u8],
    source: &[u8],
    installation_id: uuid::Uuid,
    expected: &str,
) -> Result<Selection> {
    require(digest(raw) == expected)?;
    let mut selection: Selection = decode(raw)?;
    let configuration: Configuration = decode(source)?;
    selection.configuration.validate()?;
    require(
        selection.schema == SELECTION_SCHEMA
            && selection.installation_id == installation_id
            && valid_digest(&selection.source_sha256)
            && selection.source_sha256 == digest(source)
            && selection.configuration == configuration
            && selection.configuration.connector.is_some()
                == selection.connector_token_sha256.is_some()
            && selection
                .connector_token_sha256
                .as_deref()
                .is_none_or(valid_digest),
    )?;
    selection.recorded = true;
    Ok(selection)
}

/// Compose must admit the exact journal-bound selection, not a caller-supplied
/// port allowance. Reads do not acquire another lock while the writer owns it.
pub(crate) fn for_inputs(inputs: &ComposeInputs) -> Result<Option<Selection>> {
    let journal = InstallerState::inspect(&inputs.installation)?;
    let source_path = inputs.installation.join("evidence").join(SOURCE);
    let record_path = inputs.installation.join("evidence").join(RECORD);
    let Some(expected) = journal.hosting_selection_sha256() else {
        for path in [&source_path, &record_path] {
            require(!inputs.bound_inputs.iter().any(|file| &file.path == path))?;
            match std::fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(REFUSED.into()),
            }
        }
        return Ok(None);
    };
    require(inputs.project == journal.compose_project())?;
    let raw = private_bytes(&record_path)?;
    let source = private_bytes(&source_path)?;
    for (path, bytes) in [(&record_path, &raw), (&source_path, &source)] {
        let matching: Vec<_> = inputs
            .bound_inputs
            .iter()
            .filter(|file| &file.path == path)
            .collect();
        require(matching.len() == 1 && matching[0].sha256 == digest(bytes))?;
    }
    let selection = decode_selection(&raw, &source, journal.installation_id(), expected)?;
    let foundation = crate::installer_foundation::for_inputs(inputs)?;
    let origin = foundation
        .as_ref()
        .map(|v| PublicOrigin::parse(&v.configuration.public_origin))
        .transpose()?;
    selection
        .configuration
        .require_foundation(origin.as_ref())?;
    Ok(Some(origin_activation::for_inputs(
        inputs, &journal, selection,
    )?))
}

/// Missing selection is permitted only for an old journal without the new
/// marker. That fallback is always loopback, including legacy AWS foundation.
pub(crate) fn resolve(state: &LockedInspection) -> Result<Selection> {
    if let Some(selection) = load(state)? {
        return Ok(selection);
    }
    let foundation = crate::installer_foundation::load(state)?;
    let origin = foundation
        .as_ref()
        .map(|v| PublicOrigin::parse(&v.configuration.public_origin))
        .transpose()?;
    let configuration = Configuration::local(origin)?;
    configuration.validate()?;
    let raw = serde_json::to_vec(&configuration).map_err(|_| REFUSED)?;
    Ok(Selection {
        schema: SELECTION_SCHEMA.into(),
        installation_id: state.journal().installation_id(),
        source_sha256: digest(&raw),
        configuration,
        connector_token_sha256: None,
        recorded: false,
    })
}

/// Prove the model delta against the retained session without changing the
/// journal, signed hosting inputs, generated Compose configuration or runtime.
pub fn external_origin_plan(
    installation: &Path,
    previous: &str,
    replacement: &str,
) -> Result<serde_json::Value> {
    let view = LockedInspection::open(installation)?;
    let mut plan = external_origin_plan_locked(&view, installation, previous, replacement)?.report;
    let plan_sha256 = crate::installer_compose::model_sha256(&plan)?;
    plan["plan_sha256"] = serde_json::json!(plan_sha256);
    Ok(plan)
}

/// Publish inert maintenance evidence for one exact retained Compose session.
/// The selected session and its executable environment remain the rollback source.
pub fn stage_external_origin(
    installation: &Path,
    previous: &str,
    replacement: &str,
    expected_plan: &str,
) -> Result<serde_json::Value> {
    crate::installer_command::require_rootless_process()?;
    let mut state = LockedMaintenance::open(installation)?;
    crate::installer_operator_upgrade::require_selected_caller(state.inspection(), installation)?;
    let plan =
        external_origin_plan_locked(state.inspection(), installation, previous, replacement)?
            .report;
    let plan_sha256 = crate::installer_compose::model_sha256(&plan)?;
    if plan_sha256 != expected_plan {
        return Err("external-origin plan changed; review the current retained session".into());
    }
    let session_sha256 = plan["retained_session_sha256"].as_str().ok_or(REFUSED)?;
    let name = format!("external-origin-{session_sha256}-staged.json");
    let bytes = external_origin_stage_bytes(&plan, &plan_sha256)?;
    crate::installer_operator_upgrade::persist(&mut state, installation, &name, &bytes)?;
    Ok(serde_json::json!({
        "schema": "elevenid.installer-external-origin-stage-result/v1",
        "plan_sha256": plan_sha256,
        "evidence_file": name,
        "evidence_sha256": digest(&bytes),
    }))
}

fn external_origin_stage_bytes(plan: &serde_json::Value, sha256: &str) -> Result<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "schema": "elevenid.installer-external-origin-staged/v1",
        "plan_sha256": sha256,
        "plan": plan,
    }))
    .map_err(|_| REFUSED.into())
}

struct ExternalOriginPlan {
    report: serde_json::Value,
    session: crate::installer_doctor::SavedSession,
    environment: Vec<u8>,
}

pub(crate) struct ExternalOriginPreview {
    previous: PublicOrigin,
    replacement: PublicOrigin,
    model_sha256: String,
}

impl ExternalOriginPreview {
    pub(crate) fn validate(&self, retained: &Selection, model: &serde_json::Value) -> Result<()> {
        retained
            .with_external_application_origin(&self.previous, &self.replacement)?
            .validate_application_model(model)?;
        require(crate::installer_compose::model_sha256(model)? == self.model_sha256)
    }

    pub(crate) fn for_runtime(
        &self,
        retained: &Selection,
        model: &serde_json::Value,
    ) -> Result<(Self, BTreeSet<String>)> {
        let (projected, changes) =
            retained.project_external_origin(model, &self.previous, &self.replacement)?;
        let services = changes
            .into_keys()
            .filter(|role| model["services"][role].is_object())
            .collect();
        Ok((
            Self {
                previous: self.previous.clone(),
                replacement: self.replacement.clone(),
                model_sha256: crate::installer_compose::model_sha256(&projected)?,
            },
            services,
        ))
    }
}

/// Admit the exact proposed environment and model with an actual Compose
/// render. Only immutable evidence is written. The retained model is selected.
pub fn prepare_external_origin(
    installation: &Path,
    previous: &str,
    replacement: &str,
    expected_stage: &str,
    docker: &Path,
) -> Result<serde_json::Value> {
    crate::installer_command::require_rootless_process()?;
    let mut state = LockedMaintenance::open(installation)?;
    crate::installer_operator_upgrade::require_selected_caller(state.inspection(), installation)?;
    let plan =
        external_origin_plan_locked(state.inspection(), installation, previous, replacement)?;
    let plan_sha256 = crate::installer_compose::model_sha256(&plan.report)?;
    let session_sha256 = plan.report["retained_session_sha256"]
        .as_str()
        .ok_or(REFUSED)?;
    let prefix = format!("external-origin-{session_sha256}");
    let staged_name = format!("{prefix}-staged.json");
    let staged = external_origin_stage_bytes(&plan.report, &plan_sha256)?;
    if digest(&staged) != expected_stage
        || state.read_evidence(&staged_name)?.as_deref() != Some(staged.as_slice())
    {
        return Err("external-origin stage differs from the retained session".into());
    }
    let environment_name = format!("{prefix}-candidate.env");
    crate::installer_operator_upgrade::persist(
        &mut state,
        installation,
        &environment_name,
        &plan.environment,
    )?;
    let evidence = installation.join("evidence");
    let retained_inputs = plan.session.inputs;
    let mut inputs = retained_inputs.clone();
    inputs.environment = BoundFile {
        path: evidence.join(&environment_name),
        sha256: digest(&plan.environment),
    };
    inputs.bound_inputs.push(BoundFile {
        path: evidence.join(&staged_name),
        sha256: expected_stage.into(),
    });
    let preview = ExternalOriginPreview {
        previous: PublicOrigin::parse(previous)?,
        replacement: PublicOrigin::parse(replacement)?,
        model_sha256: plan.report["projected_model_sha256"]
            .as_str()
            .ok_or(REFUSED)?
            .into(),
    };
    let binding = state.journal().runtime().ok_or(REFUSED)?;
    let runtime = crate::installer_compose::ComposeSession::validate_external_origin_preview(
        docker,
        binding,
        retained_inputs,
        inputs,
        &preview,
    )?;
    let current =
        external_origin_plan_locked(state.inspection(), installation, previous, replacement)?;
    require(current.report == plan.report)?;
    let proof = serde_json::json!({
        "schema": "elevenid.installer-external-origin-prepared/v1",
        "staged_evidence_sha256": expected_stage,
        "candidate_environment": environment_name,
        "candidate_environment_sha256": digest(&plan.environment),
        "candidate_model_sha256": preview.model_sha256,
    });
    let name = format!("{prefix}-prepared.json");
    let bytes = serde_json::to_vec(&proof).map_err(|_| REFUSED)?;
    crate::installer_operator_upgrade::persist(&mut state, installation, &name, &bytes)?;
    let runtime_name = format!("{prefix}-runtime-plan.json");
    let runtime_proof = serde_json::json!({
        "schema": "elevenid.installer-external-origin-runtime-plan/v1",
        "prepared_evidence_sha256": digest(&bytes),
        "runtime": runtime,
    });
    let runtime_bytes = serde_json::to_vec(&runtime_proof).map_err(|_| REFUSED)?;
    crate::installer_operator_upgrade::persist(
        &mut state,
        installation,
        &runtime_name,
        &runtime_bytes,
    )?;
    Ok(serde_json::json!({
        "schema": "elevenid.installer-external-origin-prepare-result/v1",
        "evidence_file": name,
        "evidence_sha256": digest(&bytes),
        "runtime_evidence_file": runtime_name,
        "runtime_evidence_sha256": digest(&runtime_bytes),
    }))
}

fn external_origin_plan_locked(
    view: &LockedInspection,
    installation: &Path,
    previous: &str,
    replacement: &str,
) -> Result<ExternalOriginPlan> {
    let session = crate::installer_doctor::load_session(view, installation)?;
    external_origin_plan_for_session(view, installation, session, previous, replacement)
}

fn external_origin_plan_for_session(
    view: &LockedInspection,
    installation: &Path,
    session: crate::installer_doctor::SavedSession,
    previous: &str,
    replacement: &str,
) -> Result<ExternalOriginPlan> {
    view.require_path_binding(installation)?;
    let selection = load(view)?.ok_or(REFUSED)?;
    let session_value = serde_json::to_value(&session).map_err(|_| REFUSED)?;
    let session_sha256 = crate::installer_compose::model_sha256(&session_value)?;
    let previous = PublicOrigin::parse(previous)?;
    let replacement = PublicOrigin::parse(replacement)?;
    let (projected, changes) =
        selection.project_external_origin(&session.model, &previous, &replacement)?;
    let projected_sha256 = crate::installer_compose::model_sha256(&projected)?;
    let api = selection.requested_origin().ok_or(REFUSED)?;
    let environment =
        crate::installer_verify::read_private_bytes(&session.inputs.environment.path, 65536)?;
    let retained_environment_sha256 = digest(&environment);
    require(retained_environment_sha256 == session.inputs.environment.sha256)?;
    let projected_environment =
        project_external_origin_environment(&environment, &previous, &replacement, api)?;
    view.require_unchanged()?;
    let report = serde_json::json!({
        "schema": "elevenid.installer-external-origin-plan/v1",
        "installation_id": view.journal().installation_id(),
        "engine_id": session.receipt.engine_id,
        "compose_project": session.inputs.project,
        "journal_revision": view.journal().revision(),
        "retained_session_sha256": session_sha256,
        "hosting_selection_sha256": view.journal().hosting_selection_sha256(),
        "external_application_origin": previous.as_str(),
        "replacement_external_application_origin": replacement.as_str(),
        "public_api_origin": api.as_str(),
        "retained_environment_sha256": retained_environment_sha256,
        "projected_environment_sha256": digest(&projected_environment),
        "retained_model_sha256": session.configuration_sha256,
        "projected_model_sha256": projected_sha256,
        "changed_environment_keys": changes,
    });
    Ok(ExternalOriginPlan {
        report,
        session,
        environment: projected_environment,
    })
}

fn project_external_origin_environment(
    source: &[u8],
    previous: &PublicOrigin,
    replacement: &PublicOrigin,
    api: &PublicOrigin,
) -> Result<Vec<u8>> {
    let source = std::str::from_utf8(source).map_err(|_| REFUSED)?;
    require(source.ends_with('\n') && !source.contains(['\r', '\0']))?;
    let old = previous.as_str();
    let new = replacement.as_str();
    let api = api.as_str();
    let callback = format!("{api}/v1/auth/callback");
    let fields = BTreeMap::from([
        ("UI_BASE_URL", (old.to_owned(), new.to_owned())),
        ("CORS_ORIGINS", (old.to_owned(), new.to_owned())),
        (
            "OIDC_POST_LOGOUT_REDIRECT_URI",
            (format!("{old}/"), format!("{new}/")),
        ),
        ("AUTH_PUBLIC_API_ORIGIN", (api.to_owned(), api.to_owned())),
        ("OIDC_REDIRECT_URI", (callback.clone(), callback)),
    ]);
    let mut seen = BTreeSet::new();
    let mut projected = String::with_capacity(source.len());
    for line in source.lines() {
        if line.is_empty() || line.starts_with('#') {
            projected.push_str(line);
        } else {
            let (key, value) = line.split_once('=').ok_or(REFUSED)?;
            require(seen.insert(key))?;
            if let Some((before, after)) = fields.get(key) {
                require(value == format!("'{before}'"))?;
                projected.push_str(&format!("{key}='{after}'"));
            } else {
                require(!value.contains(old))?;
                projected.push_str(line);
            }
        }
        projected.push('\n');
    }
    require(fields.keys().all(|key| seen.contains(key)))?;
    Ok(projected.into_bytes())
}

impl Selection {
    pub(crate) fn external_application_origin(&self) -> Option<&PublicOrigin> {
        self.configuration
            .web
            .as_ref()?
            .external_application_origin
            .as_ref()
    }

    pub(crate) fn validate_application_model(&self, model: &serde_json::Value) -> Result<()> {
        let services = model["services"].as_object().ok_or(REFUSED)?;
        // Infrastructure-only bootstrap does not create application owners.
        let Some(auth) = services.get("auth") else {
            return Ok(());
        };
        let Some(application) = self.external_application_origin() else {
            return require(services.get("ui").is_some_and(serde_json::Value::is_object));
        };
        let api = self.configuration.public_origin.as_ref().ok_or(REFUSED)?;
        require(
            !services.contains_key("ui")
                && model["services"]["edge"]["environment"]
                    .as_object()
                    .ok_or(REFUSED)?
                    .get("UI_UPSTREAM")
                    .is_none()
                && model["services"]["gateway"]["environment"]["CORS_ORIGINS"]
                    == application.as_str(),
        )?;
        for (name, value) in [
            ("UI_BASE_URL", application.as_str().to_owned()),
            ("UI_ADDITIONAL_BASE_URLS", String::new()),
            ("AUTH_PUBLIC_API_ORIGIN", api.as_str().to_owned()),
            (
                "OIDC_REDIRECT_URI",
                format!("{}/v1/auth/callback", api.as_str()),
            ),
            (
                "OIDC_POST_LOGOUT_REDIRECT_URI",
                format!("{}/", application.as_str()),
            ),
        ] {
            require(auth["environment"][name] == value)?;
        }
        Ok(())
    }
    fn project_external_origin(
        &self,
        model: &serde_json::Value,
        previous: &PublicOrigin,
        replacement: &PublicOrigin,
    ) -> Result<(serde_json::Value, BTreeMap<String, Vec<String>>)> {
        let successor = self.with_external_application_origin(previous, replacement)?;
        self.validate_application_model(model)?;

        let old = previous.as_str();
        let new = replacement.as_str();
        let mut projected = model.clone();
        let mut changes = BTreeMap::<String, Vec<String>>::new();
        let services = projected["services"].as_object_mut().ok_or(REFUSED)?;
        require(services.contains_key("auth") && services.contains_key("gateway"))?;
        for (role, service) in services {
            let Some(environment) = service.get_mut("environment") else {
                continue;
            };
            for (key, value) in environment.as_object_mut().ok_or(REFUSED)? {
                let Some(text) = value.as_str() else {
                    continue;
                };
                let replacement = match (role.as_str(), key.as_str()) {
                    (_, "UI_BASE_URL") | ("gateway", "CORS_ORIGINS") if text == old => {
                        Some(new.to_owned())
                    }
                    ("auth", "OIDC_POST_LOGOUT_REDIRECT_URI") if text == format!("{old}/") => {
                        Some(format!("{new}/"))
                    }
                    _ => None,
                };
                if let Some(replacement) = replacement {
                    *value = serde_json::Value::String(replacement);
                    changes.entry(role.clone()).or_default().push(key.clone());
                } else {
                    require(!text.contains(old))?;
                }
            }
        }
        // Compose retains these shared environment maps in its canonical model
        // in addition to expanding their values onto the individual services.
        for extension in ["x-issuance-application-env", "x-runtime-env"] {
            let Some(environment) = projected.get_mut(extension) else {
                continue;
            };
            for (key, value) in environment.as_object_mut().ok_or(REFUSED)? {
                let Some(text) = value.as_str() else {
                    continue;
                };
                if key == "UI_BASE_URL" && text == old {
                    *value = serde_json::Value::String(new.to_owned());
                    changes
                        .entry(extension.to_owned())
                        .or_default()
                        .push(key.clone());
                } else {
                    require(!text.contains(old))?;
                }
            }
        }
        successor.validate_application_model(&projected)?;
        for keys in changes.values_mut() {
            keys.sort_unstable();
        }
        Ok((projected, changes))
    }

    fn with_external_application_origin(
        &self,
        previous: &PublicOrigin,
        replacement: &PublicOrigin,
    ) -> Result<Self> {
        require(
            self.recorded
                && self.mode() == Mode::ExternalProxy
                && self.external_application_origin() == Some(previous)
                && previous != replacement,
        )?;
        let mut successor = self.clone();
        successor
            .configuration
            .web
            .as_mut()
            .ok_or(REFUSED)?
            .external_application_origin = Some(replacement.clone());
        successor.configuration.validate()?;
        Ok(successor)
    }
    pub(crate) fn source_sha256(&self) -> &str {
        &self.source_sha256
    }
    pub(crate) fn is_recorded(&self) -> bool {
        self.recorded
    }
    pub fn mode(&self) -> Mode {
        self.configuration.mode
    }
    pub fn requested_origin(&self) -> Option<&PublicOrigin> {
        self.configuration.public_origin.as_ref()
    }
    pub fn public_entry_origin(&self) -> Option<&PublicOrigin> {
        self.configuration.public_entry_origin.as_ref()
    }
    pub(crate) fn enabled_web_sections(&self) -> &'static str {
        self.configuration
            .web
            .as_ref()
            .map_or("public,console", Web::environment_value)
    }
    pub(crate) fn has_web_selection(&self) -> bool {
        self.configuration.web.is_some()
    }
    pub fn listener(&self) -> Listener {
        self.configuration.listener
    }
    pub fn certificate_source(&self) -> CertificateSource {
        self.configuration.tls.certificate_source
    }
    pub fn acme_parameters(&self) -> Option<&AcmeParameters> {
        self.configuration.tls.acme.as_ref()
    }
    /// The challenge responder binds only to 127.0.0.1. The customer routes
    /// public HTTP port 80 to this explicit, unprivileged local port.
    pub fn http01_host_port(&self) -> Option<u16> {
        self.configuration.tls.http01_host_port
    }
    pub fn connector(&self) -> Option<&Connector> {
        self.configuration.connector.as_ref()
    }
    /// Frontend TLS belongs to the external proxy. The owned backend continues
    /// to use the keyless edge and its separately validated certificate.
    pub fn external_tls_owned(&self) -> bool {
        self.mode() == Mode::ExternalProxy
    }
    pub fn certificate_dns_name(&self) -> Option<&str> {
        self.requested_origin()
            .map_or(Some("localhost"), PublicOrigin::dns_name)
    }
    pub fn certificate_ip_address(&self) -> Option<IpAddr> {
        if let Some(alias) = self.public_entry_origin() {
            return alias.ip_address();
        }
        self.requested_origin()
            .map_or(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), |origin| {
                origin.ip_address().or_else(|| {
                    (origin.host() == "localhost").then_some(IpAddr::V4(Ipv4Addr::LOCALHOST))
                })
            })
    }
    pub fn resolve_origin(&self, listener_port: u16) -> Result<PublicOrigin> {
        require(
            listener_port >= 1024
                && (self.listener().port == 0 || self.listener().port == listener_port),
        )?;
        self.requested_origin().cloned().map_or_else(
            || PublicOrigin::parse(&format!("https://localhost:{listener_port}")),
            Ok,
        )
    }
    pub(crate) fn bind_inputs(&self, inputs: &mut ComposeInputs) -> Result<()> {
        if !self.recorded {
            return Ok(());
        }
        for name in [SOURCE, RECORD] {
            inputs
                .bound_inputs
                .push(crate::installer_application::bound(
                    inputs.installation.join("evidence").join(name),
                )?);
        }
        Ok(())
    }
    pub(crate) fn import_connector(&self, state: &mut InstallerState) -> Result<()> {
        if let Some(connector) = self.connector() {
            let value = token(&connector.token_file)?;
            require(self.connector_token_sha256.as_deref() == Some(digest(&value).as_str()))?;
            state.stage_application_inputs(&BTreeMap::from([(CONNECTOR_TOKEN.into(), value)]))?;
        }
        Ok(())
    }
    pub(crate) fn verify_imported_connector(
        &self,
        values: &BTreeMap<String, Vec<u8>>,
    ) -> Result<()> {
        if let Some(expected) = &self.connector_token_sha256 {
            require(
                values
                    .get(CONNECTOR_TOKEN)
                    .is_some_and(|value| digest(value) == *expected),
            )
        } else {
            require(!values.contains_key(CONNECTOR_TOKEN))
        }
    }
    pub(crate) fn bind_connector(&self, inputs: &mut ComposeInputs) -> Result<()> {
        if let Some(expected) = &self.connector_token_sha256 {
            inputs.bound_inputs.push(BoundFile {
                path: inputs.installation.join("secrets").join(CONNECTOR_TOKEN),
                sha256: expected.clone(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "installer_hosting_tests.rs"]
mod tests;
