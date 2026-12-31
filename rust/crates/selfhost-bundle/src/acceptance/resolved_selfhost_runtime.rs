//! Stage A only: real extracted Compose configuration, never process startup.
//! Secret files remain mount identities and raw selectors, not loaded values.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const ERROR: &str = "Closed selfhost runtime model refused";
type Result<T> = std::result::Result<T, &'static str>;
const OWNERS: &[&str] = &["issuance-native", "gateway", "flow"];
const SOURCES: &[&str] = &[
    "docker-compose.selfhost.prod.yml",
    "docker-compose.selfhost.bundle.override.yml",
    "docker-compose.service.issuance-native-runtime.yml",
    "deploy-config/bundles/selfhost.json",
    "scripts/load-secrets-env.sh",
    "services/entrypoint.sh",
];
const READY: &str = "auth,organizations,credential-templates,trust-profiles,presentation-policies,deployment-profiles,signing-keys,flows,issuance,issuance-native";
const DATABASE_TEMPLATE: &str =
    "postgresql+asyncpg://marty:$${MARTY_DB_PASSWORD}@postgres:5432/marty";
const RUST_DATABASE_TEMPLATE: &str = "postgresql://marty:$${MARTY_DB_PASSWORD}@postgres:5432/marty";

#[track_caller]
fn require(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        eprintln!(
            "Closed model guard rejected at {}",
            std::panic::Location::caller()
        );
        Err(ERROR)
    }
}
fn object(value: &Value) -> Result<&serde_json::Map<String, Value>> {
    value.as_object().ok_or(ERROR)
}
fn text(value: &Value) -> Result<&str> {
    value.as_str().ok_or(ERROR)
}
fn path_text(path: &Path) -> Result<String> {
    Ok(path.to_str().ok_or(ERROR)?.replace('\\', "/"))
}
fn bounded_file(path: &Path) -> Vec<u8> {
    use std::io::Read;
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_file() && !metadata.file_type().is_symlink());
    let mut bytes = Vec::new();
    fs::File::open(path)
        .unwrap()
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 8 * 1024 * 1024);
    bytes
}
fn hashes(root: &Path) -> BTreeMap<String, String> {
    SOURCES
        .iter()
        .map(|name| {
            (
                (*name).into(),
                format!("{:x}", Sha256::digest(bounded_file(&root.join(name)))),
            )
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    NativeHttp,
    NativeGrpc,
    GatewayHttp,
    FlowHttp,
    FlowGrpc,
    AuthHttp,
    AuthGrpc,
    OrganizationHttp,
    OrganizationGrpc,
    TemplateHttp,
    TemplateGrpc,
    PolicyHttp,
    PolicyGrpc,
    TrustHttp,
    ApplicantHttp,
    NotificationHttp,
    ComplianceHttp,
    DeploymentHttp,
    DeviceHttp,
    RevocationHttp,
    RevocationGrpc,
    SigningHttp,
    EventGrpc,
    LegacyHttp,
    Database,
    Redis,
}
const ROLES: &[Role] = &[
    Role::NativeHttp,
    Role::NativeGrpc,
    Role::GatewayHttp,
    Role::FlowHttp,
    Role::FlowGrpc,
    Role::AuthHttp,
    Role::AuthGrpc,
    Role::OrganizationHttp,
    Role::OrganizationGrpc,
    Role::TemplateHttp,
    Role::TemplateGrpc,
    Role::PolicyHttp,
    Role::PolicyGrpc,
    Role::TrustHttp,
    Role::ApplicantHttp,
    Role::NotificationHttp,
    Role::ComplianceHttp,
    Role::DeploymentHttp,
    Role::DeviceHttp,
    Role::RevocationHttp,
    Role::RevocationGrpc,
    Role::SigningHttp,
    Role::EventGrpc,
    Role::LegacyHttp,
    Role::Database,
    Role::Redis,
];

/// No arbitrary URLs, credentials, paths or hostnames are accepted by this seam.
/// The later owner must prove these ports belong to its isolated namespace.
pub struct OwnedEndpoints(pub BTreeMap<Role, u16>);
impl OwnedEndpoints {
    fn validate(&self) -> Result<()> {
        require(
            self.0.keys().copied().collect::<BTreeSet<_>>() == ROLES.iter().copied().collect(),
        )?;
        require(self.0.values().all(|port| *port != 0))?;
        require(self.0.values().collect::<BTreeSet<_>>().len() == self.0.len())
    }
    fn port(&self, role: Role) -> u16 {
        self.0[&role]
    }
}

// Only this explicit field roster is mapped. Full model identity is checked
// before this seam; absent/misbound sources must never become valid fixtures.
const MAPPINGS: &[(&str, &str, Role, &str)] = &[
    (
        "issuance-native",
        "ORG_GRPC_TARGET",
        Role::OrganizationGrpc,
        "https://organization:9002",
    ),
    (
        "issuance-native",
        "CT_GRPC_TARGET",
        Role::TemplateGrpc,
        "https://credential-template:9003",
    ),
    (
        "issuance-native",
        "RP_GRPC_TARGET",
        Role::RevocationGrpc,
        "https://revocation-profile:9013",
    ),
    (
        "issuance-native",
        "CREDENTIAL_TEMPLATE_SERVICE_URL",
        Role::TemplateHttp,
        "http://credential-template:8003",
    ),
    (
        "issuance-native",
        "REVOCATION_PROFILE_SERVICE_URL",
        Role::RevocationHttp,
        "http://revocation-profile:8013",
    ),
    (
        "issuance-native",
        "SIGNING_KEYS_INTERNAL_URL",
        Role::GatewayHttp,
        "http://gateway:8000/internal/signing-keys",
    ),
    (
        "gateway",
        "AUTH_SERVICE_URL",
        Role::AuthHttp,
        "http://auth:8001",
    ),
    (
        "gateway",
        "ORGANIZATION_SERVICE_URL",
        Role::OrganizationHttp,
        "http://organization:8002",
    ),
    (
        "gateway",
        "CREDENTIAL_TEMPLATE_SERVICE_URL",
        Role::TemplateHttp,
        "http://credential-template:8003",
    ),
    (
        "gateway",
        "TRUST_PROFILE_SERVICE_URL",
        Role::TrustHttp,
        "http://trust-profile:8004",
    ),
    (
        "gateway",
        "APPLICANT_SERVICE_URL",
        Role::ApplicantHttp,
        "http://applicant:8006",
    ),
    (
        "gateway",
        "NOTIFICATION_SERVICE_URL",
        Role::NotificationHttp,
        "http://notification:8007",
    ),
    (
        "gateway",
        "COMPLIANCE_PROFILE_SERVICE_URL",
        Role::ComplianceHttp,
        "http://compliance-profile:8008",
    ),
    (
        "gateway",
        "PRESENTATION_POLICY_SERVICE_URL",
        Role::PolicyHttp,
        "http://presentation-policy:8009",
    ),
    (
        "gateway",
        "DEPLOYMENT_PROFILE_SERVICE_URL",
        Role::DeploymentHttp,
        "http://deployment-profile:8010",
    ),
    (
        "gateway",
        "FLOW_SERVICE_URL",
        Role::FlowHttp,
        "http://flow:8011",
    ),
    (
        "gateway",
        "DEVICE_REGISTRATION_SERVICE_URL",
        Role::DeviceHttp,
        "http://device-registration:8014",
    ),
    (
        "gateway",
        "ISSUANCE_SERVICE_URL",
        Role::LegacyHttp,
        "http://issuance:8005",
    ),
    (
        "gateway",
        "ISSUANCE_NATIVE_SERVICE_URL",
        Role::NativeHttp,
        "http://issuance-native:8005",
    ),
    (
        "gateway",
        "REVOCATION_PROFILE_SERVICE_URL",
        Role::RevocationHttp,
        "http://revocation-profile:8013",
    ),
    (
        "gateway",
        "SIGNING_KEYS_SERVICE_URL",
        Role::SigningHttp,
        "http://signing-keys:8017",
    ),
    (
        "gateway",
        "AUTH_GRPC_TARGET",
        Role::AuthGrpc,
        "https://auth:9001",
    ),
    (
        "gateway",
        "ORG_GRPC_TARGET",
        Role::OrganizationGrpc,
        "https://organization:9002",
    ),
    (
        "flow",
        "ORG_GRPC_TARGET",
        Role::OrganizationGrpc,
        "https://organization:9002",
    ),
    (
        "flow",
        "PP_GRPC_TARGET",
        Role::PolicyGrpc,
        "https://presentation-policy:9009",
    ),
    (
        "flow",
        "CT_GRPC_TARGET",
        Role::TemplateGrpc,
        "https://credential-template:9003",
    ),
    (
        "flow",
        "ISSUANCE_GRPC_TARGET",
        Role::NativeGrpc,
        "https://issuance-native:9005",
    ),
    (
        "flow",
        "ISSUANCE_SERVICE_URL",
        Role::LegacyHttp,
        "http://issuance:8005",
    ),
    (
        "flow",
        "CREDENTIAL_TEMPLATE_SERVICE_URL",
        Role::TemplateHttp,
        "http://credential-template:8003",
    ),
    (
        "flow",
        "TRUST_PROFILE_SERVICE_URL",
        Role::TrustHttp,
        "http://trust-profile:8004",
    ),
    (
        "flow",
        "DEPLOYMENT_PROFILE_SERVICE_URL",
        Role::DeploymentHttp,
        "http://deployment-profile:8010",
    ),
    (
        "flow",
        "SIGNING_KEYS_INTERNAL_URL",
        Role::SigningHttp,
        "http://signing-keys:8017/internal",
    ),
];

pub fn expected_secrets(owner: &str) -> BTreeSet<&'static str> {
    match owner {
        "issuance-native" => [
            "marty_db_password",
            "issuance_api_key",
            "signing_keys_issuer_sign_key",
            "signing_keys_integration_secret_key",
            "sign_grant_mint_issuance_credential_token",
            "sign_grant_mint_issuance_passport_token",
            "token_hmac_key",
            "passport_tenant_api_keys",
            "personalization_bureau_api_key",
            "grpc_service_token",
            "workload_identity_ca_cert",
            "issuance_workload_server_cert",
            "openbao_tls_ca_cert",
            "issuance_tls_kms_token",
        ]
        .into_iter()
        .collect(),
        "gateway" => [
            "issuance_api_key",
            "signing_keys_service_sign_gateway_key",
            "sign_grant_mint_gateway_service_token",
            "sign_grant_mint_gateway_issuer_did_token",
            "signing_keys_issuer_sign_key",
            "grpc_service_token",
            "device_registration_gateway_key",
            "workload_identity_ca_cert",
            "gateway_workload_client_cert",
            "gateway_tls_kms_token",
            "openbao_tls_ca_cert",
            "passport_tenant_api_keys",
        ]
        .into_iter()
        .collect(),
        "flow" => [
            "marty_db_password",
            "grpc_service_token",
            "flow_workload_client_cert",
            "flow_client_tls_kms_token",
            "flow_workload_server_cert",
            "flow_server_tls_kms_token",
            "openbao_tls_ca_cert",
            "workload_identity_ca_cert",
            "flow_webhook_secret",
            "flow_application_event_hmac_key",
            "issuance_api_key",
            "signing_keys_issuer_sign_key",
            "sign_grant_mint_flow_wallet_token",
            "passport_tenant_api_keys",
        ]
        .into_iter()
        .collect(),
        _ => unreachable!(),
    }
}

// The managed Keycloak bridge is a second reviewed Flow shape. Legacy
// packages retain the original inventory; partial configurations and arbitrary
// extra references must not qualify as either shape.
const MANAGED_FLOW_FIXED: [(&str, &str); 3] = [
    (
        "KEYCLOAK_FLOW_SERVICE_TOKEN_FILE",
        "/run/secrets/keycloak_flow_service_token",
    ),
    ("MANAGED_AUTHORITY_HTTPS_ADDR", "0.0.0.0:8443"),
    ("MANAGED_AUTHORITY_TLS_KMS_PROVIDER", "openbao-transit"),
];
const MANAGED_FLOW_ALIASES: [(&str, &str); 6] = [
    (
        "MANAGED_AUTHORITY_TLS_CERT_FILE",
        "GRPC_WORKLOAD_TLS_SERVER_CERT",
    ),
    (
        "MANAGED_AUTHORITY_TLS_KMS_ADDR",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_ADDR",
    ),
    (
        "MANAGED_AUTHORITY_TLS_KMS_CA_CERT_FILE",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_CA_CERT",
    ),
    (
        "MANAGED_AUTHORITY_TLS_KMS_TOKEN_FILE",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE",
    ),
    (
        "MANAGED_AUTHORITY_TLS_KMS_KEY_NAME",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_KEY_NAME",
    ),
    (
        "MANAGED_AUTHORITY_TLS_KMS_KEY_VERSION",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_KEY_VERSION",
    ),
];

fn managed_flow_field(key: &str) -> bool {
    key.starts_with("MANAGED_AUTHORITY_") || key.starts_with("KEYCLOAK_FLOW_SERVICE_TOKEN")
}

fn expected_runtime_secrets(
    owner: &str,
    environment: &serde_json::Map<String, Value>,
) -> Result<BTreeSet<&'static str>> {
    let mut mounts = expected_secrets(owner);
    let actual = environment
        .keys()
        .map(String::as_str)
        .filter(|key| managed_flow_field(key))
        .collect::<BTreeSet<_>>();
    if actual.is_empty() {
        return Ok(mounts);
    }
    require(owner == "flow")?;
    let expected = MANAGED_FLOW_FIXED
        .iter()
        .chain(MANAGED_FLOW_ALIASES.iter())
        .map(|(key, _)| *key)
        .collect::<BTreeSet<_>>();
    require(actual == expected)?;
    for (key, value) in MANAGED_FLOW_FIXED {
        require(environment.get(key) == Some(&json!(value)))?;
    }
    for (key, original) in MANAGED_FLOW_ALIASES {
        let value = text(environment.get(original).ok_or(ERROR)?)?;
        require(!value.is_empty() && environment.get(key) == Some(&json!(value)))?;
    }
    mounts.insert("keycloak_flow_service_token");
    Ok(mounts)
}

fn secret_field(owner: &str, key: &str) -> Result<&'static str> {
    match key {
        "MARTY_DB_PASSWORD_FILE" => Ok("marty_db_password"),
        "GRPC_SERVICE_TOKEN_FILE" => Ok("grpc_service_token"),
        "DEVICE_REGISTRATION_GATEWAY_KEY_FILE" => Ok("device_registration_gateway_key"),
        "ISSUANCE_API_KEY_FILE" | "SIGNING_KEYS_INTERNAL_API_KEY_FILE" => Ok("issuance_api_key"),
        "SIGNING_KEYS_SERVICE_SIGN_GATEWAY_KEY_FILE" => Ok("signing_keys_service_sign_gateway_key"),
        "GATEWAY_SIGN_GRANT_MINT_TOKEN_FILE" => Ok("sign_grant_mint_gateway_service_token"),
        "GATEWAY_ISSUER_CSR_GRANT_MINT_TOKEN_FILE" => {
            Ok("sign_grant_mint_gateway_issuer_did_token")
        }
        "FLOW_SIGN_GRANT_MINT_TOKEN_FILE" => Ok("sign_grant_mint_flow_wallet_token"),
        "ISSUANCE_CREDENTIAL_SIGN_GRANT_MINT_TOKEN_FILE" => {
            Ok("sign_grant_mint_issuance_credential_token")
        }
        "ISSUANCE_PASSPORT_SIGN_GRANT_MINT_TOKEN_FILE" => {
            Ok("sign_grant_mint_issuance_passport_token")
        }
        "SIGNING_KEYS_ISSUER_SIGN_KEY_FILE" => Ok("signing_keys_issuer_sign_key"),
        "SIGNING_KEYS_INTEGRATION_SECRET_KEY_FILE" => Ok("signing_keys_integration_secret_key"),
        "BAO_CACERT" => Ok("openbao_tls_ca_cert"),
        "INTEGRATION_SECRET_KMS_CA_FILE" => Ok("workload_identity_ca_cert"),
        "TOKEN_HMAC_KEY_FILE" => Ok("token_hmac_key"),
        "BAO_TOKEN_FILE" => Ok("openbao_service_token"),
        "FLOW_WEBHOOK_SECRET_FILE" => Ok("flow_webhook_secret"),
        "FLOW_APPLICATION_EVENT_HMAC_KEY_FILE" => Ok("flow_application_event_hmac_key"),
        "KEYCLOAK_FLOW_SERVICE_TOKEN_FILE" if owner == "flow" => {
            Ok("keycloak_flow_service_token")
        }
        "MANAGED_AUTHORITY_TLS_CERT_FILE" if owner == "flow" => {
            Ok("flow_workload_server_cert")
        }
        "MANAGED_AUTHORITY_TLS_KMS_CA_CERT_FILE" if owner == "flow" => {
            Ok("openbao_tls_ca_cert")
        }
        "MANAGED_AUTHORITY_TLS_KMS_TOKEN_FILE" if owner == "flow" => {
            Ok("flow_server_tls_kms_token")
        }
        "GRPC_WORKLOAD_TLS_CLIENT_CERT" if owner == "gateway" => Ok("gateway_workload_client_cert"),
        "GRPC_WORKLOAD_TLS_CLIENT_CERT" => Ok("flow_workload_client_cert"),
        "GRPC_WORKLOAD_TLS_CLIENT_KMS_CA_CERT" | "GRPC_WORKLOAD_TLS_SERVER_KMS_CA_CERT" => {
            Ok("openbao_tls_ca_cert")
        }
        "GRPC_WORKLOAD_TLS_CLIENT_KMS_TOKEN_FILE" if owner == "gateway" => {
            Ok("gateway_tls_kms_token")
        }
        "GRPC_WORKLOAD_TLS_CLIENT_KMS_TOKEN_FILE" => Ok("flow_client_tls_kms_token"),
        "GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE" if owner == "issuance-native" => {
            Ok("issuance_tls_kms_token")
        }
        "GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE" => Ok("flow_server_tls_kms_token"),
        "GRPC_WORKLOAD_TLS_SERVER_CERT" if owner == "issuance-native" => {
            Ok("issuance_workload_server_cert")
        }
        "GRPC_WORKLOAD_TLS_SERVER_CERT" => Ok("flow_workload_server_cert"),
        "GRPC_WORKLOAD_TLS_CA_CERT" => Ok("workload_identity_ca_cert"),
        "GRPC_TLS_CA_CERT" => Ok("workload_identity_ca_cert"),
        "ORG_GRPC_CA_CERT" | "ES_GRPC_CA_CERT" => Ok("workload_identity_ca_cert"),
        _ => Err(ERROR),
    }
}

pub struct ClosedSelfhostModel {
    pub full_model: Value,
    secret_directory: PathBuf,
    model_hash: String,
}
/// Compose serialization, NOT environment ready for direct process/Docker use.
pub struct RawComposeRuntime {
    pub environments: BTreeMap<String, BTreeMap<String, String>>,
    pub secret_mounts: BTreeMap<String, BTreeMap<String, PathBuf>>,
}
impl ClosedSelfhostModel {
    /// `expected` is separately rendered source+bundle override, not a projection
    /// of the observed extracted output. Neither argument contains loaded secrets.
    fn from_rendered(expected: &Value, actual: Value, secret_directory: &Path) -> Result<Self> {
        require(expected == &actual)?;
        let model_hash = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(expected).map_err(|_| ERROR)?)
        );
        let model = Self {
            full_model: actual,
            secret_directory: secret_directory.to_owned(),
            model_hash,
        };
        model.validate()?;
        Ok(model)
    }
    fn validate(&self) -> Result<()> {
        require(
            self.model_hash
                == format!(
                    "{:x}",
                    Sha256::digest(serde_json::to_vec(&self.full_model).map_err(|_| ERROR)?)
                ),
        )?;
        let services = object(&self.full_model["services"])?;
        for owner in OWNERS {
            let service = services.get(*owner).ok_or(ERROR)?;
            require(service.get("build").is_none() && service.get("env_file").is_none())?;
            require(
                service["image"] == "ghcr.io/elevenid/marty-ui/services:synthetic-immutable-v1",
            )?;
            let environment = object(&service["environment"])?;
            require(environment.values().all(|value| value.is_string()))?;
            require(environment.get("ENVIRONMENT") == Some(&json!("production")))?;
            require(environment.get("SERVICE_NAME") == Some(&json!(owner.replace('-', "_"))))?;
            let passport_selector = match *owner {
                "gateway" => "PASSPORT_NATIVE_GATEWAY_ENABLED",
                "flow" => "PASSPORT_NATIVE_FLOW_ENABLED",
                "issuance-native" => "PASSPORT_NATIVE_HTTP_ENABLED",
                _ => unreachable!(),
            };
            // This released selfhost fixture is deliberately default-off.
            // Optional placeholder mounts remain present while their selectors
            // stay empty; enabling Passport requires separate qualification.
            require(environment.get(passport_selector) == Some(&json!("false")))?;
            require(environment.get("PASSPORT_TENANT_API_KEYS") == Some(&json!("")))?;
            require(environment.get("PASSPORT_TENANT_API_KEYS_FILE") == Some(&json!("")))?;
            let optional_file_selectors: &[&str] = if *owner == "issuance-native" {
                &["PERSONALIZATION_BUREAU_API_KEY_FILE"]
            } else {
                &[]
            };
            for key in optional_file_selectors {
                require(environment.get(*key) == Some(&json!("")))?;
            }
            for raw in [
                "ISSUANCE_API_KEY",
                "SIGNING_KEYS_INTERNAL_API_KEY",
                "SIGNING_KEYS_SERVICE_SIGN_GATEWAY_KEY",
                "SIGNING_KEYS_ISSUER_SIGN_KEY",
                "SIGNING_KEYS_INTEGRATION_SECRET_KEY",
                "GRPC_SERVICE_TOKEN",
                "DEVICE_REGISTRATION_GATEWAY_KEY",
                "MARTY_DB_PASSWORD",
                "DATABASE_URL",
                "INTEGRATION_SECRET_MASTER_KEY",
                "INTEGRATION_SECRET_MASTER_KEY_FILE",
                "TOKEN_HMAC_KEY",
            ] {
                require(!environment.contains_key(raw))?;
            }
            for key in [
                "ISSUANCE_API_KEY_FILE",
                "SIGNING_KEYS_INTERNAL_API_KEY_FILE",
            ] {
                require(environment.get(key) == Some(&json!("/run/secrets/issuance_api_key")))?;
            }
            let mut mounts = BTreeSet::new();
            for mount in service["secrets"].as_array().ok_or(ERROR)? {
                let source = text(&mount["source"])?;
                require(
                    object(mount)?
                        .keys()
                        .all(|key| ["source", "target"].contains(&key.as_str())),
                )?;
                require(mounts.insert(source))?;
                require(mount["target"] == format!("/run/secrets/{source}"))?;
                require(
                    self.full_model["secrets"][source]["file"]
                        == path_text(&self.secret_directory.join(source))?,
                )?;
            }
            require(mounts == expected_runtime_secrets(owner, environment)?)?;
            for (key, value) in environment {
                if key == "PASSPORT_TENANT_API_KEYS_FILE"
                    || optional_file_selectors.contains(&key.as_str())
                {
                    continue;
                }
                if key == "BAO_CACERT"
                    || key.ends_with("_FILE")
                    || key.ends_with("_CERT")
                        && (key.starts_with("GRPC_WORKLOAD_TLS_")
                            || key == "GRPC_TLS_CA_CERT"
                            || key == "ORG_GRPC_CA_CERT")
                {
                    let source = text(value)?.strip_prefix("/run/secrets/").ok_or(ERROR)?;
                    require(mounts.contains(source) && source == secret_field(owner, key)?)?;
                }
            }
        }
        let native = &services["issuance-native"];
        for owner in ["gateway", "flow"] {
            for field in ["entrypoint", "command"] {
                require(services[owner].get(field).is_none_or(Value::is_null))?;
            }
        }
        require(
            native["entrypoint"] == json!(["/app/services/entrypoint.sh"])
                && native["command"] == json!([]),
        )?;
        require(native["environment"]["DIDCOMM_ALLOW_PRIVATE_IPS"] == "false")?;
        require(native["environment"]["BAO_ADDR"] == "https://openbao.invalid:8200")?;
        require(native["environment"]["BAO_CACERT"] == "/run/secrets/openbao_tls_ca_cert")?;
        require(
            native["environment"]["INTEGRATION_SECRET_KMS_URL"]
                == "https://signing-keys:8018/internal"
                && native["environment"]["INTEGRATION_SECRET_KMS_CA_FILE"]
                    == "/run/secrets/workload_identity_ca_cert",
        )?;
        require(
            native["environment"]["SIGNING_KEYS_ISSUER_SIGN_KEY_FILE"]
                == "/run/secrets/signing_keys_issuer_sign_key"
                && native["environment"]["SIGNING_KEYS_ISSUER_SIGN_KEY_FILE"]
                    == services["signing-keys"]["environment"]["SIGNING_KEYS_ISSUER_SIGN_KEY_FILE"]
                && native["environment"]["ISSUANCE_CREDENTIAL_SIGN_GRANT_MINT_TOKEN_FILE"]
                    == "/run/secrets/sign_grant_mint_issuance_credential_token"
                && services["signing-keys"]["environment"]["SIGNING_KEYS_GRANT_VERIFY_TOKEN_FILE"]
                    == "/run/secrets/sign_grant_verify_token",
        )?;
        for owner in ["issuance", "issuance-native"] {
            require(
                !object(&services[owner]["environment"])?
                    .keys()
                    .any(|key| key.starts_with("DIDCOMM_KMS_")),
            )?;
        }
        let plugin_token = "didcomm_issuance_openbao_token";
        let signer = &services["signing-keys"];
        require(
            signer["environment"]["DIDCOMM_KMS_TOKEN_FILE"]
                == format!("/run/secrets/{plugin_token}"),
        )?;
        require(
            !object(&signer["environment"])?.contains_key("DIDCOMM_KMS_ADDR")
                && !object(&signer["environment"])?.contains_key("DIDCOMM_KMS_CA_CERT_FILE"),
        )?;
        for (owner, service) in services {
            let mounts: Vec<_> = service["secrets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|mount| mount["source"] == plugin_token)
                .collect();
            if owner == "signing-keys" {
                require(
                    mounts.len() == 1
                        && mounts[0]["target"] == format!("/run/secrets/{plugin_token}"),
                )?;
            } else {
                require(mounts.is_empty())?;
            }
        }
        require(
            self.full_model["secrets"][plugin_token]["file"]
                == path_text(&self.secret_directory.join(plugin_token))?,
        )?;
        require(!object(&native["environment"])?.keys().any(|key| {
            (key.starts_with("BAO_") && key != "BAO_ADDR" && key != "BAO_CACERT")
                || key.starts_with("OPENBAO_")
        }))?;
        require(services["gateway"]["environment"]["GATEWAY_REQUIRED_READY_SERVICES"] == READY)?;
        require(services["gateway"]["environment"]["REDIS_DB_GATEWAY"] == "2")?;
        require(services["flow"]["environment"]["REDIS_DB_FLOW"] == "3")?;
        for (owner, expected, anchor) in [
            (
                "issuance-native",
                RUST_DATABASE_TEMPLATE,
                "x-database-url-sync-template",
            ),
            ("flow", DATABASE_TEMPLATE, "x-database-url-template"),
        ] {
            require(services[owner]["environment"]["DATABASE_URL_TEMPLATE"] == expected)?;
            require(
                services[owner]["environment"]["DATABASE_URL_TEMPLATE"] == self.full_model[anchor],
            )?;
        }
        for (owner, key, _, original) in MAPPINGS {
            if services[*owner]["environment"][*key] != *original {
                eprintln!("Closed model target differs for {owner}.{key}");
            }
            require(services[*owner]["environment"][*key] == *original)?;
        }
        Ok(())
    }
    pub fn map_owned_endpoints(&self, endpoints: &OwnedEndpoints) -> Result<RawComposeRuntime> {
        self.validate()?;
        endpoints.validate()?;
        let mut environments = BTreeMap::new();
        let mut secret_mounts = BTreeMap::new();
        for owner in OWNERS {
            let mut environment: BTreeMap<String, String> =
                serde_json::from_value(self.full_model["services"][owner]["environment"].clone())
                    .map_err(|_| ERROR)?;
            for (_, key, role, original) in MAPPINGS.iter().filter(|(service, ..)| service == owner)
            {
                let target = if original.starts_with("http://") || original.starts_with("https://")
                {
                    let scheme = if original.starts_with("https://") {
                        "https"
                    } else {
                        "http"
                    };
                    let path = original
                        .trim_start_matches("http://")
                        .trim_start_matches("https://")
                        .split_once('/')
                        .map_or("".into(), |(_, path)| format!("/{path}"));
                    format!("{scheme}://127.0.0.1:{}{path}", endpoints.port(*role))
                } else {
                    format!("127.0.0.1:{}", endpoints.port(*role))
                };
                environment.insert((*key).into(), target);
            }
            require(environment["ES_GRPC_TARGET"] == "https://event-stream:9015")?;
            environment.insert(
                "ES_GRPC_TARGET".into(),
                format!("https://127.0.0.1:{}", endpoints.port(Role::EventGrpc)),
            );
            if *owner != "gateway" {
                let prefix = environment["DATABASE_URL_TEMPLATE"]
                    .strip_suffix("@postgres:5432/marty")
                    .ok_or(ERROR)?;
                let mapped = format!(
                    "{prefix}@127.0.0.1:{}/marty",
                    endpoints.port(Role::Database)
                );
                environment.insert("DATABASE_URL_TEMPLATE".into(), mapped);
            }
            if *owner != "issuance-native" {
                require(environment["REDIS_URL"] == "unix:///run/marty-redis/redis.sock")?;
                environment.insert(
                    "REDIS_URL".into(),
                    format!("redis://127.0.0.1:{}", endpoints.port(Role::Redis)),
                );
            }
            for (service, key, original, role) in [
                (
                    "issuance-native",
                    "ISSUANCE_SERVICE_PORT",
                    "8005",
                    Role::NativeHttp,
                ),
                (
                    "issuance-native",
                    "ISSUANCE_GRPC_PORT",
                    "9005",
                    Role::NativeGrpc,
                ),
                ("gateway", "GATEWAY_PORT", "8000", Role::GatewayHttp),
                ("flow", "FLOW_SERVICE_PORT", "8011", Role::FlowHttp),
                ("flow", "FLOW_GRPC_PORT", "9011", Role::FlowGrpc),
            ] {
                if *owner == service {
                    require(environment[key] == original)?;
                    environment.insert(key.into(), endpoints.port(role).to_string());
                }
            }
            let mounts = expected_runtime_secrets(
                owner,
                object(&self.full_model["services"][owner]["environment"])?,
            )?
            .into_iter()
                .map(|source| {
                    (
                        format!("/run/secrets/{source}"),
                        self.secret_directory.join(source),
                    )
                })
                .collect();
            environments.insert((*owner).into(), environment);
            secret_mounts.insert((*owner).into(), mounts);
        }
        Ok(RawComposeRuntime {
            environments,
            secret_mounts,
        })
    }
}

// Normalize ONLY parsed Compose local file fields. Business settings are never
// string-replaced, and unknown source/extraction path leakage fails full equality.
fn normalize_model(mut model: Value, root: &Path) -> Result<Value> {
    fn local(value: &mut Value, root: &Path) -> Result<()> {
        let path = Path::new(text(value)?);
        if let Ok(relative) = path.strip_prefix(root) {
            require(
                relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_))),
            )?;
            *value = json!(format!("$BUNDLE/{}", path_text(relative)?));
        }
        Ok(())
    }
    for section in ["secrets", "configs"] {
        if let Some(entries) = model.get_mut(section) {
            for item in entries.as_object_mut().ok_or(ERROR)?.values_mut() {
                if let Some(file) = item.get_mut("file") {
                    local(file, root)?;
                }
            }
        }
    }
    for service in model["services"].as_object_mut().ok_or(ERROR)?.values_mut() {
        if let Some(volumes) = service.get_mut("volumes") {
            for volume in volumes.as_array_mut().ok_or(ERROR)? {
                if volume["type"] == "bind" {
                    local(&mut volume["source"], root)?;
                }
            }
        }
    }
    Ok(model)
}

/// Owns original Compose representation and its independently checked view.
/// Only the original representation can be handed back to Compose for creation.
pub struct PreparedCompose {
    owned: tempfile::TempDir,
    source_root: PathBuf,
    source_hashes: BTreeMap<String, String>,
    raw_model: Value,
    raw_hash: String,
    model: ClosedSelfhostModel,
    pub secret_directory: PathBuf,
}
impl PreparedCompose {
    pub fn raw_model(&self) -> &Value {
        self.verify_sources();
        &self.raw_model
    }
    pub fn directory(&self) -> &Path {
        self.owned.path()
    }
    pub fn retain_for_parent(&mut self, parent: &Path) {
        assert!(self.owned.path().starts_with(parent));
        assert_ne!(self.owned.path(), parent);
        self.owned.disable_cleanup(true);
    }
    /// Preserve synthetic inputs when a runtime owner could not verify cleanup.
    pub fn finish(self, retain: bool) -> Option<PathBuf> {
        retain.then(|| self.owned.keep())
    }
    pub fn verify_sources(&self) {
        assert_eq!(
            self.source_hashes,
            hashes(&self.source_root),
            "Source identities retained throughout rendering"
        );
        assert_eq!(
            self.raw_hash,
            format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(&self.raw_model).unwrap())
            )
        );
    }
}

pub fn prepare(repo: &Path, extracted: &Path) -> PreparedCompose {
    let source_hashes = hashes(repo);
    let source: serde_yaml::Value = serde_yaml::from_slice(&bounded_file(
        &repo.join("docker-compose.selfhost.prod.yml"),
    ))
    .unwrap();
    let project = source["name"]
        .as_str()
        .expect("Source-declared default project name");
    let owned = tempfile::tempdir().unwrap();
    let secret_directory = owned.path().join("synthetic-secrets");
    fs::create_dir(&secret_directory).unwrap();
    let env_file = owned.path().join("synthetic.env");
    let mut inputs: BTreeMap<String, String> = [
        ("SELFHOST_IMAGE_TAG", "synthetic-immutable-v1"),
        ("APPLICANT_STATE_GID", "10001"),
        ("PUBLIC_DOMAIN", "issuer.example"),
        ("MARTY_ORG_ID", "00000000-0000-0000-0000-000000000001"),
        ("BAO_ADDR", "https://openbao.invalid:8200"),
        ("KEYCLOAK_KMS_ADDR", "https://openbao.invalid:8200"),
        ("KEYCLOAK_KMS_KEY_VERSION", "1"),
        ("KEYCLOAK_SOCIAL_LOGIN_ENABLED", "false"),
        ("CORS_ORIGINS", "https://issuer.example"),
        (
            "FLOW_CALLBACK_DESTINATIONS",
            "synthetic-org|https://callback.example/result?nonce=__MARTY_TOKEN__",
        ),
        (
            "OIDC_ISSUER_URL_EXTERNAL",
            "https://identity.example/realms/synthetic",
        ),
        (
            "OIDC_REDIRECT_URI",
            "https://issuer.example/v1/auth/callback",
        ),
        ("OIDC_POST_LOGOUT_REDIRECT_URI", "https://issuer.example"),
        ("UI_BASE_URL", "https://issuer.example"),
        ("PUBLIC_API_URL", "https://issuer.example"),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value.into()))
    .collect();
    for name in [
        "SIGNING_KEYS",
        "ORG",
        "ES",
        "NOTIFICATION",
        "RP",
        "CT",
        "PP",
        "FLOW_CLIENT",
        "FLOW_SERVER",
        "AUTH",
        "AUTH_SERVER",
        "GATEWAY",
        "ISSUANCE",
        "VERIFICATION",
        "DEPLOYMENT_PROFILE",
        "COMPLIANCE_PROFILE",
    ] {
        inputs.insert(
            format!("{name}_TLS_KMS_ADDR"),
            "https://openbao.invalid:8200".into(),
        );
        inputs.insert(
            format!("{name}_TLS_KMS_KEY_NAME"),
            format!(
                "workload-tls-{}",
                name.to_ascii_lowercase().replace('_', "-")
            ),
        );
        inputs.insert(format!("{name}_TLS_KMS_KEY_VERSION"), "1".into());
    }
    inputs.insert(
        "MARTY_ISSUANCE_IMAGE".into(),
        format!("synthetic.invalid/issuance@sha256:{}", "a".repeat(64)),
    );
    inputs.insert(
        "MARTY_KEYCLOAK_KMS_IMAGE".into(),
        format!("synthetic.invalid/keycloak@sha256:{}", "b".repeat(64)),
    );
    inputs.insert(
        "SELFHOST_SECRET_DIR".into(),
        path_text(&secret_directory).unwrap(),
    );
    inputs.insert(
        "SELFHOST_STATE_DIR".into(),
        path_text(&owned.path().join("unused-state")).unwrap(),
    );
    fs::write(
        &env_file,
        inputs
            .iter()
            .map(|(key, value)| format!("{key}={value}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let executable = std::env::var_os("MARTY_SELFHOST_BUNDLE_TEST_COMPOSE");
    let renderer = PathBuf::from(
        executable
            .as_ref()
            .expect("Stage A requires the explicit pinned standalone Compose renderer"),
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&renderer).unwrap())),
        "837fd1d35bf6a494f41b5b5988269a7be79de337cf1a1a6ff0e45ab51bb4e9be"
    );
    assert!(renderer.is_file());
    let version = crate::process::compose(
        extracted,
        &["version".into(), "--short".into()],
        executable.as_ref(),
    )
    .unwrap();
    assert_eq!(
        version.trim(),
        "5.4.0",
        "Mandatory runtime model uses pinned Compose"
    );
    let render = |root: &Path, files: &[&str]| {
        let mut args = vec![
            "--env-file".into(),
            path_text(&env_file).unwrap(),
            "--project-name".into(),
            project.into(),
        ];
        for file in files {
            args.extend(["-f".into(), (*file).into()]);
        }
        args.extend(["config".into(), "--format".into(), "json".into()]);
        let result = crate::process::compose(root, &args, executable.as_ref()).unwrap();
        serde_json::from_str::<Value>(&result).unwrap()
    };
    let expected = normalize_model(
        render(
            repo,
            &[
                "docker-compose.selfhost.prod.yml",
                "docker-compose.selfhost.bundle.override.yml",
            ],
        ),
        repo,
    )
    .unwrap();
    let raw_model = render(extracted, &["docker-compose.yml"]);
    let actual = normalize_model(raw_model.clone(), extracted).unwrap();
    if expected != actual {
        for (section, value) in expected.as_object().unwrap() {
            if actual.get(section) == Some(value) {
                continue;
            }
            eprintln!("Synthetic model differs in section {section}");
            if section == "services" {
                for (owner, service) in value.as_object().unwrap() {
                    for (field, setting) in service.as_object().unwrap() {
                        if actual[section][owner].get(field) != Some(setting) {
                            eprintln!("Synthetic model differs in service {owner} field {field}");
                        }
                    }
                }
            }
        }
    }
    let model = ClosedSelfhostModel::from_rendered(&expected, actual, &secret_directory).unwrap();
    let raw_hash = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&raw_model).unwrap())
    );
    PreparedCompose {
        owned,
        source_root: repo.to_owned(),
        source_hashes,
        raw_model,
        raw_hash,
        model,
        secret_directory,
    }
}

// Acceptance reuses the fixture; the bundle test owns its cleanup control.
#[allow(dead_code)]
pub fn assert_prepared_inputs_survive_child_unwind_until_parent_removes_scratch() {
    // Cleanup-only owner control: this intentionally does not qualify a model.
    let parent = tempfile::tempdir().unwrap();
    let owned = tempfile::tempdir_in(parent.path()).unwrap();
    let root = owned.path().to_owned();
    let secret_directory = root.join("synthetic-secrets");
    fs::create_dir(&secret_directory).unwrap();
    fs::write(secret_directory.join("synthetic"), "retained-input").unwrap();
    let mut prepared = PreparedCompose {
        owned,
        source_root: root.clone(),
        source_hashes: BTreeMap::new(),
        raw_model: Value::Null,
        raw_hash: String::new(),
        secret_directory: secret_directory.clone(),
        model: ClosedSelfhostModel {
            full_model: Value::Null,
            secret_directory,
            model_hash: String::new(),
        },
    };
    prepared.retain_for_parent(parent.path());
    assert!(std::panic::catch_unwind(move || {
        let _prepared = prepared;
        panic!("controlled child unwind");
    })
    .is_err());
    assert_eq!(
        fs::read(root.join("synthetic-secrets/synthetic")).unwrap(),
        b"retained-input"
    );
    parent.close().unwrap();
    assert!(!root.exists());
}

pub fn qualify(repo: &Path, extracted: &Path) {
    let prepared = prepare(repo, extracted);
    let model = &prepared.model;
    let expected = model.full_model.clone();
    let secret_directory = &prepared.secret_directory;
    // Exercise the raw handoff, without normalizing it into process environment.
    assert!(prepared.directory().is_dir());
    assert_eq!(
        prepared.raw_model()["services"]["issuance-native"]["environment"]["DATABASE_URL_TEMPLATE"],
        RUST_DATABASE_TEMPLATE
    );
    let endpoints = OwnedEndpoints(
        ROLES
            .iter()
            .enumerate()
            .map(|(index, role)| (*role, 22000 + index as u16))
            .collect(),
    );
    let mapped = model.map_owned_endpoints(&endpoints).unwrap();
    // Exercise both explicitly supported inventories using the real rendered
    // Flow server inputs, even when the consumer still uses the legacy graph.
    let mut managed = object(&model.full_model["services"]["flow"]["environment"])
        .unwrap()
        .clone();
    managed.retain(|key, _| !managed_flow_field(key));
    let legacy = expected_secrets("flow");
    assert_eq!(expected_runtime_secrets("flow", &managed).unwrap(), legacy);
    for (key, value) in MANAGED_FLOW_FIXED {
        managed.insert(key.into(), json!(value));
    }
    for (key, original) in MANAGED_FLOW_ALIASES {
        managed.insert(key.into(), managed[original].clone());
    }
    let mut expected_managed = legacy;
    expected_managed.insert("keycloak_flow_service_token");
    assert_eq!(
        expected_runtime_secrets("flow", &managed).unwrap(),
        expected_managed
    );
    assert!(expected_runtime_secrets("gateway", &managed).is_err());
    for key in [
        "KEYCLOAK_FLOW_SERVICE_TOKEN_FILE",
        "MANAGED_AUTHORITY_TLS_CERT_FILE",
        "MANAGED_AUTHORITY_TLS_KMS_KEY_NAME",
    ] {
        let mut partial = managed.clone();
        partial.remove(key);
        assert!(expected_runtime_secrets("flow", &partial).is_err());
        partial.insert(key.into(), json!("wrong-reference"));
        assert!(expected_runtime_secrets("flow", &partial).is_err());
    }
    managed.insert("MANAGED_AUTHORITY_EXTRA".into(), json!("unexpected"));
    assert!(expected_runtime_secrets("flow", &managed).is_err());
    for owner in OWNERS {
        assert_eq!(mapped.environments[*owner]["ENVIRONMENT"], "production");
        for (key, value) in object(&model.full_model["services"][owner]["environment"]).unwrap() {
            if key.ends_with("_FILE") || key.starts_with("GRPC_WORKLOAD_TLS_") {
                assert_eq!(mapped.environments[*owner][key], text(value).unwrap());
            }
        }
        assert_eq!(
            mapped.secret_mounts[*owner].len(),
            expected_runtime_secrets(
                owner,
                object(&model.full_model["services"][owner]["environment"]).unwrap(),
            )
            .unwrap()
            .len()
        );
        let mut allowed: BTreeSet<&str> = MAPPINGS
            .iter()
            .filter(|(service, ..)| service == owner)
            .map(|(_, key, ..)| *key)
            .collect();
        allowed.insert("ES_GRPC_TARGET");
        match *owner {
            "issuance-native" => {
                allowed.extend([
                    "DATABASE_URL_TEMPLATE",
                    "ISSUANCE_SERVICE_PORT",
                    "ISSUANCE_GRPC_PORT",
                ]);
            }
            "gateway" => {
                allowed.extend(["REDIS_URL", "GATEWAY_PORT"]);
            }
            "flow" => {
                allowed.extend([
                    "DATABASE_URL_TEMPLATE",
                    "REDIS_URL",
                    "FLOW_SERVICE_PORT",
                    "FLOW_GRPC_PORT",
                ]);
            }
            _ => unreachable!(),
        }
        let original = object(&model.full_model["services"][owner]["environment"]).unwrap();
        assert_eq!(
            original.keys().collect::<BTreeSet<_>>(),
            mapped.environments[*owner].keys().collect()
        );
        for (key, value) in original {
            if !allowed.contains(key.as_str()) {
                assert_eq!(mapped.environments[*owner][key], text(value).unwrap());
            }
        }
    }
    for (owner, scheme) in [
        ("issuance-native", "postgresql"),
        ("flow", "postgresql+asyncpg"),
    ] {
        assert_eq!(
            mapped.environments[owner]["DATABASE_URL_TEMPLATE"],
            format!(
                "{scheme}://marty:$${{MARTY_DB_PASSWORD}}@127.0.0.1:{}/marty",
                endpoints.port(Role::Database)
            )
        );
    }
    assert_ne!(
        mapped.environments["flow"]["ISSUANCE_SERVICE_URL"],
        mapped.environments["gateway"]["ISSUANCE_NATIVE_SERVICE_URL"]
    );
    assert_eq!(
        mapped.environments["gateway"]["SIGNING_KEYS_SERVICE_URL"],
        format!("http://127.0.0.1:{}", endpoints.port(Role::SigningHttp))
    );
    negative_controls(model, &expected, secret_directory, &endpoints);
    prepared.verify_sources();
    assert_eq!(
        fs::read_dir(secret_directory).unwrap().count(),
        0,
        "No secret material loaded or generated"
    );
    println!("SELFHOST_EXTRACTED_RAW_RUNTIME_MODEL_V1_COMPLETE");
    assert!(prepared.finish(false).is_none());
}

fn negative_controls(
    model: &ClosedSelfhostModel,
    expected: &Value,
    directory: &Path,
    endpoints: &OwnedEndpoints,
) {
    for owner in ["issuance-native", "flow"] {
        let mut changed = model.full_model.clone();
        let single = json!("postgresql+asyncpg://marty:${MARTY_DB_PASSWORD}@postgres:5432/marty");
        changed["services"][owner]["environment"]["DATABASE_URL_TEMPLATE"] = single.clone();
        changed["x-database-url-template"] = single;
        assert!(ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err());
    }
    for (owner, selector, secret) in [
        (
            "issuance-native",
            "PERSONALIZATION_BUREAU_API_KEY_FILE",
            "personalization_bureau_api_key",
        ),
        (
            "issuance-native",
            "PASSPORT_TENANT_API_KEYS_FILE",
            "passport_tenant_api_keys",
        ),
        (
            "gateway",
            "PASSPORT_TENANT_API_KEYS_FILE",
            "passport_tenant_api_keys",
        ),
        (
            "flow",
            "PASSPORT_TENANT_API_KEYS_FILE",
            "passport_tenant_api_keys",
        ),
    ] {
        let mut changed = model.full_model.clone();
        let mounts = changed["services"][owner]["secrets"]
            .as_array_mut()
            .unwrap();
        let previous_count = mounts.len();
        mounts.retain(|mount| mount["source"] != secret);
        assert_eq!(mounts.len() + 1, previous_count);
        assert!(ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err());
        for value in [None, Some(json!(format!("/run/secrets/{secret}")))] {
            let mut changed = model.full_model.clone();
            let environment = changed["services"][owner]["environment"]
                .as_object_mut()
                .unwrap();
            if let Some(value) = value {
                environment.insert(selector.into(), value);
            } else {
                environment.remove(selector);
            }
            assert!(
                ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err()
            );
        }
    }
    for owner in ["gateway", "flow"] {
        let secret = "personalization_bureau_api_key";
        let mut changed = model.full_model.clone();
        changed["services"][owner]["secrets"]
            .as_array_mut()
            .unwrap()
            .push(json!({"source": secret, "target": format!("/run/secrets/{secret}")}));
        assert!(ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err());
    }
    let mut changed = model.full_model.clone();
    changed["services"]["issuance-native"]["environment"]["UNQUALIFIED_SECRET_FILE"] = json!("");
    assert!(ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let invalid = std::ffi::OsString::from_vec(vec![0xff]);
        assert!(path_text(Path::new(&invalid)).is_err());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let invalid = std::ffi::OsString::from_wide(&[0xd800]);
        assert!(path_text(Path::new(&invalid)).is_err());
    }
    for owner in ["gateway", "flow"] {
        for field in ["entrypoint", "command"] {
            for setting in [
                None,
                Some(Value::Null),
                Some(json!([])),
                Some(json!(["/bin/sh"])),
            ] {
                let inherits = setting.as_ref().is_none_or(Value::is_null);
                let mut changed = model.full_model.clone();
                let service = changed["services"][owner].as_object_mut().unwrap();
                if let Some(value) = setting {
                    service.insert(field.into(), value);
                } else {
                    service.remove(field);
                }
                assert_eq!(
                    ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory)
                        .is_ok(),
                    inherits
                );
            }
        }
    }
    for (pointer, replacement) in [
        (
            "/services/gateway/environment/SIGNING_KEYS_SERVICE_URL",
            Value::Null,
        ),
        (
            "/services/gateway/environment/SIGNING_KEYS_SERVICE_URL",
            json!("http://localhost:8017"),
        ),
        (
            "/services/gateway/environment/SIGNING_KEYS_SERVICE_URL",
            json!("http://issuance-native:8017"),
        ),
        (
            "/services/flow/environment/ISSUANCE_SERVICE_URL",
            json!("http://issuance-native:8005"),
        ),
        (
            "/services/flow/environment/ISSUANCE_GRPC_TARGET",
            json!("issuance:9005"),
        ),
        (
            "/services/issuance-native/environment/ENVIRONMENT",
            json!("development"),
        ),
        (
            "/services/issuance-native/environment/DIDCOMM_ALLOW_PRIVATE_IPS",
            json!("true"),
        ),
        (
            "/services/issuance-native/environment/INTEGRATION_SECRET_KMS_URL",
            json!("http://signing-keys:8018/internal"),
        ),
        (
            "/services/issuance-native/environment/ISSUANCE_CREDENTIAL_SIGN_GRANT_MINT_TOKEN_FILE",
            json!("/run/secrets/sign_grant_mint_issuance_passport_token"),
        ),
        (
            "/services/signing-keys/environment/SIGNING_KEYS_ISSUER_SIGN_KEY_FILE",
            json!("/run/secrets/signing_keys_integration_secret_key"),
        ),
        (
            "/services/signing-keys/environment/SIGNING_KEYS_GRANT_VERIFY_TOKEN_FILE",
            json!("/run/secrets/sign_grant_mint_issuance_credential_token"),
        ),
        (
            "/services/signing-keys/environment/DIDCOMM_KMS_TOKEN_FILE",
            json!("/run/secrets/signing_keys_openbao_token"),
        ),
        (
            "/secrets/didcomm_issuance_openbao_token/file",
            json!("/unowned/plugin-token"),
        ),
        (
            "/services/issuance-native/environment/DATABASE_URL_TEMPLATE",
            json!("postgresql://already-loaded"),
        ),
        (
            "/services/issuance-native/entrypoint",
            json!(["/usr/local/bin/marty-issuance-service"]),
        ),
        (
            "/services/gateway/environment/GATEWAY_REQUIRED_READY_SERVICES",
            json!("issuance-native"),
        ),
        (
            "/services/flow/environment/GRPC_WORKLOAD_TLS_CA_CERT",
            json!("/run/secrets/unknown"),
        ),
        (
            "/services/gateway/environment/PASSPORT_NATIVE_GATEWAY_ENABLED",
            json!("true"),
        ),
        (
            "/services/flow/environment/PASSPORT_NATIVE_FLOW_ENABLED",
            json!("true"),
        ),
        (
            "/services/issuance-native/environment/PASSPORT_NATIVE_HTTP_ENABLED",
            json!("true"),
        ),
        (
            "/services/flow/environment/PASSPORT_TENANT_API_KEYS_FILE",
            json!("/run/secrets/unmounted"),
        ),
        ("/secrets/issuance_api_key/file", json!("/unowned/secret")),
        (
            "/services/issuance-native/secrets/0/target",
            json!("/run/secrets/wrong"),
        ),
        (
            "/services/gateway/environment/SIGNING_KEYS_INTERNAL_API_KEY_FILE",
            json!("/run/secrets/token_hmac_key"),
        ),
        (
            "/services/gateway/environment/DEVICE_REGISTRATION_GATEWAY_KEY_FILE",
            json!("/run/secrets/grpc_service_token"),
        ),
        (
            "/services/issuance/environment/BAO_ADDR",
            json!("changed-unselected-sibling"),
        ),
    ] {
        let mut changed = model.full_model.clone();
        *changed
            .pointer_mut(pointer)
            .expect("Mutation target exists") = replacement;
        assert!(ClosedSelfhostModel::from_rendered(expected, changed.clone(), directory).is_err());
        if !pointer.starts_with("/services/issuance/environment/") {
            assert!(
                ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err(),
                "Independent binding guard must also reject jointly changed models"
            );
        }
    }
    for owner in ["issuance", "issuance-native"] {
        let mut changed = model.full_model.clone();
        changed["services"][owner]["environment"]["DIDCOMM_KMS_ADDR"] =
            json!("https://openbao.invalid:8200");
        assert!(ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err());
    }
    for fault in 0..3 {
        let mut ports = endpoints.0.clone();
        match fault {
            0 => {
                ports.remove(&Role::LegacyHttp);
            }
            1 => {
                ports.insert(Role::SigningHttp, 0);
            }
            _ => {
                ports.insert(Role::SigningHttp, ports[&Role::NativeHttp]);
            }
        }
        assert!(model.map_owned_endpoints(&OwnedEndpoints(ports)).is_err());
    }
    let mut changed = model.full_model.clone();
    changed["services"]["issuance-native"]["environment"]["ISSUANCE_API_KEY"] =
        json!("raw-must-not-hide-file");
    assert!(ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err());
    let mut changed = model.full_model.clone();
    changed["services"]["gateway"]["environment"]["DEVICE_REGISTRATION_GATEWAY_KEY"] =
        json!("raw-must-not-hide-file");
    assert!(ClosedSelfhostModel::from_rendered(&changed, changed.clone(), directory).is_err());
}
