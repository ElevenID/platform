//! Nonsecret inputs for the authenticated canonical application Compose file.
//! Does not create accounts, directories, containers, or claim readiness. Caller
//! authenticates example/Compose bytes and persists parameters before execution.
#![cfg(target_os = "linux")]
use crate::installer_state::ApplicantContainerGroup;
use marty_selfhost_identity::origin::PublicOrigin;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

type Result<T> = std::result::Result<T, String>;
const REFUSED: &str = "application environment differs from the reviewed installation contract";
const EXAMPLE: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/operator-product-inputs/.env.selfhost.production.example"
));
#[cfg(test)]
pub(crate) fn example_fixture() -> &'static str {
    EXAMPLE
}

pub const OPERATOR_EMAIL: &str = "operator@localhost";
pub const OPTIONAL_INTEGRATION_SECRETS: [&str; 8] = [
    "google_client_id",
    "google_client_secret",
    "google_analytics_measurement_id",
    "google_site_verification",
    "smtp_password",
    "passport_tenant_api_keys",
    "personalization_bureau_api_key",
    "notification_resend_api_key",
];

pub struct ApplicationParameters {
    pub installation: PathBuf,
    pub applicant_container_group: ApplicantContainerGroup,
    pub version: String,
    pub origin: String,
    pub https_listener_port: u16,
    pub gateway_port: u16,
    pub keycloak_port: u16,
    pub edge_port: u16,
    pub openbao_port: u16,
}
#[derive(Serialize)]
pub struct ApplicationEnvironment {
    pub env_bytes: Vec<u8>,
    pub required_private_directories: Vec<PathBuf>,
    pub optional_empty_secrets: Vec<String>,
    pub operator_account_created: bool,
    pub installation_ready: bool,
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(REFUSED.into())
    }
}
fn parse(text: &str) -> Result<BTreeMap<String, String>> {
    require(text.len() <= 65536 && text.is_ascii())?;
    let key = regex::Regex::new(r"\A[A-Z][A-Z0-9_]*\z").unwrap();
    let mut values = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (name, value) = line.split_once('=').ok_or(REFUSED)?;
        require(
            key.is_match(name)
                && !value
                    .chars()
                    .any(|c| c.is_control() || c == '\'' || c == '\\')
                && values.insert(name.into(), value.into()).is_none(),
        )?;
    }
    Ok(values)
}
fn safe_path(path: &std::path::Path) -> Result<String> {
    let value = path.to_str().ok_or(REFUSED)?;
    require(
        path.is_absolute()
            && value.starts_with('/')
            && value != "/"
            && !value.ends_with('/')
            && !value
                .chars()
                .any(|c| c.is_control() || c == '\'' || c == '\\')
            && value
                .split('/')
                .skip(1)
                .all(|part| !part.is_empty() && part != "." && part != ".."),
    )?;
    Ok(value.into())
}
fn required_variables(compose: &str, values: &BTreeMap<String, String>) -> Result<()> {
    require(compose.len() <= 256 * 1024)?;
    let expression = regex::Regex::new(r"\$\{([A-Z][A-Z0-9_]*)(?::\?|\?)[^}]*\}").unwrap();
    for captured in expression.captures_iter(compose) {
        let start = captured.get(0).unwrap().start();
        // Escaped container-side references are not Compose interpolation.
        if start > 0 && compose.as_bytes()[start - 1] == b'$' {
            continue;
        }
        require(
            values
                .get(&captured[1])
                .is_some_and(|value| !value.is_empty()),
        )?;
    }
    Ok(())
}
/// `images` is the authenticated inventory map, including openbao_didcomm_image.
/// Networking/ingress overlays must preserve this exact public authority and
/// provide the already-owned OpenBao network alias. Nginx server_name needs the
/// separate host-only value; PUBLIC_DOMAIN also feeds KC_HOSTNAME. The public
/// HTTPS authority is independent of the unprivileged host listener port.
pub fn render(
    example: &str,
    compose: &str,
    tls_fragment: &str,
    p: &ApplicationParameters,
    images: &BTreeMap<String, String>,
) -> Result<ApplicationEnvironment> {
    render_selected(
        example,
        compose,
        tls_fragment,
        p,
        images,
        None,
        None,
        None,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Application policy and provider/hosting selections have independent retained owners."
)]
pub(crate) fn render_selected(
    example: &str,
    compose: &str,
    tls_fragment: &str,
    p: &ApplicationParameters,
    images: &BTreeMap<String, String>,
    foundation: Option<&crate::installer_foundation::Selection>,
    hosting: Option<&crate::installer_hosting::Selection>,
    settings: Option<&crate::installer_settings::Selection>,
    external_oidc: Option<&crate::installer_oidc::ExternalOidc>,
) -> Result<ApplicationEnvironment> {
    require(!(foundation.is_some() && external_oidc.is_some()))?;
    let baseline = parse(EXAMPLE)?;
    let mut values = parse(example)?;
    require(values == baseline)?;
    let expected_tls: BTreeMap<_, _> = baseline
        .iter()
        .filter(|(key, _)| key.contains("_TLS_KMS_KEY_"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    require(
        expected_tls.len() == 32
            && if foundation.is_some() {
                tls_fragment.is_empty()
            } else {
                parse(tls_fragment)? == expected_tls
            },
    )?;
    crate::installer_release::release_tier(&p.version)?;
    safe_path(&p.installation)?;
    let origin = PublicOrigin::parse(&p.origin)?;
    let ports = [
        p.https_listener_port,
        p.gateway_port,
        p.keycloak_port,
        p.edge_port,
        p.openbao_port,
    ];
    require(
        ports.iter().all(|port| *port >= 1024)
            && ports.into_iter().collect::<BTreeSet<_>>().len() == 5,
    )?;
    let image_pattern=regex::Regex::new(r"\Aghcr\.io/elevenid/marty-ui-oss/(services|keycloak|openbao-didcomm)@sha256:[0-9a-f]{64}\z").unwrap();
    let selected = |role: &str, repository: &str| -> Result<String> {
        let image = images.get(role).ok_or(REFUSED)?;
        require(
            image_pattern.is_match(image)
                && image.starts_with(&format!("ghcr.io/elevenid/marty-ui-oss/{repository}@")),
        )?;
        Ok(image.clone())
    };
    let services = selected("gateway", "services")?;
    require(images.get("signing-keys") == Some(&services))?;
    let managed_openbao = if foundation.is_none() {
        Some(selected("openbao_didcomm_image", "openbao-didcomm")?)
    } else {
        None
    };
    let managed_keycloak = if foundation.is_none() && external_oidc.is_none() {
        let image = selected("keycloak", "keycloak")?;
        require(images.get("keycloak-configurator") == Some(&image))?;
        Some(image)
    } else {
        None
    };
    let issuance = selected("issuance", "services")?;
    require(images.get("issuance-native") == Some(&issuance))?;
    for (key, relative) in [
        ("SELFHOST_SECRET_DIR", "secrets"),
        ("SELFHOST_STATE_DIR", "state"),
        ("SELFHOST_BACKUP_DIR", "backups"),
        ("SELFHOST_OPENBAO_STATE_DIR", "openbao-state"),
        ("SELFHOST_OPENBAO_EXPORT_DIR", "openbao-exports"),
        (
            "SELFHOST_OPENBAO_SNAPSHOT_IDENTITY_DIR",
            "openbao-snapshot-identity",
        ),
    ] {
        values.insert(key.into(), safe_path(&p.installation.join(relative))?);
    }
    values.insert(
        "APPLICANT_STATE_GID".into(),
        p.applicant_container_group.container_gid().to_string(),
    );
    for (key, value) in [
        ("SELFHOST_IMAGE_PREFIX", "ghcr.io/elevenid/marty-ui-oss"),
        ("BAO_ADDR", "https://openbao:8200"),
        ("KEYCLOAK_KMS_ADDR", "https://openbao:8200"),
        ("GRPC_INSECURE_ALLOWED", "false"),
        ("MARTY_ORG_DOMAIN", origin.host()),
        ("MARTY_ORG_ADMIN_EMAIL", OPERATOR_EMAIL),
        ("MARTY_MIGRATION_PROFILE", "selfhost-production"),
    ] {
        values.insert(key.into(), value.into());
    }
    for key in baseline.keys().filter(|key| key.ends_with("_TLS_KMS_ADDR")) {
        values.insert(key.clone(), "https://openbao:8200".into());
    }
    for (key, value) in [
        (
            "SELFHOST_IMAGE_TAG",
            p.version.strip_prefix('v').ok_or(REFUSED)?.to_owned(),
        ),
        ("MARTY_ISSUANCE_IMAGE", issuance),
        ("PUBLIC_DOMAIN", origin.authority().into()),
        (
            "MARTY_ISSUER_DID",
            format!("did:web:{}:orgs:marty", origin.did_web_authority()?),
        ),
        ("GATEWAY_OBSERVE_CLIENT_IP", "false".into()),
        ("SELFHOST_GATEWAY_HOST_PORT", p.gateway_port.to_string()),
        ("SELFHOST_KEYCLOAK_HOST_PORT", p.keycloak_port.to_string()),
        ("SELFHOST_EDGE_HOST_PORT", p.edge_port.to_string()),
        ("SELFHOST_OPENBAO_HOST_PORT", p.openbao_port.to_string()),
    ] {
        values.insert(key.into(), value);
    }
    if let Some(keycloak) = managed_keycloak {
        values.insert("MARTY_KEYCLOAK_KMS_IMAGE".into(), keycloak);
    }
    if let Some(openbao) = managed_openbao {
        values.insert("MARTY_OPENBAO_DIDCOMM_IMAGE".into(), openbao);
    }
    for key in [
        "PUBLIC_API_URL",
        "UI_BASE_URL",
        "ISSUER_BASE_URL",
        "MARTY_ISSUER_BASE_URL",
        "CORS_ORIGINS",
    ] {
        values.insert(key.into(), p.origin.clone());
    }
    for (key, suffix) in [
        ("OIDC_ISSUER_URL_EXTERNAL", "/realms/11id"),
        ("OIDC_REDIRECT_URI", "/v1/auth/callback"),
        ("OIDC_POST_LOGOUT_REDIRECT_URI", "/"),
    ] {
        values.insert(key.into(), format!("{}{suffix}", p.origin));
    }
    if let Some(hosting) = hosting {
        values.insert(
            "UI_ENABLED_SECTIONS".into(),
            hosting.enabled_web_sections().into(),
        );
        if hosting.enabled_web_sections() == "console" {
            values.insert(
                "OIDC_POST_LOGOUT_REDIRECT_URI".into(),
                format!("{}/console/login", p.origin),
            );
        }
    }
    crate::installer_settings::apply_defaults(&mut values);
    if let Some(settings) = settings {
        settings.apply_environment(&mut values)?;
    }
    if values
        .get("KEYCLOAK_SMTP_FROM")
        .is_none_or(String::is_empty)
    {
        values.insert(
            "KEYCLOAK_SMTP_FROM".into(),
            format!("noreply@{}", origin.host()),
        );
    }
    // Secondary origins extend browser policy only; the generated canonical
    // origin, issuer DID and callback identity remain owned by hosting.
    if let Some(additional) = values
        .get("UI_ADDITIONAL_BASE_URLS")
        .filter(|v| !v.is_empty())
    {
        values.insert(
            "CORS_ORIGINS".into(),
            format!("{},{}", p.origin, additional),
        );
    }
    if let Some(application) = hosting.and_then(|selection| selection.external_application_origin())
    {
        require(
            hosting
                .and_then(|selection| selection.requested_origin())
                .is_some_and(|origin| origin.as_str() == p.origin),
        )?;
        require(
            values
                .get("UI_ADDITIONAL_BASE_URLS")
                .is_none_or(String::is_empty),
        )?;
        for (key, value) in [
            ("UI_BASE_URL", application.as_str().to_owned()),
            ("AUTH_PUBLIC_API_ORIGIN", p.origin.clone()),
            (
                "OIDC_REDIRECT_URI",
                format!("{}/v1/auth/callback", p.origin),
            ),
            (
                "OIDC_POST_LOGOUT_REDIRECT_URI",
                format!("{}/", application.as_str()),
            ),
            ("CORS_ORIGINS", application.as_str().to_owned()),
        ] {
            values.insert(key.into(), value);
        }
    }
    if let Some(foundation) = foundation {
        foundation.apply_environment(&mut values)?;
    }
    if let Some(oidc) = external_oidc {
        oidc.apply_environment(&mut values)?;
    }
    required_variables(compose, &values)?;
    let mut env_bytes = Vec::new();
    for (key, value) in values {
        require(
            ![
                "REPLACE_",
                "/path/to/",
                "prod.example.com",
                "openbao.example.com",
                "smtp.example.com",
            ]
            .iter()
            .any(|sentinel| value.contains(sentinel)),
        )?;
        require(
            !value
                .chars()
                .any(|c| c.is_control() || c == '\'' || c == '\\'),
        )?;
        env_bytes.extend_from_slice(format!("{key}='{value}'\n").as_bytes());
    }
    Ok(ApplicationEnvironment {
        env_bytes,
        required_private_directories: [
            "state",
            "state/postgres",
            "state/redis",
            "state/applicant",
            "backups",
            "openbao-exports",
            "openbao-snapshot-identity",
        ]
        .into_iter()
        .map(|name| p.installation.join(name))
        .collect(),
        optional_empty_secrets: OPTIONAL_INTEGRATION_SECRETS
            .into_iter()
            .filter(|name| {
                settings.is_none_or(|s| {
                    s.fingerprints()
                        .get(*name)
                        .is_some_and(|f| f.size_bytes == 0)
                })
            })
            .map(str::to_owned)
            .collect(),
        operator_account_created: false,
        installation_ready: false,
    })
}

/// Select only the fixed immutable snapshot after canonical source rendering.
/// All other environment bytes remain exactly as admitted.
pub fn select_generation(source: &[u8], installation: &std::path::Path) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(source).map_err(|_| REFUSED)?;
    let expected = format!(
        "SELFHOST_SECRET_DIR='{}'",
        safe_path(&installation.join("secrets"))?
    );
    let replacement = format!(
        "SELFHOST_SECRET_DIR='{}'",
        safe_path(&installation.join("application-generation"))?
    );
    require(
        text.lines()
            .filter(|line| line.starts_with("SELFHOST_SECRET_DIR="))
            .count()
            == 1
            && text.lines().any(|line| line == expected),
    )?;
    Ok(text
        .lines()
        .map(|line| {
            if line == expected {
                replacement.as_str()
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes()
        .into_iter()
        .chain([b'\n'])
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rootful_applicant_group() -> crate::installer_state::ApplicantContainerGroup {
        use crate::installer_state::{applicant_container_group, RuntimeBinding, RuntimeProfile};
        applicant_container_group(&RuntimeBinding {
            docker_host: "unix:///var/run/docker.sock".into(),
            engine_id: "fixture-engine".into(),
            openbao_port: 18200,
            profile: RuntimeProfile::Rootful,
        })
        .unwrap()
    }
    fn compose() -> String {
        std::fs::read_to_string(crate::installer_compose::compose_fixture_path("docker-compose.yml")).unwrap()
    }
    fn parameters() -> ApplicationParameters {
        ApplicationParameters {
            installation: PathBuf::from("/private/marty $literal #path"),
            applicant_container_group: rootful_applicant_group(),
            version: "v1.2.3".into(),
            origin: "https://localhost:18443".into(),
            https_listener_port: 18443,
            gateway_port: 18000,
            keycloak_port: 18180,
            edge_port: 19080,
            openbao_port: 18200,
        }
    }
    fn images() -> BTreeMap<String, String> {
        [
            ("gateway", "services"),
            ("signing-keys", "services"),
            ("issuance", "services"),
            ("issuance-native", "services"),
            ("keycloak", "keycloak"),
            ("keycloak-configurator", "keycloak"),
            ("openbao_didcomm_image", "openbao-didcomm"),
        ]
        .into_iter()
        .map(|(role, image)| {
            (
                role.into(),
                format!(
                    "ghcr.io/elevenid/marty-ui-oss/{image}@sha256:{}",
                    "a".repeat(64)
                ),
            )
        })
        .collect()
    }
    fn tls() -> String {
        parse(EXAMPLE)
            .unwrap()
            .into_iter()
            .filter(|(k, _)| k.contains("_TLS_KMS_KEY_"))
            .map(|(k, v)| format!("{k}={v}\n"))
            .collect()
    }
    #[test]
    fn renders_actual_example_tls_and_canonical_compose_without_secrets() {
        let result = render(EXAMPLE, &compose(), &tls(), &parameters(), &images()).unwrap();
        let text = String::from_utf8(result.env_bytes).unwrap();
        for expected in [
            "PUBLIC_DOMAIN='localhost:18443'\n",
            "MARTY_ISSUER_DID='did:web:localhost%3A18443:orgs:marty'\n",
            "GATEWAY_OBSERVE_CLIENT_IP='false'\n",
            "OIDC_ISSUER_URL_EXTERNAL='https://localhost:18443/realms/11id'\n",
            "SELFHOST_SECRET_DIR='/private/marty $literal #path/secrets'\n",
            "BAO_ADDR='https://openbao:8200'\n",
            "KEYCLOAK_SOCIAL_LOGIN_ENABLED='false'\n",
            "MARTY_ORG_ADMIN_EMAIL='operator@localhost'\n",
        ] {
            assert!(text.contains(expected), "missing {expected}");
        }
        assert!(text
            .lines()
            .all(|line| !line.split_once('=').unwrap().1.contains("REPLACE_")));
        assert!(!text.contains("_PASSWORD="));
        assert!(!result.operator_account_created);
        assert_eq!(
            result.optional_empty_secrets.len(),
            OPTIONAL_INTEGRATION_SECRETS.len()
        );
    }
    #[test]
    fn console_only_hosting_keeps_login_and_logout_on_the_enabled_section() {
        use crate::{
            installer_hosting,
            installer_state::{Identity, InstallerState, Phase},
        };
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.path().join("hosting.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "schema": "elevenid.installation-hosting/v1", "mode": "local",
                "public_origin": "https://localhost:18443",
                "listener": {"bind_address": "127.0.0.1", "port": 18443},
                "tls": {"termination": "marty-keyless", "certificate_source": "managed-ca"},
                "web": {"enabled_sections": ["console"]}
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut state = InstallerState::create(
            &root.path().join("installation"),
            Identity {
                source_sha: "a".repeat(40),
                release_tag: "v1.2.3".into(),
                inventory_sha256: format!("sha256:{}", "b".repeat(64)),
            },
        )
        .unwrap();
        state.create_private_directory("evidence").unwrap();
        state.advance(Phase::Verified).unwrap();
        let selection = installer_hosting::select(
            installer_hosting::prepare(Some(&path), None).unwrap(),
            &mut state,
        )
        .unwrap();
        let result = render_selected(
            EXAMPLE,
            &compose(),
            &tls(),
            &parameters(),
            &images(),
            None,
            Some(&selection),
            None,
            None,
        )
        .unwrap();
        let text = String::from_utf8(result.env_bytes).unwrap();
        assert!(text.contains("UI_ENABLED_SECTIONS='console'\n"));
        assert!(text
            .contains("OIDC_POST_LOGOUT_REDIRECT_URI='https://localhost:18443/console/login'\n"));
        assert!(text.contains("OIDC_REDIRECT_URI='https://localhost:18443/v1/auth/callback'\n"));
    }
    #[test]
    fn external_login_keeps_openbao_and_needs_no_keycloak_image() {
        let oidc: crate::installer_oidc::ExternalOidc = serde_json::from_value(serde_json::json!({
            "issuer_url": "https://identity.example.test/tenant", "client_id": "beta-client",
            "admin_email": "owner@example.test", "allowed_algorithms": ["ES256"],
            "scopes": ["openid", "email", "urn:example:groups"]
        }))
        .unwrap();
        let mut selected_images = images();
        selected_images.remove("keycloak");
        selected_images.remove("keycloak-configurator");
        let rendered = render_selected(
            EXAMPLE,
            &compose(),
            &tls(),
            &parameters(),
            &selected_images,
            None,
            None,
            None,
            Some(&oidc),
        )
        .unwrap();
        let text = String::from_utf8(rendered.env_bytes).unwrap();
        assert!(
            text.contains("MARTY_EXTERNAL_OIDC_ISSUER='https://identity.example.test/tenant'\n")
        );
        assert!(text.contains("MARTY_ORG_ADMIN_EMAIL='owner@example.test'\n"));
        assert!(text.contains("MARTY_EXTERNAL_OIDC_SCOPES='openid,email,urn:example:groups'\n"));
        assert!(text.contains("MARTY_OPENBAO_DIDCOMM_IMAGE="));
        assert!(text.contains("BAO_ADDR='https://openbao:8200'\n"));
        assert!(text.contains("AUTH_TLS_KMS_ADDR='https://openbao:8200'\n"));
        assert!(!text
            .lines()
            .any(|line| line.starts_with("KEYCLOAK_")
                || line.starts_with("MARTY_KEYCLOAK_KMS_IMAGE=")));
        assert!(text.contains("OIDC_REDIRECT_URI='https://localhost:18443/v1/auth/callback'\n"));
    }

    #[test]
    fn external_application_environment_separates_browser_and_api_identity() {
        use crate::{
            installer_hosting,
            installer_state::{Identity, InstallerState, Phase},
        };
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.path().join("hosting.json");
        std::fs::write(&path, serde_json::to_vec(&serde_json::json!({
            "schema":"elevenid.installation-hosting/v1","mode":"external-proxy",
            "public_origin":"https://api.example.com",
            "listener":{"bind_address":"127.0.0.1","port":18443},
            "tls":{"termination":"marty-keyless","certificate_source":"managed-ca"},
            "web":{"enabled_sections":[],"external_application_origin":"https://console.example.com"}
        })).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut state = InstallerState::create(
            &root.path().join("installation"),
            Identity {
                source_sha: "a".repeat(40),
                release_tag: "v1.2.3".into(),
                inventory_sha256: format!("sha256:{}", "b".repeat(64)),
            },
        )
        .unwrap();
        state.create_private_directory("evidence").unwrap();
        state.advance(Phase::Verified).unwrap();
        let selection = installer_hosting::select(
            installer_hosting::prepare(Some(&path), None).unwrap(),
            &mut state,
        )
        .unwrap();
        let mut parameters = parameters();
        parameters.origin = "https://api.example.com".into();
        let result = render_selected(
            EXAMPLE,
            &compose(),
            &tls(),
            &parameters,
            &images(),
            None,
            Some(&selection),
            None,
            None,
        )
        .unwrap();
        let values: BTreeMap<_, _> = std::str::from_utf8(&result.env_bytes)
            .unwrap()
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .map(|(key, value)| (key.to_owned(), value.trim_matches('\'').to_owned()))
            .collect();
        for (key, expected) in [
            ("PUBLIC_API_URL", "https://api.example.com"),
            ("ISSUER_BASE_URL", "https://api.example.com"),
            ("UI_BASE_URL", "https://console.example.com"),
            ("AUTH_PUBLIC_API_ORIGIN", "https://api.example.com"),
            (
                "OIDC_REDIRECT_URI",
                "https://api.example.com/v1/auth/callback",
            ),
            (
                "OIDC_POST_LOGOUT_REDIRECT_URI",
                "https://console.example.com/",
            ),
            ("CORS_ORIGINS", "https://console.example.com"),
            ("UI_ENABLED_SECTIONS", "none"),
        ] {
            assert_eq!(values.get(key).map(String::as_str), Some(expected), "{key}");
        }
        parameters.origin = "https://unbound.example.com".into();
        assert!(render_selected(
            EXAMPLE,
            &compose(),
            &tls(),
            &parameters,
            &images(),
            None,
            Some(&selection),
            None,
            None
        )
        .is_err());
    }
    #[test]
    fn public_origin_propagates_to_urls_oidc_and_cors_without_reusing_443_as_listener() {
        let mut p = parameters();
        p.origin = "https://marty.example.com".into();
        p.https_listener_port = 8443;
        let result = render(EXAMPLE, &compose(), &tls(), &p, &images()).unwrap();
        let text = String::from_utf8(result.env_bytes).unwrap();
        for expected in [
            "PUBLIC_DOMAIN='marty.example.com'\n",
            "MARTY_ISSUER_DID='did:web:marty.example.com:orgs:marty'\n",
            "MARTY_ORG_DOMAIN='marty.example.com'\n",
            "PUBLIC_API_URL='https://marty.example.com'\n",
            "UI_BASE_URL='https://marty.example.com'\n",
            "ISSUER_BASE_URL='https://marty.example.com'\n",
            "CORS_ORIGINS='https://marty.example.com'\n",
            "OIDC_ISSUER_URL_EXTERNAL='https://marty.example.com/realms/11id'\n",
            "OIDC_REDIRECT_URI='https://marty.example.com/v1/auth/callback'\n",
            "OIDC_POST_LOGOUT_REDIRECT_URI='https://marty.example.com/'\n",
        ] {
            assert!(text.contains(expected), "missing {expected}");
        }
        p.https_listener_port = 443;
        assert!(render(EXAMPLE, &compose(), &tls(), &p, &images()).is_err());
    }
    #[test]
    fn applicant_environment_uses_the_container_group_without_changing_other_inputs() {
        use crate::installer_state::{applicant_container_group, RuntimeBinding, RuntimeProfile};
        let mut p = parameters();
        let rootful = render(EXAMPLE, &compose(), &tls(), &p, &images()).unwrap();
        let rootful_text = String::from_utf8(rootful.env_bytes).unwrap();
        assert!(rootful_text.contains(&format!(
            "APPLICANT_STATE_GID='{}'\n",
            p.applicant_container_group.host_gid()
        )));
        let binding = RuntimeBinding {
            docker_host: format!("unix:///run/user/{}/docker.sock", unsafe {
                libc::geteuid()
            }),
            engine_id: "fixture-engine".into(),
            openbao_port: 18200,
            profile: RuntimeProfile::Rootless,
        };
        if unsafe { libc::geteuid() } == 0 {
            assert!(applicant_container_group(&binding).is_err());
            return;
        }
        p.applicant_container_group = applicant_container_group(&binding).unwrap();
        let rootless = render(EXAMPLE, &compose(), &tls(), &p, &images()).unwrap();
        let rootless_text = String::from_utf8(rootless.env_bytes).unwrap();
        assert!(rootless_text.contains("APPLICANT_STATE_GID='0'\n"));
        assert_eq!(
            rootful_text
                .lines()
                .filter(|line| !line.starts_with("APPLICANT_STATE_GID="))
                .collect::<Vec<_>>(),
            rootless_text
                .lines()
                .filter(|line| !line.starts_with("APPLICANT_STATE_GID="))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn rejects_unsafe_origin_paths_ports_and_versions() {
        for origin in [
            "http://localhost:18443",
            "https://localhost:443",
            "https://localhost:018443",
            "https://localhost:18443/",
            "https://user@localhost:18443",
            "https://localhost:18443\nBAD=x",
            "https://example.com/path",
        ] {
            let mut p = parameters();
            p.origin = origin.into();
            assert!(render(EXAMPLE, &compose(), &tls(), &p, &images()).is_err());
        }
        for path in [
            "relative",
            "/private/../other",
            "/private/a'b",
            "/private/a\nb",
            "/private/a\\b",
        ] {
            let mut p = parameters();
            p.installation = path.into();
            assert!(render(EXAMPLE, &compose(), &tls(), &p, &images()).is_err());
        }
        let mut p = parameters();
        p.gateway_port = p.openbao_port;
        assert!(render(EXAMPLE, &compose(), &tls(), &p, &images()).is_err());
        p = parameters();
        p.version = "latest".into();
        assert!(render(EXAMPLE, &compose(), &tls(), &p, &images()).is_err());
    }
    #[test]
    fn rejects_unknown_duplicate_or_changed_example_tls_and_required_inputs() {
        for example in [
            format!("{EXAMPLE}\nUNKNOWN=anything\n"),
            format!("{EXAMPLE}\nKEYCLOAK_ADMIN=other\n"),
            EXAMPLE.replace("KEYCLOAK_ADMIN=admin", "KEYCLOAK_ADMIN=attacker"),
            EXAMPLE.replace("KEYCLOAK_REALM=11id", ""),
        ] {
            assert_ne!(example, EXAMPLE, "fixture mutation must change the example");
            assert!(render(&example, &compose(), &tls(), &parameters(), &images()).is_err());
        }
        for fragment in [
            tls().replace("_KEY_VERSION=1", "_KEY_VERSION=2"),
            format!("{}UNKNOWN=x\n", tls()),
            String::new(),
        ] {
            assert_ne!(
                fragment,
                tls(),
                "fixture mutation must change the TLS fragment"
            );
            assert!(render(EXAMPLE, &compose(), &fragment, &parameters(), &images()).is_err());
        }
        assert!(render(
            EXAMPLE,
            &format!("{}\nvalue: ${{UNKNOWN_REQUIRED:?missing}}", compose()),
            &tls(),
            &parameters(),
            &images()
        )
        .is_err());
        let mut image = images();
        image.remove("keycloak");
        assert!(render(EXAMPLE, &compose(), &tls(), &parameters(), &image).is_err());
        image = images();
        image.insert("keycloak-configurator".into(), "other".into());
        assert!(render(EXAMPLE, &compose(), &tls(), &parameters(), &image).is_err());
    }
    #[test]
    fn generation_environment_changes_only_exact_admitted_secret_directory() {
        let root = std::path::Path::new("/private/install $literal #path");
        let source=b"A='unchanged'\nSELFHOST_SECRET_DIR='/private/install $literal #path/secrets'\nB='unchanged'\n";
        let selected = select_generation(source, root).unwrap();
        assert_eq!(selected,b"A='unchanged'\nSELFHOST_SECRET_DIR='/private/install $literal #path/application-generation'\nB='unchanged'\n");
        assert!(select_generation(&selected, root).is_err());
        assert!(select_generation(b"SELFHOST_SECRET_DIR='/etc'\n", root).is_err());
        let mut duplicate = source.to_vec();
        duplicate.extend_from_slice(source);
        assert!(select_generation(&duplicate, root).is_err());
    }
}
