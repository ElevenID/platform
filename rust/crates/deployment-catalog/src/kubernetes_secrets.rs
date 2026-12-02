//! Kubernetes secret assembly. Credential values never enter argv or diagnostics.
use crate::{Catalog, Result};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeMap,
    process::{Command, Stdio},
};

const SPEC: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/operator-product-inputs/deploy-config/catalog/kubernetes-secrets.json"
));
const BOOTSTRAP_REQUIRED: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/operator-product-inputs/deploy-config/catalog/kubernetes-bootstrap-required.json"
));
const LIMIT: u64 = 1024 * 1024;
// Catalog template slots are URI password components, not whole URLs. Percent
// signs are data too: a password containing "%40" must reach the server as
// those three bytes, rather than being interpreted as an encoded at-sign.
const URI_PASSWORD: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn placeholder(value: &str) -> bool {
    value.is_empty()
        || ["change-me", "CHANGE_ME", "replace-me", "REPLACE_ME"]
            .iter()
            .any(|prefix| value.starts_with(prefix))
}

fn resolve(name: &str) -> Result<String> {
    use std::io::Read;
    let value = std::env::var(name).unwrap_or_default();
    let path = std::env::var(format!("{name}_FILE")).unwrap_or_default();
    if !value.is_empty() && !path.is_empty() {
        return Err(format!("Both {name} and {name}_FILE are set; choose one."));
    }
    if path.is_empty() {
        // Every legacy resolver result crossed Bash command substitution,
        // including inline credentials. Only file inputs remove CR bytes.
        return Ok(value.trim_end_matches('\n').to_owned());
    }
    if !std::fs::metadata(&path)
        .map_err(|_| format!("{name}_FILE is not readable"))?
        .is_file()
    {
        return Err(format!("{name}_FILE must be a regular file"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = options
        .open(path)
        .map_err(|_| format!("{name}_FILE is not readable"))?;
    if !file
        .metadata()
        .map_err(|_| format!("{name}_FILE is not readable"))?
        .is_file()
    {
        return Err(format!("{name}_FILE must be a regular file"));
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("{name}_FILE is not readable"))?;
    if bytes.len() as u64 > LIMIT || bytes.contains(&0) {
        return Err(format!("{name}_FILE has invalid content"));
    }
    let value = String::from_utf8(bytes).map_err(|_| format!("{name}_FILE must be UTF-8"))?;
    // Match tr -d CR and Bash command substitution, including multiline certificates.
    Ok(normalize_file_value(&value))
}

/// Preserve the existing file-backed publication representation, including PEMs.
/// Activation must compare these exact bytes while retaining raw generation files.
pub(crate) fn normalize_file_value(value: &str) -> String {
    value.replace('\r', "").trim_end_matches('\n').to_owned()
}

fn required(values: &BTreeMap<String, String>, name: &str) -> Result<()> {
    if placeholder(&values[name]) {
        Err(format!(
            "{name} must be set to a non-placeholder value before deployment."
        ))
    } else {
        Ok(())
    }
}

fn validate(values: &BTreeMap<String, String>, mandatory: &[String]) -> Result<()> {
    for name in mandatory {
        required(values, name)?;
    }
    let role_keys = [
        "SIGNING_KEYS_ISSUER_SIGN_KEY",
        "SIGNING_KEYS_SERVICE_SIGN_GATEWAY_KEY",
        "SIGNING_KEYS_INTEGRATION_SECRET_KEY",
    ];
    for (index, name) in role_keys.iter().enumerate() {
        if values[*name].chars().count() < 32
            || values[*name] == values["ISSUANCE_API_KEY"]
            || role_keys[..index]
                .iter()
                .any(|other| values[*name] == values[*other])
        {
            return Err(format!(
                "{name} must be at least 32 characters and distinct from Signing Keys credentials."
            ));
        }
    }
    for (index, name) in [
        "DEVICE_REGISTRATION_GATEWAY_KEY",
        "DEVICE_REGISTRATION_SIGNING_KEYS_KEY",
    ]
    .iter()
    .enumerate()
    {
        if values[*name].chars().count() < 32
            || ["GRPC_SERVICE_TOKEN", "ISSUANCE_API_KEY"]
                .iter()
                .any(|other| values[*name] == values[*other])
            || (index == 1 && values[*name] == values["DEVICE_REGISTRATION_GATEWAY_KEY"])
        {
            return Err(format!("{name} must be at least 32 characters and distinct from other service credentials."));
        }
    }
    if values["OPENBAO_BOOTSTRAP_TOKEN"] == values["OPENBAO_SERVICE_TOKEN"] {
        return Err(
            "Migration-only KMS bootstrap token must differ from the runtime OpenBao token.".into(),
        );
    }
    let grants = [
        "FLOW_SIGN_GRANT_MINT_TOKEN",
        "ISSUANCE_CREDENTIAL_SIGN_GRANT_MINT_TOKEN",
        "ISSUANCE_PASSPORT_SIGN_GRANT_MINT_TOKEN",
        "GATEWAY_SIGN_GRANT_MINT_TOKEN",
        "GATEWAY_ISSUER_CSR_GRANT_MINT_TOKEN",
        "SIGNING_KEYS_GRANT_VERIFY_TOKEN",
    ];
    for (index, name) in grants.iter().enumerate() {
        if grants[..index]
            .iter()
            .any(|other| values[*name] == values[*other])
        {
            return Err(
                "Signing grant mint and verify tokens must be distinct for each role.".into(),
            );
        }
        if [
            "OPENBAO_SERVICE_TOKEN",
            "OPENBAO_BOOTSTRAP_TOKEN",
            "SIGNING_KEYS_OPENBAO_TOKEN",
            "DIDCOMM_ISSUANCE_OPENBAO_TOKEN",
        ]
        .iter()
        .any(|other| !values[*other].is_empty() && values[*name] == values[*other])
        {
            return Err(
                "Signing grant tokens must differ from general OpenBao credentials.".into(),
            );
        }
    }
    if values["FLOW_WEBHOOK_SECRET"].chars().count() < 32 {
        return Err("FLOW_WEBHOOK_SECRET must be at least 32 characters.".into());
    }
    Ok(())
}

fn specification() -> Value {
    serde_json::from_str(SPEC).expect("Kubernetes secret catalog is valid")
}

/// Describe the publication schema compiled into this binary, without resolving inputs.
pub fn contract() -> Value {
    json!({
        "schema": "marty.kubernetes-secret-publication/v1",
        "catalog": specification(),
    })
}

fn input_names(spec: &Value) -> Vec<String> {
    let mut names: Vec<String> = spec["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    for secret in spec["secrets"].as_array().unwrap() {
        for field in secret["fields"].as_object().unwrap().values() {
            if let Some(name) = field["env"].as_str() {
                names.push(name.into());
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

fn assemble(spec: &Value, namespace: &str, values: &BTreeMap<String, String>) -> Value {
    let template_variables = regex::Regex::new(r"\{([A-Z_0-9]+)\}").unwrap();
    let mut items = Vec::new();
    for secret in spec["secrets"].as_array().unwrap() {
        if secret["optional_env"]
            .as_str()
            .is_some_and(|name| placeholder(&values[name]))
        {
            continue;
        }
        let mut data = Map::new();
        for (key, field) in secret["fields"].as_object().unwrap() {
            let value = if let Some(name) = field["env"].as_str() {
                let value = &values[name];
                if value.is_empty() {
                    field["default"].as_str().unwrap_or(value).to_owned()
                } else {
                    value.clone()
                }
            } else if let Some(template) = field["template"].as_str() {
                template_variables
                    .replace_all(template, |captures: &regex::Captures<'_>| {
                        utf8_percent_encode(&values[&captures[1]], URI_PASSWORD).to_string()
                    })
                    .into_owned()
            } else {
                field["literal"].as_str().unwrap().to_owned()
            };
            data.insert(key.clone(), Value::String(value));
        }
        items.push(json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":secret["name"],"namespace":namespace},"type":"Opaque","stringData":data}));
    }
    json!({"apiVersion":"v1","kind":"List","items":items})
}

fn publish<F>(
    spec: &Value,
    namespace: &str,
    values: &BTreeMap<String, String>,
    mandatory: &[String],
    mut apply_secret: F,
) -> Result<()>
where
    F: FnMut(&Value) -> Result<()>,
{
    validate(values, mandatory)?;
    let manifest = assemble(spec, namespace, values);
    // Preserve fail-fast publication: a Kubernetes List can continue after a
    // failed member, whereas the original shell stopped at its first failure.
    for secret in manifest["items"].as_array().unwrap() {
        apply_secret(secret)?;
    }
    Ok(())
}

/// Validate every input before any mutation, then send only private stdin to kubectl.
pub fn apply(
    catalog: &Catalog,
    stack: &str,
    namespace: &str,
    captured: Option<&str>,
) -> Result<()> {
    validate_namespace(namespace)?;
    let spec = specification();
    let mut mandatory = compiled_requirements(&spec);
    let ids = catalog.required_input_ids(stack)?;
    if ids.is_empty() {
        return Err("Deployment catalog returned no required secrets.".into());
    }
    let mut catalog_names = std::collections::BTreeSet::new();
    for id in ids {
        let name = catalog.public_input_field(&id, "env")?;
        if !name.is_empty() {
            catalog_names.insert(name.clone());
            mandatory.push(name);
        }
    }
    if let Some(captured) = captured {
        let captured: std::collections::BTreeSet<String> = captured
            .lines()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if captured != catalog_names {
            return Err("Deployment catalog required secrets changed after preflight".into());
        }
    }
    apply_with_requirements(&spec, namespace, &mandatory)
}

fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty()
        || namespace.len() > 63
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || namespace.starts_with('-')
        || namespace.ends_with('-')
    {
        return Err("Invalid Kubernetes namespace".into());
    }
    Ok(())
}

fn compiled_requirements(spec: &Value) -> Vec<String> {
    spec["required"].as_array().unwrap().iter()
        .map(|value| value.as_str().unwrap().to_owned()).collect()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapRequirements {
    schema: String,
    stack: String,
    required: Vec<String>,
}

fn validate_bootstrap_requirements(raw: &str, spec: &Value) -> Result<BootstrapRequirements> {
    if raw.is_empty() {
        return Err("This operator was built without the signed Kubernetes bootstrap requirement".into());
    }
    let required: BootstrapRequirements = serde_json::from_str(raw)
        .map_err(|_| "Invalid signed Kubernetes bootstrap requirement".to_owned())?;
    if required.schema != "marty.kubernetes-bootstrap-required/v1"
        || required.stack != "kubernetes-production"
        || !required.required.windows(2).all(|pair| pair[0] < pair[1])
        || !required.required.iter().all(|name| {
            name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                && name.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        })
        || !compiled_requirements(spec).iter().all(|name| required.required.binary_search(name).is_ok())
    {
        return Err("Signed Kubernetes bootstrap requirement differs from the compiled contract".into());
    }
    Ok(required)
}

pub fn bootstrap_contract() -> Result<Value> {
    let spec = specification();
    let required = validate_bootstrap_requirements(BOOTSTRAP_REQUIRED, &spec)?;
    Ok(json!({
        "schema": required.schema,
        "stack": required.stack,
        "required": required.required,
    }))
}

pub fn apply_bootstrap(namespace: &str) -> Result<()> {
    validate_namespace(namespace)?;
    let spec = specification();
    let required = validate_bootstrap_requirements(BOOTSTRAP_REQUIRED, &spec)?;
    apply_with_requirements(&spec, namespace, &required.required)
}

fn apply_with_requirements(spec: &Value, namespace: &str, mandatory: &[String]) -> Result<()> {
    let mut names = input_names(spec);
    names.extend(mandatory.iter().cloned());
    names.sort();
    names.dedup();
    let values: BTreeMap<String, String> = names
        .into_iter()
        .map(|name| resolve(&name).map(|value| (name, value)))
        .collect::<Result<_>>()?;
    publish(spec, namespace, &values, mandatory, |secret| {
        let mut child = Command::new("kubectl")
            .args(["apply", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Could not start kubectl".to_owned())?;
        let written = serde_json::to_writer(child.stdin.as_mut().unwrap(), secret);
        drop(child.stdin.take());
        let status = child
            .wait()
            .map_err(|_| "Could not wait for kubectl".to_owned())?;
        if written.is_err() || !status.success() {
            return Err(
                "Kubernetes secret apply failed (credential-bearing diagnostics suppressed)".into(),
            );
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn values() -> (Value, BTreeMap<String, String>, Vec<String>) {
        let spec = specification();
        let values = input_names(&spec)
            .into_iter()
            .map(|name| {
                let value = format!("synthetic-distinct-credential-for-{name}");
                (name, value)
            })
            .collect();
        let mandatory = spec["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().into())
            .collect();
        (spec, values, mandatory)
    }

    #[test]
    fn standalone_bootstrap_requires_the_signed_roster_and_compiled_inputs() {
        let spec = json!({"required": ["COMPILED_INPUT"]});
        let raw = |required: &[&str]| {
            json!({
                "schema": "marty.kubernetes-bootstrap-required/v1",
                "stack": "kubernetes-production",
                "required": required,
            })
            .to_string()
        };
        let valid = raw(&["COMPILED_INPUT", "LEGACY_INPUT"]);
        let required = validate_bootstrap_requirements(&valid, &spec).unwrap();
        assert_eq!(required.required, ["COMPILED_INPUT", "LEGACY_INPUT"]);
        for invalid in [
            String::new(),
            raw(&["LEGACY_INPUT"]),
            raw(&["COMPILED_INPUT", "COMPILED_INPUT"]),
            raw(&["LEGACY_INPUT", "COMPILED_INPUT"]),
            raw(&[";COMMAND", "COMPILED_INPUT"]),
        ] {
            assert!(validate_bootstrap_requirements(&invalid, &spec).is_err());
        }
    }

    #[test]
    fn contract_matches_the_compiled_catalog_and_every_assembled_secret_mapping() {
        let contract = contract();
        assert_eq!(
            contract,
            json!({
                "schema": "marty.kubernetes-secret-publication/v1",
                "catalog": serde_json::from_str::<Value>(SPEC).unwrap(),
            })
        );
        let (spec, values, _) = values();
        let manifest = assemble(&spec, "marty-prod", &values);
        let declared = contract["catalog"]["secrets"].as_array().unwrap();
        let assembled = manifest["items"].as_array().unwrap();
        assert_eq!(declared.len(), assembled.len());
        for (definition, item) in declared.iter().zip(assembled) {
            assert_eq!(definition["name"], item["metadata"]["name"]);
            let fields = definition["fields"].as_object().unwrap();
            let data = item["stringData"].as_object().unwrap();
            assert_eq!(
                fields.keys().collect::<Vec<_>>(),
                data.keys().collect::<Vec<_>>()
            );
            for (key, field) in fields {
                if let Some(name) = field["env"].as_str() {
                    assert_eq!(data[key], values[name]);
                }
            }
        }
        assert!(!serde_json::to_string(&contract)
            .unwrap()
            .contains("synthetic-distinct-credential"));
    }

    #[test]
    fn notification_secrets_publish_the_required_certificate_and_kms_mappings() {
        let (spec, mut values, mandatory) = values();
        values.insert(
            "NOTIFICATION_WORKLOAD_SERVER_CERT".into(),
            "notification-certificate-line-1\nnotification-certificate-line-2".into(),
        );
        values.insert(
            "MARTY_WORKLOAD_IDENTITY_CA_CERT".into(),
            "workload-ca-line-1\nworkload-ca-line-2".into(),
        );
        let mut published = BTreeMap::new();
        publish(&spec, "marty-prod", &values, &mandatory, |secret| {
            published.insert(
                secret["metadata"]["name"].as_str().unwrap().to_owned(),
                secret["stringData"].clone(),
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(
            published["notification-workload-tls"],
            json!({
                "tls.crt": values["NOTIFICATION_WORKLOAD_SERVER_CERT"],
                "ca.crt": values["MARTY_WORKLOAD_IDENTITY_CA_CERT"],
            })
        );
        assert_eq!(
            published["notification-tls-kms"],
            json!({
                "token": values["NOTIFICATION_TLS_KMS_TOKEN"],
                "ca.crt": values["OPENBAO_TLS_CA_CERT"],
            })
        );
        let input_catalog: Value = serde_json::from_str(include_str!(concat!(
            env!("MARTY_OPERATOR_TEST_PRODUCT_REPO"),
            "/deploy-config/catalog/secrets.json"
        )))
        .unwrap();
        for (id, name) in [
            (
                "notification_workload_server_cert",
                "NOTIFICATION_WORKLOAD_SERVER_CERT",
            ),
            ("notification_tls_kms_token", "NOTIFICATION_TLS_KMS_TOKEN"),
        ] {
            assert!(mandatory.contains(&name.to_owned()));
            assert_eq!(input_catalog["secrets"][id]["env"], name);
            assert_eq!(
                input_catalog["secrets"][id]["required_for"],
                json!(["selfhost-production", "kubernetes-production"])
            );
        }
    }

    #[test]
    fn invalid_notification_inputs_refuse_before_any_secret_mutation() {
        let (spec, values, mandatory) = values();
        for name in [
            "NOTIFICATION_WORKLOAD_SERVER_CERT",
            "NOTIFICATION_TLS_KMS_TOKEN",
        ] {
            for invalid_value in ["", "CHANGE_ME", "replace-me-notification"] {
                let mut invalid = values.clone();
                invalid.insert(name.into(), invalid_value.into());
                let mut mutations = 0;
                let error = publish(&spec, "marty-prod", &invalid, &mandatory, |_| {
                    mutations += 1;
                    Ok(())
                })
                .unwrap_err();
                assert_eq!(mutations, 0, "{name}");
                assert!(error.contains(name));
                assert!(!error.contains("synthetic-distinct-credential"));
                assert!(!error.contains("replace-me-notification"));
            }
        }
    }

    #[test]
    fn publication_stops_at_first_failed_secret() {
        let (spec, values, mandatory) = values();
        let mut names = Vec::new();
        let error = publish(&spec, "marty-prod", &values, &mandatory, |secret| {
            names.push(secret["metadata"]["name"].as_str().unwrap().to_owned());
            if names.len() == 2 {
                Err("publication refused".into())
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(error, "publication refused");
        assert_eq!(names, ["marty-secrets", "keycloak-kms"]);
    }

    #[test]
    fn preserved_secret_schema_and_custody() {
        let (spec, values, mandatory) = values();
        validate(&values, &mandatory).unwrap();
        let manifest = assemble(&spec, "marty-prod", &values);
        assert_eq!(manifest["items"].as_array().unwrap().len(), 36);
        let items = manifest["items"].as_array().unwrap();
        let main = &items
            .iter()
            .find(|v| v["metadata"]["name"] == "marty-secrets")
            .unwrap()["stringData"];
        assert_eq!(
            main["SIGNING_KEYS_INTERNAL_API_KEY"],
            values["ISSUANCE_API_KEY"]
        );
        assert_eq!(
            main["DATABASE_URL"],
            format!(
                "postgresql+asyncpg://marty:{}@postgres:5432/marty",
                values["MARTY_DB_PASSWORD"]
            )
        );
        assert_eq!(
            items
                .iter()
                .find(|v| v["metadata"]["name"] == "keycloak-kms")
                .unwrap()["stringData"]
                .as_object()
                .unwrap()
                .len(),
            8
        );
        for item in items {
            assert!(!item["stringData"]
                .as_object()
                .unwrap()
                .keys()
                .any(|name| name.contains("PRIVATE_KEY") || name == "tls.key"));
        }
    }

    #[test]
    fn uri_templates_encode_password_bytes_without_changing_scalar_secrets() {
        for (password, encoded) in [
            ("literal%40%2F", "literal%2540%252F"),
            (
                "reserved@:/?#[]'\\$`\n",
                "reserved%40%3A%2F%3F%23%5B%5D%27%5C%24%60%0A",
            ),
            ("customer-é-東京", "customer-%C3%A9-%E6%9D%B1%E4%BA%AC"),
            ("Unreserved-._~0123", "Unreserved-._~0123"),
        ] {
            let (spec, mut values, _) = values();
            values.insert("MARTY_DB_PASSWORD".into(), password.into());
            values.insert("RABBITMQ_PASSWORD".into(), password.into());
            let manifest = assemble(&spec, "marty-prod", &values);
            let main = &manifest["items"][0]["stringData"];
            assert_eq!(main["MARTY_DB_PASSWORD"], password);
            assert_eq!(main["RABBITMQ_PASSWORD"], password);
            for (field, scheme, suffix) in [
                ("DATABASE_URL", "postgresql+asyncpg", "postgres:5432/marty"),
                ("DATABASE_SYNC_URL", "postgresql", "postgres:5432/marty"),
                ("RABBITMQ_URL", "amqp", "rabbitmq:5672/"),
            ] {
                assert_eq!(main[field], format!("{scheme}://marty:{encoded}@{suffix}"));
            }
            assert_eq!(main["KEYCLOAK_DB_PASSWORD"], values["KEYCLOAK_DB_PASSWORD"]);
        }
    }
    #[test]
    fn rejects_each_missing_required_value_and_all_grant_collisions_without_disclosure() {
        let (_, values, mandatory) = values();
        for name in &mandatory {
            let mut invalid = values.clone();
            invalid.insert(name.clone(), "CHANGE_ME".into());
            assert!(validate(&invalid, &mandatory).is_err(), "{name}");
        }
        for name in ["GATEWAY_SIGN_GRANT_MINT_TOKEN", "OPENBAO_SERVICE_TOKEN"] {
            let mut invalid = values.clone();
            invalid.insert(name.into(), values["FLOW_SIGN_GRANT_MINT_TOKEN"].clone());
            let error = validate(&invalid, &mandatory).unwrap_err();
            assert!(!error.contains("synthetic-"));
        }
    }
    #[test]
    fn optional_tunnel_and_multiline_certificates() {
        let (spec, mut values, _) = values();
        values.insert("CLOUDFLARE_TUNNEL_TOKEN".into(), "replace-me".into());
        values.insert("KEYCLOAK_MASTER_RS256_CERT".into(), "first\nsecond".into());
        let manifest = assemble(&spec, "marty-prod", &values);
        assert_eq!(manifest["items"].as_array().unwrap().len(), 35);
        assert_eq!(
            manifest["items"][1]["stringData"]["keycloak-master-rs256.crt"],
            "first\nsecond"
        );
    }
}
