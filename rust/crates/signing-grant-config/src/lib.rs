//! Validates deployment-owned bindings from signing origins to AWS KMS keys.

use std::{collections::BTreeSet, fs::File, io::Read as _, path::Path};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningOrigin {
    GatewayService,
    GatewayIssuerDid,
    FlowWalletRequest,
    FlowDemoHolder,
    IssuanceCredential,
    IssuancePassport,
    DelegatedDecision,
}

impl SigningOrigin {
    pub const ALL: [Self; 7] = [
        Self::GatewayService,
        Self::GatewayIssuerDid,
        Self::FlowWalletRequest,
        Self::FlowDemoHolder,
        Self::IssuanceCredential,
        Self::IssuancePassport,
        Self::DelegatedDecision,
    ];

    /// Existing deployments do not acquire receipt signing authority by default.
    pub const DEFAULT: [Self; 6] = [
        Self::GatewayService,
        Self::GatewayIssuerDid,
        Self::FlowWalletRequest,
        Self::FlowDemoHolder,
        Self::IssuanceCredential,
        Self::IssuancePassport,
    ];

    pub const fn transit_key_name(self) -> &'static str {
        match self {
            Self::GatewayService => "marty-sign-grant-gateway-service-v1",
            Self::GatewayIssuerDid => "marty-sign-grant-gateway-issuer-did-v1",
            Self::FlowWalletRequest => "marty-sign-grant-flow-wallet-v1",
            Self::FlowDemoHolder => "marty-sign-grant-flow-demo-holder-v1",
            Self::IssuanceCredential => "marty-sign-grant-issuance-credential-v1",
            Self::IssuancePassport => "marty-sign-grant-issuance-passport-v1",
            Self::DelegatedDecision => "marty-sign-grant-delegated-decision-v1",
        }
    }
}

const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const AWS_SCHEMA: &str = "marty.aws-signing-grant-authorities/v1";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsGrantConfiguration {
    schema: String,
    region: String,
    keys: AwsOriginKeys,
}

// A closed struct rejects duplicate/unknown origin fields during decoding.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AwsOriginKeys {
    gateway_service: String,
    gateway_issuer_did: String,
    flow_wallet_request: String,
    #[serde(default)]
    flow_demo_holder: Option<String>,
    issuance_credential: String,
    issuance_passport: String,
    #[serde(default)]
    delegated_decision: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("invalid AWS signing grant configuration")]
pub struct InvalidGrantConfiguration;

impl AwsGrantConfiguration {
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidGrantConfiguration> {
        if bytes.len() > MAX_CONFIG_BYTES as usize {
            return Err(InvalidGrantConfiguration);
        }
        let config: Self = serde_json::from_slice(bytes).map_err(|_| InvalidGrantConfiguration)?;
        if config.schema != AWS_SCHEMA {
            return Err(InvalidGrantConfiguration);
        }
        let mut unique = BTreeSet::new();
        for origin in SigningOrigin::ALL {
            let Some(key) = config.key_arn(origin) else {
                continue;
            };
            mmf_aws_kms::validate_key_arn(key, &config.region)
                .map_err(|_| InvalidGrantConfiguration)?;
            if !unique.insert(key) {
                return Err(InvalidGrantConfiguration);
            }
        }
        Ok(config)
    }

    pub fn read(path: &Path) -> Result<Self, InvalidGrantConfiguration> {
        if !path.is_absolute() {
            return Err(InvalidGrantConfiguration);
        }
        let file = File::open(path).map_err(|_| InvalidGrantConfiguration)?;
        let metadata = file.metadata().map_err(|_| InvalidGrantConfiguration)?;
        if !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES {
            return Err(InvalidGrantConfiguration);
        }
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| InvalidGrantConfiguration)?;
        Self::decode(&bytes)
    }

    pub fn key_arn(&self, origin: SigningOrigin) -> Option<&str> {
        match origin {
            SigningOrigin::GatewayService => Some(&self.keys.gateway_service),
            SigningOrigin::GatewayIssuerDid => Some(&self.keys.gateway_issuer_did),
            SigningOrigin::FlowWalletRequest => Some(&self.keys.flow_wallet_request),
            SigningOrigin::FlowDemoHolder => self.keys.flow_demo_holder.as_deref(),
            SigningOrigin::IssuanceCredential => Some(&self.keys.issuance_credential),
            SigningOrigin::IssuancePassport => Some(&self.keys.issuance_passport),
            SigningOrigin::DelegatedDecision => self.keys.delegated_decision.as_deref(),
        }
    }

    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn config() -> Value {
        let keys: serde_json::Map<String, Value> = SigningOrigin::ALL
            .into_iter()
            .enumerate()
            .map(|(index, origin)| {
                let name = serde_json::to_value(origin)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned();
                (
                    name,
                    json!(format!(
                        "arn:aws:kms:us-east-2:111122223333:key/key-{index}"
                    )),
                )
            })
            .collect();
        json!({"schema": AWS_SCHEMA, "region":"us-east-2", "keys":keys})
    }

    fn decode(value: &Value) -> Result<AwsGrantConfiguration, InvalidGrantConfiguration> {
        AwsGrantConfiguration::decode(&serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn configured_origins_need_distinct_immutable_regional_keys() {
        let value = config();
        assert!(decode(&value).is_ok());
        let mut changed = value.clone();
        changed["keys"]["flow_wallet_request"] = changed["keys"]["gateway_service"].clone();
        assert!(decode(&changed).is_err());
        let mut changed = value.clone();
        changed["keys"]
            .as_object_mut()
            .unwrap()
            .remove("issuance_passport");
        assert!(decode(&changed).is_err());
        for invalid in [
            "arn:aws:kms:us-east-2:111122223333:alias/movable",
            "arn:aws:kms:us-west-2:111122223333:key/wrong-region",
            "not-an-arn",
        ] {
            let mut changed = value.clone();
            changed["keys"]["gateway_service"] = json!(invalid);
            assert!(decode(&changed).is_err());
        }
        let mut changed = value;
        changed["auth_reference"] = json!("never-accepted");
        assert!(decode(&changed).is_err());
    }

    #[test]
    fn demo_holder_is_optional_and_cannot_reuse_an_existing_authority() {
        let mut legacy = config();
        legacy["keys"]
            .as_object_mut()
            .unwrap()
            .remove("flow_demo_holder");
        let decoded = decode(&legacy).unwrap();
        assert!(decoded.key_arn(SigningOrigin::FlowDemoHolder).is_none());
        assert!(decoded.key_arn(SigningOrigin::FlowWalletRequest).is_some());
        let mut duplicated = config();
        duplicated["keys"]["flow_demo_holder"] = duplicated["keys"]["flow_wallet_request"].clone();
        assert!(decode(&duplicated).is_err());
        for invalid in [
            "",
            "arn:aws:kms:us-west-2:111122223333:key/wrong-region",
            "not-an-arn",
        ] {
            let mut value = config();
            value["keys"]["flow_demo_holder"] = json!(invalid);
            assert!(decode(&value).is_err());
        }
    }

    #[test]
    fn receipt_origin_is_optional_distinct_and_never_borrows_an_existing_key() {
        let mut legacy = config();
        legacy["keys"]
            .as_object_mut()
            .unwrap()
            .remove("delegated_decision");
        let decoded = decode(&legacy).unwrap();
        assert!(decoded.key_arn(SigningOrigin::DelegatedDecision).is_none());
        assert!(decoded.key_arn(SigningOrigin::GatewayService).is_some());
        let mut duplicate = config();
        duplicate["keys"]["delegated_decision"] = duplicate["keys"]["gateway_service"].clone();
        assert!(decode(&duplicate).is_err());
        let selected = decode(&config()).unwrap();
        assert!(selected.key_arn(SigningOrigin::DelegatedDecision).is_some());
    }

    #[test]
    fn unknown_and_duplicate_origin_fields_are_rejected() {
        let value = config();
        let mut changed = value.clone();
        changed["keys"]["other_origin"] = json!("unused");
        assert!(decode(&changed).is_err());
        let bytes = serde_json::to_string(&value).unwrap();
        let duplicate = bytes.replacen(
            "\"gateway_service\":",
            "\"gateway_service\":\"arn:aws:kms:us-east-2:111122223333:key/other\",\"gateway_service\":",
            1,
        );
        assert!(AwsGrantConfiguration::decode(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn file_and_byte_decoding_require_the_exact_schema_and_size_bound() {
        let mut changed = config();
        changed["schema"] = json!("marty.aws-signing-grant-authorities/v2");
        assert!(decode(&changed).is_err());
        let mut bytes = serde_json::to_vec(&config()).unwrap();
        bytes.resize(MAX_CONFIG_BYTES as usize, b' ');
        let parsed = AwsGrantConfiguration::decode(&bytes).unwrap();
        assert_eq!(parsed.region(), "us-east-2");
        bytes.push(b' ');
        assert!(AwsGrantConfiguration::decode(&bytes).is_err());
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(AwsGrantConfiguration::read(Path::new("relative.json")).is_err());
        assert!(AwsGrantConfiguration::read(file.path().parent().unwrap()).is_err());
        std::fs::write(file.path(), &bytes).unwrap();
        assert!(AwsGrantConfiguration::read(file.path()).is_err());
        bytes.pop();
        std::fs::write(file.path(), &bytes).unwrap();
        let parsed = AwsGrantConfiguration::read(file.path()).unwrap();
        assert_eq!(parsed.region(), "us-east-2");
    }
}
