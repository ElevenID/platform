//! Shared installer and service validation of Passport tenant keyring JSON.

use std::{collections::BTreeMap, fmt};

use mmf_core::constant_time_secret_eq;
use serde::de::{MapAccess, Visitor};

#[derive(Clone, Eq, PartialEq)]
pub struct PassportTenantKeyring {
    keys: BTreeMap<String, Box<str>>,
}

impl fmt::Debug for PassportTenantKeyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PassportTenantKeyring")
            .field("tenant_count", &self.keys.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KeyringError {
    #[error("passport tenant key configuration is invalid")]
    InvalidJson,
    #[error("passport tenant key configuration has no tenants")]
    Empty,
    #[error("passport tenant key configuration has a duplicate organization")]
    DuplicateOrganization,
    #[error("passport tenant key configuration has a duplicate API key")]
    DuplicateKey,
    #[error("passport tenant key configuration has an invalid organization")]
    InvalidOrganization,
    #[error("passport tenant key configuration has a weak or invalid API key")]
    InvalidKey,
}

impl PassportTenantKeyring {
    pub fn from_json(value: &str) -> Result<Self, KeyringError> {
        let pairs = parse_pairs(value)?;
        if pairs.is_empty() {
            return Err(KeyringError::Empty);
        }
        let mut keys: BTreeMap<String, Box<str>> = BTreeMap::new();
        for (organization, key) in pairs {
            if !valid_organization(&organization) {
                return Err(KeyringError::InvalidOrganization);
            }
            if !valid_key(&key) {
                return Err(KeyringError::InvalidKey);
            }
            if keys
                .values()
                .any(|existing| constant_time_secret_eq(existing.as_bytes(), key.as_bytes()))
            {
                return Err(KeyringError::DuplicateKey);
            }
            keys.insert(organization, key.into_boxed_str());
        }
        Ok(Self { keys })
    }

    #[must_use]
    pub fn key_for(&self, organization_id: &str) -> Option<&str> {
        self.keys.get(organization_id).map(Box::as_ref)
    }
}

/// Organization identifier syntax for Passport tenant configuration.
#[must_use]
pub fn valid_organization(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

/// Secret syntax for Passport tenant and internal credentials.
#[must_use]
pub fn valid_key(value: &str) -> bool {
    value.len() >= 32 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn parse_pairs(value: &str) -> Result<Vec<(String, String)>, KeyringError> {
    struct UniquePairs;
    impl<'de> Visitor<'de> for UniquePairs {
        type Value = Vec<(String, String)>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a JSON object of organization IDs to API keys")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut result = Vec::new();
            while let Some((organization, key)) = map.next_entry::<String, String>()? {
                if result
                    .iter()
                    .any(|(existing, _): &(String, String)| existing == &organization)
                {
                    return Err(serde::de::Error::custom("duplicate organization"));
                }
                result.push((organization, key));
            }
            Ok(result)
        }
    }

    struct UniqueMap(Vec<(String, String)>);
    impl<'de> serde::Deserialize<'de> for UniqueMap {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_map(UniquePairs).map(Self)
        }
    }

    let parsed = serde_json::from_str::<UniqueMap>(value).map_err(|error| {
        if error.to_string().contains("duplicate organization") {
            KeyringError::DuplicateOrganization
        } else {
            KeyringError::InvalidJson
        }
    })?;
    Ok(parsed.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn valid_configuration_looks_up_exact_tenants_and_redacts_secrets() {
        let ring = PassportTenantKeyring::from_json(&format!(r#"{{"org-a":"{A}","org:b":"{B}"}}"#))
            .unwrap();
        assert_eq!(ring.key_for("org-a"), Some(A));
        assert_eq!(ring.key_for("org:b"), Some(B));
        assert_eq!(ring.key_for("ORG-A"), None);
        assert_eq!(
            format!("{ring:?}"),
            "PassportTenantKeyring { tenant_count: 2 }"
        );
    }

    #[test]
    fn keyring_rejects_ambiguous_or_weak_secrets() {
        for (value, expected) in [
            ("{}".to_owned(), KeyringError::Empty),
            ("[]".to_owned(), KeyringError::InvalidJson),
            (
                format!(r#"{{"org-a":"{A}"}} true"#),
                KeyringError::InvalidJson,
            ),
            (
                format!(r#"{{"org-a":"{A}","org-\u0061":"{B}"}}"#),
                KeyringError::DuplicateOrganization,
            ),
            (
                format!("{{\"org-a\":\"{A}\",\"org-a\":\"{B}\"}}"),
                KeyringError::DuplicateOrganization,
            ),
            (
                format!("{{\"org-a\":\"{A}\",\"org-b\":\"{A}\"}}"),
                KeyringError::DuplicateKey,
            ),
            ("{\"org-a\":\"short\"}".to_owned(), KeyringError::InvalidKey),
            (
                format!("{{\"org a\":\"{A}\"}}"),
                KeyringError::InvalidOrganization,
            ),
        ] {
            assert_eq!(
                PassportTenantKeyring::from_json(&value).unwrap_err(),
                expected
            );
        }
    }
}
