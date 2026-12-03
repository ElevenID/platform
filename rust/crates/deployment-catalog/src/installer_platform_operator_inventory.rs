use super::{Result, PLATFORM_REPOSITORY};
use serde_json::{Map, Value};

const AMD64: &str = "marty-deploy-linux-amd64";
pub(super) const ARM64: &str = "marty-deploy-linux-arm64";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Version {
    V1,
    V2,
}

impl Version {
    fn schema(self) -> &'static str {
        match self {
            Self::V1 => "elevenid.platform-operator-inventory/v1",
            Self::V2 => "elevenid.platform-operator-inventory/v2",
        }
    }

    pub(super) fn from_inventory(bytes: &[u8]) -> Result<Self> {
        let inventory = crate::installer_json::decode(bytes)
            .map_err(|_| "invalid platform operator inventory")?;
        match inventory.get("schema").and_then(Value::as_str) {
            Some(schema) if schema == Self::V1.schema() => Ok(Self::V1),
            Some(schema) if schema == Self::V2.schema() => Ok(Self::V2),
            _ => Err("unsupported platform operator inventory version".into()),
        }
    }
}

pub(super) struct Selection<'a> {
    pub source: &'a str,
    pub tag: &'a str,
    pub run: u64,
    pub attempt: u64,
    pub product_digest: &'a str,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    schema: String,
    repository: String,
    source_sha: String,
    release_tag: String,
    build_run_id: u64,
    build_run_attempt: u64,
    product_inputs_sha256: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Asset {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

impl Asset {
    fn require_name_and_digest(&self, name: &str) -> Result<()> {
        if self.name != name
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(
                "platform operator asset identity differs from the selected platform".into(),
            );
        }
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DualRoster {
    #[serde(rename = "linux/amd64")]
    amd64: Asset,
    #[serde(rename = "linux/arm64")]
    arm64: Asset,
}

pub(super) struct Operators {
    pub amd64: Asset,
    pub arm64: Option<Asset>,
}

fn field<T: serde::de::DeserializeOwned>(value: &mut Map<String, Value>, name: &str) -> Result<T> {
    serde_json::from_value(
        value
            .remove(name)
            .ok_or("missing platform operator inventory field")?,
    )
    .map_err(|_| "invalid platform operator inventory field".into())
}

pub(super) fn parse(bytes: &[u8], version: Version, selected: Selection<'_>) -> Result<Operators> {
    let Value::Object(mut value) =
        crate::installer_json::decode(bytes).map_err(|_| "invalid platform operator inventory")?
    else {
        return Err("invalid platform operator inventory".into());
    };
    let operators = match version {
        Version::V1 => {
            if field::<String>(&mut value, "platform")? != "linux/amd64" {
                return Err("legacy platform operator inventory must select linux/amd64".into());
            }
            Operators {
                amd64: field(&mut value, "operator")?,
                arm64: None,
            }
        }
        Version::V2 => {
            let roster: DualRoster = field(&mut value, "operators")?;
            Operators {
                amd64: roster.amd64,
                arm64: Some(roster.arm64),
            }
        }
    };
    let identity: Identity = serde_json::from_value(Value::Object(value))
        .map_err(|_| "invalid platform operator inventory identity")?;
    if identity.schema != version.schema()
        || identity.repository != PLATFORM_REPOSITORY
        || identity.source_sha != selected.source
        || identity.release_tag != selected.tag
        || identity.build_run_id != selected.run
        || identity.build_run_attempt != selected.attempt
        || identity.product_inputs_sha256 != selected.product_digest
    {
        return Err("platform operator inventory differs from the selected release".into());
    }
    operators.amd64.require_name_and_digest(AMD64)?;
    if let Some(arm64) = &operators.arm64 {
        arm64.require_name_and_digest(ARM64)?;
    }
    Ok(operators)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SOURCE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn selection() -> Selection<'static> {
        Selection {
            source: SOURCE,
            tag: "v0.1.3",
            run: 41,
            attempt: 2,
            product_digest: DIGEST,
        }
    }

    fn fixture(version: Version) -> Value {
        let mut record = json!({
            "schema": version.schema(), "repository": PLATFORM_REPOSITORY,
            "source_sha": SOURCE, "release_tag": "v0.1.3", "build_run_id": 41,
            "build_run_attempt": 2, "product_inputs_sha256": DIGEST,
        });
        let amd64 = json!({"name": AMD64, "size": 17, "sha256": "c".repeat(64)});
        match version {
            Version::V1 => {
                record["platform"] = json!("linux/amd64");
                record["operator"] = amd64;
            }
            Version::V2 => {
                record["operators"] = json!({
                    "linux/amd64": amd64,
                    "linux/arm64": {"name": ARM64, "size": 23, "sha256": "d".repeat(64)},
                });
            }
        }
        record
    }

    #[test]
    fn original_and_dual_inventories_require_the_selected_version() {
        let legacy = fixture(Version::V1).to_string();
        let original = parse(legacy.as_bytes(), Version::V1, selection()).unwrap();
        assert_eq!(original.amd64.name, AMD64);
        assert!(original.arm64.is_none());
        assert!(parse(legacy.as_bytes(), Version::V2, selection()).is_err());

        let dual = fixture(Version::V2).to_string();
        let pair = parse(dual.as_bytes(), Version::V2, selection()).unwrap();
        assert_eq!(pair.amd64.name, AMD64);
        assert_eq!(pair.arm64.unwrap().name, ARM64);
        assert!(parse(dual.as_bytes(), Version::V1, selection()).is_err());
    }

    #[test]
    fn dual_inventory_rejects_wrong_roster_or_invocation() {
        let expected = fixture(Version::V2);
        let mut missing = expected.clone();
        missing["operators"]
            .as_object_mut()
            .unwrap()
            .remove("linux/arm64");
        let mut swapped = expected.clone();
        swapped["operators"]["linux/arm64"] = expected["operators"]["linux/amd64"].clone();
        let mut extra = expected.clone();
        extra["operators"]["linux/riscv64"] = expected["operators"]["linux/amd64"].clone();
        let mut foreign = expected.clone();
        foreign["build_run_attempt"] = json!(3);
        let mut wrong_size = expected.clone();
        wrong_size["operators"]["linux/arm64"]["size"] = json!(true);
        let mut mixed = expected.clone();
        mixed["operator"] = Value::Null;
        for rejected in [missing, swapped, extra, foreign, wrong_size, mixed] {
            assert!(parse(rejected.to_string().as_bytes(), Version::V2, selection()).is_err());
        }
    }

    #[test]
    fn dual_inventory_rejects_duplicate_platform_entries() {
        let pair = fixture(Version::V2).to_string();
        let duplicate = pair.replacen(
            r#""linux/arm64":"#,
            r#""linux/arm64":null,"linux/arm64":"#,
            1,
        );
        assert_ne!(pair, duplicate);
        assert!(parse(duplicate.as_bytes(), Version::V2, selection()).is_err());
    }
}
