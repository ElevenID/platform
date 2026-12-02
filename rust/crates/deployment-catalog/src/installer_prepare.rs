//! Execute the authenticated release download/extraction stage. No Docker or
//! remote provisioning occurs here. Caller exclusively owns private staging,
//! retains it on error, and persists returned evidence before runtime mutation.
//! The caller passes the same VerificationTools transaction used for selection:
//! repeated authentication rechecks exact bytes and policy without rerunning
//! standard verifiers for an unchanged successful subject. Admission and all
//! content, operator, channel and expiry bindings below remain independent.
#![cfg(target_os = "linux")]

use crate::{
    installer_artifacts,
    installer_bundle::{validate_bundle, ValidatedBundle},
    installer_fetch::GitHubReleaseFetcher,
    installer_release::{self as release, Channel, Inventory},
    installer_verify::{check_private_asset, read_private_record, VerificationTools},
};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const PLATFORM_PRODUCT_PAYLOADS: [&str; 2] = [
    "prepared-selfhost-images.json",
    "prepared-selfhost-bundle.zip",
];

pub struct PreparedRelease {
    pub inventory: Inventory,
    pub channel: Option<Channel>,
    pub admission_bytes: Vec<u8>,
    pub inventory_bytes: Vec<u8>,
    pub channel_bytes: Option<Vec<u8>>,
    pub bundle: PathBuf,
}

async fn sidecars(
    fetcher: &GitHubReleaseFetcher,
    tag: &str,
    name: &str,
    directory: &Path,
) -> Result<(), String> {
    for suffix in [".sigstore.json", ".provenance.jsonl"] {
        let asset = format!("{name}{suffix}");
        fetcher
            .fetch_sidecar(tag, &asset, &directory.join(&asset))
            .await?;
    }
    Ok(())
}

async fn fetch_verified_payloads(
    fetcher: &GitHubReleaseFetcher,
    tools: &VerificationTools,
    download_dir: &Path,
    inventory: &Inventory,
    workflow: &str,
    source: &str,
) -> Result<PathBuf, String> {
    for name in [
        "install.sh",
        "prepared-selfhost-images.json",
        "prepared-selfhost-bundle.zip",
    ] {
        let path = fetch_payload(fetcher, download_dir, inventory, name).await?;
        let hash = tools.verify_application_asset(
            &path,
            &inventory.repository,
            workflow,
            source,
            inventory.build_run_id,
            inventory.build_run_attempt,
        )?;
        if hash != inventory.artifact(name)?.sha256 {
            return Err("verified artifact differs from signed inventory".into());
        }
    }
    extract_payload(download_dir, inventory)
}

async fn fetch_payload(
    fetcher: &GitHubReleaseFetcher,
    directory: &Path,
    inventory: &Inventory,
    name: &str,
) -> Result<PathBuf, String> {
    let artifact = inventory.artifact(name)?;
    let path = directory.join(name);
    fetcher
        .fetch_verified(
            &inventory.release_tag,
            name,
            &path,
            artifact.size,
            &artifact.sha256,
        )
        .await?;
    sidecars(fetcher, &inventory.release_tag, name, directory).await?;
    Ok(path)
}

fn extract_payload(directory: &Path, inventory: &Inventory) -> Result<PathBuf, String> {
    installer_artifacts::extract_bundle(
        &directory.join("prepared-selfhost-bundle.zip"),
        &directory.join("extracted"),
        &inventory.artifact("prepared-selfhost-bundle.zip")?.sha256,
    )
}

/// Exercise the same ingress renderer used by managed Platform provisioning.
pub(crate) fn validate_platform_ingress(bundle: &Path) -> Result<(), String> {
    let template = crate::installer_tls_outputs::bundle_text(
        bundle,
        "docker/nginx-selfhost.prod.conf.template",
        131072,
    )?;
    crate::installer_ingress_config::render(&template, "https://localhost:18443")
        .map(|_| ())
        .map_err(|error| format!("platform product cannot render managed ingress: {error}"))
}

/// Download only the product payloads chosen by the authenticated application inventory.
pub(crate) async fn prepare_platform_product(
    inventory: &Inventory,
    tools: &VerificationTools,
    directory: &Path,
) -> Result<ValidatedBundle, String> {
    let fetcher = GitHubReleaseFetcher::for_product(&inventory.repository)?;
    for name in PLATFORM_PRODUCT_PAYLOADS {
        fetch_payload(&fetcher, directory, inventory, name).await?;
    }
    validate_downloaded_platform_product(inventory, tools, directory)
}

fn validate_downloaded_platform_product(
    inventory: &Inventory,
    tools: &VerificationTools,
    directory: &Path,
) -> Result<ValidatedBundle, String> {
    verify_platform_payloads(inventory, tools, directory)?;
    extract_payload(directory, inventory)?;
    platform_bundle_observation(inventory, directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, os::unix::fs::PermissionsExt};

    #[test]
    #[ignore = "requires the CI qualification step's authenticated immutable release and pinned tools"]
    fn authentic_application_bundle_prepares_without_runtime() {
        let assets = PathBuf::from(env::var_os("MARTY_OPERATOR_TEST_RELEASE_ASSETS").unwrap());
        let receipt = PathBuf::from(env::var_os("MARTY_OPERATOR_PRODUCT_INPUTS_DIR").unwrap());
        let digest = env::var("MARTY_OPERATOR_PRODUCT_INPUTS_SHA256").unwrap();
        let gh = PathBuf::from(env::var_os("MARTY_OPERATOR_TEST_GH").unwrap());
        let stage = PathBuf::from(env::var_os("MARTY_OPERATOR_TEST_VERIFIER_STAGE").unwrap());
        let tools = VerificationTools::new(&stage, &gh).unwrap();
        let inventory_path = assets.join("installer-inventory.json");
        let inventory_bytes = read_private_record(&inventory_path).unwrap();
        let inventory = release::bind_operator_product(
            &fs::read(receipt.join("operator-product-inputs.json")).unwrap(),
            &digest,
            &inventory_bytes,
        )
        .unwrap();
        assert_eq!(
            tools
                .verify_product_asset(&inventory_path, &inventory)
                .unwrap(),
            release::sha256(&inventory_bytes)
        );
        let output = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&stage)
            .unwrap();
        for payload in PLATFORM_PRODUCT_PAYLOADS {
            for suffix in ["", ".sigstore.json", ".provenance.jsonl"] {
                let name = format!("{payload}{suffix}");
                fs::copy(assets.join(&name), output.path().join(&name)).unwrap();
            }
        }
        let observation =
            validate_downloaded_platform_product(&inventory, &tools, output.path()).unwrap();
        let retained = platform_bundle_observation(&inventory, output.path()).unwrap();
        if inventory.release_tag == "v1.1.292" {
            let bundle = output.path().join("extracted/selfhost-prepared");
            assert_eq!(
                validate_platform_ingress(&bundle).unwrap_err(),
                "platform product cannot render managed ingress: installer ingress template or origin differs from the reviewed contract"
            );
        }
        assert_eq!(
            serde_json::to_value(observation).unwrap(),
            serde_json::to_value(&retained).unwrap()
        );
        assert_eq!(
            serde_json::to_value(retained).unwrap()["runtime_observed"],
            false
        );
    }
}

pub(crate) fn verify_platform_payloads(
    inventory: &Inventory,
    tools: &VerificationTools,
    directory: &Path,
) -> Result<(), String> {
    for name in PLATFORM_PRODUCT_PAYLOADS {
        let artifact = inventory.artifact(name)?;
        let path = directory.join(name);
        check_private_asset(&path, &artifact.sha256, artifact.size)?;
        if tools.verify_product_asset(&path, inventory)? != artifact.sha256 {
            return Err("platform product payload differs from signed inventory".into());
        }
    }
    Ok(())
}

pub(crate) fn platform_bundle_observation(
    inventory: &Inventory,
    directory: &Path,
) -> Result<ValidatedBundle, String> {
    let lock = read_private_record(&directory.join("prepared-selfhost-images.json"))?;
    validate_bundle(
        &directory.join("extracted/selfhost-prepared"),
        inventory,
        &lock,
    )
}

/// Test-only nightly acquisition. The signed inventory proves producer and
/// payload identities; it grants neither consumer admission nor Ready status.
pub async fn prepare_candidate_test(
    inventory_path: &Path,
    tools: &VerificationTools,
    download_dir: &Path,
    expected_source: &str,
    expected_version: &str,
    operator_sha: &str,
) -> Result<PreparedRelease, String> {
    if !expected_version.contains("-nightly.") {
        return Err("candidate testing requires a nightly release".into());
    }
    let inventory_bytes = read_private_record(inventory_path)?;
    let inventory = release::parse_nightly_inventory(&inventory_bytes)?;
    if inventory.source_sha != expected_source
        || inventory.release_tag != expected_version
        || inventory.artifact("marty-deploy-linux-amd64")?.sha256 != operator_sha
    {
        return Err("candidate inventory differs from running operator".into());
    }
    let workflow = release::build_workflow(expected_version)?;
    let digest = tools.verify_application_asset(
        inventory_path,
        &inventory.repository,
        workflow,
        expected_source,
        inventory.build_run_id,
        inventory.build_run_attempt,
    )?;
    if digest != release::sha256(&inventory_bytes) {
        return Err("candidate inventory changed during verification".into());
    }
    let fetcher = GitHubReleaseFetcher::for_product(&inventory.repository)?;
    let bundle = fetch_verified_payloads(
        &fetcher,
        tools,
        download_dir,
        &inventory,
        workflow,
        expected_source,
    )
    .await?;
    Ok(PreparedRelease {
        inventory,
        channel: None,
        admission_bytes: Vec::new(),
        inventory_bytes,
        channel_bytes: None,
        bundle,
    })
}

/// expected_source/version MUST come from the running binary's embedded build
/// identity; operator_sha MUST be the hash of that executable, not CLI input.
/// download_dir is a new private staging directory, never an existing install.
pub async fn prepare_release(
    admission_path: &Path,
    selected_channel: Option<(&str, &Path)>,
    tools: &VerificationTools,
    download_dir: &Path,
    expected_source: &str,
    expected_version: &str,
    operator_sha: &str,
) -> Result<PreparedRelease, String> {
    let admission_bytes = read_private_record(admission_path)?;
    let admission = release::parse_admission(&admission_bytes)?;
    if admission.source_sha != expected_source || admission.release_tag != expected_version {
        return Err("release differs from running operator build".into());
    }
    let admission_digest = tools.verify_application_asset(
        admission_path,
        &admission.repository,
        release::PROMOTION_WORKFLOW,
        &admission.promotion_source_sha,
        admission.promotion_run_id,
        admission.promotion_run_attempt,
    )?;
    if admission_digest != release::sha256(&admission_bytes) {
        return Err("admission changed during verification".into());
    }
    let (channel, channel_bytes) = if let Some((name, path)) = selected_channel {
        let bytes = read_private_record(path)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "host clock invalid")?
            .as_secs();
        let channel = release::bind_channel(&bytes, &admission_bytes, name, now)?;
        let channel_digest = tools.verify_application_asset(
            path,
            &channel.repository,
            release::PROMOTION_WORKFLOW,
            &channel.promotion_source_sha,
            channel.promotion_run_id,
            channel.promotion_run_attempt,
        )?;
        if channel_digest != release::sha256(&bytes) {
            return Err("channel changed during verification".into());
        }
        (Some(channel), Some(bytes))
    } else {
        (None, None)
    };

    let fetcher = GitHubReleaseFetcher::for_product(&admission.repository)?;
    let inventory_path = download_dir.join("installer-inventory.json");
    fetcher
        .fetch_record(
            expected_version,
            "installer-inventory.json",
            &inventory_path,
        )
        .await?;
    sidecars(
        &fetcher,
        expected_version,
        "installer-inventory.json",
        download_dir,
    )
    .await?;
    let workflow = release::build_workflow(expected_version)?;
    let inventory_digest = tools.verify_application_asset(
        &inventory_path,
        &admission.repository,
        workflow,
        expected_source,
        admission.build_run_id,
        admission.build_run_attempt,
    )?;
    let inventory_bytes = read_private_record(&inventory_path)?;
    if inventory_digest != release::sha256(&inventory_bytes) {
        return Err("inventory changed during verification".into());
    }
    let (_, inventory) = release::bind_release(
        &admission_bytes,
        &inventory_bytes,
        operator_sha,
        expected_source,
        expected_version,
    )?;
    let bundle = fetch_verified_payloads(
        &fetcher,
        tools,
        download_dir,
        &inventory,
        workflow,
        expected_source,
    )
    .await?;
    // The runtime must validate packaged marker semantics/Compose image roles
    // before starting services. The result here proves authenticated extraction.
    Ok(PreparedRelease {
        inventory,
        channel,
        admission_bytes,
        inventory_bytes,
        channel_bytes,
        bundle,
    })
}
