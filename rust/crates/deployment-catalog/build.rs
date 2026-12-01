use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
};

const INPUT_DIR: &str = "MARTY_OPERATOR_PRODUCT_INPUTS_DIR";
const RECEIPT_DIGEST: &str = "MARTY_OPERATOR_PRODUCT_INPUTS_SHA256";
const DEVELOPMENT_RECIPE: &str = "MARTY_OPERATOR_DEVELOPMENT_RECIPE_SHA256";
const RECEIPT: &str = "operator-product-inputs.json";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const INPUTS: &[&str] = &[
    ".env.selfhost.production.example",
    "deploy-config/catalog/kubernetes-application-tokens.json",
    "deploy-config/catalog/kubernetes-secrets.json",
    "deploy-config/compose/selfhost-installer/compose.generation-managed.yml",
    "deploy-config/compose/selfhost-installer/compose.generation.yml",
    "docker/nginx-selfhost.prod.conf.template",
    "docker/openbao-init.sh",
];

#[derive(Deserialize)]
struct Receipt {
    schema: String,
    inputs: Vec<Input>,
}

#[derive(Deserialize)]
struct Input {
    path: String,
    sha256: String,
    size: u64,
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn verified_bytes(root: &Path, path: &str) -> Vec<u8> {
    let input = root.join(path);
    println!("cargo:rerun-if-changed={}", input.display());
    let canonical = input.canonicalize().expect("operator input must exist");
    let metadata = input
        .symlink_metadata()
        .expect("cannot stat operator input");
    assert!(
        canonical.starts_with(root)
            && metadata.is_file()
            && (1..=MAX_FILE_BYTES).contains(&metadata.len()),
        "invalid operator input {path}"
    );
    fs::read(input).expect("cannot read operator input")
}

fn store_input(output: &Path, path: &str, bytes: &[u8]) {
    let destination = output.join(path);
    fs::create_dir_all(destination.parent().expect("input has a parent"))
        .expect("cannot create operator input output directory");
    fs::write(destination, bytes).expect("cannot write operator input");
}

fn select_development_recipe() {
    let digest = env::var(DEVELOPMENT_RECIPE)
        .expect("installer-development requires a pinned Signing Keys recipe digest");
    assert!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "development recipe digest must be 64 lowercase hexadecimal characters"
    );
    println!("cargo:rustc-env={DEVELOPMENT_RECIPE}={digest}");
}

fn stage_product_inputs() {
    println!("cargo:rerun-if-env-changed={INPUT_DIR}");
    println!("cargo:rerun-if-env-changed={RECEIPT_DIGEST}");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"))
        .join("operator-product-inputs");
    match (env::var_os(INPUT_DIR), env::var_os(RECEIPT_DIGEST)) {
        (Some(directory), Some(expected)) => {
            let root = PathBuf::from(directory)
                .canonicalize()
                .expect("missing verified product input directory");
            let receipt = verified_bytes(&root, RECEIPT);
            assert_eq!(
                expected.to_str(),
                Some(sha256(&receipt).as_str()),
                "operator product input receipt digest differs"
            );
            let receipt: Receipt =
                serde_json::from_slice(&receipt).expect("invalid operator input receipt");
            assert_eq!(receipt.schema, "elevenid.operator-product-inputs/v1");
            let names = receipt
                .inputs
                .iter()
                .map(|entry| entry.path.as_str())
                .collect::<BTreeSet<_>>();
            assert_eq!(
                receipt.inputs.len(),
                INPUTS.len(),
                "operator input count differs"
            );
            assert_eq!(
                names,
                INPUTS.iter().copied().collect(),
                "operator input paths differ"
            );
            for entry in receipt.inputs {
                let bytes = verified_bytes(&root, &entry.path);
                assert!(
                    bytes.len() as u64 == entry.size && sha256(&bytes) == entry.sha256,
                    "operator product input digest or size differs for {}",
                    entry.path
                );
                store_input(&output, &entry.path, &bytes);
            }
        }
        _ => panic!(
            "both {INPUT_DIR} and {RECEIPT_DIGEST} are required for platform operator builds"
        ),
    }
}

fn main() {
    stage_product_inputs();
    println!("cargo:rerun-if-env-changed=MARTY_DEPLOY_SOURCE_SHA");
    println!("cargo:rerun-if-env-changed=MARTY_DEPLOY_RELEASE_TAG");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_INSTALLER_DEVELOPMENT");
    println!("cargo:rerun-if-env-changed={DEVELOPMENT_RECIPE}");
    if std::env::var_os("CARGO_FEATURE_INSTALLER_DEVELOPMENT").is_some() {
        assert!(
            std::env::var_os("MARTY_DEPLOY_SOURCE_SHA").is_none()
                && std::env::var_os("MARTY_DEPLOY_RELEASE_TAG").is_none(),
            "installer-development must not carry a release build identity"
        );
        select_development_recipe();
        println!(
            "cargo:rustc-env=MARTY_DEPLOY_BUILD_IDENTITY=unknown:unsigned-installer-development"
        );
        return;
    }
    let source = std::env::var("MARTY_DEPLOY_SOURCE_SHA").unwrap_or_else(|_| "unknown".into());
    let tag = std::env::var("MARTY_DEPLOY_RELEASE_TAG").unwrap_or_else(|_| "unreleased".into());
    println!("cargo:rustc-env=MARTY_DEPLOY_BUILD_IDENTITY={source}:{tag}");
}
