#![cfg(target_os = "linux")]

use marty_deployment_catalog::installer_prepare::replay_signed_application_bundle;
use std::{env, path::PathBuf};

#[test]
#[ignore = "requires the CI qualification step's authenticated immutable release and pinned tools"]
fn authentic_application_bundle_prepares_without_runtime() {
    let assets = PathBuf::from(env::var_os("MARTY_OPERATOR_TEST_RELEASE_ASSETS").unwrap());
    let receipt = PathBuf::from(env::var_os("MARTY_OPERATOR_PRODUCT_INPUTS_DIR").unwrap());
    let digest = env::var("MARTY_OPERATOR_PRODUCT_INPUTS_SHA256").unwrap();
    let gh = PathBuf::from(env::var_os("MARTY_OPERATOR_TEST_GH").unwrap());
    let stage = PathBuf::from(env::var_os("MARTY_OPERATOR_TEST_VERIFIER_STAGE").unwrap());

    replay_signed_application_bundle(&assets, &receipt, &digest, &gh, &stage);
}
