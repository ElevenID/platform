//! Read application-owned inputs only when a fixture test uses them.
use std::{fs, path::PathBuf};

pub(crate) fn root() -> PathBuf {
    std::env::var_os("MARTY_OPERATOR_TEST_PRODUCT_REPO")
        .or_else(|| option_env!("MARTY_OPERATOR_TEST_PRODUCT_REPO").map(Into::into))
        .map(PathBuf::from)
        .expect("set MARTY_OPERATOR_TEST_PRODUCT_REPO to the pinned application test inputs")
}

pub(crate) fn text(name: &str) -> String {
    let path = root().join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("read test fixture {}: {error}", path.display()))
}

pub(crate) fn bytes(name: &str) -> Vec<u8> {
    let path = root().join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("read test fixture {}: {error}", path.display()))
}
