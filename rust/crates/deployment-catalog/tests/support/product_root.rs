use std::path::PathBuf;

pub(crate) fn root() -> PathBuf {
    std::env::var_os("MARTY_OPERATOR_TEST_PRODUCT_REPO")
        .or_else(|| option_env!("MARTY_OPERATOR_TEST_PRODUCT_REPO").map(Into::into))
        .map(PathBuf::from)
        .expect("set MARTY_OPERATOR_TEST_PRODUCT_REPO to the pinned application test inputs")
}
