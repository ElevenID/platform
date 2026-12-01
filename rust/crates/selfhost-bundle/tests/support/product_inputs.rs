use std::path::PathBuf;

pub(super) fn repository() -> PathBuf {
    PathBuf::from(
        std::env::var_os("MARTY_SELFHOST_BUNDLE_TEST_REPO")
            .expect("set MARTY_SELFHOST_BUNDLE_TEST_REPO to the exact product input checkout"),
    )
}
