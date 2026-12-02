//! Read application-owned inputs only when a fixture test uses them.
use std::fs;

#[path = "../tests/support/product_root.rs"]
mod product_root;
pub(crate) use product_root::root;

pub(crate) fn text(name: &str) -> String {
    let path = root().join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("read test fixture {}: {error}", path.display()))
}

pub(crate) fn bytes(name: &str) -> Vec<u8> {
    let path = root().join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("read test fixture {}: {error}", path.display()))
}
