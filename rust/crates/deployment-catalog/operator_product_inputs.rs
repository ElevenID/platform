pub const PRODUCT_INPUT_PATHS: &[&str] = &[
    ".env.selfhost.production.example",
    "deploy-config/catalog/kubernetes-application-tokens.json",
    "deploy-config/catalog/kubernetes-secrets.json",
    "deploy-config/compose/selfhost-installer/compose.generation-managed.yml",
    "deploy-config/compose/selfhost-installer/compose.generation.yml",
    "docker/nginx-selfhost.prod.conf.template",
    "docker/openbao-init.sh",
];

pub const KUBERNETES_BOOTSTRAP_REQUIRED: &str =
    "deploy-config/catalog/kubernetes-bootstrap-required.json";

// The schema selects the inventory format. The signed roster selects the optional input.
pub fn product_paths(
    schema: &str,
    bootstrap: bool,
) -> Option<std::collections::BTreeSet<&'static str>> {
    match schema {
        "elevenid.operator-product-inputs/v1" | "elevenid.operator-product-inputs/v2" => (),
        _ => return None,
    }
    let mut paths = PRODUCT_INPUT_PATHS
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if bootstrap {
        paths.insert(KUBERNETES_BOOTSTRAP_REQUIRED);
    }
    Some(paths)
}
