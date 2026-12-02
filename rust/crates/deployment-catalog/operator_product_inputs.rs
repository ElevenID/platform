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

pub fn product_paths(schema: &str) -> Option<std::collections::BTreeSet<&'static str>> {
    let mut paths = PRODUCT_INPUT_PATHS.iter().copied().collect::<std::collections::BTreeSet<_>>();
    match schema {
        "elevenid.operator-product-inputs/v1" => (),
        "elevenid.operator-product-inputs/v2" => {
            paths.insert(KUBERNETES_BOOTSTRAP_REQUIRED);
        }
        _ => return None,
    }
    Some(paths)
}
