use marty_deployment_catalog::Catalog;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

fn catalog_fixture() -> tempfile::TempDir {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/frozen-catalog");
    let fixture = tempfile::tempdir().unwrap();
    for directory in ["catalog", "stacks", "bundles"] {
        let relative = Path::new("deploy-config").join(directory);
        let output = fixture.path().join(&relative);
        fs::create_dir_all(&output).unwrap();
        for entry in fs::read_dir(source.join(relative)).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), output.join(entry.file_name())).unwrap();
        }
    }
    for name in include_str!("fixtures/frozen-catalog/referenced-paths.txt").lines() {
        let relative = Path::new(name);
        assert!(relative
            .components()
            .all(|part| matches!(part, Component::Normal(_))));
        let output = fixture.path().join(relative);
        if name.ends_with('/') {
            fs::create_dir_all(output).unwrap();
        } else if !output.exists() {
            fs::create_dir_all(output.parent().unwrap()).unwrap();
            fs::File::create(output).unwrap();
        }
    }
    fixture
}

#[test]
fn matches_frozen_python_cli_cases() {
    let fixture = catalog_fixture();
    let root = fixture.path().canonicalize().unwrap();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../contracts/deployment-catalog-cli-behavior.json"
    ))
    .unwrap();
    let legacy_path = "contracts/deployment-catalog-cli-legacy-reference.json";
    assert_eq!(corpus["legacy_reference"]["path"], legacy_path);
    let legacy_text =
        include_str!("../../../../contracts/deployment-catalog-cli-legacy-reference.json")
            .replace("\r\n", "\n");
    let expected_legacy_sha256 = "94d6f75b8f11ac598a23b573e1360952992b1c85744b7758af0603cfa6211b4c";
    assert_eq!(corpus["legacy_reference"]["sha256"], expected_legacy_sha256);
    assert_eq!(
        format!("{:x}", Sha256::digest(legacy_text.as_bytes())),
        expected_legacy_sha256
    );
    let legacy: Value = serde_json::from_str(&legacy_text).unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    let legacy_cases = legacy["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 34);
    assert_eq!(legacy_cases.len(), 34);
    for (case, original) in cases.iter().zip(legacy_cases) {
        assert_eq!(case["args"], original["args"]);
    }
    let root_display = root.to_string_lossy();
    let root_display = root_display.strip_prefix(r"\\?\").unwrap_or(&root_display);
    for case in corpus["cases"].as_array().unwrap() {
        let args = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>();
        let output = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(["--repo-root", root_display])
            .args(&args)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout)
            .unwrap()
            .replace(root_display, "$REPO_ROOT");
        let stderr = String::from_utf8(output.stderr)
            .unwrap()
            .replace(root_display, "$REPO_ROOT");
        assert_eq!(
            output.status.code().unwrap(),
            case["exit_code"].as_i64().unwrap() as i32,
            "args: {args:?}"
        );
        let expected_stdout = case["stdout"].as_str().unwrap();
        if args.first() == Some(&"bundle-assets") {
            assert_eq!(
                stdout.replace('\\', "/"),
                expected_stdout.replace('\\', "/"),
                "args: {args:?}"
            );
        } else {
            assert_eq!(stdout, expected_stdout, "args: {args:?}");
        }
        assert_eq!(stderr, case["stderr"].as_str().unwrap(), "args: {args:?}");
    }
}

#[test]
fn secret_metadata_selector_never_exposes_new_value_fields() {
    let fixture = catalog_fixture();
    let root = fixture.path().canonicalize().unwrap();
    let mut catalog = Catalog::load(root).unwrap();
    let metadata = catalog
        .input_specs
        .get_mut("postgres_password")
        .unwrap()
        .as_object_mut()
        .unwrap();
    metadata.insert(
        "value".to_owned(),
        Value::String("private-sentinel".to_owned()),
    );
    assert_eq!(
        catalog
            .public_input_field("postgres_password", "env")
            .unwrap(),
        "POSTGRES_PASSWORD"
    );
    assert!(catalog
        .public_input_field("postgres_password", "value")
        .is_err());
}

#[test]
fn malformed_catalog_lists_fail_validation_before_operator_use() {
    let fixture = catalog_fixture();
    let root = fixture.path().canonicalize().unwrap();
    let mut catalog = Catalog::load(root).unwrap();
    catalog
        .groups
        .insert("app".into(), Value::String("gateway".into()));
    assert!(catalog
        .validate()
        .unwrap_err()
        .contains("service group 'app' members must be an array of strings"));
    catalog
        .groups
        .insert("app".into(), Value::Array(vec![Value::from(1)]));
    assert!(catalog
        .validate()
        .unwrap_err()
        .contains("service group 'app' members must be an array of strings"));
}

#[test]
fn malformed_service_descriptor_fails_validation_before_operator_use() {
    let fixture = catalog_fixture();
    let root = fixture.path().canonicalize().unwrap();
    let mut catalog = Catalog::load(root).unwrap();
    catalog
        .services
        .insert("gateway".into(), Value::String("bad".into()));
    assert!(catalog
        .validate()
        .unwrap_err()
        .contains("service 'gateway' descriptor must be an object"));
}

#[test]
fn malformed_truthy_service_group_fails_validation_before_operator_use() {
    let fixture = catalog_fixture();
    let root = fixture.path().canonicalize().unwrap();
    let mut catalog = Catalog::load(root).unwrap();
    catalog
        .services
        .get_mut("gateway")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert("group".into(), Value::from(123));
    assert!(catalog
        .validate()
        .unwrap_err()
        .contains("service 'gateway' group must be a string"));
}

#[test]
fn explicit_non_string_lifecycle_is_not_running() {
    let fixture = catalog_fixture();
    let root = fixture.path().canonicalize().unwrap();
    let mut catalog = Catalog::load(root).unwrap();
    assert!(catalog
        .running_services("kubernetes-production", false)
        .unwrap()
        .contains(&"gateway".to_owned()));
    catalog
        .services
        .get_mut("gateway")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert("lifecycle".into(), Value::Null);
    assert!(!catalog
        .running_services("kubernetes-production", false)
        .unwrap()
        .contains(&"gateway".to_owned()));
}

#[test]
fn malformed_metadata_descriptors_fail_validation_before_operator_use() {
    let fixture = catalog_fixture();
    let root = fixture.path().canonicalize().unwrap();
    let mut catalog = Catalog::load(root).unwrap();
    catalog.input_specs.insert(
        "notification_webhook_secret".into(),
        Value::String("bad".into()),
    );
    catalog
        .artifacts
        .insert("production".into(), Value::Array(vec![]));
    catalog
        .stacks
        .insert("kubernetes-production".into(), Value::String("bad".into()));
    catalog
        .bundles
        .insert("selfhost".into(), Value::String("bad".into()));
    let error = catalog.validate().unwrap_err();
    assert!(error.contains("secret 'notification_webhook_secret' descriptor must be an object"));
    assert!(error.contains("artifact profile 'production' descriptor must be an object"));
    assert!(error.contains("stack 'kubernetes-production' descriptor must be an object"));
    assert!(error.contains("bundle 'selfhost' descriptor must be an object"));
}

#[test]
fn equals_style_options_match_frozen_spaced_options() {
    let fixture = catalog_fixture();
    let root = fixture.path().canonicalize().unwrap();
    let root = root.to_string_lossy();
    let binary = env!("CARGO_BIN_EXE_marty-deploy");
    for (spaced, equals) in [
        (
            vec!["services", "--group", "app", "--field", "id"],
            vec!["services", "--group=app", "--field=id"],
        ),
        (
            vec!["secrets", "selfhost-production", "--field", "env"],
            vec!["secrets", "selfhost-production", "--field=env"],
        ),
    ] {
        let spaced_output = Command::new(binary)
            .args(["--repo-root", root.as_ref()])
            .args(spaced)
            .output()
            .unwrap();
        let equals_output = Command::new(binary)
            .arg(format!("--repo-root={root}"))
            .args(equals)
            .output()
            .unwrap();
        assert!(spaced_output.status.success());
        assert_eq!(equals_output.status.code(), spaced_output.status.code());
        assert_eq!(equals_output.stdout, spaced_output.stdout);
        assert_eq!(equals_output.stderr, spaced_output.stderr);
    }
}
