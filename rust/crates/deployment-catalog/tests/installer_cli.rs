#![cfg(target_os = "linux")]

use marty_deployment_catalog::installer_state::{Identity, InstallerState, Phase, RuntimeBinding};
use serde_json::Value;

#[path = "support/product_root.rs"]
mod product_root;

#[test]
fn external_oidc_operator_commands_are_discoverable_and_never_accept_inline_secrets_or_provider_changes(
) {
    let help = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .args(["external-oidc", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(
        text.contains("preflight --install-dir")
            && text.contains("rotate-secret --install-dir")
            && text.contains("--client-secret-file")
    );
    for args in [
        vec![
            "external-oidc",
            "rotate-secret",
            "--client-secret",
            "SYNTHETIC_PRIVATE_CANARY",
        ],
        vec![
            "external-oidc",
            "rotate-secret",
            "--issuer-url",
            "https://SYNTHETIC_PRIVATE_CANARY.example",
        ],
        vec![
            "external-oidc",
            "preflight",
            "--client-id",
            "SYNTHETIC_PRIVATE_CANARY",
        ],
        vec![
            "external-oidc",
            "rotate-secret",
            "--client-secret-file",
            "SYNTHETIC_PRIVATE_CANARY",
        ],
        vec![
            "external-oidc",
            "rotate-secret",
            "--install-dir",
            "/missing",
            "--client-secret-file",
        ],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("SYNTHETIC_PRIVATE_CANARY"));
    }
}

#[test]
fn external_oidc_arguments_are_checked_before_installation_without_echoing_paths() {
    for verb in ["install", "candidate-test"] {
        let record = if verb == "install" {
            "--verified-admission"
        } else {
            "--verified-inventory"
        };
        let base = [
            verb,
            "--version",
            "v1.2.3-nightly.20261027.42",
            record,
            "/unopened/record.json",
            "--verification-tools",
            "/unopened/tools",
            "--gh-bin",
            "/unopened/gh",
            "--docker-bin",
            "/unopened/docker",
            "--docker-host",
            "unix:///run/user/1000/docker.sock",
            "--docker-engine-id",
            "synthetic-engine",
            "--runtime-profile",
            "rootless",
        ];
        let sensitive = "/private/never-echo-external-oidc.json";
        for (extra, expected) in [
            (vec!["--external-oidc-file"], "requires a value"),
            (vec!["--external-oidc-file", ""], "requires a value"),
            (vec!["--external-oidc-file", "--yes"], "requires a value"),
            (
                vec![
                    "--external-oidc-file",
                    sensitive,
                    "--external-oidc-file",
                    "/other/input.json",
                ],
                "repeated installer option",
            ),
            (
                vec!["--external-oidc-file", "never-echo-external-oidc.json"],
                "paths must be absolute",
            ),
            (
                vec![
                    "--external-oidc-file",
                    sensitive,
                    "--foundation-file",
                    "/other/foundation.json",
                ],
                "conflicting OIDC owners",
            ),
            (
                vec!["--external-oidc-file", sensitive, "--check-compatibility"],
                "compatibility checking cannot be combined",
            ),
        ] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
                .args(base)
                .args(extra)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains(expected), "{verb}: {error}");
            assert!(!error.contains("never-echo-external-oidc"));
        }
    }
}

#[test]
fn kms_registration_cli_is_discoverable_and_rejects_unsafe_arguments_without_echo() {
    let help = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .args(["kms", "register", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--api-key-file"));
    let sensitive = "never-echo-registration-input";
    for args in [
        vec!["kms"],
        vec!["kms", "register", "--api-key", sensitive],
        vec!["kms", "register", "--endpoint", sensitive],
        vec![
            "kms",
            "register",
            "--install-dir",
            "/missing",
            "--organization-id",
            sensitive,
            "--registration-file",
            "/missing",
            "--api-key-file",
            "/missing",
        ],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(sensitive));
    }
}
#[test]
fn trust_info_rejects_mutating_options_without_echoing_them() {
    for args in [
        vec!["trust-info"],
        vec!["trust-info", "--install-trust", "sensitive-value"],
        vec!["trust-info", "--install-dir", "/missing", "--yes"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("sensitive-value"));
    }
}
#[test]
fn candidate_cli_requires_explicit_authenticated_context_without_output_or_argument_echo() {
    let sensitive = "never-echo-candidate-input";
    for args in [
        vec!["install-candidate"],
        vec!["install-candidate", "--skip-verification", sensitive],
        vec!["install-candidate", "--authorization", sensitive],
        vec!["install-candidate", "--phase", "channel"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("Acceptance-only candidate"));
        assert!(!error.contains(sensitive));
    }
}
#[test]
fn internal_generation_refuses_unowned_invocation_without_output_or_argument_echo() {
    let secret = "never-echo-generation-input";
    for args in [
        vec!["installer-generation-provision"],
        vec!["installer-generation-provision-transfer"],
        vec![
            "installer-generation-provision-transfer",
            "--installation-id",
            secret,
        ],
        vec![
            "installer-generation-provision",
            "--installation-id",
            secret,
        ],
        vec![
            "installer-generation-provision",
            "--installation-id",
            "00000000-0000-0000-0000-000000000000",
        ],
        vec!["installer-generation-provision", "--root-token", secret],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    }
}
#[test]
fn uninstall_cli_refuses_unbound_or_destructive_options_without_output() {
    for args in [
        vec!["uninstall"],
        vec!["uninstall", "--install-dir", "/missing", "--purge", "true"],
        vec!["uninstall", "--install-dir", "/missing", "--force", "true"],
        vec!["uninstall", "--install-dir", "relative"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}
#[test]
fn log_cli_refuses_unbounded_or_unbound_requests_without_output() {
    for args in [
        vec!["logs"],
        vec![
            "logs",
            "--install-dir",
            "/missing",
            "--service",
            "gateway",
            "--tail",
            "1001",
        ],
        vec![
            "logs",
            "--install-dir",
            "/missing",
            "--service",
            "keycloak-configurator",
        ],
        vec![
            "logs",
            "--install-dir",
            "/missing",
            "--service",
            "gateway",
            "--follow",
            "true",
        ],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}
#[test]
fn internal_ingress_provisioner_refuses_invalid_invocation_without_output() {
    for args in [
        vec!["installer-ingress-provision"],
        vec![
            "installer-ingress-provision",
            "--installation-id",
            "invalid",
        ],
        vec![
            "installer-ingress-provision",
            "--installation-id",
            "00000000-0000-0000-0000-000000000000",
        ],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}
#[test]
fn internal_renewal_bootstrap_refuses_unowned_invocation_without_output() {
    for args in [
        vec!["installer-renewal-bootstrap"],
        vec!["installer-renewal-bootstrap-transfer"],
        vec![
            "installer-renewal-bootstrap-transfer",
            "--installation-id",
            "invalid",
        ],
        vec![
            "installer-renewal-bootstrap-transfer",
            "--owner",
            "secret-sentinel",
        ],
        vec![
            "installer-renewal-bootstrap",
            "--installation-id",
            "invalid",
        ],
        vec![
            "installer-renewal-bootstrap",
            "--installation-id",
            "00000000-0000-0000-0000-000000000000",
        ],
        vec![
            "installer-renewal-bootstrap",
            "--root-token",
            "secret-sentinel",
        ],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-sentinel"));
    }
}
use std::process::Command;

#[test]
fn internal_keycloak_bridge_refuses_invalid_nonce_without_output() {
    let output = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .args(["installer-keycloak-bridge", "--nonce", "invalid"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Keycloak bridge input refused"));
}

fn assert_no_maintenance_history(report: &Value) {
    assert_eq!(
        report["cleanup"],
        serde_json::json!({
            "operations": {
                "start": "not_started",
                "stop": "not_started",
                "down": "not_started"
            },
            "next_operations": {
                "start": "start-0001",
                "stop": "stop-0001",
                "down": "down-0001"
            },
            "pending_operations": {},
            "historical_evidence_only": true,
            "automatic_retry": false,
            "host_data_credentials_images_and_named_volumes_retained": true
        })
    );
}

#[test]
fn persisted_operator_runs_after_bootstrap_storage_is_removed() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let stage = root.path().join("bootstrap");
    std::fs::create_dir(&stage).unwrap();
    std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o700)).unwrap();
    let source = stage.join("operator");
    std::fs::copy(env!("CARGO_BIN_EXE_marty-deploy"), &source).unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o700)).unwrap();
    let digest = format!("{:x}", Sha256::digest(std::fs::read(&source).unwrap()));
    let path = root.path().join("installation");
    let mut state = InstallerState::create(
        &path,
        Identity {
            source_sha: "a".repeat(40),
            release_tag: "v1.2.3".into(),
            inventory_sha256: format!("sha256:{}", "b".repeat(64)),
        },
    )
    .unwrap();
    state.persist_operator(&source, &digest).unwrap();
    drop(state);
    std::fs::remove_file(source).unwrap();
    std::fs::remove_dir(stage).unwrap();
    let output = Command::new(path.join("marty-deploy"))
        .current_dir(root.path())
        .args(["status", "--install-dir"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["runtime_observed"], false);
    assert_no_maintenance_history(&report);
}

#[test]
fn doctor_observes_bound_engine_without_source_or_inherited_context() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("installation");
    let mut state = InstallerState::create_with_runtime(
        &path,
        Identity {
            source_sha: "a".repeat(40),
            release_tag: "v1.2.3".into(),
            inventory_sha256: format!("sha256:{}", "b".repeat(64)),
        },
        RuntimeBinding {
            docker_host: "unix:///var/run/docker.sock".into(),
            engine_id: "test-engine".into(),
            openbao_port: 18200,
            profile: marty_deployment_catalog::installer_state::RuntimeProfile::Rootful,
        },
    )
    .unwrap();
    state.create_private_directory("evidence").unwrap();
    let binary = path.join("docker-stub");
    let script = r#"#!/bin/sh
[ "$DOCKER_HOST" = 'unix:///var/run/docker.sock' ] || exit 4
[ -z "${DOCKER_CONTEXT:-}" ] || exit 5
case "$1" in
info) printf '%s\n' '{"id":"test-engine","os":"linux","architecture":"x86_64","server_version":"28.0.0","security_options":["name=seccomp,profile=builtin"]}' ;;
compose) printf '2.39.0\n' ;;
*) exit 9 ;;
esac
"#;
    std::fs::write(&binary, script).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let invoke = || {
        Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .current_dir(root.path())
            .args(["doctor", "--install-dir"])
            .arg(&path)
            .arg("--docker-bin")
            .arg(&binary)
            .env("DOCKER_CONTEXT", "unrelated")
            .env("DOCKER_HOST", "tcp://unrelated:2375")
            .output()
            .unwrap()
    };
    let output = invoke();
    assert!(
        !output.status.success(),
        "doctor must refuse an active lifecycle writer"
    );
    assert!(output.stdout.is_empty());
    let project = state.journal().compose_project();
    drop(state);
    let output = invoke();
    assert!(output.status.success(), "{:?}", output.stderr);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["docker"]["engine_id"], "test-engine");
    assert_eq!(report["compose_project"], project);
    assert_eq!(report["services_observed"], false);
    assert_eq!(
        report["service_inspection"],
        serde_json::json!({
            "services_observed": false,
            "reason": "compose_session_incomplete",
            "installation_ready": false
        })
    );
    assert_eq!(report["installation_ready"], false);
    assert_no_maintenance_history(&report);
    let journal_before = std::fs::read(path.join("installation.json")).unwrap();
    let mut saved = Vec::new();
    for _ in 0..2 {
        let output = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .current_dir(root.path())
            .args(["validate", "--install-dir"])
            .arg(&path)
            .arg("--docker-bin")
            .arg(&binary)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "failed");
        assert_eq!(report["installation_ready"], false);
        assert!(String::from_utf8_lossy(&output.stderr).contains("FAIL  Containers and migrations"));
        assert!(report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == "Credential journey" && v["status"] == "skip"));
        saved.push(report["validation_id"].clone());
    }
    assert_ne!(saved[0], saved[1]);
    assert_eq!(
        std::fs::read(path.join("installation.json")).unwrap(),
        journal_before
    );
    assert_eq!(
        std::fs::read_dir(path.join("evidence"))
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("validation-"))
            .count(),
        2
    );
    std::fs::write(&binary, script.replace("test-engine", "replacement-engine")).unwrap();
    let output = invoke();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    std::fs::write(
        &binary,
        "#!/bin/sh\nprintf 'private-backend-diagnostic' >&2\nexit 19\n",
    )
    .unwrap();
    let output = invoke();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-backend-diagnostic"));
    let output = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .args(["validate", "--install-dir"])
        .arg(&path)
        .arg("--docker-bin")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "failed");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private-backend-diagnostic"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-backend-diagnostic"));
    assert!(!std::fs::read_dir(&path).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".installer-command-")));
}

#[test]
fn acme_status_is_locked_read_only_and_does_not_claim_a_live_account_or_certificate() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("installation");
    let mut state = InstallerState::create(
        &path,
        Identity {
            source_sha: "a".repeat(40),
            release_tag: "v1.2.3".into(),
            inventory_sha256: format!("sha256:{}", "b".repeat(64)),
        },
    )
    .unwrap();
    state.create_private_directory("evidence").unwrap();
    let invoke = || {
        Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
            .current_dir(root.path())
            .args(["acme", "status", "--install-dir"])
            .arg(&path)
            .env("DOCKER_HOST", "tcp://unrelated.invalid:2375")
            .output()
            .unwrap()
    };
    let busy = invoke();
    assert!(!busy.status.success() && busy.stdout.is_empty());
    let journal = state.journal().clone();
    drop(state);
    let before = std::fs::read(path.join("installation.json")).unwrap();
    let result = invoke();
    assert!(result.status.success(), "{:?}", result.stderr);
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["schema"], "elevenid.installer-acme-status/v1");
    assert_eq!(
        report["installation_id"],
        journal.installation_id().to_string()
    );
    assert_eq!(report["configured"], false);
    assert_eq!(report["read_only"], true);
    assert_eq!(report["environments"], serde_json::json!([]));
    assert_eq!(report["activation_performed"], false);
    assert_eq!(report["installation_ready"], false);
    assert_eq!(
        before,
        std::fs::read(path.join("installation.json")).unwrap()
    );
    assert_eq!(std::fs::read_dir(path.join("evidence")).unwrap().count(), 0);
    assert!(result.stderr.is_empty());
    let invalid = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .args([
            "acme",
            "status",
            "--install-dir",
            "/missing",
            "--issue",
            "secret-input",
        ])
        .output()
        .unwrap();
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("secret-input"));
}

#[test]
fn status_reports_uncertain_journal_without_checkout_or_secret_values() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("installation");
    let mut state = InstallerState::create(
        &path,
        Identity {
            source_sha: "a".repeat(40),
            release_tag: "v1.2.3".into(),
            inventory_sha256: format!("sha256:{}", "b".repeat(64)),
        },
    )
    .unwrap();
    state.advance(Phase::Verified).unwrap();
    state.advance(Phase::Provisioning).unwrap();
    std::fs::write(path.join("operator-password"), "secret-sentinel").unwrap();
    let active = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .args(["status", "--install-dir"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        !active.status.success(),
        "status must not mix active cleanup and journal state"
    );
    assert!(active.stdout.is_empty());
    drop(state);
    let output = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .current_dir(root.path())
        .arg("status")
        .arg("--install-dir")
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["scope"], "installation-journal");
    assert_eq!(report["runtime_observed"], false);
    assert_eq!(report["journal"]["phase"], "provisioning");
    assert!(!String::from_utf8(output.stdout)
        .unwrap()
        .contains("secret-sentinel"));
    assert!(output.stderr.is_empty());

    // A legacy/preparation-only journal must not adopt the caller's daemon.
    let doctor = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .current_dir(root.path())
        .args(["doctor", "--install-dir"])
        .arg(&path)
        .env("DOCKER_HOST", "tcp://unrelated-host:2375")
        .output()
        .unwrap();
    assert!(!doctor.status.success());
    assert!(doctor.stdout.is_empty());
    assert!(String::from_utf8(doctor.stderr)
        .unwrap()
        .contains("no recorded Docker binding"));
}

#[test]
fn deployment_validation_preserves_catalog_validate_and_refuses_mutating_options() {
    let repo = product_root::root();
    let output = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .arg("validate")
        .arg("--repo-root")
        .arg(&repo)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Deployment catalog validation passed")
    );
    let output = Command::new(env!("CARGO_BIN_EXE_marty-deploy"))
        .args([
            "validate",
            "--install-dir",
            "/missing",
            "--repair",
            "private-test-value",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-test-value"));
}
