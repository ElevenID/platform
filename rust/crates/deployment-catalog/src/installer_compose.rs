//! Compose owns deployment ordering, health waits, and ordinary lifecycle.
//!
//! Callers authenticate the complete bundle/inventory, keep the installation lock,
//! and validate credential outputs. This module binds those exact inputs to one
//! rootless project; it does not authenticate an arbitrary caller-supplied digest.
//! Resolved configuration is inspected, never rewritten or executed as new JSON.
#![cfg(target_os = "linux")]

use crate::{
    installer_runtime::DockerRunner,
    installer_state::{InstallerState, Journal, LockedMaintenance, RuntimeBinding, RuntimeProfile},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, String>;
pub const COMPOSE_VERSION: &str = "5.6.1";
#[cfg(test)]
#[path = "installer_compose_feature_limits_tests.rs"]
mod feature_limits_tests;
#[cfg(test)]
#[path = "installer_compose_feature_observation_tests.rs"]
mod feature_observation_tests;
#[path = "installer_compose_feature_postgres.rs"]
mod feature_postgres;
#[path = "installer_compose_feature_producer.rs"]
mod feature_producer;
#[path = "installer_compose_generation.rs"]
mod generation;
#[cfg(test)]
#[path = "installer_compose_recovery_tests.rs"]
mod recovery_tests;
#[cfg(test)]
pub(crate) fn compose_fixture_path(name: &str) -> PathBuf {
    if matches!(
        name,
        crate::installer_acme_host::LAYER
            | "deploy-config/compose/selfhost-installer/compose.acme-runtime.yml"
    ) {
        if let Some(staged) = std::env::var_os("MARTY_OPERATOR_TEST_SIGNED_ACME_DIR") {
            return PathBuf::from(staged).join(name);
        }
    }
    if let Some(staged) = std::env::var_os("MARTY_OPERATOR_TEST_SIGNED_FEATURE_DIR") {
        return PathBuf::from(staged).join(name);
    }
    // Direct Cargo invocations use their pinned source fixtures.
    let source = if name == "docker-compose.yml" {
        "docker-compose.selfhost.prod.yml"
    } else {
        name
    };
    crate::product_test_fixture::root().join(source)
}

const MAX_FILE: u64 = 2 * 1024 * 1024;
// The combined external OIDC/PostgreSQL, settings, and signed connector
// profile binds 17 files before startup and up to 21 with cleanup evidence.
// Leave room for lifecycle plans while retaining the per-file custody checks.
pub(crate) const MAX_BOUND_INPUTS: usize = 24;
const MAX_COMPOSE_FILES: usize = 10;
// A configured seven-group profile adds fifteen fixed runtime layers. The
// largest supported union also has five base layers, two ACME layers, external
// application/OIDC layers, one development image and both renewal helpers.
const MAX_FEATURE_COMPOSE_FILES: usize = 27;
// The connector variant has the largest evidence set: sixteen base bindings,
// two development-image bindings, seven feature owners, one selected feature
// material, one base plan, one joint-renewal record, one preparation and its
// five exact AppRole inputs. Historical producer inputs never accumulate.
const MAX_FEATURE_BOUND_INPUTS: usize = 34;

fn input_counts_allowed(files: usize, bound_inputs: usize, selected_features: bool) -> bool {
    let (file_limit, input_limit) = if selected_features {
        (MAX_FEATURE_COMPOSE_FILES, MAX_FEATURE_BOUND_INPUTS)
    } else {
        (MAX_COMPOSE_FILES, MAX_BOUND_INPUTS)
    };
    files > 0 && files <= file_limit && bound_inputs <= input_limit
}
const MAX_WAIT: u64 = 720;
const REFUSED: &str = "Compose installation policy refused the operation";
pub(crate) const OPENBAO_DEVICE_IDENTITY_CHANGED: &str = "OpenBao private state filesystem device differs from its retained custody receipt; preserve the original owner and evidence; do not rewrite the receipt or retry lifecycle resume without an authenticated recovery path";
const UNCERTAIN: &str = "Compose operation failed or was interrupted; inspect retained project evidence before recovery; no automatic retry was performed";
const SETUP_LABEL: &str = "com.elevenid.installer.phase";
const OPENBAO_CUSTODY: &str = "compose-openbao-private-inputs.json";
pub(crate) const RUNTIME_CLEANUP_PLAN: &str = "compose-application-cleanup-plan.json";
pub(crate) const CLEANUP_RECEIPT_SCHEMA: &str = "elevenid.installer-compose-cleanup-operation/v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundFile {
    pub path: PathBuf,
    pub sha256: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn retained_directory_bytes_and_hash_are_not_rebound_by_comparison() {
        use crate::installer_filesystem::DeviceBinding;
        use sha2::{Digest, Sha256};

        let bytes = br#"{"dev":2160,"ino":127902,"uid":100099,"gid":100999,"mode":448}"#;
        let legacy: PrivateDirectoryIdentity = serde_json::from_slice(bytes).unwrap();
        assert_eq!(serde_json::to_vec(&legacy).unwrap(), bytes);
        let legacy_hash = Sha256::digest(bytes);
        let current = PrivateDirectoryIdentity {
            dev: DeviceBinding::ext4_for_test(2096, [7; 16]),
            ..legacy.clone()
        };
        assert!(!legacy.matches(current.clone()));
        assert_eq!(
            Sha256::digest(serde_json::to_vec(&legacy).unwrap()),
            legacy_hash
        );

        let retained = PrivateDirectoryIdentity {
            dev: DeviceBinding::ext4_for_test(2160, [7; 16]),
            ..legacy
        };
        let retained_bytes = serde_json::to_vec(&retained).unwrap();
        let retained_hash = Sha256::digest(&retained_bytes);
        assert!(retained.matches(current.clone()));
        assert_ne!(serde_json::to_vec(&current).unwrap(), retained_bytes);
        assert_eq!(serde_json::to_vec(&retained).unwrap(), retained_bytes);
        assert_eq!(
            Sha256::digest(serde_json::to_vec(&retained).unwrap()),
            retained_hash
        );
    }

    fn inputs(root: &Path) -> ComposeInputs {
        ComposeInputs {
            installation: root.into(),
            project: format!("marty-install-{}", "a".repeat(32)),
            files: Vec::new(),
            bound_inputs: Vec::new(),
            environment: BoundFile {
                path: root.join("runtime.env"),
                sha256: "b".repeat(64),
            },
            profiles: Vec::new(),
            services: Vec::new(),
            approved_images: BTreeSet::from([format!(
                "example.invalid/runtime@sha256:{}",
                "c".repeat(64)
            )]),
            #[cfg(feature = "installer-development")]
            development_image: None,
            writable_bind_roots: BTreeSet::from([root.join("state")]),
            readonly_bind_roots: BTreeSet::from([root.join("inputs")]),
            allowed_loopback_ports: BTreeSet::from([18443]),
            ingress_listener: None,
            prior: None,
        }
    }
    fn model(p: &ComposeInputs) -> Value {
        json!({"name":p.project,"services":{"app":{
            "image":p.approved_images.first().unwrap(),"init":true,"mem_limit":"67108864",
            "security_opt":["no-new-privileges:true"],"labels":{SETUP_LABEL:"runtime"},
            "networks":{"default":{}},"restart":"no"
        }},"networks":{"default":{"name":format!("{}_default",p.project)}}})
    }
    fn bound(path: &Path, bytes: &[u8]) -> BoundFile {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        BoundFile {
            path: path.into(),
            sha256: sha256(bytes),
        }
    }
    fn setup_inspection() -> Value {
        json!({"State":{"Status":"exited","Running":false,"Paused":false,"Restarting":false,
            "Dead":false,"OOMKilled":false,"ExitCode":0},"RestartCount":0})
    }
    fn identity(role: &str, setup: bool, image: &str) -> ContainerIdentity {
        ContainerIdentity {
            id: "d".repeat(64),
            service: role.into(),
            image: image.into(),
            config_hash: "e".repeat(64),
            setup,
            setup_execution: setup.then(|| SetupExecution {
                started_at: "2026-10-30T00:00:01Z".into(),
                finished_at: "2026-10-30T00:00:02Z".into(),
                completed_without_restart: true,
            }),
            health_required: false,
            cap_add: BTreeSet::new(),
            cap_drop: BTreeSet::new(),
            read_only: false,
            memory_limit: 67108864,
        }
    }

    #[test]
    fn ordinary_start_refuses_missing_runtime_and_every_setup_dependency() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        let mut m = model(&p);
        let mut prior = ProjectResources::default();
        let image = p.approved_images.first().unwrap();
        prior
            .containers
            .insert("app".into(), identity("app", false, image));
        let selected = vec!["app".into()];
        runtime_selection(&m, &prior, &selected).unwrap();
        assert!(runtime_selection(&m, &ProjectResources::default(), &selected).is_err());
        m["services"]["app"]["depends_on"] =
            json!({"setup":{"condition":"service_completed_successfully"}});
        prior
            .containers
            .insert("setup".into(), identity("setup", true, image));
        assert!(runtime_selection(&m, &prior, &selected).is_err());
        m["services"]["setup"] = json!({"labels":{SETUP_LABEL:"setup"}});
        assert!(runtime_selection(&m, &prior, &selected).is_err());
        m["services"]["app"]["depends_on"] = json!({});
        assert!(runtime_selection(&m, &prior, &selected).is_err());
    }

    #[test]
    fn retained_recovery_keeps_full_model_but_requires_an_explicit_runtime_dependency_closure() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        let mut full = model(&p);
        let image = p.approved_images.first().unwrap();
        let mut prior = ProjectResources::default();
        for role in ["app", "openbao", "openbao-unseal", "installer-acme-http01"] {
            full["services"][role] = full["services"]["app"].clone();
            prior
                .containers
                .insert(role.into(), identity(role, false, image));
        }
        full["services"]["setup"] = json!({"labels":{SETUP_LABEL:"setup"}});
        prior
            .containers
            .insert("setup".into(), identity("setup", true, image));
        full["services"]["openbao-unseal"]["depends_on"] =
            json!({"openbao":{"condition":"service_healthy"}});
        let selected: Vec<String> = ["openbao", "openbao-unseal", "installer-acme-http01"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let original = full.clone();
        let roles = retained_runtime_selection(&full, &prior, &selected).unwrap();
        assert_eq!(roles, selected.iter().cloned().collect());
        assert_eq!(
            full, original,
            "admission must retain the complete native model"
        );
        assert!(
            runtime_selection(&full, &prior, &selected).is_err(),
            "ordinary runtime admission retains its existing no-setup-model policy"
        );
        for mutation in [
            "empty",
            "duplicate",
            "unknown",
            "missing-model",
            "missing-retained",
            "setup-selected",
            "setup-dependency",
            "unselected-dependency",
            "incomplete-closure",
            "retained-setup",
            "malformed-dependencies",
            "setup-condition",
        ] {
            let mut model = full.clone();
            let mut retained = prior.clone();
            let mut selection = selected.clone();
            match mutation {
                "empty" => selection.clear(),
                "duplicate" => selection.push("openbao".into()),
                "unknown" => selection.push("foreign".into()),
                "missing-model" => {
                    model["services"].as_object_mut().unwrap().remove("openbao");
                }
                "missing-retained" => {
                    retained.containers.remove("openbao");
                }
                "setup-selected" => selection.push("setup".into()),
                "setup-dependency" => {
                    model["services"]["openbao"]["depends_on"] =
                        json!({"setup":{"condition":"service_completed_successfully"}})
                }
                "unselected-dependency" => {
                    model["services"]["openbao"]["depends_on"] =
                        json!({"app":{"condition":"service_started"}})
                }
                "incomplete-closure" => selection.retain(|role| role != "openbao"),
                "retained-setup" => retained.containers.get_mut("openbao").unwrap().setup = true,
                "malformed-dependencies" => {
                    model["services"]["openbao-unseal"]["depends_on"] = json!(["openbao"])
                }
                "setup-condition" => {
                    model["services"]["openbao-unseal"]["depends_on"]["openbao"]["condition"] =
                        json!("service_completed_successfully")
                }
                _ => unreachable!(),
            }
            assert!(
                retained_runtime_selection(&model, &retained, &selection).is_err(),
                "accepted {mutation}"
            );
        }
    }

    #[test]
    fn infrastructure_start_checks_selected_health_and_all_retained_identities() {
        let mut resources = ProjectResources::default();
        for (role, setup, id) in [
            ("openbao", false, "a"),
            ("app", false, "b"),
            ("setup", true, "c"),
        ] {
            let mut container = identity(role, setup, "fixture");
            container.id = id.repeat(64);
            container.health_required = !setup;
            resources.containers.insert(role.into(), container);
        }
        let rows = vec![
            json!({"Service":"openbao","ID":"a".repeat(64),"State":"running","Health":"healthy"}),
            json!({"Service":"app","ID":"b".repeat(64),"State":"exited","Health":"unhealthy"}),
            json!({"Service":"setup","ID":"c".repeat(64),"State":"exited","ExitCode":0}),
        ];
        let selected = BTreeSet::from(["openbao".into()]);
        assert!(completed_selected(&resources, &rows, Some(&selected)));
        assert!(!completed(&resources, &rows));
        assert!(!completed_selected(
            &resources,
            &rows,
            Some(&BTreeSet::from(["app".into()]))
        ));
        assert!(!completed_selected(
            &resources,
            &rows,
            Some(&BTreeSet::from(["setup".into()]))
        ));
        for (row, field, value) in [
            (0, "Health", json!("unhealthy")),
            (1, "ID", json!("foreign")),
            (2, "ExitCode", json!(1)),
        ] {
            let mut invalid = rows.clone();
            invalid[row][field] = value;
            assert!(!completed_selected(&resources, &invalid, Some(&selected)));
        }
        assert!(!completed_selected(&resources, &rows[..2], Some(&selected)));
        let mut duplicate = rows.clone();
        duplicate[1] = rows[0].clone();
        assert!(!completed_selected(&resources, &duplicate, Some(&selected)));
    }

    #[test]
    fn private_openbao_inputs_do_not_bypass_missing_files_links_or_missing_custody() {
        let root = tempfile::tempdir().unwrap();
        let mut p = inputs(root.path());
        let state = root.path().join("openbao-state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        p.writable_bind_roots.insert(state.clone());
        let token = state.join("root.token");
        assert!(mount_policy(token.to_str().unwrap(), true, &p, true).is_err());
        assert!(private_openbao_input(&token, true, &p).is_err());
        assert!(private_openbao_input(&token, false, &p).is_err());
        assert!(!private_openbao_input(&state.join("unseal.key"), true, &p).unwrap());
        fs::write(root.path().join("outside"), b"fixture").unwrap();
        symlink(root.path().join("outside"), &token).unwrap();
        assert!(mount_policy(token.to_str().unwrap(), true, &p, true).is_err());
    }

    #[test]
    fn opaque_openbao_custody_requires_exact_anchor_engine_and_completed_jobs() {
        let root = tempfile::tempdir().unwrap();
        let mut p = inputs(root.path());
        let image = p.approved_images.first().unwrap().clone();
        let mut resources = ProjectResources::default();
        for role in ["openbao-tls-init", "openbao-bootstrap"] {
            resources
                .containers
                .insert(role.into(), identity(role, true, &image));
        }
        p.prior = Some(ComposeReceipt {
            schema: "elevenid.installer-compose-operation/v1".into(),
            project: p.project.clone(),
            engine_id: "engine".into(),
            operation: "bootstrap".into(),
            configuration_sha256: "a".repeat(64),
            input_files: BTreeMap::new(),
            command_succeeded: true,
            client_exit_code: Some(0),
            failure_class: None,
            observation_validated: true,
            resources: Some(resources),
            status: Vec::new(),
            installation_ready: false,
        });
        let directory = PrivateDirectoryIdentity {
            dev: crate::installer_filesystem::DeviceBinding::Legacy(1),
            ino: 2,
            uid: unsafe { libc::geteuid() }.saturating_add(1),
            gid: 3,
            mode: 0o700,
        };
        let mut record = OpenBaoCustody {
            schema: "elevenid.installer-openbao-private-inputs/v1".into(),
            project: p.project.clone(),
            engine_id: "engine".into(),
            tls_container_id: "d".repeat(64),
            tls_image: image,
            directory: directory.clone(),
        };
        validate_openbao_custody(&record, &p, &directory).unwrap();
        let stable = PrivateDirectoryIdentity {
            dev: crate::installer_filesystem::DeviceBinding::ext4_for_test(2160, [7; 16]),
            ..directory.clone()
        };
        let rebooted = PrivateDirectoryIdentity {
            dev: crate::installer_filesystem::DeviceBinding::ext4_for_test(2096, [7; 16]),
            ..stable.clone()
        };
        record.directory = stable.clone();
        validate_openbao_custody(&record, &p, &rebooted).unwrap();
        record.engine_id = "other".into();
        assert_eq!(
            validate_openbao_custody(&record, &p, &rebooted),
            Err(REFUSED.into())
        );
        record.engine_id = "engine".into();
        for (field, changed) in [("ino", 999), ("uid", 999), ("gid", 999), ("mode", 0o755)] {
            let mut altered = serde_json::to_value(&rebooted).unwrap();
            altered[field] = json!(changed);
            let altered = serde_json::from_value(altered).unwrap();
            assert!(
                validate_openbao_custody(&record, &p, &altered).is_err(),
                "{field}"
            );
        }
        let wrong_filesystem = PrivateDirectoryIdentity {
            dev: crate::installer_filesystem::DeviceBinding::ext4_for_test(2160, [8; 16]),
            ..stable
        };
        assert_eq!(
            validate_openbao_custody(&record, &p, &wrong_filesystem),
            Err(REFUSED.into()),
            "a changed UUID is not the legacy device-number diagnosis"
        );
        let downgraded = PrivateDirectoryIdentity {
            dev: crate::installer_filesystem::DeviceBinding::Legacy(2160),
            ..rebooted.clone()
        };
        assert_eq!(
            validate_openbao_custody(&record, &p, &downgraded),
            Err(REFUSED.into())
        );
        record.directory.dev = crate::installer_filesystem::DeviceBinding::Legacy(2160);
        assert_eq!(
            validate_openbao_custody(&record, &p, &rebooted),
            Err(OPENBAO_DEVICE_IDENTITY_CHANGED.into())
        );
        record.directory = directory.clone();
        // A kernel can assign the same retained filesystem a new device number
        // after a cold boot. A v1 receipt has no stable filesystem identifier,
        // so this remains a refusal, with a distinct bounded diagnosis.
        let mut renumbered = directory.clone();
        renumbered.dev =
            crate::installer_filesystem::DeviceBinding::Legacy(directory.dev.device() + 1);
        assert_eq!(
            validate_openbao_custody(&record, &p, &renumbered),
            Err(OPENBAO_DEVICE_IDENTITY_CHANGED.into())
        );
        for changed in [
            PrivateDirectoryIdentity {
                ino: renumbered.ino + 1,
                ..renumbered.clone()
            },
            PrivateDirectoryIdentity {
                uid: renumbered.uid + 1,
                ..renumbered.clone()
            },
            PrivateDirectoryIdentity {
                gid: renumbered.gid + 1,
                ..renumbered.clone()
            },
            PrivateDirectoryIdentity {
                mode: 0o755,
                ..renumbered.clone()
            },
        ] {
            assert_eq!(
                validate_openbao_custody(&record, &p, &changed),
                Err(REFUSED.into())
            );
        }
        record.engine_id = "other".into();
        assert!(validate_openbao_custody(&record, &p, &directory).is_err());
        assert_eq!(
            validate_openbao_custody(&record, &p, &renumbered),
            Err(REFUSED.into())
        );
        record.engine_id = "engine".into();
        record.directory.ino += 1;
        assert!(validate_openbao_custody(&record, &p, &directory).is_err());
        assert_eq!(
            validate_openbao_custody(&record, &p, &renumbered),
            Err(REFUSED.into())
        );
        record.directory = directory.clone();
        record.tls_container_id = "f".repeat(64);
        assert!(validate_openbao_custody(&record, &p, &directory).is_err());
        record.tls_container_id = "d".repeat(64);
        p.prior
            .as_mut()
            .unwrap()
            .resources
            .as_mut()
            .unwrap()
            .containers
            .get_mut("openbao-bootstrap")
            .unwrap()
            .setup_execution
            .as_mut()
            .unwrap()
            .completed_without_restart = false;
        assert!(validate_openbao_custody(&record, &p, &directory).is_err());
        assert_eq!(
            validate_openbao_custody(&record, &p, &renumbered),
            Err(REFUSED.into())
        );
    }

    #[test]
    fn supported_native_baseline_has_no_unverified_version_fallback() {
        for value in ["5.6.1", "v5.6.1\n", "5.6.1+ds1-0ubuntu1~24.04.1"] {
            assert!(version_supported(value));
        }
        for value in [
            "2.24.4",
            "5.6.0",
            "5.6.2",
            "5.7.1",
            "5.6.1-rc.1",
            "5.6.1+",
            "5.6.1+bad/path",
            "5.6.1+bad value",
        ] {
            assert!(!version_supported(value), "{value}");
        }
        let newer = require_version("5.7.1").unwrap_err();
        assert!(newer.contains(COMPOSE_VERSION));
        assert!(newer.contains("--check-compatibility"));
        assert!(newer.contains("newer version is not automatically compatible"));
    }

    #[test]
    fn native_policy_rejects_unapproved_images_and_authority_options() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        admit_model(&model(&p), &p).unwrap();
        for (field, value) in [
            ("image", json!("example.invalid/runtime:latest")),
            ("build", json!({"context":"."})),
            ("provider", json!({"type":"other"})),
            ("privileged", json!(true)),
            ("network_mode", json!("host")),
            ("pid", json!("host")),
            ("ipc", json!("host")),
            ("devices", json!(["/dev/sda"])),
            ("post_start", json!([{"command":"echo unsafe"}])),
            ("init", json!(false)),
            ("mem_limit", json!(0)),
            ("security_opt", json!(["seccomp:unconfined"])),
            ("cap_add", json!(["SYS_ADMIN"])),
        ] {
            let mut m = model(&p);
            m["services"]["app"][field] = value;
            assert!(admit_model(&m, &p).is_err(), "{field}");
        }
    }

    #[test]
    fn repository_digests_preserve_only_existing_docker_hub_default_aliases() {
        let hash = "a".repeat(64);
        let approved = format!("docker.io/library/postgres@sha256:{hash}");
        for repository in [
            "postgres",
            "library/postgres",
            "docker.io/postgres",
            "docker.io/library/postgres",
        ] {
            validate_image_digest(
                &json!({"Id":format!("sha256:{}","b".repeat(64)),
                "RepoDigests":[format!("{repository}@sha256:{hash}")]}),
                &approved,
            )
            .unwrap();
        }
        for repository in [
            "ghcr.io/library/postgres",
            "registry-1.docker.io/library/postgres",
            "index.docker.io/library/postgres",
            "docker.io:443/library/postgres",
            "team/postgres",
            "redis",
            "postgres:16",
            "docker.io//postgres",
            "Postgres",
        ] {
            assert!(validate_image_digest(
                &json!({"Id":format!("sha256:{}","b".repeat(64)),
                "RepoDigests":[format!("{repository}@sha256:{hash}")]}),
                &approved
            )
            .is_err());
        }
        assert!(validate_image_digest(
            &json!({"Id":format!("sha256:{}","b".repeat(64)),
            "RepoDigests":[format!("postgres@sha256:{}","c".repeat(64))]}),
            &approved
        )
        .is_err());
    }

    #[test]
    #[cfg(not(feature = "installer-development"))]
    fn released_compose_inputs_reject_unsigned_image_authority() {
        let root = tempfile::tempdir().unwrap();
        let mut value = serde_json::to_value(inputs(root.path())).unwrap();
        value["development_image"] = Value::Null;
        assert!(serde_json::from_value::<ComposeInputs>(value).is_err());
    }

    #[test]
    #[cfg(feature = "installer-development")]
    fn development_image_cannot_move_to_gateway_helpers_or_another_role() {
        let root = tempfile::tempdir().unwrap();
        let mut p = inputs(root.path());
        let image = crate::installer_development_image::test_fixture();
        assert!(!p.valid_image_reference(&image.image_id));
        let mut selected = model(&p);
        let mut service = selected["services"]
            .as_object_mut()
            .unwrap()
            .remove("app")
            .unwrap();
        service["image"] = json!(image.image_id);
        selected["services"]["signing-keys"] = service.clone();
        image.bind_inputs(&mut p).unwrap();
        image.require_inputs(&p).unwrap();
        assert!(p.valid_image_reference(&image.image_id));
        admit_model(&selected, &p).unwrap();
        for role in ["gateway", "installer-tls", "app"] {
            let mut wrong = selected.clone();
            wrong["services"][role] = service.clone();
            assert!(admit_model(&wrong, &p).is_err(), "{role}");
        }
        let mut fallback = selected.clone();
        fallback["services"]["signing-keys"]["image"] =
            json!("example.invalid/runtime@sha256:".to_owned() + &"c".repeat(64));
        assert!(admit_model(&fallback, &p).is_err());
        p.files.pop();
        assert!(image.require_inputs(&p).is_err());
    }

    #[test]
    fn only_setup_jobs_can_request_the_reviewed_output_transfer_capabilities() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        let mut m = model(&p);
        m["services"]["app"]["cap_add"] = json!(["CAP_DAC_OVERRIDE", "CHOWN"]);
        m["services"]["app"]["cap_drop"] = json!(["ALL"]);
        assert!(admit_model(&m, &p).is_err());
        m["services"]["app"]["labels"][SETUP_LABEL] = json!("setup");
        admit_model(&m, &p).unwrap();
        for value in [
            json!(["SYS_ADMIN"]),
            json!(["IPC_LOCK"]),
            json!(["CHOWN", "CAP_CHOWN"]),
        ] {
            m["services"]["app"]["cap_add"] = value;
            assert!(admit_model(&m, &p).is_err());
        }
        m["services"]["app"]["cap_add"] = json!(["CHOWN"]);
        m["services"]["app"]["cap_drop"] = json!([]);
        assert!(admit_model(&m, &p).is_err());
    }

    #[test]
    fn only_reserved_loopback_publication_is_admitted() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        let mut m = model(&p);
        m["services"]["app"]["ports"] =
            json!([{"host_ip":"127.0.0.1","published":"18443","target":8443,"protocol":"tcp"}]);
        admit_model(&m, &p).unwrap();
        for (field, value) in [
            ("host_ip", json!("0.0.0.0")),
            ("host_ip", json!("::")),
            ("published", json!("18444")),
            ("published", json!("18443-18445")),
            ("protocol", json!("udp")),
        ] {
            let mut wrong = m.clone();
            wrong["services"]["app"]["ports"][0][field] = value;
            assert!(admit_model(&wrong, &p).is_err());
        }
    }

    #[test]
    fn configured_ingress_publication_is_exact_and_requires_bound_selection() {
        let listener = crate::installer_hosting::Listener {
            bind_address: "0.0.0.0".parse().unwrap(),
            port: 18443,
        };
        let port = json!({"host_ip":"0.0.0.0","published":"18443","target":8443,"protocol":"tcp"});
        published_ingress(&port, listener).unwrap();
        for (field, value) in [
            ("host_ip", json!("127.0.0.1")),
            ("host_ip", json!("::")),
            ("published", json!("18444")),
            ("target", json!(8200)),
            ("protocol", json!("udp")),
        ] {
            let mut wrong = port.clone();
            wrong[field] = value;
            assert!(published_ingress(&wrong, listener).is_err());
        }
        let root = tempfile::tempdir().unwrap();
        let mut p = inputs(root.path());
        p.ingress_listener = Some(listener);
        let mut m = model(&p);
        m["services"]["app"]["ports"] = json!([port]);
        // Constructing an allowance never grants a public bind, even if the
        // exact listener would otherwise match. Private services stay private.
        assert!(admit_model(&m, &p).is_err());
    }

    #[test]
    fn connector_image_cannot_be_reassigned_to_core_services() {
        let root = tempfile::tempdir().unwrap();
        let mut p = inputs(root.path());
        let connector = format!(
            "{}@sha256:{}",
            crate::installer_hosting_addon::IMAGE_REPOSITORY,
            "d".repeat(64)
        );
        let core = p.approved_images.iter().next().unwrap().clone();
        p.approved_images.insert(connector.clone());
        assert!(p.permits_image("cloudflared", &connector));
        assert!(!p.permits_image("gateway", &connector));
        assert!(!p.permits_image("installer-ingress", &connector));
        assert!(!p.permits_image("cloudflared", &core));
    }

    #[test]
    fn stopped_ingress_keeps_configured_binding_without_requiring_live_ports() {
        let root = tempfile::tempdir().unwrap();
        let mut p = inputs(root.path());
        p.ingress_listener = Some(crate::installer_hosting::Listener {
            bind_address: "0.0.0.0".parse().unwrap(),
            port: 18443,
        });
        let configured = json!({"8443/tcp":[{"HostIp":"0.0.0.0","HostPort":"18443"}]});
        live_port_bindings(&configured, "installer-ingress", &p, true).unwrap();
        live_port_bindings(&json!({"8443/tcp":null}), "installer-ingress", &p, false).unwrap();
        assert!(
            live_port_bindings(&json!({"8443/tcp":null}), "installer-ingress", &p, true).is_err()
        );
        assert!(live_port_bindings(&configured, "gateway", &p, false).is_err());
        let mut wrong = configured.clone();
        wrong["8200/tcp"] = json!([{"HostIp":"0.0.0.0","HostPort":"18443"}]);
        assert!(live_port_bindings(&wrong, "installer-ingress", &p, false).is_err());
    }

    fn restarting_ingress_fixture() -> (tempfile::TempDir, InstallerState, ComposeSession, Value) {
        let (root, state, mut session) = receipt_fixture();
        session.inputs.ingress_listener = Some(crate::installer_hosting::Listener {
            bind_address: "127.0.0.1".parse().unwrap(),
            port: 18443,
        });
        let network = format!("{}_default", session.inputs.project);
        let container = json!({
            "Config": {"Labels": {
                "com.docker.compose.service": "installer-ingress",
                SETUP_LABEL: "runtime"
            }},
            "State": {"Status": "restarting", "Running": true, "Restarting": true},
            "HostConfig": {
                "Privileged": false,
                "Init": true,
                "SecurityOpt": ["no-new-privileges:true"],
                "IpcMode": "private",
                "NetworkMode": network,
                "PortBindings": {"8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18443"}]}
            },
            "NetworkSettings": {"Networks": {network: {}}, "Ports": {}},
            "Mounts": []
        });
        (root, state, session, container)
    }

    #[test]
    fn restarting_ingress_keeps_configured_binding_without_requiring_live_ports() {
        let (root, _state, session, mut container) = restarting_ingress_fixture();
        // Docker can retain Running=true during restart backoff while no
        // listener is published. Admission must reach credential recovery.
        for ports in [
            json!({}),
            Value::Null,
            json!({"8443/tcp": null}),
            container["HostConfig"]["PortBindings"].clone(),
        ] {
            container["NetworkSettings"]["Ports"] = ports;
            session.live_policy(&container).unwrap();
        }
        assert!(!root.path().join("docker-invoked").exists());
    }

    #[test]
    fn running_ingress_requires_live_ports_unless_restart_is_explicit() {
        let (_root, _state, session, mut container) = restarting_ingress_fixture();
        container["State"]["Status"] = json!("running");
        for restarting in [json!(false), Value::Null, json!("true"), json!(0)] {
            container["State"]["Restarting"] = restarting;
            assert!(session.live_policy(&container).is_err());
        }
        container["State"]
            .as_object_mut()
            .unwrap()
            .remove("Restarting");
        assert!(session.live_policy(&container).is_err());

        container["State"]["Restarting"] = json!(false);
        container["NetworkSettings"]["Ports"] = container["HostConfig"]["PortBindings"].clone();
        session.live_policy(&container).unwrap();

        container["State"] = json!({"Status": "exited", "Running": false, "Restarting": false});
        container["NetworkSettings"]["Ports"] = json!({});
        session.live_policy(&container).unwrap();
    }

    #[test]
    fn restarting_ingress_rejects_changed_configured_or_live_ports() {
        let (_root, _state, session, container) = restarting_ingress_fixture();
        for (section, field) in [("HostConfig", "PortBindings"), ("NetworkSettings", "Ports")] {
            for ports in [
                json!({"8443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "18443"}]}),
                json!({"8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18444"}]}),
                json!({"8200/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18443"}]}),
                json!({"8443/udp": [{"HostIp": "127.0.0.1", "HostPort": "18443"}]}),
                json!({"8443/tcp": [
                    {"HostIp": "127.0.0.1", "HostPort": "18443"},
                    {"HostIp": "127.0.0.1", "HostPort": "18443"}
                ]}),
            ] {
                let mut wrong = container.clone();
                wrong[section][field] = ports;
                assert!(session.live_policy(&wrong).is_err(), "{section}.{field}");
            }
        }
        for ports in [json!({}), Value::Null, json!({"8443/tcp": null})] {
            let mut wrong = container.clone();
            wrong["HostConfig"]["PortBindings"] = ports;
            assert!(session.live_policy(&wrong).is_err());
        }
    }

    #[test]
    fn restarting_ingress_still_enforces_host_security_policy() {
        let (_root, _state, session, mut container) = restarting_ingress_fixture();
        container["HostConfig"]["Privileged"] = json!(true);
        assert!(session.live_policy(&container).is_err());
    }

    #[test]
    fn binds_are_contained_existing_and_never_auto_created() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        fs::create_dir(root.path().join("state")).unwrap();
        fs::create_dir(root.path().join("inputs")).unwrap();
        fs::write(root.path().join("inputs/read-only"), b"input").unwrap();
        let mut m = model(&p);
        m["services"]["app"]["volumes"] = json!([{"type":"bind","source":root.path().join("state"),
            "target":"/data","bind":{"create_host_path":false}}]);
        admit_model(&m, &p).unwrap();
        for source in [
            PathBuf::from("/var/run/docker.sock"),
            root.path().join("state-other"),
            root.path().join("state/missing"),
        ] {
            let mut wrong = m.clone();
            wrong["services"]["app"]["volumes"][0]["source"] = json!(source);
            assert!(admit_model(&wrong, &p).is_err());
        }
        m["services"]["app"]["volumes"][0]["source"] = json!(root.path().join("inputs/read-only"));
        assert!(admit_model(&m, &p).is_err());
        m["services"]["app"]["volumes"][0]["read_only"] = json!(true);
        admit_model(&m, &p).unwrap();
        m["services"]["app"]["volumes"][0]["bind"]["create_host_path"] = json!(true);
        assert!(admit_model(&m, &p).is_err());
        symlink(
            root.path().join("inputs/read-only"),
            root.path().join("state/link"),
        )
        .unwrap();
        assert!(mount_policy(
            root.path().join("state/link").to_str().unwrap(),
            true,
            &p,
            true
        )
        .is_err());
    }

    #[test]
    fn selected_secret_files_are_local_but_unused_future_outputs_are_not_opened() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        fs::create_dir(root.path().join("inputs")).unwrap();
        let mut m = model(&p);
        m["secrets"] = json!({"future":{"file":root.path().join("inputs/not-created-yet")}});
        admit_model(&m, &p).unwrap();
        m["services"]["app"]["secrets"] =
            json!([{"source":"future","target":"/run/secrets/future"}]);
        assert!(admit_model(&m, &p).is_err());
        fs::write(root.path().join("inputs/not-created-yet"), b"fixture").unwrap();
        admit_model(&m, &p).unwrap();
        m["secrets"]["future"]["external"] = json!(true);
        assert!(admit_model(&m, &p).is_err());
    }

    #[test]
    fn networks_and_volumes_are_scoped_and_cannot_adopt_external_resources() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        for kind in ["networks", "volumes"] {
            let mut m = model(&p);
            m[kind]["data"] = json!({"name":format!("{}_data",p.project)});
            admit_model(&m, &p).unwrap();
            for (field, value) in [
                ("name", json!("neighbor_data")),
                ("external", json!(true)),
                ("driver_opts", json!({"device":"/"})),
            ] {
                let mut wrong = m.clone();
                wrong[kind]["data"][field] = value;
                assert!(admit_model(&wrong, &p).is_err());
            }
        }
    }

    #[test]
    fn resource_census_includes_unlabelled_name_collisions_without_neighbors() {
        let project = format!("marty-install-{}", "a".repeat(32));
        let owned = format!("{project}_default");
        let collision = format!("{project}_data");
        let neighbor = format!("neighbor_{project}_data");
        let observed = resource_names(
            &format!("{owned}\n"),
            &format!("{owned}\n{collision}\n{neighbor}\n"),
            &project,
        )
        .unwrap();
        assert_eq!(observed, BTreeSet::from([owned.clone(), collision]));
        assert!(!observed.contains(&neighbor));
        assert!(resource_names(&format!("{owned}\n{owned}\n"), "", &project).is_err());
        // Labels alone never make an unrelated name part of this project.
        assert!(resource_names(&format!("{neighbor}\n"), "", &project).is_err());
    }

    #[test]
    fn input_receipts_reject_changed_linked_or_shared_writable_files() {
        let root = tempfile::tempdir().unwrap();
        let config = bound(&root.path().join("compose.yml"), b"services: {}\n");
        regular_bound(&config, root.path()).unwrap();
        let mut wrong = config.clone();
        wrong.sha256 = "d".repeat(64);
        assert!(regular_bound(&wrong, root.path()).is_err());
        fs::set_permissions(&config.path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(regular_bound(&config, root.path()).is_err());
        fs::set_permissions(&config.path, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&config.path, root.path().join("linked.yml")).unwrap();
        wrong = config.clone();
        wrong.path = root.path().join("linked.yml");
        assert!(regular_bound(&wrong, root.path()).is_err());
        fs::hard_link(&config.path, root.path().join("hard.yml")).unwrap();
        assert!(regular_bound(&config, root.path()).is_err());
    }

    #[test]
    fn retained_setup_completion_rejects_reexecution_or_uncertain_state() {
        let original = setup_inspection();
        assert!(retained_setup_completed(&original));
        for (field, value) in [
            ("Status", json!("running")),
            ("Running", json!(true)),
            ("Paused", json!(true)),
            ("Restarting", json!(true)),
            ("Dead", json!(true)),
            ("OOMKilled", json!(true)),
            ("ExitCode", json!(1)),
        ] {
            let mut changed = original.clone();
            changed["State"][field] = value;
            assert!(!retained_setup_completed(&changed));
        }
        for value in [json!(1), json!("0"), Value::Null] {
            let mut changed = original.clone();
            changed["RestartCount"] = value;
            assert!(!retained_setup_completed(&changed));
        }
    }

    #[test]
    fn failure_evidence_keeps_only_fixed_classification_and_numeric_exit() {
        assert_eq!(command_outcome(&Ok(String::new()), true), (Some(0), None));
        assert_eq!(
            command_outcome(&Ok(String::new()), false),
            (Some(0), Some("postcondition_not_established".into()))
        );
        assert_eq!(command_outcome(&Err("Compose setup failed (exit=Some(42)); inspect private project evidence; no retry was performed".into()),false),
            (Some(42),Some("client_exit_nonzero".into())));
        for secret in [
            "token=PRIVATE",
            "Compose setup failed (exit=Some(1)); token=PRIVATE",
        ] {
            let result = command_outcome(&Err(secret.into()), false);
            assert_eq!(
                result,
                (None, Some("runtime_boundary_outcome_uncertain".into()))
            );
        }
    }

    #[test]
    fn finite_runtime_exit_classification_does_not_admit_timeouts_or_signals() {
        assert_eq!(
            command_outcome(
                &Err(
                    "Docker command failed (exit=Some(1)); inspect owned runtime separately".into()
                ),
                false
            ),
            (Some(1), Some("client_exit_nonzero".into()))
        );
        for error in [
            "Docker command failed (exit=None); inspect owned runtime separately",
            "Docker command failed (exit=Some(137)); inspect owned runtime separately",
            "Docker command failed (exit=Some(1)); private sentinel",
        ] {
            assert_eq!(
                command_outcome(&Err(error.into()), false),
                (None, Some("runtime_boundary_outcome_uncertain".into()))
            );
        }
        for error in [
            "Docker command timed out; owned child process group was cancelled",
            "Compose wait deadline reached; inspect retained project before recovery",
        ] {
            assert_eq!(
                command_outcome(&Err(error.into()), false),
                (None, Some("client_timeout_outcome_uncertain".into()))
            );
        }
    }

    fn receipt_fixture() -> (tempfile::TempDir, InstallerState, ComposeSession) {
        receipt_fixture_with_profile(RuntimeProfile::Rootful)
    }

    fn receipt_fixture_with_profile(
        profile: RuntimeProfile,
    ) -> (tempfile::TempDir, InstallerState, ComposeSession) {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let executable = root.path().join("docker-fixture");
        fs::write(
            &executable,
            "#!/bin/sh\n: > \"${0%/*}/docker-invoked\"\nexit 97\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        // Receipt-only fixture: no socket is opened and this executable must
        // never run. The synthetic binding works for root and non-root tests.
        let binding = RuntimeBinding {
            docker_host: if profile == RuntimeProfile::Rootless {
                format!("unix:///run/user/{}/docker.sock", unsafe {
                    libc::geteuid()
                })
            } else {
                "unix:///var/run/docker.sock".into()
            },
            engine_id: "test-engine".into(),
            openbao_port: 18443,
            profile,
        };
        let installation = root.path().join("installation");
        let mut state = InstallerState::create_with_runtime(
            &installation,
            crate::installer_state::Identity {
                source_sha: "0".repeat(40),
                release_tag: "v0.0.0".into(),
                inventory_sha256: format!("sha256:{}", "b".repeat(64)),
            },
            binding.clone(),
        )
        .unwrap();
        state.create_private_directory("evidence").unwrap();
        let mut inputs = inputs(&installation);
        inputs.project = state.journal().compose_project();
        let session = ComposeSession {
            docker: DockerRunner::new(
                &executable,
                &binding.docker_host,
                &binding.engine_id,
                root.path(),
            )
            .unwrap(),
            binding,
            model: model(&inputs),
            inputs,
            hashes: BTreeMap::new(),
            configuration_sha256: "a".repeat(64),
            bindings: BTreeMap::from([(installation.join("PRIVATE-input.env"), "b".repeat(64))]),
            cleanup_only: false,
            generation_transition: None,
            feature_producer_observation: None,
            runtime_recovery_roles: None,
        };
        (root, state, session)
    }

    #[test]
    fn selected_feature_helper_output_survives_setup_and_retained_runtime_handoffs() {
        use crate::{installer_application, installer_features as features};

        for selected_identity in [None, Some(false), Some(true)] {
            let (root, mut state, mut session) =
                receipt_fixture_with_profile(RuntimeProfile::Rootless);
            state
                .advance(crate::installer_state::Phase::Verified)
                .unwrap();
            let installation = session.inputs.installation.clone();
            let bundle = installation.join("bundle");
            let layer = |name: &str| {
                let path = bundle.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::copy(
                    crate::product_test_fixture::root().join(name),
                    &path,
                )
                .unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
                installer_application::bundle_bound(&bundle, name).unwrap()
            };
            for name in [
                "docker-compose.selfhost.openbao.yml",
                "deploy-config/compose/selfhost-installer/compose.bootstrap.yml",
            ] {
                layer(name);
            }
            if let Some(with_identity) = selected_identity {
                let mut configuration = json!({
                    "schema":"elevenid.installer-feature-profile/v1",
                    "agent_trust":{
                        "organization_id":"00000000-0000-4000-8000-000000000001",
                        "enrollment":{"audience":"https://api.example.test",
                            "policy_profile":"urn:marty:managed-key-enrollment-policy:v1",
                            "policy_revision":1},
                        "approval":{"profile":"urn:marty:organization-approval:v1",
                            "version":"1.0.0",
                            "status_ref":"https://api.example.test/v1/delegation/status"}
                    }
                });
                if with_identity {
                    configuration["agent_trust"]["delegated_use"] =
                        json!({"activation":"awaiting_owner_configuration"});
                }
                let source = root.path().join("feature-profile.json");
                bound(&source, &serde_json::to_vec(&configuration).unwrap());
                features::select(features::prepare(Some(&source), true).unwrap(), &mut state)
                    .unwrap();
            }
            let image = session.inputs.approved_images.first().unwrap().clone();
            let images = ["gateway", "openbao_didcomm_image"]
                .into_iter()
                .map(|role| (role.to_owned(), image.clone()))
                .collect();
            let bootstrap = installer_application::bootstrap_inputs(
                &installation,
                &bundle,
                &mut state,
                &images,
                "fixture-nonce",
            )
            .unwrap();
            let output = installation.join(crate::installer_feature_identity::OUTPUT_DIRECTORY);
            fs::create_dir(&output).unwrap();
            let helper = ContainerIdentity {
                read_only: true,
                cap_drop: BTreeSet::from(["ALL".into()]),
                memory_limit: 536870912,
                ..identity("installer-feature-identities", true, &image)
            };
            let receipt = ComposeReceipt {
                schema: "elevenid.installer-compose-operation/v1".into(),
                project: bootstrap.project.clone(),
                engine_id: session.binding.engine_id.clone(),
                operation: "setup-installer-feature-identities".into(),
                configuration_sha256: "d".repeat(64),
                input_files: BTreeMap::new(),
                command_succeeded: true,
                client_exit_code: Some(0),
                failure_class: None,
                observation_validated: true,
                resources: Some(ProjectResources {
                    containers: BTreeMap::from([(helper.service.clone(), helper)]),
                    ..ProjectResources::default()
                }),
                status: Vec::new(),
                installation_ready: false,
            };
            session.inputs = installer_application::job_inputs(
                &bootstrap,
                receipt.clone(),
                "installer-ingress-provision",
            );
            assert_eq!(session.inputs.services, ["installer-ingress-provision"]);
            assert!(session
                .inputs
                .prior
                .as_ref()
                .unwrap()
                .resources
                .as_ref()
                .unwrap()
                .containers
                .contains_key("installer-feature-identities"));
            let network = format!("{}_default", bootstrap.project);
            let mut container = setup_inspection();
            container["Config"] = json!({"Labels":{
                "com.docker.compose.service":"installer-feature-identities",
                SETUP_LABEL:"setup"
            }});
            container["HostConfig"] = json!({
                "Privileged":false,"Init":true,"ReadonlyRootfs":true,
                "SecurityOpt":["no-new-privileges:true"],"IpcMode":"private",
                "NetworkMode":network,"PortBindings":{},"CapDrop":["ALL"]
            });
            container["NetworkSettings"] = json!({"Networks":{network:{}},"Ports":{}});
            container["Mounts"] =
                json!([{"Type":"bind","Source":output,"Destination":"/output","RW":true}]);
            // This is the completed helper mount inspected before the next
            // setup intent is written. A present directory grants no authority.
            assert_eq!(
                session.live_policy(&container).is_ok(),
                selected_identity == Some(true)
            );
            assert!(!root.path().join("docker-invoked").exists());
            if selected_identity != Some(true) {
                continue;
            }
            for source in [
                installation.join("feature-identity-output-other"),
                root.path().join("foreign/feature-identity-output"),
                installation.clone(),
            ] {
                let mut wrong = container.clone();
                wrong["Mounts"][0]["Source"] = json!(source);
                assert!(session.live_policy(&wrong).is_err());
            }
            let mut readonly_only = session.inputs.clone();
            readonly_only.writable_bind_roots.remove(&output);
            readonly_only.readonly_bind_roots.insert(output.clone());
            session.inputs = readonly_only;
            assert!(session.live_policy(&container).is_err());

            // Application inputs clone the shared bootstrap roots; the saved
            // maintenance union must also retain the signed setup definition.
            let selection = state.with_inspection(features::load).unwrap().unwrap();
            for name in selection.layers().into_iter().chain([
                "deploy-config/compose/selfhost-installer/feature-profile/compose.runtime.yml",
                "deploy-config/compose/selfhost-installer/feature-profile/compose.agent-runtime.yml",
                "deploy-config/compose/selfhost-installer/feature-profile/compose.identities.yml",
            ]) {
                layer(name);
            }
            let mut application = bootstrap.clone();
            application.services = vec!["app".into()];
            application.prior = Some(receipt);
            selection.append_layers(&mut application, &bundle).unwrap();
            assert!(!application.files.iter().any(|file| {
                file.path
                    .ends_with("feature-profile/compose.identities.yml")
            }));
            session.inputs = application.clone();
            session.live_policy(&container).unwrap();
            let mut maintenance = application;
            maintenance.files = vec![layer(
                "deploy-config/compose/selfhost-installer/compose.runtime.yml",
            )];
            selection.append_layers(&mut maintenance, &bundle).unwrap();
            assert_eq!(
                maintenance
                    .files
                    .iter()
                    .filter(|file| {
                        file.path
                            .ends_with("feature-profile/compose.identities.yml")
                    })
                    .count(),
                1
            );
            session.inputs = maintenance;
            session.live_policy(&container).unwrap();
            let mut retained = model(&session.inputs);
            retained["services"]["installer-feature-identities"] = json!({
                "image":image,"init":true,"mem_limit":536870912,"restart":"no",
                "read_only":true,"cap_drop":["ALL"],
                "security_opt":["no-new-privileges:true"],
                "labels":{SETUP_LABEL:"setup"},
                "volumes":[{"type":"bind","source":output,"target":"/output",
                    "read_only":false,"bind":{"create_host_path":false}}]
            });
            session
                .inputs
                .prior
                .as_mut()
                .unwrap()
                .resources
                .as_mut()
                .unwrap()
                .containers
                .insert("app".into(), identity("app", false, &image));
            assert_eq!(
                ModelAdmission::RetainedRuntime
                    .admit(&retained, &session.inputs)
                    .unwrap(),
                Some(BTreeSet::from(["app".into()]))
            );
            let mut missing = retained.clone();
            missing["services"]
                .as_object_mut()
                .unwrap()
                .remove("installer-feature-identities");
            assert!(ModelAdmission::RetainedRuntime
                .admit(&missing, &session.inputs)
                .is_err());
            session
                .inputs
                .services
                .push("installer-feature-identities".into());
            assert!(ModelAdmission::RetainedRuntime
                .admit(&retained, &session.inputs)
                .is_err());
            assert!(!root.path().join("docker-invoked").exists());
        }
    }

    #[test]
    fn failed_compose_receipt_reports_retained_outcome_without_private_output() {
        for (command, exit, class) in [
            (
                Err("Compose setup failed (exit=Some(1)); inspect private project evidence; no retry was performed".into()),
                Some(1),
                "client_exit_nonzero",
            ),
            (Err("token=PRIVATE".into()), None, "runtime_boundary_outcome_uncertain"),
            (Ok("password=PRIVATE".into()), Some(0), "postcondition_not_established"),
        ] {
            let (root, mut state, session) = receipt_fixture();
            let error = session.receipt(
                &mut Evidence::Install(&mut state),
                "setup-openbao-bootstrap",
                &command,
                false,
                Ok(ProjectResources::default()),
                Ok(vec![json!({"Command":"secret=PRIVATE"})]),
            ).unwrap_err();
            assert!(error.starts_with(UNCERTAIN));
            assert!(error.contains("operation=setup-openbao-bootstrap"));
            assert!(error.contains(&format!("failure_class={class}")));
            assert!(error.contains(&format!("client_exit_code={}", exit.map_or_else(|| "unknown".into(), |code| code.to_string()))));
            assert!(error.contains("observation_validated=true"));
            assert!(error.ends_with("diagnostic=evidence/compose-setup-openbao-bootstrap-result.json"));
            assert!(!error.contains("PRIVATE"));
            let retained: Value = serde_json::from_slice(&fs::read(
                session.inputs.installation.join("evidence/compose-setup-openbao-bootstrap-result.json"),
            ).unwrap()).unwrap();
            assert_eq!(retained["client_exit_code"], json!(exit));
            assert_eq!(retained["failure_class"], class);
            assert_eq!(retained["command_succeeded"], false);
            assert_eq!(retained["observation_validated"], true);
            assert_eq!(retained["installation_ready"], false);
            assert!(!root.path().join("docker-invoked").exists());
        }
    }

    #[test]
    fn compose_receipt_distinguishes_missing_observation_from_success() {
        let (root, mut state, session) = receipt_fixture();
        let error = session
            .receipt(
                &mut Evidence::Install(&mut state),
                "openbao-api",
                &Ok(String::new()),
                true,
                Err("PRIVATE observation error".into()),
                Err("PRIVATE status error".into()),
            )
            .unwrap_err();
        assert!(
            error.contains("failure_class=none; client_exit_code=0; observation_validated=false")
        );
        assert!(!error.contains("PRIVATE"));
        let success = session
            .receipt(
                &mut Evidence::Install(&mut state),
                "openbao-ready",
                &Ok(String::new()),
                true,
                Ok(ProjectResources::default()),
                Ok(Vec::new()),
            )
            .unwrap();
        assert!(success.command_succeeded && success.observation_validated);
        assert_eq!(success.failure_class, None);
        assert!(!success.installation_ready);
        assert!(!root.path().join("docker-invoked").exists());
    }

    #[test]
    fn compose_failure_diagnostic_requires_valid_operation_and_exclusive_receipt() {
        let (root, mut state, session) = receipt_fixture();
        let error = session
            .receipt(
                &mut Evidence::Install(&mut state),
                "setup-openbao-bootstrap\nPRIVATE",
                &Err("PRIVATE".into()),
                false,
                Ok(ProjectResources::default()),
                Ok(Vec::new()),
            )
            .unwrap_err();
        assert_eq!(error, REFUSED);
        let name = "compose-setup-openbao-bootstrap-result.json";
        state
            .write_evidence(name, b"existing private receipt")
            .unwrap();
        let error = session
            .receipt(
                &mut Evidence::Install(&mut state),
                "setup-openbao-bootstrap",
                &Err("PRIVATE".into()),
                false,
                Ok(ProjectResources::default()),
                Ok(Vec::new()),
            )
            .unwrap_err();
        assert!(!error.contains("diagnostic="));
        assert!(!error.contains("PRIVATE"));
        assert_eq!(
            fs::read(session.inputs.installation.join("evidence").join(name)).unwrap(),
            b"existing private receipt"
        );
        assert!(!root.path().join("docker-invoked").exists());
    }

    #[test]
    fn failed_runtime_cleanup_requires_every_setup_completed_and_exact_observed_rows() {
        let root = tempfile::tempdir().unwrap();
        let p = inputs(root.path());
        let image = p.approved_images.first().unwrap();
        let mut resources = ProjectResources::default();
        resources
            .containers
            .insert("app".into(), identity("app", false, image));
        let mut setup = identity("setup", true, image);
        setup.id = "f".repeat(64);
        resources.containers.insert("setup".into(), setup);
        let model = json!({"name":p.project,"services":{"app":{"labels":{SETUP_LABEL:"runtime"}},
            "setup":{"labels":{SETUP_LABEL:"setup"}}}});
        let receipt = ComposeReceipt {
            schema: "elevenid.installer-compose-operation/v1".into(),
            project: p.project.clone(),
            engine_id: "engine".into(),
            operation: "application-up".into(),
            configuration_sha256: "a".repeat(64),
            input_files: BTreeMap::new(),
            command_succeeded: false,
            client_exit_code: Some(1),
            failure_class: Some("client_exit_nonzero".into()),
            observation_validated: true,
            resources: Some(resources),
            status: vec![
                json!({"Service":"app","ID":"d".repeat(64),"State":"running","Health":"unhealthy","ExitCode":0}),
                json!({"Service":"setup","ID":"f".repeat(64),"State":"exited","ExitCode":0}),
            ],
            installation_ready: false,
        };
        validate_failed_runtime_cleanup(&receipt, &model).unwrap();
        for mutation in 0..12 {
            let mut changed = receipt.clone();
            match mutation {
                0 => changed.operation = "setup-credential".into(),
                1 => changed.client_exit_code = None,
                2 => changed.failure_class = Some("client_timeout_outcome_uncertain".into()),
                3 => changed.command_succeeded = true,
                4 => changed.observation_validated = false,
                5 => changed.status[1]["State"] = json!("running"),
                6 => changed.status[1]["ExitCode"] = json!(7),
                7 => changed.status[0]["ID"] = json!("b".repeat(64)),
                8 => {
                    changed
                        .resources
                        .as_mut()
                        .unwrap()
                        .containers
                        .remove("setup");
                    changed.status.pop();
                }
                9 => {
                    changed
                        .resources
                        .as_mut()
                        .unwrap()
                        .containers
                        .get_mut("setup")
                        .unwrap()
                        .setup_execution
                        .as_mut()
                        .unwrap()
                        .completed_without_restart = false
                }
                10 => changed.schema = CLEANUP_RECEIPT_SCHEMA.into(),
                _ => changed.status.push(changed.status[0].clone()),
            }
            assert!(
                validate_failed_runtime_cleanup(&changed, &model).is_err(),
                "mutation {mutation}"
            );
        }
    }

    #[test]
    fn native_ps_accepts_array_or_json_lines_and_rejects_malformed_rows() {
        let rows_value =
            json!([{"Service":"app","State":"running"},{"Service":"job","State":"exited"}]);
        let array = serde_json::to_string(&rows_value).unwrap();
        let lines = rows_value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| format!("{v}\n"))
            .collect::<String>();
        assert_eq!(rows(&array).unwrap(), rows(&lines).unwrap());
        assert!(rows("{not json}").is_err());
    }

    #[test]
    fn completion_requires_full_container_ids_even_for_healthy_or_completed_rows() {
        let image = format!("example.invalid/runtime@sha256:{}", "c".repeat(64));
        let prefix = "a".repeat(12);
        let full = format!("{prefix}{}", "b".repeat(52));
        for setup in [false, true] {
            let mut container = identity("app", setup, &image);
            container.id = full.clone();
            container.health_required = !setup;
            let mut resources = ProjectResources::default();
            resources.containers.insert("app".into(), container);
            let mut row = json!({"Service":"app","ID":full,
                "State":if setup {"exited"} else {"running"},"Health":"healthy","ExitCode":0});
            assert!(completed(&resources, &[row.clone()]));
            row["ID"] = json!(prefix);
            assert!(!completed(&resources, &[row.clone()]));
            row["ID"] = json!(format!("{prefix}{}", "f".repeat(52)));
            assert!(!completed(&resources, &[row]));
        }
    }

    #[test]
    fn health_restart_requires_one_exact_running_unhealthy_runtime_and_completed_setup() {
        let image = format!("example.invalid/runtime@sha256:{}", "c".repeat(64));
        let mut app = identity("app", false, &image);
        app.health_required = true;
        let mut setup = identity("setup", true, &image);
        setup.id = "f".repeat(64);
        let resources = ProjectResources {
            containers: BTreeMap::from([("app".into(), app), ("setup".into(), setup)]),
            ..Default::default()
        };
        let rows = vec![
            json!({"Service":"app","ID":"d".repeat(64),"State":"running","Health":"unhealthy","ExitCode":0}),
            json!({"Service":"setup","ID":"f".repeat(64),"State":"exited","ExitCode":0}),
        ];
        unhealthy_selection(&resources, &rows, &["app".into()]).unwrap();
        for selected in [
            vec![],
            vec!["setup".into()],
            vec!["app".into(), "app".into()],
        ] {
            assert!(unhealthy_selection(&resources, &rows, &selected).is_err());
        }
        for mutation in 0..9 {
            let mut changed = rows.clone();
            let mut retained = resources.clone();
            match mutation {
                0 => changed[0]["Health"] = json!("healthy"),
                1 => changed[0]["Health"] = json!("starting"),
                2 => changed[0]["State"] = json!("exited"),
                3 => changed[0]["ID"] = json!("a".repeat(64)),
                4 => changed.push(changed[0].clone()),
                5 => changed[1]["State"] = json!("running"),
                6 => changed[1]["ExitCode"] = json!(1),
                7 => retained.containers.get_mut("app").unwrap().health_required = false,
                _ => {
                    retained
                        .containers
                        .get_mut("setup")
                        .unwrap()
                        .setup_execution = None
                }
            }
            assert!(
                unhealthy_selection(&retained, &changed, &["app".into()]).is_err(),
                "mutation {mutation}"
            );
        }
    }

    #[test]
    fn native_dollar_paths_are_decoded_only_for_host_inspection() {
        let encoded = json!("/private/install $$literal/inputs/file$$$$name");
        assert_eq!(
            config_path(&encoded).unwrap(),
            PathBuf::from("/private/install $literal/inputs/file$$name")
        );
        assert_eq!(encoded, "/private/install $$literal/inputs/file$$$$name");
        for value in [
            "/private/$bare",
            "/private/$$$odd",
            "relative/$$file",
            "/private/../other",
        ] {
            assert!(config_path(&json!(value)).is_err());
        }
    }

    #[test]
    fn canonical_model_evidence_does_not_depend_on_insertion_order() {
        let first: Value = serde_json::from_str(
            r#"{"services":{"a":{"image":"one","init":true}},"name":"project"}"#,
        )
        .unwrap();
        let second: Value = serde_json::from_str(
            r#"{"name":"project","services":{"a":{"init":true,"image":"one"}}}"#,
        )
        .unwrap();
        assert_eq!(
            model_sha256(&first).unwrap(),
            model_sha256(&second).unwrap()
        );
        assert!(model_hashes("app a\n").is_err());
        let line = format!("app {}\n", "a".repeat(64));
        assert!(model_hashes(&format!("{line}{line}")).is_err());
    }
}

/// Roots are filesystem policy, not another service/mount definition table.
/// All paths and ports are concrete installation inputs from the locked caller.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeInputs {
    pub installation: PathBuf,
    pub project: String,
    pub files: Vec<BoundFile>,
    /// Private evidence bindings; never interpreted as Compose configuration.
    pub bound_inputs: Vec<BoundFile>,
    pub environment: BoundFile,
    pub profiles: Vec<String>,
    pub services: Vec<String>,
    pub approved_images: BTreeSet<String>,
    #[cfg(feature = "installer-development")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) development_image: Option<crate::installer_development_image::DevelopmentImage>,
    pub writable_bind_roots: BTreeSet<PathBuf>,
    pub readonly_bind_roots: BTreeSet<PathBuf>,
    pub allowed_loopback_ports: BTreeSet<u16>,
    /// Only the owned ingress service may use this explicitly selected bind.
    /// Absent on legacy sessions, whose published ports remain loopback-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_listener: Option<crate::installer_hosting::Listener>,
    /// Only a successful, observed prior phase can authorize the next phase.
    /// Provisional create IDs and uncertain operation results are not admission.
    pub prior: Option<ComposeReceipt>,
}

impl ComposeInputs {
    pub(crate) fn permits_image(&self, role: &str, reference: &str) -> bool {
        #[cfg(feature = "installer-development")]
        if let Some(image) = &self.development_image {
            if role == crate::installer_development_image::ROLE || reference == image.image_id {
                return image.permits(role, reference);
            }
        }
        let connector_image = crate::installer_hosting_addon::is_connector_image(reference);
        if role == "cloudflared" || connector_image {
            return role == "cloudflared"
                && connector_image
                && self.approved_images.contains(reference);
        }
        self.approved_images.contains(reference)
    }
    fn valid_image_reference(&self, reference: &str) -> bool {
        #[cfg(feature = "installer-development")]
        if self
            .development_image
            .as_ref()
            .is_some_and(|image| image.image_id == reference)
        {
            return true;
        }
        image(reference)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupExecution {
    pub started_at: String,
    pub finished_at: String,
    pub completed_without_restart: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerIdentity {
    pub id: String,
    pub service: String,
    pub image: String,
    pub config_hash: String,
    pub setup: bool,
    /// Manual starts do not increment Docker's RestartCount. These timestamps
    /// bind the one observed setup execution while allowing ordinary restarts.
    pub setup_execution: Option<SetupExecution>,
    pub health_required: bool,
    pub cap_add: BTreeSet<String>,
    pub cap_drop: BTreeSet<String>,
    pub read_only: bool,
    pub memory_limit: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProjectResources {
    pub containers: BTreeMap<String, ContainerIdentity>,
    pub networks: BTreeMap<String, String>,
    pub volumes: BTreeSet<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeReceipt {
    pub schema: String,
    pub project: String,
    pub engine_id: String,
    pub operation: String,
    pub configuration_sha256: String,
    pub input_files: BTreeMap<PathBuf, String>,
    pub command_succeeded: bool,
    /// Only fixed classifications and a numeric client status are retained here.
    /// Raw Compose output can contain credentials and never becomes an error.
    pub client_exit_code: Option<i32>,
    pub failure_class: Option<String>,
    pub observation_validated: bool,
    pub resources: Option<ProjectResources>,
    pub status: Vec<Value>,
    pub installation_ready: bool,
}

pub struct ComposeSession {
    docker: DockerRunner,
    binding: RuntimeBinding,
    inputs: ComposeInputs,
    model: Value,
    hashes: BTreeMap<String, String>,
    configuration_sha256: String,
    bindings: BTreeMap<PathBuf, String>,
    cleanup_only: bool,
    // A generation owner may lend a read-only mixed-ID observation to local
    // recovery. Ordinary Compose operations cannot use this view to mutate.
    generation_transition: Option<BTreeSet<String>>,
    // A feature producer recovery view additionally pins its receipt-derived
    // full ID/execution and complete census on every local recovery read.
    feature_producer_observation: Option<feature_producer::RecoveryObservation>,
    // A retained recovery command admits the complete model but starts only
    // this explicit runtime dependency closure. Ordinary starts keep their
    // existing whole-model runtime admission.
    runtime_recovery_roles: Option<BTreeSet<String>>,
}

#[derive(Clone, Copy)]
enum ModelAdmission<'a> {
    Selected,
    Complete,
    RetainedRuntime,
    ExternalOriginPreview(&'a crate::installer_hosting::ExternalOriginPreview),
}

impl ModelAdmission<'_> {
    fn selects_services(self) -> bool {
        matches!(self, Self::Selected)
    }

    fn admit(self, model: &Value, inputs: &ComposeInputs) -> Result<Option<BTreeSet<String>>> {
        if matches!(self, Self::RetainedRuntime) {
            let prior = inputs
                .prior
                .as_ref()
                .and_then(|receipt| receipt.resources.as_ref())
                .ok_or(REFUSED)?;
            let selected = retained_runtime_selection(model, prior, &inputs.services)?;
            let services = model["services"].as_object().ok_or(REFUSED)?;
            require(
                prior
                    .containers
                    .keys()
                    .all(|role| services.contains_key(role)),
            )?;
            let required_sources = prior.containers.keys().chain(&selected).cloned().collect();
            admit_model_sources(model, inputs, Some(&required_sources))?;
            Ok(Some(selected))
        } else {
            admit_model(model, inputs)?;
            Ok(None)
        }
    }
}

/// Written before application startup. It binds the authenticated maintenance
/// union without claiming that any future application resource exists.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimeCleanupPlan {
    pub schema: String,
    pub installation_id: String,
    pub inputs: ComposeInputs,
    pub model: Value,
    pub configuration_sha256: String,
    pub application_configuration_sha256: String,
}

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(REFUSED.into())
    }
}
fn text(value: &Value) -> Result<&str> {
    value.as_str().ok_or_else(|| REFUSED.into())
}
fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
/// Canonical evidence digest of Compose's unmodified model, never an execution file.
pub fn model_sha256(model: &Value) -> Result<String> {
    let mut canonical = model.clone();
    canonical.sort_all_objects();
    Ok(sha256(
        &serde_json::to_vec(&canonical).map_err(|_| REFUSED)?,
    ))
}
fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
fn image(value: &str) -> bool {
    value
        .split_once("@sha256:")
        .is_some_and(|(repository, hash)| {
            !repository.is_empty()
                && !repository.starts_with('-')
                && repository
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"./:_-".contains(&b))
                && digest(hash)
        })
}
fn digest_value(value: &str) -> bool {
    digest(value)
}
// Docker may print a Hub RepoDigest without docker.io and the official-image
// library namespace. Normalize those defaults only, never a foreign registry,
// digest, tag, or the container's recorded Config.Image.
// Default naming: https://docs.docker.com/reference/cli/docker/image/tag/
fn canonical_repo_digest(reference: &str) -> Option<String> {
    if reference.len() > 512 {
        return None;
    }
    let (repository, digest) = reference.split_once("@sha256:")?;
    if !digest_value(digest) {
        return None;
    }
    let (first, rest) = repository.split_once('/').unwrap_or((repository, ""));
    let explicit_registry = first.contains('.') || first.contains(':') || first == "localhost";
    let (registry, path) = if explicit_registry {
        (first, rest)
    } else {
        ("docker.io", repository)
    };
    if registry.is_empty()
        || !registry
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-:".contains(&b))
    {
        return None;
    }
    static COMPONENT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let component = COMPONENT
        .get_or_init(|| regex::Regex::new(r"\A[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*\z").unwrap());
    if !path.split('/').all(|part| component.is_match(part)) {
        return None;
    }
    let path = if registry == "docker.io" && !path.contains('/') {
        format!("library/{path}")
    } else {
        path.into()
    };
    Some(format!("{registry}/{path}@sha256:{digest}"))
}

/// Bind inspected image identity and repository digest, accounting only for
/// Docker Hub's omitted default registry/namespace in RepoDigests output.
pub(crate) fn validate_image_digest(image: &Value, reference: &str) -> Result<()> {
    let expected = canonical_repo_digest(reference).ok_or(REFUSED)?;
    require(
        image["Id"]
            .as_str()
            .and_then(|s| s.strip_prefix("sha256:"))
            .is_some_and(digest_value)
            && image["RepoDigests"].as_array().is_some_and(|entries| {
                entries.iter().any(|value| {
                    value.as_str().and_then(canonical_repo_digest).as_ref() == Some(&expected)
                })
            }),
    )
}

fn c_image(container: &Value) -> Result<&str> {
    text(&container["Image"])
}
fn empty(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.is_null() || v == &json!([]) || v == &json!({}) || v == "")
}
fn strings(value: Option<&Value>) -> Result<Vec<&str>> {
    if empty(value) {
        return Ok(Vec::new());
    }
    value
        .and_then(Value::as_array)
        .ok_or(REFUSED)?
        .iter()
        .map(text)
        .collect()
}
fn clean_path(path: &Path) -> bool {
    path.is_absolute()
        && path != Path::new("/")
        && path.as_os_str().len() < 4096
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && path
            .to_str()
            .is_some_and(|s| !s.chars().any(char::is_control))
}
/// Compose 5.6.1 escapes every dollar when emitting config, including JSON.
/// Decode that representation only when resolving a host path for inspection;
/// the native model and the authenticated execution files remain unchanged.
pub(crate) fn config_path(value: &Value) -> Result<PathBuf> {
    let mut decoded = String::new();
    let mut characters = text(value)?.chars();
    while let Some(character) = characters.next() {
        if character == '$' {
            require(characters.next() == Some('$'))?;
        }
        decoded.push(character);
    }
    let path = PathBuf::from(decoded);
    require(clean_path(&path))?;
    Ok(path)
}
fn within(path: &Path, roots: &BTreeSet<PathBuf>) -> bool {
    clean_path(path) && roots.iter().any(|root| path.starts_with(root))
}
fn regular_bound(file: &BoundFile, installation: &Path) -> Result<()> {
    require(digest(&file.sha256) && clean_path(&file.path) && file.path.starts_with(installation))?;
    require(file.path.canonicalize().map_err(|_| REFUSED)? == file.path)?;
    let mut opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&file.path)
        .map_err(|_| REFUSED)?;
    let before = opened.metadata().map_err(|_| REFUSED)?;
    require(
        before.is_file()
            && before.nlink() == 1
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o022 == 0
            && before.len() > 0
            && before.len() <= MAX_FILE,
    )?;
    let mut bytes = Vec::new();
    (&mut opened)
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| REFUSED)?;
    let after = opened.metadata().map_err(|_| REFUSED)?;
    let current = fs::symlink_metadata(&file.path).map_err(|_| REFUSED)?;
    let stamp = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.mode(),
            m.uid(),
            m.gid(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    require(
        stamp(&before) == stamp(&after)
            && stamp(&after) == stamp(&current)
            && bytes.len() as u64 == before.len()
            && sha256(&bytes) == file.sha256,
    )
}
pub(crate) fn verify_input_files(
    installation: &Path,
    files: &BTreeMap<PathBuf, String>,
) -> Result<()> {
    for (path, hash) in files {
        regular_bound(
            &BoundFile {
                path: path.clone(),
                sha256: hash.clone(),
            },
            installation,
        )?;
    }
    Ok(())
}
pub(crate) fn memory_limit(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        .filter(|bytes| (6 * 1024 * 1024..=64 * 1024 * 1024 * 1024).contains(bytes))
        .ok_or_else(|| REFUSED.into())
}
fn capabilities(value: Option<&Value>) -> Result<BTreeSet<String>> {
    let values = strings(value)?;
    let mut result = BTreeSet::new();
    for value in values {
        let cap = value.strip_prefix("CAP_").unwrap_or(value);
        require(
            !cap.is_empty()
                && cap.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                && result.insert(cap.to_owned()),
        )?;
    }
    Ok(result)
}
fn capability_policy(setup: bool, add: &BTreeSet<String>, drop: &BTreeSet<String>) -> Result<()> {
    if add.is_empty() {
        return Ok(());
    }
    require(
        setup
            && drop == &BTreeSet::from(["ALL".into()])
            && add
                .iter()
                .all(|cap| ["DAC_OVERRIDE", "CHOWN"].contains(&cap.as_str())),
    )
}
fn rows(output: &str) -> Result<Vec<Value>> {
    if output.trim().is_empty() {
        return Ok(Vec::new());
    }
    if output.trim_start().starts_with('[') {
        serde_json::from_str(output).map_err(|_| REFUSED.into())
    } else {
        output
            .lines()
            .map(|line| serde_json::from_str(line).map_err(|_| REFUSED.into()))
            .collect()
    }
}
fn identifiers(output: &str) -> Result<BTreeSet<String>> {
    let result: BTreeSet<_> = output.lines().map(str::to_owned).collect();
    require(result.len() == output.lines().count() && result.iter().all(|id| digest(id)))?;
    Ok(result)
}
fn version_supported(version: &str) -> bool {
    let value = version.trim().strip_prefix('v').unwrap_or(version.trim());
    value == COMPOSE_VERSION
        || value
            .strip_prefix(&format!("{COMPOSE_VERSION}+"))
            .is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-~".contains(&b))
            })
}
pub(crate) fn require_version(version: &str) -> Result<()> {
    if version_supported(version) {
        Ok(())
    } else {
        Err(format!(
            "This installer requires Docker Compose {COMPOSE_VERSION}; install that exact supported plugin (a newer version is not automatically compatible), then rerun the same release selector with --check-compatibility before creating an installation"
        ))
    }
}
fn model_hashes(output: &str) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for line in output.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        require(fields.len() == 2 && name(fields[0]) && digest(fields[1]))?;
        require(result.insert(fields[0].into(), fields[1].into()).is_none())?;
    }
    require(!result.is_empty())?;
    Ok(result)
}
fn published(port: &Value, allowed: &BTreeSet<u16>) -> Result<()> {
    let number = port["published"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| port["published"].as_str().and_then(|s| s.parse().ok()))
        .ok_or(REFUSED)?;
    require(
        port["host_ip"] == "127.0.0.1"
            && port["protocol"] == "tcp"
            && allowed.contains(&number)
            && number >= 1024,
    )
}

fn published_ingress(port: &Value, listener: crate::installer_hosting::Listener) -> Result<()> {
    let number = port["published"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| port["published"].as_str().and_then(|s| s.parse().ok()))
        .ok_or(REFUSED)?;
    require(
        port["host_ip"] == listener.bind_address.to_string()
            && port["target"] == 8443
            && port["protocol"] == "tcp"
            && number == listener.port
            && number >= 1024,
    )
}

fn live_port_bindings(
    bindings: &Value,
    role: &str,
    inputs: &ComposeInputs,
    require_active: bool,
) -> Result<()> {
    let selected = inputs
        .ingress_listener
        .filter(|_| role == "installer-ingress");
    let mut observed = 0;
    for (target, bindings) in bindings.as_object().into_iter().flat_map(|map| map.iter()) {
        for port in bindings.as_array().into_iter().flatten() {
            let raw = text(&port["HostPort"])?;
            let number = raw.parse::<u16>().map_err(|_| REFUSED)?;
            require(raw == number.to_string() && number >= 1024)?;
            if let Some(listener) = selected {
                require(
                    target == "8443/tcp"
                        && port["HostIp"] == listener.bind_address.to_string()
                        && number == listener.port,
                )?;
                observed += 1;
            } else {
                require(
                    target.ends_with("/tcp")
                        && port["HostIp"] == "127.0.0.1"
                        && inputs.allowed_loopback_ports.contains(&number),
                )?;
            }
        }
    }
    require(
        selected.is_none()
            || if require_active {
                observed == 1
            } else {
                observed <= 1
            },
    )
}

/// Only the journal-bound ingress service can publish the configured listener.
/// An arbitrary ComposeInputs allowance cannot expose another service.
fn selected_ingress(p: &ComposeInputs) -> Result<Option<crate::installer_hosting::Selection>> {
    let Some(listener) = p.ingress_listener else {
        return Ok(None);
    };
    let selection = crate::installer_hosting::for_inputs(p)?.ok_or(REFUSED)?;
    require(selection.listener().bind_address == listener.bind_address)?;
    selection.resolve_origin(listener.port)?;
    Ok(Some(selection))
}

pub(crate) fn bound_ingress_listener(
    model: &Value,
    inputs: &ComposeInputs,
) -> Result<crate::installer_hosting::Listener> {
    let service = &model["services"]["installer-ingress"];
    let ports = service["ports"].as_array().ok_or(REFUSED)?;
    require(ports.len() == 1)?;
    let listener = if let Some(selection) = selected_ingress(inputs)? {
        let listener = inputs.ingress_listener.ok_or(REFUSED)?;
        require(
            service["environment"]["OIDF_EDGE_PUBLIC_ORIGIN"]
                == selection.resolve_origin(listener.port)?.as_str(),
        )?;
        // Startup exposure is part of the exact hosting selection, not an
        // inherited process environment or an editable Compose override.
        match (
            selection.external_application_origin(),
            model["services"]["ui"]["environment"].get("UI_ENABLED_SECTIONS"),
        ) {
            (Some(_), None) => require(model["services"].get("ui").is_none())?,
            (Some(_), Some(_)) => return Err(REFUSED.into()),
            (None, Some(value)) => {
                require(value.as_str() == Some(selection.enabled_web_sections()))?
            }
            (None, None) => require(!selection.has_web_selection())?,
        }
        let configured_entry = service["environment"]
            .get("OIDF_EDGE_PUBLIC_ENTRY_ORIGIN")
            .map(|entry| entry.as_str().ok_or(REFUSED))
            .transpose()?;
        if let Some(entry) = selection.public_entry_origin() {
            require(configured_entry == Some(entry.as_str()))?;
            let ui = &model["services"]["ui"]["environment"];
            require(
                ui["UI_CANONICAL_ORIGIN"] == selection.resolve_origin(listener.port)?.as_str(),
            )?;
            let aliases: Vec<String> =
                serde_json::from_str(ui["UI_PUBLIC_ENTRY_ORIGINS"].as_str().ok_or(REFUSED)?)
                    .map_err(|_| REFUSED)?;
            require(aliases == [entry.as_str()])?;
        } else {
            // Older authenticated layers have no alias fields. They remain
            // inspectable, but an unrecorded alias can never be admitted.
            require(configured_entry.is_none_or(str::is_empty))?;
            if let Some(aliases) =
                model["services"]["ui"]["environment"].get("UI_PUBLIC_ENTRY_ORIGINS")
            {
                let aliases = aliases.as_str().ok_or(REFUSED)?;
                let aliases: Vec<String> = serde_json::from_str(aliases).map_err(|_| REFUSED)?;
                require(aliases.is_empty())?;
            }
        }
        published_ingress(&ports[0], listener)?;
        listener
    } else {
        published(&ports[0], &inputs.allowed_loopback_ports)?;
        require(ports[0]["target"] == 8443)?;
        let port = ports[0]["published"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .or_else(|| ports[0]["published"].as_str().and_then(|s| s.parse().ok()))
            .ok_or(REFUSED)?;
        crate::installer_hosting::Listener {
            bind_address: "127.0.0.1".parse().unwrap(),
            port,
        }
    };
    Ok(listener)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateDirectoryIdentity {
    dev: crate::installer_filesystem::DeviceBinding,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}
impl PrivateDirectoryIdentity {
    fn matches(&self, mut observed: Self) -> bool {
        if !self.dev.matches(observed.dev) {
            return false;
        }
        observed.dev = self.dev;
        observed == *self
    }
}
fn private_directory(path: &Path) -> Result<PrivateDirectoryIdentity> {
    require(path.canonicalize().map_err(|_| REFUSED)? == path)?;
    let parent_path = path.parent().ok_or(REFUSED)?;
    let parent = crate::installer_host_fs::directory(parent_path, REFUSED)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(REFUSED)?;
    let held = crate::installer_host_fs::open_child(
        &parent,
        name,
        libc::O_PATH | libc::O_DIRECTORY,
        REFUSED,
    )?;
    let m = held.metadata().map_err(|_| REFUSED)?;
    require(m.is_dir() && m.mode() & 0o7777 == 0o700 && m.dev() != 0 && m.ino() != 0)?;
    let dev = crate::installer_filesystem::DeviceBinding::under(&parent, &m, REFUSED)?;
    crate::installer_host_fs::require_directory_binding(parent_path, &parent, REFUSED)?;
    let current = fs::symlink_metadata(path).map_err(|_| REFUSED)?;
    require(
        (
            current.dev(),
            current.ino(),
            current.uid(),
            current.gid(),
            current.mode(),
        ) == (m.dev(), m.ino(), m.uid(), m.gid(), m.mode()),
    )?;
    Ok(PrivateDirectoryIdentity {
        dev,
        ino: m.ino(),
        uid: m.uid(),
        gid: m.gid(),
        mode: m.mode() & 0o7777,
    })
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenBaoCustody {
    schema: String,
    project: String,
    engine_id: String,
    tls_container_id: String,
    tls_image: String,
    directory: PrivateDirectoryIdentity,
}
/// Record only the state-root identity, not its private descendants. This is
/// available in development/candidate scopes as well as admitted installations.
pub(crate) fn record_openbao_custody(
    installation: &Path,
    state: &mut InstallerState,
    receipt: &ComposeReceipt,
    before: &fs::Metadata,
) -> Result<BoundFile> {
    let tls = receipt
        .resources
        .as_ref()
        .and_then(|r| r.containers.get("openbao-tls-init"))
        .ok_or(REFUSED)?;
    require(
        receipt.command_succeeded
            && receipt.observation_validated
            && receipt.client_exit_code == Some(0)
            && receipt.failure_class.is_none()
            && receipt.operation == "setup-openbao-tls-init"
            && receipt.project == state.journal().compose_project()
            && state
                .journal()
                .runtime()
                .is_some_and(|b| b.engine_id == receipt.engine_id)
            && tls.setup
            && tls
                .setup_execution
                .as_ref()
                .is_some_and(|e| e.completed_without_restart),
    )?;
    let directory = private_directory(&installation.join("openbao-state"))?;
    require(
        before.is_dir()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o7777 == 0o700
            && before.dev() == directory.dev.device()
            && before.ino() == directory.ino,
    )?;
    let bytes = serde_json::to_vec(&OpenBaoCustody {
        schema: "elevenid.installer-openbao-private-inputs/v1".into(),
        project: receipt.project.clone(),
        engine_id: receipt.engine_id.clone(),
        tls_container_id: tls.id.clone(),
        tls_image: tls.image.clone(),
        directory,
    })
    .map_err(|_| REFUSED)?;
    state.write_evidence(OPENBAO_CUSTODY, &bytes)?;
    let file = BoundFile {
        path: installation.join("evidence").join(OPENBAO_CUSTODY),
        sha256: sha256(&bytes),
    };
    regular_bound(&file, installation)?;
    Ok(file)
}
/// These two files were already narrow helper inputs before the Compose change.
/// Their OpenBao-owned 0700 ancestor cannot be traversed by the host operator.
/// Bind the unchanged ancestor and successful jobs; the unchanged helper still
/// validates the actual credential/certificate inside the rootless namespace.
fn private_openbao_input(path: &Path, readonly: bool, p: &ComposeInputs) -> Result<bool> {
    if path != p.installation.join("openbao-state/root.token")
        && path != p.installation.join("openbao-state/tls/ca.crt")
    {
        return Ok(false);
    }
    require(readonly)?;
    let prior = p.prior.as_ref().ok_or(REFUSED)?;
    require(
        prior.observation_validated
            && prior.project == p.project
            && ((prior.command_succeeded
                && prior.client_exit_code == Some(0)
                && prior.failure_class.is_none())
                || finite_application_failure(prior).is_ok()),
    )?;
    let file = p.installation.join("evidence").join(OPENBAO_CUSTODY);
    let hash = prior.input_files.get(&file).ok_or(REFUSED)?;
    let bytes = crate::installer_verify::read_private_record(&file)?;
    require(sha256(&bytes) == *hash)?;
    let record: OpenBaoCustody =
        serde_json::from_value(crate::installer_json::decode(&bytes).map_err(|_| REFUSED)?)
            .map_err(|_| REFUSED)?;
    validate_openbao_custody(
        &record,
        p,
        &private_directory(&p.installation.join("openbao-state"))?,
    )?;
    Ok(true)
}
fn validate_openbao_custody(
    record: &OpenBaoCustody,
    p: &ComposeInputs,
    observed: &PrivateDirectoryIdentity,
) -> Result<()> {
    let prior = p.prior.as_ref().ok_or(REFUSED)?;
    let resources = prior.resources.as_ref().ok_or(REFUSED)?;
    let tls = resources
        .containers
        .get("openbao-tls-init")
        .ok_or(REFUSED)?;
    let bootstrap = resources
        .containers
        .get("openbao-bootstrap")
        .ok_or(REFUSED)?;
    require(
        record.schema == "elevenid.installer-openbao-private-inputs/v1"
            && record.project == p.project
            && record.engine_id == prior.engine_id
            && record.tls_container_id == tls.id
            && record.tls_image == tls.image
            && p.approved_images.contains(&tls.image)
            && [tls, bootstrap].iter().all(|job| {
                job.setup
                    && job
                        .setup_execution
                        .as_ref()
                        .is_some_and(|e| e.completed_without_restart)
            })
            && record.directory.uid != unsafe { libc::geteuid() },
    )?;
    if record.directory.matches(observed.clone()) {
        return Ok(());
    }
    if matches!(
        record.directory.dev,
        crate::installer_filesystem::DeviceBinding::Legacy(_)
    ) && observed.dev.device() != record.directory.dev.device()
        && observed.ino == record.directory.ino
        && observed.uid == record.directory.uid
        && observed.gid == record.directory.gid
        && observed.mode == record.directory.mode
    {
        // Never infer historical filesystem identity from today's mount. This
        // diagnosis applies only to a legacy numeric binding that still refuses.
        return Err(OPENBAO_DEVICE_IDENTITY_CHANGED.into());
    }
    Err(REFUSED.into())
}
fn mount_policy(source: &str, readonly: bool, p: &ComposeInputs, check_file: bool) -> Result<()> {
    let path = Path::new(source);
    require(if readonly {
        within(path, &p.readonly_bind_roots) || within(path, &p.writable_bind_roots)
    } else {
        within(path, &p.writable_bind_roots)
    })?;
    if check_file {
        let canonical = match path.canonicalize() {
            Ok(canonical) => canonical,
            Err(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied
                    && private_openbao_input(path, readonly, p)? =>
            {
                return Ok(());
            }
            Err(_) => return Err(REFUSED.into()),
        };
        require(canonical == path)?;
        let m = fs::symlink_metadata(path).map_err(|_| REFUSED)?;
        require(m.is_dir() || (m.is_file() && m.nlink() == 1))?;
    }
    Ok(())
}
fn scoped_name(value: &str, project: &str) -> bool {
    value.strip_prefix(&format!("{project}_")).is_some_and(name)
}
/// Compose may reuse a same-name volume even when it has no Compose labels.
/// Include those collisions in the census before any lifecycle operation; the
/// ordinary label and prior-identity checks then refuse their adoption.
fn resource_names(labelled: &str, named: &str, project: &str) -> Result<BTreeSet<String>> {
    let mut result: BTreeSet<String> = labelled.lines().map(str::to_owned).collect();
    require(
        result.len() == labelled.lines().count()
            && result.iter().all(|value| scoped_name(value, project)),
    )?;
    // The Engine's name filter can match substrings. Only this project's exact
    // namespace is relevant; a neighboring project's matching substring is not.
    result.extend(
        named
            .lines()
            .filter(|value| scoped_name(value, project))
            .map(str::to_owned),
    );
    require(result.len() <= 32)?;
    Ok(result)
}
fn completed(resources: &ProjectResources, status: &[Value]) -> bool {
    completed_selected(resources, status, None)
}

/// A cold-start infrastructure phase must not require application health before
/// recovering its credentials. Identity and completed setup custody still cover
/// every retained container; only the selected runtime's health gates this step.
fn completed_selected(
    resources: &ProjectResources,
    status: &[Value],
    selected: Option<&BTreeSet<String>>,
) -> bool {
    if status.len() != resources.containers.len() {
        return false;
    }
    if selected.is_some_and(|roles| {
        roles.is_empty()
            || !roles.iter().all(|role| {
                resources
                    .containers
                    .get(role)
                    .is_some_and(|container| !container.setup)
            })
    }) {
        return false;
    }
    let mut seen = BTreeSet::new();
    status.iter().all(|row| {
        let Some(role) = row["Service"].as_str() else {
            return false;
        };
        let Some(container) = resources.containers.get(role) else {
            return false;
        };
        seen.insert(role)
            && row["ID"] == container.id
            && if container.setup {
                row["State"] == "exited"
                    && row["ExitCode"] == 0
                    && container
                        .setup_execution
                        .as_ref()
                        .is_some_and(|execution| execution.completed_without_restart)
            } else if selected.is_none_or(|roles| roles.contains(role)) {
                row["State"] == "running"
                    && (!container.health_required || row["Health"] == "healthy")
            } else {
                row["State"].as_str().is_some_and(|state| {
                    ["running", "created", "exited", "restarting", "paused"].contains(&state)
                })
            }
    })
}
fn retained_setup_completed(container: &Value) -> bool {
    container["State"]["Status"] == "exited"
        && container["State"]["Running"] == false
        && container["State"]["Paused"] == false
        && container["State"]["Restarting"] == false
        && container["State"]["Dead"] == false
        && container["State"]["OOMKilled"] == false
        && container["State"]["ExitCode"] == 0
        && container["RestartCount"] == 0
}
fn command_outcome(result: &Result<String>, complete: bool) -> (Option<i32>, Option<String>) {
    match result {
        Ok(_) => (
            Some(0),
            (!complete).then(|| "postcondition_not_established".into()),
        ),
        Err(error) => {
            if let Some(code) = error
                .strip_prefix("Docker command failed (exit=Some(")
                .and_then(|s| s.strip_suffix(")); inspect owned runtime separately"))
                .and_then(|s| s.parse::<i32>().ok())
                .filter(|code| (1..=125).contains(code))
            {
                return (Some(code), Some("client_exit_nonzero".into()));
            }
            let prefix = "Compose setup failed (exit=Some(";
            let suffix = ")); inspect private project evidence; no retry was performed";
            if let Some(code) = error
                .strip_prefix(prefix)
                .and_then(|s| s.strip_suffix(suffix))
                .and_then(|s| s.parse::<i32>().ok())
                .filter(|code| (1..=255).contains(code))
            {
                return (Some(code), Some("client_exit_nonzero".into()));
            }
            let class = match error.as_str() {
                "Compose setup failed (exit=None); inspect private project evidence; no retry was performed" => {
                    "client_terminated_outcome_uncertain"
                }
                "Docker command timed out; owned child process group was cancelled" => {
                    "client_timeout_outcome_uncertain"
                }
                "Compose wait deadline reached; inspect retained project before recovery" => {
                    "client_timeout_outcome_uncertain"
                }
                "Compose setup completed but diagnostic output exceeded the capture bound; inspect retained project before continuing" =>
                {
                    return (Some(0), Some("output_capture_incomplete".into()));
                }
                _ => "runtime_boundary_outcome_uncertain",
            };
            (None, Some(class.into()))
        }
    }
}

/// Fixed evidence owners for runtime-only operations. A caller cannot select a
/// setup command or an arbitrary record namespace through this capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeOperationOwner {
    Acme,
    Generation,
    Health,
    FeaturePostgres,
}

/// Only the immutable-generation owner may replace its fixed producer or the
/// runtime consumers of a completely admitted generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GenerationOperation {
    Candidate,
    Activate,
}
impl RuntimeOperationOwner {
    fn evidence_prefix(self) -> &'static str {
        match self {
            Self::Acme => "acme-compose",
            Self::Generation => "generation-compose",
            Self::Health => "health-compose",
            Self::FeaturePostgres => "feature-postgres-carrier-compose",
        }
    }
}

enum Evidence<'a> {
    Install(&'a mut InstallerState),
    Maintenance(&'a mut LockedMaintenance, Option<RuntimeOperationOwner>),
}
impl Evidence<'_> {
    fn journal(&self) -> &Journal {
        match self {
            Self::Install(s) => s.journal(),
            Self::Maintenance(s, _) => s.journal(),
        }
    }
    fn write(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Install(s) => s.write_evidence(name, bytes),
            Self::Maintenance(s, _) => s.write_evidence_exclusive(name, bytes),
        }
    }
    fn prefix(&self) -> &'static str {
        match self {
            Self::Install(_) => "compose",
            Self::Maintenance(_, None) => "uninstall-compose",
            Self::Maintenance(_, Some(owner)) => owner.evidence_prefix(),
        }
    }
}

/// Validate only deployment policy. Compose validates syntax and dependencies.
/// There is deliberately no service-name, secret-name, dependency or mount table.
fn admit_model(model: &Value, p: &ComposeInputs) -> Result<()> {
    admit_model_sources(model, p, None)
}

/// Existing-runtime recovery cannot create future setup or application roles.
/// Keep their static policy in the complete model, but require source custody
/// only for the validated runtime closure and every retained container role.
/// Ordinary and generation admission require every model source to exist.
fn admit_model_sources(
    model: &Value,
    p: &ComposeInputs,
    required_sources: Option<&BTreeSet<String>>,
) -> Result<()> {
    require(model["name"] == p.project)?;
    require(model.as_object().ok_or(REFUSED)?.keys().all(|k| {
        k.starts_with("x-")
            || [
                "name", "services", "networks", "volumes", "secrets", "configs",
            ]
            .contains(&k.as_str())
    }))?;
    let services = model["services"].as_object().ok_or(REFUSED)?;
    require(!services.is_empty() && services.len() <= 96)?;
    let ingress = selected_ingress(p)?;
    if ingress.is_some() {
        bound_ingress_listener(model, p)?;
    }
    for (role, service) in services {
        let check_file = required_sources.is_none_or(|roles| roles.contains(role));
        require(name(role) && p.permits_image(role, text(&service["image"])?))?;
        for field in [
            "build",
            "provider",
            "develop",
            "extends",
            "volumes_from",
            "devices",
            "device_cgroup_rules",
            "network_mode",
            "pid",
            "ipc",
            "uts",
            "userns_mode",
            "cgroup_parent",
            "container_name",
            "links",
            "external_links",
            "extra_hosts",
            "post_start",
            "pre_start",
            "pre_stop",
        ] {
            require(empty(service.get(field)))?;
        }
        let setup = service["labels"][SETUP_LABEL] == "setup";
        capability_policy(
            setup,
            &capabilities(service.get("cap_add"))?,
            &capabilities(service.get("cap_drop"))?,
        )?;
        memory_limit(&service["mem_limit"])?;
        require(
            service.get("privileged").is_none_or(|v| v == false)
                && service["init"] == true
                && strings(service.get("security_opt"))? == ["no-new-privileges:true"],
        )?;
        require(
            service.get("scale").is_none_or(|v| v == 1)
                && service.get("deploy").is_none_or(|v| empty(Some(v))),
        )?;
        for port in service["ports"].as_array().into_iter().flatten() {
            if role == "installer-ingress" && ingress.is_some() {
                published_ingress(port, p.ingress_listener.ok_or(REFUSED)?)?;
            } else {
                published(port, &p.allowed_loopback_ports)?;
            }
        }
        for volume in service["volumes"].as_array().into_iter().flatten() {
            match text(&volume["type"])? {
                "bind" => {
                    require(volume["bind"]["create_host_path"] == false)?;
                    let path = config_path(&volume["source"])?;
                    mount_policy(
                        path.to_str().ok_or(REFUSED)?,
                        volume["read_only"] == true,
                        p,
                        check_file,
                    )?;
                }
                "volume" => {
                    let declaration = &model["volumes"][text(&volume["source"])?];
                    require(declaration.is_object())?;
                }
                "tmpfs" => require(clean_path(Path::new(text(&volume["target"])?)))?,
                _ => return Err(REFUSED.into()),
            }
        }
        for kind in ["secrets", "configs"] {
            for reference in service[kind].as_array().into_iter().flatten() {
                let declaration = &model[kind][text(&reference["source"])?];
                require(
                    declaration.is_object()
                        && declaration.get("external").is_none_or(|v| v == false)
                        && empty(declaration.get("environment"))
                        && empty(declaration.get("content")),
                )?;
                let path = config_path(&declaration["file"])?;
                mount_policy(path.to_str().ok_or(REFUSED)?, true, p, check_file)?;
            }
        }
    }
    for (kind, driver) in [("networks", "bridge"), ("volumes", "local")] {
        for value in model[kind].as_object().into_iter().flat_map(|m| m.values()) {
            require(
                scoped_name(text(&value["name"])?, &p.project)
                    && value.get("external").is_none_or(|v| v == false)
                    && value.get("driver").is_none_or(|v| v == driver)
                    && empty(value.get("driver_opts")),
            )?;
        }
    }
    Ok(())
}

/// Replacement observation may tolerate only the exact selected old roles.
/// The feature wrapper can additionally admit its one fixed new runtime role;
/// generic generation and credential-producer callers always pass an empty set.
fn replacement_observation_census(
    prior: &ProjectResources,
    observed: &ProjectResources,
    replacing: &BTreeSet<String>,
    added: &BTreeSet<String>,
) -> bool {
    added.is_subset(&BTreeSet::from(["delegated-use".into()]))
        && added.is_subset(replacing)
        && added
            .iter()
            .all(|role| !prior.containers.contains_key(role))
        && observed.networks == prior.networks
        && observed.volumes == prior.volumes
        && observed.containers.iter().all(|(role, current)| {
            if let Some(previous) = prior.containers.get(role) {
                replacing.contains(role) || current == previous
            } else {
                added.contains(role) && !current.setup
            }
        })
        && prior.containers.iter().all(|(role, previous)| {
            replacing.contains(role) || observed.containers.get(role) == Some(previous)
        })
}

impl ComposeSession {
    pub fn new(
        docker_path: &Path,
        binding: &RuntimeBinding,
        inputs: ComposeInputs,
    ) -> Result<Self> {
        Self::new_inner(
            docker_path,
            binding,
            inputs,
            None,
            false,
            ModelAdmission::Selected,
        )
    }
    /// A generation may inspect the complete native model while its mutation
    /// commands still select only the fixed producer or changed runtime roles.
    /// No generated/merged model is passed back to Compose for execution.
    pub(crate) fn new_generation(
        docker_path: &Path,
        binding: &RuntimeBinding,
        inputs: ComposeInputs,
    ) -> Result<Self> {
        Self::new_inner(
            docker_path,
            binding,
            inputs,
            None,
            false,
            ModelAdmission::Complete,
        )
    }

    /// Check the rendered candidate with all ordinary input/ownership validation
    /// while keeping the resulting session unavailable to mutating operations.
    pub(crate) fn validate_external_origin_preview(
        docker_path: &Path,
        binding: &RuntimeBinding,
        mut retained_inputs: ComposeInputs,
        mut candidate_inputs: ComposeInputs,
        preview: &crate::installer_hosting::ExternalOriginPreview,
    ) -> Result<Value> {
        Self::new_inner(
            docker_path,
            binding,
            candidate_inputs.clone(),
            None,
            false,
            ModelAdmission::ExternalOriginPreview(preview),
        )?;
        // Activation uses the retained runtime layer with every setup profile
        // disabled. Its replacement scope must agree with both the typed
        // environment projection and Compose's native service hashes.
        retained_inputs.profiles.clear();
        retained_inputs.services.clear();
        candidate_inputs.profiles.clear();
        candidate_inputs.services.clear();
        let hosting = crate::installer_hosting::for_inputs(&retained_inputs)?.ok_or(REFUSED)?;
        let retained = Self::new_generation(docker_path, binding, retained_inputs)?;
        let prior = retained.observe(false)?;
        require(prior == retained.prior())?;
        let (runtime_preview, expected) = preview.for_runtime(&hosting, retained.model())?;
        let candidate = Self::new_inner(
            docker_path,
            binding,
            candidate_inputs,
            None,
            false,
            ModelAdmission::ExternalOriginPreview(&runtime_preview),
        )?;
        let changed = candidate.changed_generation_services(retained.model())?;
        let selected: BTreeSet<_> = changed.iter().cloned().collect();
        require(
            selected == expected
                && selected.contains("auth")
                && selected.contains("gateway")
                && retained.observe(false)? == prior,
        )?;
        Ok(json!({
            "rollback_model_sha256": retained.configuration_sha256(),
            "candidate_model_sha256": candidate.configuration_sha256(),
            "prior_resources_sha256": model_sha256(&serde_json::to_value(&prior).map_err(|_| REFUSED)?)?,
            "selected_services": changed,
            "rollback_service_hashes": retained.hashes,
            "candidate_service_hashes": candidate.hashes,
        }))
    }

    #[cfg(feature = "installer-development")]
    pub(crate) fn new_external_origin_rehearsal(
        docker_path: &Path,
        binding: &RuntimeBinding,
        inputs: ComposeInputs,
        preview: &crate::installer_hosting::ExternalOriginPreview,
    ) -> Result<Self> {
        Self::new_inner(
            docker_path,
            binding,
            inputs,
            None,
            false,
            ModelAdmission::ExternalOriginPreview(preview),
        )
    }

    pub(crate) fn require_paused_project(&self) -> Result<()> {
        let resources = self.observe(false)?;
        let rows = self.status()?;
        require(
            resources == self.prior()
                && !rows.is_empty()
                && rows.len() == resources.containers.len()
                && rows
                    .iter()
                    .all(|row| matches!(row["State"].as_str(), Some("created" | "exited"))),
        )
    }
    /// Keep listener, mounts and the retained ownership census visible while
    /// selecting only an explicit closed set of existing runtime containers.
    /// This constructor grants no creation or setup execution authority.
    pub(crate) fn new_runtime_recovery(
        docker_path: &Path,
        binding: &RuntimeBinding,
        inputs: ComposeInputs,
    ) -> Result<Self> {
        require(inputs.prior.is_some())?;
        Self::new_inner(
            docker_path,
            binding,
            inputs,
            None,
            false,
            ModelAdmission::RetainedRuntime,
        )
    }
    pub(crate) fn new_with_deadline(
        docker_path: &Path,
        binding: &RuntimeBinding,
        inputs: ComposeInputs,
        deadline: Instant,
    ) -> Result<Self> {
        Self::new_inner(
            docker_path,
            binding,
            inputs,
            Some(deadline),
            false,
            ModelAdmission::Selected,
        )
    }
    pub(crate) fn for_failed_runtime_cleanup(
        docker_path: &Path,
        binding: &RuntimeBinding,
        inputs: ComposeInputs,
        deadline: Option<Instant>,
    ) -> Result<Self> {
        Self::new_inner(
            docker_path,
            binding,
            inputs,
            deadline,
            true,
            ModelAdmission::Selected,
        )
    }
    fn new_inner(
        docker_path: &Path,
        binding: &RuntimeBinding,
        inputs: ComposeInputs,
        deadline: Option<Instant>,
        cleanup_only: bool,
        admission: ModelAdmission<'_>,
    ) -> Result<Self> {
        binding.validate()?;
        require(
            binding.profile == RuntimeProfile::Rootless
                && clean_path(&inputs.installation)
                && inputs.installation.canonicalize().map_err(|_| REFUSED)? == inputs.installation
                && regex::Regex::new(r"\Amarty-install-[0-9a-f]{32}\z")
                    .unwrap()
                    .is_match(&inputs.project)
                && !inputs.files.is_empty()
                && inputs.files.len() <= MAX_FEATURE_COMPOSE_FILES
                && inputs.bound_inputs.len() <= MAX_FEATURE_BOUND_INPUTS
                && inputs.profiles.len() <= 8
                && inputs.profiles.iter().all(|v| name(v))
                && inputs.services.len() <= 96
                && inputs.services.iter().all(|v| name(v))
                && !inputs.approved_images.is_empty()
                && inputs
                    .approved_images
                    .iter()
                    .all(|v| inputs.valid_image_reference(v)),
        )?;
        #[cfg(feature = "installer-development")]
        if let Some(image) = &inputs.development_image {
            image.require_inputs(&inputs)?;
            let journal = crate::installer_state::InstallerState::inspect(&inputs.installation)?;
            image.require_scope(&journal)?;
            require(
                inputs.project == journal.compose_project() && journal.runtime() == Some(binding),
            )?;
        }
        let foundation = crate::installer_foundation::for_inputs(&inputs)?;
        let external_oidc = crate::installer_oidc::for_inputs(&inputs)?;
        let external_postgres = crate::installer_postgres::for_inputs(&inputs)?;
        let hosting = crate::installer_hosting::for_inputs(&inputs)?;
        crate::installer_settings::for_inputs(&inputs)?;
        let features = crate::installer_features::for_inputs(&inputs)?;
        // The larger closed ceiling is available only after the exact retained
        // feature selection and its input bindings have been authenticated.
        require(input_counts_allowed(
            inputs.files.len(),
            inputs.bound_inputs.len(),
            features.is_some(),
        ))?;
        for root in inputs
            .writable_bind_roots
            .iter()
            .chain(&inputs.readonly_bind_roots)
        {
            require(
                clean_path(root)
                    && (root.starts_with(&inputs.installation)
                        || (inputs.readonly_bind_roots.contains(root)
                            && !inputs.writable_bind_roots.contains(root)
                            && foundation.as_ref().is_some_and(|selection| {
                                selection
                                    .identities
                                    .values()
                                    .any(|identity| &identity.projection.directory == root)
                            })))
                    && root != &inputs.installation,
            )?;
        }
        let mut bindings = BTreeMap::new();
        require(!cleanup_only || (inputs.prior.is_some() && inputs.services.is_empty()))?;
        if let Some(prior) = &inputs.prior {
            require(
                prior.schema == "elevenid.installer-compose-operation/v1"
                    && prior.project == inputs.project
                    && prior.engine_id == binding.engine_id
                    && prior.observation_validated
                    && prior.resources.is_some()
                    && !prior.installation_ready,
            )?;
            if cleanup_only {
                finite_application_failure(prior)?;
            } else {
                require(
                    prior.command_succeeded
                        && prior.client_exit_code == Some(0)
                        && prior.failure_class.is_none(),
                )?;
            }
            bindings = prior.input_files.clone();
        }
        for file in inputs
            .files
            .iter()
            .chain(std::iter::once(&inputs.environment))
            .chain(&inputs.bound_inputs)
        {
            if let Some(old) = bindings.insert(file.path.clone(), file.sha256.clone()) {
                require(old == file.sha256)?;
            }
        }
        verify_input_files(&inputs.installation, &bindings)?;
        let mut docker = DockerRunner::from_binding(docker_path, binding, &inputs.installation)?;
        if let Some(deadline) = deadline {
            docker = docker.with_deadline(deadline);
        }
        let observation = docker.preflight()?;
        require_version(&observation.compose_version)?;
        #[cfg(feature = "installer-development")]
        if let Some(image) = &inputs.development_image {
            image.inspect(&docker)?;
        }
        let mut session = Self {
            docker,
            binding: binding.clone(),
            inputs,
            model: Value::Null,
            hashes: BTreeMap::new(),
            configuration_sha256: String::new(),
            bindings,
            cleanup_only,
            generation_transition: None,
            feature_producer_observation: None,
            runtime_recovery_roles: None,
        };
        let output = session.compose(
            &["config", "--format", "json"],
            admission.selects_services(),
            Duration::from_secs(60),
        )?;
        let model: Value = serde_json::from_str(&output).map_err(|_| REFUSED)?;
        if let Some(settings) = crate::installer_settings::for_inputs(&session.inputs)? {
            settings.verify_model_secrets(&session.inputs.installation, &model)?;
        }
        session.runtime_recovery_roles = admission.admit(&model, &session.inputs)?;
        if let Some(foundation) = foundation {
            foundation.validate_model(&model)?;
        }
        if let Some(selection) = external_oidc {
            selection.validate_model_for_inputs(&session.inputs, &model)?;
        }
        if let Some(selection) = external_postgres {
            selection.validate_model(&model)?;
        }
        match (hosting, admission) {
            (Some(selection), ModelAdmission::ExternalOriginPreview(preview)) => {
                preview.validate(&selection, &model)?;
            }
            (None, ModelAdmission::ExternalOriginPreview(_)) => return Err(REFUSED.into()),
            (Some(selection), _) => selection.validate_application_model(&model)?,
            (None, _) => {}
        }
        if let Some(selection) = features {
            selection.validate_model(&session.inputs.installation, &model)?;
        }
        if cleanup_only {
            validate_failed_runtime_cleanup(session.inputs.prior.as_ref().ok_or(REFUSED)?, &model)?;
        }
        let hashes = model_hashes(&session.compose(
            &["config", "--hash", "*"],
            admission.selects_services(),
            Duration::from_secs(60),
        )?)?;
        require(
            model["services"]
                .as_object()
                .ok_or(REFUSED)?
                .keys()
                .all(|role| hashes.contains_key(role)),
        )?;
        session.configuration_sha256 = model_sha256(&model)?;
        session.model = model;
        session.hashes = hashes;
        Ok(session)
    }

    pub fn model(&self) -> &Value {
        &self.model
    }
    pub fn configuration_sha256(&self) -> &str {
        &self.configuration_sha256
    }
    pub(crate) fn runtime_binding(&self) -> &RuntimeBinding {
        &self.binding
    }
    pub(crate) fn input_files(&self) -> &BTreeMap<PathBuf, String> {
        &self.bindings
    }
    pub(crate) fn require_runtime_selection(&self) -> Result<()> {
        self.runtime_selection_roles().map(|_| ())
    }
    pub(crate) fn runtime_selection_roles(&self) -> Result<BTreeSet<String>> {
        if let Some(expected) = &self.runtime_recovery_roles {
            require(!self.cleanup_only && self.generation_transition.is_none())?;
            let roles =
                retained_runtime_selection(&self.model, &self.prior(), &self.inputs.services)?;
            require(&roles == expected)?;
            Ok(roles)
        } else {
            runtime_selection(&self.model, &self.prior(), &self.inputs.services)?;
            Ok(self.model["services"]
                .as_object()
                .ok_or(REFUSED)?
                .keys()
                .cloned()
                .collect())
        }
    }
    pub fn observe_resources(&self) -> Result<ProjectResources> {
        let resources = self.observe_transition(false, self.generation_transition.as_ref())?;
        if let Some(observation) = &self.feature_producer_observation {
            require(
                self.generation_transition.as_ref()
                    == Some(&BTreeSet::from(["installer-feature-identities".into()])),
            )?;
            observation.require(&resources, &self.status()?)?;
        }
        Ok(resources)
    }
    fn recheck(&self) -> Result<()> {
        verify_input_files(&self.inputs.installation, &self.bindings)?;
        if let Some(features) = crate::installer_features::for_inputs(&self.inputs)? {
            if !self.model.is_null() {
                features.validate_model(&self.inputs.installation, &self.model)?;
            }
        }
        if let Some(settings) = crate::installer_settings::for_inputs(&self.inputs)? {
            settings.verify_model_secrets(&self.inputs.installation, &self.model)?;
        }
        if let Some(foundation) = crate::installer_foundation::for_inputs(&self.inputs)? {
            if !self.model.is_null() {
                foundation.validate_model(&self.model)?;
            }
        }
        if let Some(selection) = crate::installer_oidc::for_inputs(&self.inputs)? {
            if !self.model.is_null() {
                selection.validate_model_for_inputs(&self.inputs, &self.model)?;
            }
        }
        if let Some(selection) = crate::installer_postgres::for_inputs(&self.inputs)? {
            if !self.model.is_null() {
                selection.validate_model(&self.model)?;
            }
        }
        #[cfg(feature = "installer-development")]
        if let Some(image) = &self.inputs.development_image {
            let journal =
                crate::installer_state::InstallerState::inspect(&self.inputs.installation)?;
            image.require_scope(&journal)?;
            require(
                self.inputs.project == journal.compose_project()
                    && journal.runtime() == Some(&self.binding),
            )?;
        }
        Ok(())
    }
    fn arguments(&self, operation: &[&str], selection: bool) -> Result<Vec<String>> {
        let mut args = vec![
            "compose".into(),
            "--project-name".into(),
            self.inputs.project.clone(),
            "--project-directory".into(),
            self.inputs.files[0]
                .path
                .parent()
                .ok_or(REFUSED)?
                .to_str()
                .ok_or(REFUSED)?
                .into(),
            "--env-file".into(),
            self.inputs.environment.path.to_str().ok_or(REFUSED)?.into(),
        ];
        for file in &self.inputs.files {
            args.extend(["-f".into(), file.path.to_str().ok_or(REFUSED)?.into()]);
        }
        for profile in &self.inputs.profiles {
            args.extend(["--profile".into(), profile.clone()]);
        }
        args.extend(operation.iter().map(|v| (*v).to_owned()));
        if selection {
            args.extend(self.inputs.services.iter().cloned());
        }
        Ok(args)
    }
    fn compose(&self, operation: &[&str], selection: bool, timeout: Duration) -> Result<String> {
        self.recheck()?;
        let args = self.arguments(operation, selection)?;
        let result = self.docker.run_checked_with_timeout(
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            timeout,
        );
        self.recheck()?;
        result
    }
    fn compose_setup(&self, operation: &[&str]) -> Result<String> {
        self.recheck()?;
        let args = self.arguments(operation, false)?;
        // The caller admits an adequate shutdown window before this operation.
        // Credential/ownership transfer is never interrupted by a CLI timeout.
        let result = self
            .docker
            .run_setup_checked(&args.iter().map(String::as_str).collect::<Vec<_>>());
        self.recheck()?;
        result
    }
    fn prior(&self) -> ProjectResources {
        self.inputs
            .prior
            .as_ref()
            .and_then(|r| r.resources.clone())
            .unwrap_or_default()
    }

    /// One bounded observation with full IDs for exact identity comparisons.
    /// Native JSON output also truncates IDs unless --no-trunc is explicit.
    pub fn status(&self) -> Result<Vec<Value>> {
        rows(&self.compose(
            &["ps", "--all", "--no-trunc", "--format", "json"],
            false,
            Duration::from_secs(60),
        )?)
    }

    /// Raw output remains private. Call the existing credential redactor before
    /// presentation; setup/bootstrap services are deliberately excluded here.
    pub fn logs(&self, services: &[String], tail: u16) -> Result<String> {
        require(!services.is_empty() && tail > 0 && tail <= 1000)?;
        for service in services {
            let config = &self.model["services"][service];
            require(config.is_object() && config["labels"][SETUP_LABEL] != "setup")?;
        }
        self.observe(false)?;
        let number = tail.to_string();
        let mut args = vec!["logs", "--no-color", "--timestamps", "--tail", &number];
        args.extend(services.iter().map(String::as_str));
        self.compose(&args, false, Duration::from_secs(60))
    }

    /// Pull only verified immutable references selected by the native model.
    pub fn pull(&self) -> Result<()> {
        require(!self.cleanup_only && self.runtime_recovery_roles.is_none())?;
        #[cfg(feature = "installer-development")]
        if let Some(image) = &self.inputs.development_image {
            image.inspect(&self.docker)?;
            let services: Vec<_> = self.model["services"]
                .as_object()
                .ok_or(REFUSED)?
                .keys()
                .filter(|role| {
                    role.as_str() != crate::installer_development_image::ROLE
                        && (self.inputs.services.is_empty() || self.inputs.services.contains(role))
                })
                .map(String::as_str)
                .collect();
            if services.is_empty() {
                return Ok(());
            }
            let mut args = vec!["pull", "--policy", "missing"];
            args.extend(services);
            return self
                .compose(&args, false, Duration::from_secs(MAX_WAIT))
                .map(|_| ());
        }
        self.compose(
            &["pull", "--policy", "missing"],
            true,
            Duration::from_secs(MAX_WAIT),
        )
        .map(|_| ())
    }

    /// Bind the authenticated maintenance union without running or replaying any
    /// service. The original startup receipt remains an independent observation.
    pub fn checkpoint(
        &self,
        state: &mut InstallerState,
        operation: &str,
    ) -> Result<ComposeReceipt> {
        require(
            !self.cleanup_only && self.inputs.prior.is_some() && self.inputs.services.is_empty(),
        )?;
        let mut state = Evidence::Install(state);
        self.begin(
            &mut state,
            operation,
            &["ps", "--all", "--no-trunc", "--format", "json"],
        )?;
        let resources = self.observe(false);
        let status = self.status();
        let result = status.as_ref().map(|_| String::new()).map_err(Clone::clone);
        let complete = matches!((&resources, &status), (Ok(resources), Ok(status)) if completed(resources, status));
        self.receipt(&mut state, operation, &result, complete, resources, status)
    }

    fn observe(&self, allow_new: bool) -> Result<ProjectResources> {
        self.observe_transition(allow_new, None)
    }

    fn observe_transition(
        &self,
        allow_new: bool,
        replacing: Option<&BTreeSet<String>>,
    ) -> Result<ProjectResources> {
        self.observe_transition_with_feature(allow_new, replacing, None)
    }

    fn observe_feature_replacements(
        &self,
        permit: &crate::installer_features::generations::ActivationPermit,
    ) -> Result<ProjectResources> {
        self.observe_transition_with_feature(false, Some(permit.selected()), Some(permit))
    }

    fn observe_transition_with_feature(
        &self,
        allow_new: bool,
        replacing: Option<&BTreeSet<String>>,
        feature: Option<&crate::installer_features::generations::ActivationPermit>,
    ) -> Result<ProjectResources> {
        let added = if let Some(permit) = feature {
            permit.require_session(&self.inputs, &self.model)?;
            require(
                !allow_new
                    && !self.cleanup_only
                    && self.runtime_recovery_roles.is_none()
                    && self.generation_transition.is_none()
                    && replacing == Some(permit.selected())
                    && permit.added().is_subset(permit.selected())
                    && permit
                        .added()
                        .is_subset(&BTreeSet::from(["delegated-use".into()])),
            )?;
            permit.added().clone()
        } else {
            BTreeSet::new()
        };
        self.recheck()?;
        let project_label = format!("label=com.docker.compose.project={}", self.inputs.project);
        let ids = identifiers(&self.docker.run_checked(&[
            "ps",
            "-aq",
            "--no-trunc",
            "--filter",
            &project_label,
        ])?)?;
        require(ids.len() <= 128)?;
        let prior = self.prior();
        let mut result = ProjectResources::default();
        let mut images = BTreeMap::<String, String>::new();
        let id_list: Vec<_> = ids.iter().map(String::as_str).collect();
        for chunk in id_list.chunks(32) {
            let mut args = vec!["inspect"];
            args.extend_from_slice(chunk);
            let inspected: Vec<Value> =
                serde_json::from_str(&self.docker.run_checked(&args)?).map_err(|_| REFUSED)?;
            require(inspected.len() == chunk.len())?;
            for container in inspected {
                let id = text(&container["Id"])?;
                let config = &container["Config"];
                let labels = &config["Labels"];
                let role = text(&labels["com.docker.compose.service"])?;
                let identity = ContainerIdentity {
                    id: id.into(),
                    service: role.into(),
                    image: text(&config["Image"])?.into(),
                    config_hash: text(&labels["com.docker.compose.config-hash"])?.into(),
                    setup: labels[SETUP_LABEL] == "setup",
                    setup_execution: if labels[SETUP_LABEL] == "setup" {
                        let started = text(&container["State"]["StartedAt"])?;
                        let finished = text(&container["State"]["FinishedAt"])?;
                        require(
                            started.len() <= 64
                                && finished.len() <= 64
                                && time::OffsetDateTime::parse(
                                    started,
                                    &time::format_description::well_known::Rfc3339,
                                )
                                .is_ok()
                                && time::OffsetDateTime::parse(
                                    finished,
                                    &time::format_description::well_known::Rfc3339,
                                )
                                .is_ok(),
                        )?;
                        Some(SetupExecution {
                            started_at: started.into(),
                            finished_at: finished.into(),
                            completed_without_restart: retained_setup_completed(&container),
                        })
                    } else {
                        None
                    },
                    health_required: config["Healthcheck"]["Test"]
                        .as_array()
                        .is_some_and(|test| !test.is_empty() && test[0] != "NONE"),
                    cap_add: capabilities(container["HostConfig"].get("CapAdd"))?,
                    cap_drop: capabilities(container["HostConfig"].get("CapDrop"))?,
                    read_only: container["HostConfig"]["ReadonlyRootfs"] == true,
                    memory_limit: memory_limit(&container["HostConfig"]["Memory"])?,
                };
                require(
                    ids.contains(id)
                        && name(role)
                        && digest(&identity.config_hash)
                        && labels["com.docker.compose.project"] == self.inputs.project
                        && labels["com.docker.compose.oneoff"] == "False"
                        && labels["com.docker.compose.container-number"] == "1"
                        && self.inputs.permits_image(role, &identity.image),
                )?;
                if !images.contains_key(&identity.image) {
                    let observed: Vec<Value> =
                        serde_json::from_str(&self.docker.run_checked(&[
                            "image",
                            "inspect",
                            &identity.image,
                        ])?)
                        .map_err(|_| REFUSED)?;
                    require(observed.len() == 1)?;
                    #[cfg(feature = "installer-development")]
                    let development = self
                        .inputs
                        .development_image
                        .as_ref()
                        .filter(|image| image.permits(role, &identity.image));
                    #[cfg(feature = "installer-development")]
                    if let Some(image) = development {
                        image.validate_inspected(&observed[0])?;
                    } else {
                        validate_image_digest(&observed[0], &identity.image)?;
                    }
                    #[cfg(not(feature = "installer-development"))]
                    validate_image_digest(&observed[0], &identity.image)?;
                    let image_id = text(&observed[0]["Id"])?;
                    require(image_id.strip_prefix("sha256:").is_some_and(digest))?;
                    images.insert(identity.image.clone(), image_id.into());
                }
                require(c_image(&container)? == images[&identity.image])?;
                match prior.containers.get(role) {
                    Some(old)
                        if old.id == identity.id
                            || replacing.is_none_or(|roles| !roles.contains(role)) =>
                    {
                        require(old == &identity)?;
                        if old.setup {
                            require(retained_setup_completed(&container))?;
                        }
                    }
                    _ => require(
                        (allow_new || replacing.is_some_and(|roles| roles.contains(role)))
                            && self.model["services"][role]["image"] == identity.image
                            && self.hashes.get(role) == Some(&identity.config_hash)
                            && identity.setup
                                == (self.model["services"][role]["labels"][SETUP_LABEL] == "setup")
                            && identity.cap_add
                                == capabilities(self.model["services"][role].get("cap_add"))?
                            && identity.cap_drop
                                == capabilities(self.model["services"][role].get("cap_drop"))?
                            && identity.read_only
                                == (self.model["services"][role]["read_only"] == true)
                            && identity.memory_limit
                                == memory_limit(&self.model["services"][role]["mem_limit"])?,
                    )?,
                }
                self.live_policy(&container)?;
                require(result.containers.insert(role.into(), identity).is_none())?;
            }
        }
        for (kind, plural) in [("network", "networks"), ("volume", "volumes")] {
            let labelled = self.docker.run_checked(&[
                kind,
                "ls",
                "--format",
                "{{.Name}}",
                "--filter",
                &project_label,
            ])?;
            let name_filter = format!("name={}_", self.inputs.project);
            let named = self.docker.run_checked(&[
                kind,
                "ls",
                "--format",
                "{{.Name}}",
                "--filter",
                &name_filter,
            ])?;
            let names = resource_names(&labelled, &named, &self.inputs.project)?;
            for observed in names {
                let objects: Vec<Value> =
                    serde_json::from_str(&self.docker.run_checked(&[kind, "inspect", &observed])?)
                        .map_err(|_| REFUSED)?;
                require(objects.len() == 1)?;
                let value = &objects[0];
                let resource_name = text(&value["Name"])?;
                let already = if kind == "network" {
                    prior.networks.contains_key(resource_name)
                } else {
                    prior.volumes.contains(resource_name)
                };
                let declared = self.model[plural]
                    .as_object()
                    .into_iter()
                    .flat_map(|m| m.values())
                    .any(|v| v["name"] == resource_name);
                require(
                    scoped_name(resource_name, &self.inputs.project)
                        && value["Labels"]["com.docker.compose.project"] == self.inputs.project
                        && (already || (allow_new && declared))
                        && empty(value.get("Options")),
                )?;
                if kind == "network" {
                    let resource_id = text(&value["Id"])?;
                    require(digest(resource_id) && value["Driver"] == "bridge")?;
                    if let Some(old) = prior.networks.get(resource_name) {
                        require(old == resource_id)?;
                    }
                    for consumer in value["Containers"]
                        .as_object()
                        .into_iter()
                        .flat_map(|m| m.keys())
                    {
                        require(ids.contains(consumer))?;
                    }
                    require(
                        result
                            .networks
                            .insert(resource_name.into(), resource_id.into())
                            .is_none(),
                    )?;
                } else {
                    require(value["Driver"] == "local" && value["Scope"] == "local")?;
                    let filter = format!("volume={resource_name}");
                    let consumers = identifiers(&self.docker.run_checked(&[
                        "ps",
                        "-aq",
                        "--no-trunc",
                        "--filter",
                        &filter,
                    ])?)?;
                    require(consumers.is_subset(&ids))?;
                    result.volumes.insert(resource_name.into());
                }
            }
        }
        require(
            prior.containers.iter().all(|(role, identity)| {
                replacing.is_some_and(|roles| roles.contains(role))
                    || result.containers.get(role) == Some(identity)
            }) && prior
                .networks
                .iter()
                .all(|(name, id)| result.networks.get(name) == Some(id))
                && prior.volumes.is_subset(&result.volumes),
        )?;
        if let Some(replacing) = replacing {
            require(replacement_observation_census(
                &prior, &result, replacing, &added,
            ))?;
        } else if !allow_new {
            require(result == prior)?;
        }
        Ok(result)
    }

    fn live_policy(&self, c: &Value) -> Result<()> {
        let host = &c["HostConfig"];
        capability_policy(
            c["Config"]["Labels"][SETUP_LABEL] == "setup",
            &capabilities(host.get("CapAdd"))?,
            &capabilities(host.get("CapDrop"))?,
        )?;
        require(
            host["Privileged"] == false
                && host["Init"] == true
                && strings(host.get("SecurityOpt"))?
                    .iter()
                    .all(|v| ["no-new-privileges", "no-new-privileges:true"].contains(v))
                && strings(host.get("SecurityOpt"))?.len() == 1
                && empty(host.get("PidMode"))
                && empty(host.get("UsernsMode"))
                && ["private", ""].contains(&host["IpcMode"].as_str().unwrap_or(""))
                && empty(host.get("Devices"))
                && empty(host.get("VolumesFrom"))
                && scoped_name(text(&host["NetworkMode"])?, &self.inputs.project),
        )?;
        for network in c["NetworkSettings"]["Networks"]
            .as_object()
            .ok_or(REFUSED)?
            .keys()
        {
            require(scoped_name(network, &self.inputs.project))?;
        }
        for mount in c["Mounts"].as_array().ok_or(REFUSED)? {
            match text(&mount["Type"])? {
                "bind" => mount_policy(
                    text(&mount["Source"])?,
                    mount["RW"] == false,
                    &self.inputs,
                    false,
                )?,
                "volume" => require(scoped_name(text(&mount["Name"])?, &self.inputs.project))?,
                "tmpfs" => (),
                _ => return Err(REFUSED.into()),
            }
        }
        let role = text(&c["Config"]["Labels"]["com.docker.compose.service"])?;
        // Docker retains configured port bindings after stop and during restart
        // backoff, when Running may still be true but no live ports are published.
        // Keep the configured listener exact while admitting lifecycle recovery.
        live_port_bindings(&host["PortBindings"], role, &self.inputs, true)?;
        live_port_bindings(
            &c["NetworkSettings"]["Ports"],
            role,
            &self.inputs,
            c["State"]["Running"] == true && c["State"]["Restarting"] != true,
        )?;
        Ok(())
    }

    fn write(
        &self,
        state: &mut Evidence<'_>,
        operation: &str,
        suffix: &str,
        value: &Value,
    ) -> Result<()> {
        require(
            name(operation)
                && state.journal().compose_project() == self.inputs.project
                && state
                    .journal()
                    .runtime()
                    .is_some_and(|b| b == &self.binding),
        )?;
        state.write(
            &format!("{}-{operation}-{suffix}.json", state.prefix()),
            &serde_json::to_vec(value).map_err(|_| REFUSED)?,
        )
    }
    fn begin(&self, state: &mut Evidence<'_>, operation: &str, command: &[&str]) -> Result<()> {
        require(self.generation_transition.is_none())?;
        if self.runtime_recovery_roles.is_some() {
            require(command.first() == Some(&"start"))?;
            self.runtime_selection_roles()?;
        }
        let observed = self.observe(false)?;
        self.write(
            state,
            operation,
            "intent",
            &json!({
                "schema":"elevenid.installer-compose-intent/v1", "project":self.inputs.project,
                "engine_id":self.binding.engine_id,"configuration_sha256":self.configuration_sha256,
                "input_files":self.bindings,"command":command,"prior_resources":observed,
                "selected_services":self.inputs.services,
                "automatic_retry":false,"installation_ready":false
            }),
        )
    }
    fn receipt(
        &self,
        state: &mut Evidence<'_>,
        operation: &str,
        command_result: &Result<String>,
        complete: bool,
        resources: Result<ProjectResources>,
        statuses: Result<Vec<Value>>,
    ) -> Result<ComposeReceipt> {
        let observation_validated = resources.is_ok() && statuses.is_ok();
        let command_succeeded = command_result.is_ok() && complete;
        let (client_exit_code, failure_class) = command_outcome(command_result, complete);
        let receipt = ComposeReceipt {
            schema: if self.cleanup_only {
                CLEANUP_RECEIPT_SCHEMA
            } else {
                "elevenid.installer-compose-operation/v1"
            }
            .into(),
            project: self.inputs.project.clone(),
            engine_id: self.binding.engine_id.clone(),
            operation: operation.into(),
            configuration_sha256: self.configuration_sha256.clone(),
            input_files: self.bindings.clone(),
            command_succeeded,
            client_exit_code,
            failure_class,
            observation_validated,
            resources: resources.ok(),
            status: statuses.unwrap_or_default(),
            installation_ready: false,
        };
        self.write(
            state,
            operation,
            "result",
            &serde_json::to_value(&receipt).map_err(|_| REFUSED)?,
        )?;
        if command_succeeded && observation_validated {
            Ok(receipt)
        } else {
            // The operation was validated and its exclusive receipt persisted
            // above. Report only fixed classification and numeric status, never
            // command output, native status rows, input paths, or error bodies.
            Err(format!(
                "{UNCERTAIN}; operation={operation}; failure_class={}; client_exit_code={}; observation_validated={observation_validated}; diagnostic=evidence/{}-{operation}-result.json",
                receipt.failure_class.as_deref().unwrap_or("none"),
                receipt
                    .client_exit_code
                    .map_or_else(|| "unknown".into(), |code| code.to_string()),
                state.prefix(),
            ))
        }
    }

    pub fn up_wait(
        &self,
        state: &mut InstallerState,
        operation: &str,
        timeout: Duration,
    ) -> Result<ComposeReceipt> {
        require(!self.cleanup_only)?;
        let mut state = Evidence::Install(state);
        require(timeout.as_secs() > 0 && timeout.as_secs() <= MAX_WAIT)?;
        let seconds = timeout.as_secs().to_string();
        let command = [
            "up",
            "--no-build",
            "--pull",
            "never",
            "--no-recreate",
            "--wait",
            "--wait-timeout",
            &seconds,
        ];
        self.begin(&mut state, operation, &command)?;
        let began = Instant::now();
        let result = self.compose(&command, true, timeout + Duration::from_secs(60));
        // A native --wait timeout exits normally with a nonzero code. Keep it
        // ineligible for automatic failure cleanup just like a client timeout.
        let result = if result.is_err() && began.elapsed() >= timeout {
            Err("Compose wait deadline reached; inspect retained project before recovery".into())
        } else {
            result
        };
        let resources = self.observe(true);
        let status = self.status();
        let complete = match (&resources, &status) {
            (Ok(resources), Ok(status)) => {
                self.model["services"].as_object().is_some_and(|services| {
                    services
                        .keys()
                        .all(|role| resources.containers.contains_key(role))
                }) && completed(resources, status)
            }
            _ => false,
        };
        self.receipt(&mut state, operation, &result, complete, resources, status)
    }

    /// Exactly one first-install job, with no dependency start/stop side effects.
    /// The immutable intent prevents repeat execution even after a lost CLI result.
    pub fn run_setup_job(
        &self,
        state: &mut InstallerState,
        service: &str,
    ) -> Result<ComposeReceipt> {
        require(!self.cleanup_only && self.runtime_recovery_roles.is_none())?;
        let mut state = Evidence::Install(state);
        let config = &self.model["services"][service];
        require(
            name(service)
                && config.is_object()
                && config["restart"] == "no"
                && config["labels"][SETUP_LABEL] == "setup"
                && !self.prior().containers.contains_key(service),
        )?;
        require(completed(&self.prior(), &self.status()?))?;
        let operation = format!("setup-{service}");
        let command = [
            "up",
            "--no-build",
            "--pull",
            "never",
            "--no-deps",
            "--no-recreate",
            "--abort-on-container-exit",
            "--exit-code-from",
            service,
            service,
        ];
        self.begin(&mut state, &operation, &command)?;
        let result = self.compose_setup(&command);
        let resources = self.observe(true);
        let statuses = self.status();
        let exited_zero = match (&resources, &statuses) {
            (Ok(resources), Ok(rows)) => {
                resources.containers.len() == self.prior().containers.len() + 1
                    && resources.containers.contains_key(service)
                    && completed(resources, rows)
            }
            _ => false,
        };
        self.receipt(
            &mut state,
            &operation,
            &result,
            exited_zero,
            resources,
            statuses,
        )
    }

    /// Start only retained runtime containers. The runtime layer must remove all
    /// setup dependencies; this never creates resources or replays initialization.
    pub(crate) fn start_existing(
        &self,
        state: &mut LockedMaintenance,
        operation: &str,
        timeout: Duration,
    ) -> Result<ComposeReceipt> {
        self.start_existing_for(state, None, operation, timeout)
    }

    /// Uses the same retained-container admission as manual start, with a fixed
    /// maintenance owner's records. This never creates or recreates resources.
    pub(crate) fn start_existing_owned(
        &self,
        state: &mut LockedMaintenance,
        owner: RuntimeOperationOwner,
        operation: &str,
        timeout: Duration,
    ) -> Result<ComposeReceipt> {
        self.start_existing_for(state, Some(owner), operation, timeout)
    }

    fn start_existing_for(
        &self,
        state: &mut LockedMaintenance,
        owner: Option<RuntimeOperationOwner>,
        operation: &str,
        timeout: Duration,
    ) -> Result<ComposeReceipt> {
        require(
            !self.cleanup_only
                && self.inputs.prior.is_some()
                && !self.inputs.services.is_empty()
                && timeout.as_secs() > 0
                && timeout.as_secs() <= MAX_WAIT,
        )?;
        let selected = self.runtime_selection_roles()?;
        let mut state = Evidence::Maintenance(state, owner);
        let seconds = timeout.as_secs().to_string();
        let command = ["start", "--wait", "--wait-timeout", &seconds];
        self.begin(&mut state, operation, &command)?;
        let result = self.compose(&command, true, timeout + Duration::from_secs(60));
        let resources = self.observe(false);
        let status = self.status();
        let complete = matches!((&resources, &status), (Ok(resources), Ok(status)) if completed_selected(resources, status, Some(&selected)));
        self.receipt(&mut state, operation, &result, complete, resources, status)
    }

    /// A health owner can restart one already-running unhealthy runtime only.
    /// Identity, policy, and setup execution remain unchanged. The caller owns
    /// dependency-health admission and its persisted cooldown/attempt policy.
    pub(crate) fn restart_owned_unhealthy(
        &self,
        state: &mut LockedMaintenance,
        operation: &str,
        timeout: Duration,
    ) -> Result<ComposeReceipt> {
        require(
            !self.cleanup_only
                && self.inputs.prior.is_some()
                && timeout.as_secs() > 0
                && timeout.as_secs() <= 120,
        )?;
        self.require_runtime_selection()?;
        let before = self.observe(false)?;
        unhealthy_selection(&before, &self.status()?, &self.inputs.services)?;
        let selected: BTreeSet<_> = self.inputs.services.iter().cloned().collect();
        let mut state = Evidence::Maintenance(state, Some(RuntimeOperationOwner::Health));
        let seconds = timeout.as_secs().to_string();
        let command = ["restart", "--no-deps", "--timeout", &seconds];
        self.begin(&mut state, operation, &command)?;
        let result = self.compose(&command, true, timeout + Duration::from_secs(60));
        let until = Instant::now() + timeout;
        let read_status = || {
            rows(
                &self.compose(
                    &["ps", "--all", "--no-trunc", "--format", "json"],
                    false,
                    until
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1)),
                )?,
            )
        };
        let mut statuses = read_status();
        while result.is_ok()
            && statuses
                .as_ref()
                .is_ok_and(|rows| !completed_selected(&before, rows, Some(&selected)))
            && Instant::now() < until
        {
            std::thread::sleep(Duration::from_millis(250));
            statuses = read_status();
        }
        let resources = self.observe(false).and_then(|after| {
            require(after == before)?;
            Ok(after)
        });
        let complete = matches!((&resources, &statuses), (Ok(resources), Ok(rows))
            if completed_selected(resources, rows, Some(&selected)));
        self.receipt(
            &mut state, operation, &result, complete, resources, statuses,
        )
    }

    pub(crate) fn stop(
        &self,
        state: &mut LockedMaintenance,
        operation: &str,
        timeout: Duration,
    ) -> Result<ComposeReceipt> {
        self.shutdown(state, operation, timeout, false)
    }
    /// Uses the authenticated union configuration. Named data volumes, images,
    /// host inputs, recovery material and neighboring projects are retained.
    pub(crate) fn down(
        &self,
        state: &mut LockedMaintenance,
        operation: &str,
        timeout: Duration,
    ) -> Result<ComposeReceipt> {
        self.shutdown(state, operation, timeout, true)
    }
    fn shutdown(
        &self,
        state: &mut LockedMaintenance,
        operation: &str,
        timeout: Duration,
        down: bool,
    ) -> Result<ComposeReceipt> {
        let mut state = Evidence::Maintenance(state, None);
        require(
            self.inputs.prior.is_some()
                && self.inputs.services.is_empty()
                && timeout.as_secs() > 0
                && timeout.as_secs() <= 120,
        )?;
        // Never subject an in-flight credential/ownership job to normal stop's
        // grace-period escalation. Recovery of such a phase is a separate action.
        for row in self.status()? {
            let service = text(&row["Service"])?;
            if self
                .prior()
                .containers
                .get(service)
                .is_some_and(|c| c.setup)
            {
                require(row["State"] == "exited" || row["State"] == "created")?;
            }
        }
        let seconds = timeout.as_secs().to_string();
        let command = [if down { "down" } else { "stop" }, "--timeout", &seconds];
        self.begin(&mut state, operation, &command)?;
        let result = self.compose(&command, false, Duration::from_secs(300));
        if down {
            let label = format!("label=com.docker.compose.project={}", self.inputs.project);
            let containers =
                self.docker
                    .run_checked(&["ps", "-aq", "--no-trunc", "--filter", &label]);
            let networks = self
                .docker
                .run_checked(&["network", "ls", "-q", "--filter", &label]);
            let volumes = self
                .docker
                .run_checked(&["volume", "ls", "-q", "--filter", &label]);
            let complete = containers.as_ref().is_ok_and(|s| s.trim().is_empty())
                && networks.as_ref().is_ok_and(|s| s.trim().is_empty())
                && volumes.as_ref().is_ok_and(|s| {
                    s.lines().map(str::to_owned).collect::<BTreeSet<_>>() == self.prior().volumes
                });
            let retained = ProjectResources {
                volumes: self.prior().volumes,
                ..ProjectResources::default()
            };
            self.receipt(
                &mut state,
                operation,
                &result,
                complete,
                if complete {
                    Ok(retained)
                } else {
                    Err(REFUSED.into())
                },
                self.status(),
            )
        } else {
            let statuses = self.status();
            let stopped = statuses.as_ref().is_ok_and(|rows| {
                rows.iter()
                    .all(|r| r["State"] == "exited" || r["State"] == "created")
            });
            self.receipt(
                &mut state,
                operation,
                &result,
                stopped,
                self.observe(false),
                statuses,
            )
        }
    }
}

/// The command explicitly names every dependency it may start. Unrelated
/// runtime/setup roles remain in the complete authenticated model and census,
/// but they cannot become implicit mutation or health-wait targets.
fn retained_runtime_selection(
    model: &Value,
    prior: &ProjectResources,
    selected: &[String],
) -> Result<BTreeSet<String>> {
    let services = model["services"].as_object().ok_or(REFUSED)?;
    let roles: BTreeSet<String> = selected.iter().cloned().collect();
    require(!roles.is_empty() && roles.len() == selected.len())?;
    for role in &roles {
        let config = services.get(role).ok_or(REFUSED)?;
        require(
            config["labels"][SETUP_LABEL] != "setup"
                && prior
                    .containers
                    .get(role)
                    .is_some_and(|identity| !identity.setup),
        )?;
        if let Some(dependencies) = config.get("depends_on") {
            for (dependency, condition) in dependencies.as_object().ok_or(REFUSED)? {
                require(
                    roles.contains(dependency)
                        && matches!(
                            condition["condition"].as_str(),
                            Some("service_started" | "service_healthy")
                        ),
                )?;
            }
        }
    }
    Ok(roles)
}

fn runtime_selection(model: &Value, prior: &ProjectResources, selected: &[String]) -> Result<()> {
    let services = model["services"].as_object().ok_or(REFUSED)?;
    require(
        !selected.is_empty()
            && selected.iter().all(|role| services.contains_key(role))
            && services.iter().all(|(role, config)| {
                config["labels"][SETUP_LABEL] != "setup"
                    && prior
                        .containers
                        .get(role)
                        .is_some_and(|identity| !identity.setup)
                    && config["depends_on"]
                        .as_object()
                        .into_iter()
                        .flat_map(|dependencies| dependencies.keys())
                        .all(|dependency| {
                            services.contains_key(dependency)
                                && prior
                                    .containers
                                    .get(dependency)
                                    .is_some_and(|identity| !identity.setup)
                        })
            }),
    )
}

fn unhealthy_selection(
    resources: &ProjectResources,
    rows: &[Value],
    selected: &[String],
) -> Result<()> {
    require(selected.len() == 1)?;
    let role = &selected[0];
    let identity = resources.containers.get(role).ok_or(REFUSED)?;
    require(!identity.setup && identity.health_required)?;
    let mut normalized = rows.to_vec();
    let matching: Vec<_> = normalized
        .iter_mut()
        .filter(|row| row["Service"] == role.as_str())
        .collect();
    require(matching.len() == 1)?;
    let row = matching.into_iter().next().ok_or(REFUSED)?;
    require(row["ID"] == identity.id && row["State"] == "running" && row["Health"] == "unhealthy")?;
    row["Health"] = json!("healthy");
    require(completed_selected(
        resources,
        &normalized,
        Some(&BTreeSet::from([role.clone()])),
    ))
}

fn finite_application_failure(receipt: &ComposeReceipt) -> Result<()> {
    require(
        receipt.schema == "elevenid.installer-compose-operation/v1"
            && receipt.operation == "application-up"
            && !receipt.command_succeeded
            && receipt
                .client_exit_code
                .is_some_and(|code| (1..=125).contains(&code))
            && receipt.failure_class.as_deref() == Some("client_exit_nonzero")
            && receipt.observation_validated
            && !receipt.installation_ready
            && receipt.resources.is_some(),
    )
}

/// A completed client failure can permit removal of its exactly observed
/// runtime, but never initialization replay. Every configured setup job must
/// already have a successful, timestamp-bound terminal observation.
pub(crate) fn validate_failed_runtime_cleanup(
    receipt: &ComposeReceipt,
    model: &Value,
) -> Result<()> {
    finite_application_failure(receipt)?;
    let resources = receipt.resources.as_ref().ok_or(REFUSED)?;
    let services = model["services"].as_object().ok_or(REFUSED)?;
    require(
        model["name"] == receipt.project
            && !resources.containers.is_empty()
            && services.len() == resources.containers.len()
            && resources.containers.iter().all(|(role, identity)| {
                services.contains_key(role)
                    && identity.setup == (services[role]["labels"][SETUP_LABEL] == "setup")
            })
            && services
                .iter()
                .filter(|(_, config)| config["labels"][SETUP_LABEL] == "setup")
                .all(|(role, _)| {
                    resources.containers.get(role).is_some_and(|job| {
                        job.setup
                            && job
                                .setup_execution
                                .as_ref()
                                .is_some_and(|execution| execution.completed_without_restart)
                    })
                }),
    )?;
    let mut seen = BTreeSet::new();
    for row in &receipt.status {
        let role = text(&row["Service"])?;
        let identity = resources.containers.get(role).ok_or(REFUSED)?;
        require(
            seen.insert(role)
                && row["ID"] == identity.id
                && ["running", "created", "exited", "restarting", "paused"]
                    .contains(&text(&row["State"])?),
        )?;
        if identity.setup {
            require(row["State"] == "exited" && row["ExitCode"] == 0)?;
        }
    }
    require(seen.len() == resources.containers.len())
}
