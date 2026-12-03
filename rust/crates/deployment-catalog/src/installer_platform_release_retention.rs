//! Retain the verified selection and its proofs for installation recovery.
//! All bytes are verified in private staging before the directory is published.

use super::{
    check_candidate_pairing, check_platform_release, operator_digest,
    platform_operator_inventory::{Version, ARM64},
    read_private_bytes, read_private_record, sidecar, CheckedPlatformRelease,
    PlatformReleaseDigests, Result,
};
use crate::{
    installer_host_fs::{self as host_fs, RenameMode},
    installer_prepare, installer_release,
    installer_runtime::{private_parent, DockerObservation, DockerRunner},
    installer_state::{
        Identity, InstallerState, LockedInspection, Phase, RuntimeBinding, RuntimeProfile,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{DirBuilder, OpenOptions, Permissions},
    io::{self, Read, Write},
    net::TcpListener,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const SCHEMA: &str = "elevenid.retained-platform-installation-release/v1";
const CANDIDATE_SCHEMA: &str = "elevenid.retained-platform-installation-candidate/v1";
const RECORD: &str = "selection.json";
const RETAINED: &str = "retained-release";
const DOWNLOADS: &str = "downloads";
const BUNDLE_VALIDATION: &str = "bundle-validation.json";
const RUNTIME_PREFLIGHT: &str = "platform-runtime-preflight.json";
const CREATION_RECEIPT: &str = crate::installer_creation_identity::RECEIPT;
const OPERATOR: &str = "marty-deploy-linux-amd64";
const OPERATOR_INVENTORY: &str = "platform-operator-inventory.json";
const PRODUCT_INPUTS: &str = "operator-product-inputs.json";
const PRODUCT_INVENTORY: &str = "installer-inventory.json";
const PRODUCT_ADMISSION: &str = "installer-admission.json";
const PLATFORM_ADMISSION: &str = "platform-installer-admission.json";
const PROOFS: [&str; 2] = [".sigstore.json", ".provenance.jsonl"];
const MAX_RECORD: u64 = 64 * 1024;

#[derive(Clone, Copy)]
pub(super) enum Pairing {
    Promoted,
    Candidate,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CandidateAuthority {
    operator_inventory_sha256: String,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
enum Authority {
    Promoted(PlatformReleaseDigests),
    Candidate(CandidateAuthority),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: String,
    platform_source_sha: String,
    platform_release_tag: String,
    platform_run_id: String,
    platform_run_attempt: String,
    product_inputs_sha256: String,
    authorities: Authority,
}

fn candidate_args(
    directory: &Path,
    stage: &str,
    gh: &str,
    selection: [&str; 5],
) -> Result<Vec<String>> {
    let path = |path: &Path| -> Result<String> {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| "retained release path is not UTF-8".into())
    };
    let mut args = vec![path(directory)?, stage.into(), gh.into()];
    args.extend(selection.into_iter().map(str::to_owned));
    args.push(path(&directory.join(PRODUCT_INVENTORY))?);
    Ok(args)
}

fn append_admissions(args: &mut Vec<String>, directory: &Path) -> Result<()> {
    for name in [PRODUCT_ADMISSION, PLATFORM_ADMISSION] {
        args.push(
            directory
                .join(name)
                .to_str()
                .ok_or("retained admission path is not UTF-8")?
                .into(),
        );
    }
    Ok(())
}

pub(super) fn retain(destination: &Path, args: &[String]) -> Result<String> {
    retain_selection(destination, args, Pairing::Promoted).map(|(digest, _)| digest)
}

fn retain_selection(
    destination: &Path,
    args: &[String],
    pairing: Pairing,
) -> Result<(String, CheckedPlatformRelease)> {
    let [source, stage, gh, commit, tag, run, attempt, inputs, product_inventory, authority @ ..] =
        args
    else {
        return Err("retain requires an exact platform and application selection".into());
    };
    let schema = match (pairing, authority) {
        (Pairing::Promoted, [_, _]) => SCHEMA,
        (Pairing::Candidate, [digest]) if hex_digest(digest) => CANDIDATE_SCHEMA,
        (Pairing::Promoted, _) => {
            return Err("publishable selection requires both admission records".into())
        }
        (Pairing::Candidate, _) => {
            return Err(
                "candidate selection requires the exact signed operator inventory digest".into(),
            )
        }
    };
    let source = Path::new(source);
    publish(destination, |directory| {
        copy_operator_subjects(source, directory)?;
        copy_signed(
            Path::new(product_inventory),
            &directory.join(PRODUCT_INVENTORY),
            MAX_RECORD,
        )?;
        copy_private(
            &source.join(PRODUCT_INPUTS),
            &directory.join(PRODUCT_INPUTS),
            MAX_RECORD,
        )?;
        let mut args = candidate_args(directory, stage, gh, [commit, tag, run, attempt, inputs])?;
        let (authorities, verified) = match authority {
            [product_admission, platform_admission] => {
                copy_signed(
                    Path::new(product_admission),
                    &directory.join(PRODUCT_ADMISSION),
                    MAX_RECORD,
                )?;
                copy_signed(
                    Path::new(platform_admission),
                    &directory.join(PLATFORM_ADMISSION),
                    MAX_RECORD,
                )?;
                append_admissions(&mut args, directory)?;
                let (digests, verified) = check_platform_release(&args)?;
                (Authority::Promoted(digests), verified)
            }
            [digest] => {
                let verified = check_candidate_pairing(&args, digest)?;
                (
                    Authority::Candidate(CandidateAuthority {
                        operator_inventory_sha256: digest.clone(),
                    }),
                    verified,
                )
            }
            _ => return Err("invalid platform pairing authority".into()),
        };
        Ok((
            Selection {
                schema: schema.into(),
                platform_source_sha: commit.clone(),
                platform_release_tag: tag.clone(),
                platform_run_id: run.clone(),
                platform_run_attempt: attempt.clone(),
                product_inputs_sha256: inputs.clone(),
                authorities,
            },
            verified,
        ))
    })
}

fn copy_operator_subjects(source: &Path, directory: &Path) -> Result<()> {
    let inventory = directory.join(OPERATOR_INVENTORY);
    copy_signed(&source.join(OPERATOR_INVENTORY), &inventory, 16 * 1024)?;
    let version = Version::from_inventory(&read_private_bytes(&inventory, 16 * 1024)?)?;
    copy_signed(
        &source.join(OPERATOR),
        &directory.join(OPERATOR),
        512 * 1024 * 1024,
    )?;
    if version == Version::V2 {
        copy_signed(
            &source.join(ARM64),
            &directory.join(ARM64),
            512 * 1024 * 1024,
        )?;
    }
    Ok(())
}

fn copy_signed(source: &Path, target: &Path, limit: u64) -> Result<()> {
    copy_private(source, target, limit)?;
    for suffix in PROOFS {
        copy_private(
            &sidecar(source, suffix),
            &sidecar(target, suffix),
            1024 * 1024,
        )?;
    }
    Ok(())
}

fn hex_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn publish<T>(
    destination: &Path,
    prepare: impl FnOnce(&Path) -> Result<(Selection, T)>,
) -> Result<(String, T)> {
    const REFUSED: &str = "cannot publish the private retained release";
    publish_directory(destination, |work| {
        DirBuilder::new()
            .mode(0o700)
            .create(work)
            .map_err(|_| REFUSED)?;
        let work_directory = host_fs::directory(work, REFUSED)?;
        let (selection, result) = prepare(work)?;
        host_fs::require_directory_binding(work, &work_directory, REFUSED)?;
        let bytes = serde_json::to_vec(&selection).map_err(|_| REFUSED)?;
        let mut record = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(work.join(RECORD))
            .map_err(|_| REFUSED)?;
        record
            .write_all(&bytes)
            .and_then(|_| record.sync_all())
            .map_err(|_| REFUSED)?;
        work_directory.sync_all().map_err(|_| REFUSED)?;
        Ok((installer_release::sha256(&bytes), result))
    })
}

fn publish_directory<T>(destination: &Path, prepare: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    const REFUSED: &str = "cannot publish the private retained release";
    let ancestor = destination.parent().ok_or(REFUSED)?;
    let leaf = destination.file_name().ok_or(REFUSED)?;
    if ancestor.join(leaf) != destination || !destination.is_absolute() {
        return Err(REFUSED.into());
    }
    private_parent(ancestor)?;
    let parent = host_fs::directory(ancestor, REFUSED)?;
    let temporary = tempfile::Builder::new()
        .prefix(".release-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(ancestor)
        .map_err(|_| REFUSED)?;
    let work = temporary.path().join("content");
    let result = prepare(&work)?;
    host_fs::require_directory_binding(ancestor, &parent, REFUSED)?;
    move_directory(&work, destination)?;
    Ok(result)
}

fn move_directory(source: &Path, destination: &Path) -> Result<()> {
    const REFUSED: &str = "cannot move the private retained release";
    let source_parent = host_fs::directory(source.parent().ok_or(REFUSED)?, REFUSED)?;
    let target_parent = host_fs::directory(destination.parent().ok_or(REFUSED)?, REFUSED)?;
    let directory = host_fs::directory(source, REFUSED)?;
    let name = |path: &Path| -> Result<CString> {
        CString::new(path.file_name().ok_or(REFUSED)?.as_bytes()).map_err(|_| REFUSED.into())
    };
    host_fs::rename_at(
        &source_parent,
        &name(source)?,
        &target_parent,
        &name(destination)?,
        RenameMode::NoReplace,
    )
    .map_err(|_| REFUSED)?;
    host_fs::require_directory_binding(destination, &directory, REFUSED)?;
    target_parent
        .sync_all()
        .and_then(|_| source_parent.sync_all())
        .map_err(|_| REFUSED.into())
}

fn copy_private(source: &Path, destination: &Path, limit: u64) -> Result<()> {
    const REFUSED: &str = "cannot retain a private release subject";
    private_parent(source.parent().ok_or(REFUSED)?)?;
    if source.canonicalize().map_err(|_| REFUSED)? != source {
        return Err(REFUSED.into());
    }
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(source)
        .map_err(|_| REFUSED)?;
    let metadata = input.metadata().map_err(|_| REFUSED)?;
    let size = metadata.len();
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || !(1..=limit).contains(&size)
    {
        return Err(REFUSED.into());
    }
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(destination)
        .map_err(|_| REFUSED)?;
    if io::copy(&mut input.take(size + 1), &mut output).map_err(|_| REFUSED)? != size {
        return Err(REFUSED.into());
    }
    output.sync_all().map_err(|_| REFUSED.into())
}

fn read_selection(directory: &Path, digest: &str) -> Result<Selection> {
    let bytes = read_private_record(&directory.join(RECORD))?;
    if installer_release::sha256(&bytes) != digest {
        return Err("retained release selection differs from the expected digest".into());
    }
    let selected: Selection = crate::installer_json::decode(&bytes)
        .and_then(serde_json::from_value)
        .map_err(|_| "invalid retained release selection")?;
    let valid = match &selected.authorities {
        Authority::Promoted(_) => selected.schema == SCHEMA,
        Authority::Candidate(authority) => {
            selected.schema == CANDIDATE_SCHEMA && hex_digest(&authority.operator_inventory_sha256)
        }
    };
    if !valid {
        return Err("invalid retained release selection schema".into());
    }
    Ok(selected)
}

pub(super) fn reopen(directory: &Path, digest: &str, stage: &str, gh: &str) -> Result<()> {
    reopen_with(directory, digest, stage, gh, check_platform_release).map(|_| ())
}

fn reopen_with<T>(
    directory: &Path,
    digest: &str,
    stage: &str,
    gh: &str,
    verify: impl FnOnce(&[String]) -> Result<(PlatformReleaseDigests, T)>,
) -> Result<T> {
    reopen_selection(directory, digest, stage, gh, |mut args, authority| {
        let Authority::Promoted(authority) = authority else {
            return Err("retained platform candidate has no installer admission".into());
        };
        append_admissions(&mut args, directory)?;
        let (digests, checked) = verify(&args)?;
        if digests != authority {
            return Err("retained release evidence changed".into());
        }
        Ok(checked)
    })
}

fn reopen_selection<T>(
    directory: &Path,
    digest: &str,
    stage: &str,
    gh: &str,
    verify: impl FnOnce(Vec<String>, Authority) -> Result<T>,
) -> Result<T> {
    const REFUSED: &str = "retained release evidence changed";
    private_parent(directory)?;
    let held = host_fs::directory(directory, REFUSED)?;
    let selected = read_selection(directory, digest)?;
    let args = candidate_args(
        directory,
        stage,
        gh,
        [
            &selected.platform_source_sha,
            &selected.platform_release_tag,
            &selected.platform_run_id,
            &selected.platform_run_attempt,
            &selected.product_inputs_sha256,
        ],
    )?;
    let checked = verify(args, selected.authorities)?;
    host_fs::require_directory_binding(directory, &held, REFUSED)?;
    read_selection(directory, digest)?;
    Ok(checked)
}

fn reopen_candidate_with<T>(
    directory: &Path,
    digest: &str,
    stage: &str,
    gh: &str,
    verify: impl FnOnce(&[String], &str) -> Result<T>,
) -> Result<T> {
    reopen_selection(directory, digest, stage, gh, |args, authority| {
        let Authority::Candidate(authority) = authority else {
            return Err("installation does not retain a platform candidate".into());
        };
        verify(&args, &authority.operator_inventory_sha256)
    })
}

pub(super) fn initialize(installation: &Path, args: &[String]) -> Result<()> {
    initialize_release(installation, args, Pairing::Promoted, |_| Ok(None)).map(|_| ())
}

pub(super) fn initialize_rootless(
    installation: &Path,
    docker: &Path,
    host: &str,
    engine: &str,
    args: &[String],
) -> Result<()> {
    prepare_rootless(
        installation,
        docker,
        host,
        engine,
        args,
        false,
        Pairing::Promoted,
    )
    .map(|_| ())
}

pub(super) fn check_rootless(
    docker: &Path,
    host: &str,
    engine: &str,
    args: &[String],
) -> Result<()> {
    crate::installer_command::require_rootless_process()?;
    let stage = Path::new(
        args.get(1)
            .ok_or("platform compatibility requires verifier staging")?,
    );
    let (_, release) = super::check_platform_release(args)?;
    observe_rootless(docker, host, engine, stage, &release)?;
    println!("Signed platform and application pairing verified. Rootless Docker and Compose compatibility checks passed.");
    Ok(())
}

fn observe_rootless(
    docker: &Path,
    host: &str,
    engine: &str,
    stage: &Path,
    release: &CheckedPlatformRelease,
) -> Result<(PathBuf, DockerObservation)> {
    if !cfg!(target_arch = "x86_64") {
        return Err("platform rootless operation requires Linux amd64".into());
    }
    let executable = std::env::current_exe().map_err(|_| "cannot locate running installer")?;
    if operator_digest(&executable)? != release.operator_sha256 {
        return Err("running operator differs from signed platform selection".into());
    }
    let observed =
        DockerRunner::new_for_profile(docker, host, engine, stage, RuntimeProfile::Rootless)?
            .preflight()?;
    crate::installer_compose::require_version(&observed.compose_version)?;
    Ok((executable, observed))
}

fn prepare_rootless(
    installation: &Path,
    docker: &Path,
    host: &str,
    engine: &str,
    args: &[String],
    confirm_install: bool,
    pairing: Pairing,
) -> Result<PublishedInstallation<CheckedPlatformRelease>> {
    crate::installer_command::require_rootless_process()?;
    let stage = Path::new(
        args.get(1)
            .ok_or("rootless initialization requires verifier staging")?,
    );
    let source = Path::new(
        args.first()
            .ok_or("rootless initialization requires candidate assets")?,
    );
    if installation.starts_with(stage)
        || installation.starts_with(source)
        || !cfg!(target_arch = "x86_64")
    {
        return Err("rootless installation requires Linux amd64 and persistent storage outside release staging".into());
    }
    initialize_release(installation, args, pairing, |release| {
        let (executable, observed) = observe_rootless(docker, host, engine, stage, release)?;
        if confirm_install {
            crate::installer_command::confirm(installation)?;
        }
        let port_reservation =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|_| "cannot select local OpenBao port")?;
        let runtime = RuntimeBinding {
            docker_host: host.into(),
            engine_id: engine.into(),
            openbao_port: port_reservation
                .local_addr()
                .map_err(|_| "cannot inspect local OpenBao port")?
                .port(),
            profile: RuntimeProfile::Rootless,
        };
        let evidence = encode_preflight(&runtime, docker, observed)?;
        Ok(Some(PreparedRuntime {
            runtime,
            evidence,
            executable,
            executable_sha256: release.operator_sha256.clone(),
            port_reservation,
        }))
    })
}

pub(super) fn install_rootless(
    installation: &Path,
    docker: &Path,
    host: &str,
    engine: &str,
    args: &[String],
    assume_yes: bool,
    pairing: Pairing,
) -> Result<()> {
    let PublishedInstallation {
        mut state,
        payload: release,
        runtime,
    } = prepare_rootless(
        installation,
        docker,
        host,
        engine,
        args,
        !assume_yes,
        pairing,
    )?;
    let runtime = runtime.ok_or("prepared rootless runtime is absent")?;
    state.with_inspection(|view| {
        view.require_path_binding(installation)?;
        verify_retained_runtime(view, installation, &release.operator_sha256)?;
        verify_prepared_bundle(view, installation, &release)
    })?;
    let bundle = installation
        .join(DOWNLOADS)
        .join("extracted/selfhost-prepared");
    installer_prepare::validate_platform_ingress(&bundle)?;
    let observation =
        DockerRunner::from_binding(docker, &runtime.runtime, installation)?.preflight()?;
    crate::installer_compose::require_version(&observation.compose_version)?;
    crate::installer_hosting::select(crate::installer_hosting::prepare(None, None)?, &mut state)?;
    crate::installer_rootless_storage_canary::qualify_installation(
        docker,
        installation,
        &mut state,
        &release.inventory,
        &release.operator_sha256,
    )?;
    crate::installer_command::provision_runtime(
        docker,
        installation,
        &bundle,
        &release.inventory,
        &mut state,
        crate::installer_command::RuntimeInvocation {
            operator_sha: &release.operator_sha256,
            completion: match pairing {
                Pairing::Promoted => crate::installer_command::RuntimeCompletion::HoldIncomplete,
                Pairing::Candidate => {
                    crate::installer_command::RuntimeCompletion::PlatformCandidateObserved
                }
            },
        },
        runtime.port_reservation,
    )
}

struct PreparedRuntime {
    runtime: RuntimeBinding,
    evidence: serde_json::Value,
    executable: PathBuf,
    executable_sha256: String,
    port_reservation: TcpListener,
}

fn encode_preflight(
    runtime: &RuntimeBinding,
    docker: &Path,
    observed: DockerObservation,
) -> Result<serde_json::Value> {
    let docker = docker
        .to_str()
        .ok_or("Docker executable path is not UTF-8")?;
    Ok(serde_json::json!({
        "schema": "elevenid.platform-runtime-preflight/v1",
        "runtime": runtime,
        "docker_executable": docker,
        "observation": observed,
    }))
}

struct Initialization<T> {
    selection_digest: String,
    product: Identity,
    runtime: Option<PreparedRuntime>,
    payload: T,
}

struct PublishedInstallation<T> {
    state: InstallerState,
    payload: T,
    runtime: Option<PreparedRuntime>,
}

fn initialize_release(
    installation: &Path,
    args: &[String],
    pairing: Pairing,
    preflight: impl FnOnce(&CheckedPlatformRelease) -> Result<Option<PreparedRuntime>>,
) -> Result<PublishedInstallation<CheckedPlatformRelease>> {
    initialize_with(
        installation,
        |retained| {
            let (selection_digest, release) = retain_selection(retained, args, pairing)?;
            Ok(Initialization {
                selection_digest,
                product: release.product.clone(),
                runtime: preflight(&release)?,
                payload: release,
            })
        },
        |downloads, release| {
            let executor = tokio::runtime::Runtime::new()
                .map_err(|_| "cannot start product preparation runtime")?;
            let validated = executor.block_on(installer_prepare::prepare_platform_product(
                &release.inventory,
                &release.tools,
                downloads,
            ))?;
            let bytes =
                serde_json::to_vec(&validated).map_err(|_| "cannot encode bundle validation")?;
            write_bundle_validation(downloads, &bytes)?;
            Ok(installer_release::sha256(&bytes))
        },
    )
}

fn initialize_with<T>(
    installation: &Path,
    select: impl FnOnce(&Path) -> Result<Initialization<T>>,
    prepare: impl FnOnce(&Path, &T) -> Result<String>,
) -> Result<PublishedInstallation<T>> {
    const REFUSED: &str = "cannot publish prepared installation";
    publish_directory(installation, |work| {
        let parent = work.parent().ok_or(REFUSED)?;
        let retained = parent.join(RETAINED);
        let selected = select(&retained)?;
        let mut state = InstallerState::create_platform_initialized(
            work,
            selected.product,
            selected.selection_digest,
            selected
                .runtime
                .as_ref()
                .map(|prepared| prepared.runtime.clone()),
        )?;
        move_directory(&retained, &work.join(RETAINED))?;
        state.create_private_directory(DOWNLOADS)?;
        let preflight_digest = if let Some(runtime) = &selected.runtime {
            state.create_private_directory("evidence")?;
            state.persist_initial_creation_receipt(work)?;
            state.persist_operator(&runtime.executable, &runtime.executable_sha256)?;
            let creation = state.with_inspection(|view| view.read_evidence(CREATION_RECEIPT))?;
            let mut evidence = runtime.evidence.clone();
            evidence["creation_receipt_sha256"] = installer_release::sha256(&creation).into();
            evidence["operator_sha256"] = runtime.executable_sha256.clone().into();
            evidence["operator_size"] = std::fs::metadata(work.join("marty-deploy"))
                .map_err(|_| "cannot inspect installed operator size")?
                .len()
                .into();
            let evidence = serde_json::to_vec(&evidence)
                .map_err(|_| "cannot encode platform runtime preflight")?;
            let inventory = work.join(RETAINED).join(PRODUCT_INVENTORY);
            crate::installer_command::persist_signed(
                &mut state,
                &inventory,
                PRODUCT_INVENTORY,
                &read_private_record(&inventory)?,
            )?;
            state.write_evidence(RUNTIME_PREFLIGHT, &evidence)?;
            Some(installer_release::sha256(&evidence))
        } else {
            None
        };
        let downloads = work.join(DOWNLOADS);
        let validation_sha = prepare(&downloads, &selected.payload)?;
        if selected.runtime.is_some() {
            let validation = read_private_record(&downloads.join(BUNDLE_VALIDATION))?;
            state.write_evidence(BUNDLE_VALIDATION, &validation)?;
        }
        state.record_platform_bundle_validation(validation_sha, preflight_digest)?;
        state.with_inspection(|view| view.require_path_binding(work))?;
        Ok(PublishedInstallation {
            state,
            payload: selected.payload,
            runtime: selected.runtime,
        })
    })
}

fn write_bundle_validation(directory: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(directory.join(BUNDLE_VALIDATION))
        .map_err(|_| "cannot retain bundle validation")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "cannot retain bundle validation")?;
    host_fs::directory(directory, "cannot bind bundle validation directory")?
        .sync_all()
        .map_err(|_| "cannot retain bundle validation directory".into())
}

pub(super) fn check_installation(
    installation: &Path,
    stage: &str,
    gh: &str,
    pairing: Pairing,
) -> Result<()> {
    with_verified_installation(installation, stage, gh, pairing, |_, _, _, _| Ok(()))
}

/// Bind an observer to a verified installation checkpoint without invoking Docker.
pub(super) fn observe_candidate(
    installation: &Path,
    stage: &str,
    gh: &str,
) -> Result<serde_json::Value> {
    with_verified_installation(
        installation,
        stage,
        gh,
        Pairing::Candidate,
        |view, directory, digest, checked| {
            candidate_observation(view, directory, digest, &checked.operator_sha256)
        },
    )
}

fn with_verified_installation<T>(
    installation: &Path,
    stage: &str,
    gh: &str,
    pairing: Pairing,
    observe: impl FnOnce(&LockedInspection, &Path, &str, &CheckedPlatformRelease) -> Result<T>,
) -> Result<T> {
    check_installation_with(installation, |view, directory, digest| {
        let checked = match pairing {
            Pairing::Promoted => reopen_with(directory, digest, stage, gh, check_platform_release)?,
            Pairing::Candidate => {
                reopen_candidate_with(directory, digest, stage, gh, check_candidate_pairing)?
            }
        };
        verify_prepared_bundle(view, installation, &checked)?;
        verify_retained_runtime(view, installation, &checked.operator_sha256)?;
        let result = observe(view, directory, digest, &checked)?;
        Ok((checked.product, result))
    })
}

fn candidate_observation(
    view: &LockedInspection,
    directory: &Path,
    digest: &str,
    operator: &str,
) -> Result<serde_json::Value> {
    let journal = view.journal();
    let selection = read_selection(directory, digest)?;
    let Authority::Candidate(authority) = selection.authorities else {
        return Err("installation does not retain a platform candidate".into());
    };
    let Some(runtime) = journal.runtime() else {
        return Err("candidate observation requires a retained rootless runtime".into());
    };
    if runtime.profile != RuntimeProfile::Rootless || journal.phase() != Phase::Provisioning {
        return Err(
            "candidate observation requires a rootless installation in Provisioning".into(),
        );
    }
    let bundle = journal
        .platform_bundle_validation_sha256()
        .ok_or("candidate bundle validation is absent")?;
    let preflight = journal
        .platform_runtime_preflight_sha256()
        .ok_or("candidate runtime preflight is absent")?;
    Ok(serde_json::json!({
        "schema": "elevenid.platform-installed-candidate-observation/v1",
        "installation_id": journal.installation_id(),
        "installation_revision": journal.revision(),
        "engine_id": runtime.engine_id,
        "phase": journal.phase(),
        "platform": {
            "source_sha": selection.platform_source_sha,
            "release_tag": selection.platform_release_tag,
            "run_id": selection.platform_run_id.parse::<u64>().map_err(|_| "invalid platform run ID")?,
            "run_attempt": selection.platform_run_attempt.parse::<u64>().map_err(|_| "invalid platform run attempt")?,
            "operator_sha256": operator,
            "inventory_sha256": authority.operator_inventory_sha256,
            "product_inputs_sha256": selection.product_inputs_sha256,
        },
        "product": journal.identity(),
        "retained_selection_sha256": digest,
        "bundle_validation_sha256": bundle,
        "runtime_preflight_sha256": preflight,
        "installation_ready": false,
        "live_runtime_checked": false,
    }))
}

pub(crate) fn require_candidate_selection(
    view: &LockedInspection,
    installation: &Path,
) -> Result<()> {
    view.require_path_binding(installation)?;
    let digest = view
        .journal()
        .platform_selection_sha256()
        .ok_or("installation has no retained platform candidate")?;
    let selection = read_selection(&installation.join(RETAINED), digest)?;
    if !matches!(selection.authorities, Authority::Candidate(_)) {
        return Err("installation does not retain a platform candidate".into());
    }
    Ok(())
}

fn verify_prepared_bundle(
    view: &LockedInspection,
    installation: &Path,
    checked: &CheckedPlatformRelease,
) -> Result<()> {
    if let Some(validation_digest) = view.journal().platform_bundle_validation_sha256() {
        let downloads = installation.join(DOWNLOADS);
        installer_prepare::verify_platform_payloads(
            &checked.inventory,
            &checked.tools,
            &downloads,
        )?;
        let observation =
            installer_prepare::platform_bundle_observation(&checked.inventory, &downloads)?;
        let observed =
            serde_json::to_vec(&observation).map_err(|_| "cannot encode bundle validation")?;
        let retained = read_private_record(&downloads.join(BUNDLE_VALIDATION))?;
        if retained != observed || installer_release::sha256(&retained) != validation_digest {
            return Err("prepared application bundle differs from its journal binding".into());
        }
    }
    Ok(())
}

fn verify_retained_runtime(
    view: &LockedInspection,
    installation: &Path,
    expected_operator_sha: &str,
) -> Result<()> {
    if let Some(operator) = bound_platform_operator(view)? {
        if operator.0 != expected_operator_sha
            || operator_digest(&installation.join("marty-deploy"))? != expected_operator_sha
        {
            return Err("retained platform runtime or operator differs from its binding".into());
        }
    }
    Ok(())
}

pub(crate) fn bound_platform_operator(view: &LockedInspection) -> Result<Option<(String, u64)>> {
    let journal = view.journal();
    if let Some(expected) = journal.platform_runtime_preflight_sha256() {
        let bytes = view.read_evidence(RUNTIME_PREFLIGHT)?;
        let record = crate::installer_json::decode(&bytes)
            .map_err(|_| "invalid retained runtime preflight")?;
        let runtime = serde_json::to_value(journal.runtime().ok_or("platform runtime is absent")?)
            .map_err(|_| "cannot encode bound runtime")?;
        let creation = view.read_evidence(CREATION_RECEIPT)?;
        if installer_release::sha256(&bytes) != expected
            || record["schema"] != "elevenid.platform-runtime-preflight/v1"
            || record["runtime"] != runtime
            || record["creation_receipt_sha256"] != installer_release::sha256(&creation)
        {
            return Err("retained platform runtime or operator differs from its binding".into());
        }
        let digest = record["operator_sha256"]
            .as_str()
            .ok_or("bound platform operator digest missing")?;
        let size = record["operator_size"]
            .as_u64()
            .ok_or("bound platform operator size missing")?;
        if !regex::Regex::new(r"\A[0-9a-f]{64}\z")
            .unwrap()
            .is_match(digest)
            || !(1..=512 * 1024 * 1024).contains(&size)
        {
            return Err("invalid bound platform operator identity".into());
        }
        return Ok(Some((digest.into(), size)));
    }
    if journal.platform_selection_sha256().is_some() && journal.runtime().is_some() {
        return Err("platform runtime preflight is absent".into());
    }
    Ok(None)
}

fn check_installation_with<T>(
    installation: &Path,
    reopen: impl FnOnce(&LockedInspection, &Path, &str) -> Result<(Identity, T)>,
) -> Result<T> {
    let view = LockedInspection::open(installation)?;
    view.require_path_binding(installation)?;
    let journal = view.journal();
    let digest = journal
        .platform_selection_sha256()
        .ok_or("installation has no retained platform release binding")?;
    let (product, result) = reopen(&view, &installation.join(RETAINED), digest)?;
    if &product != journal.identity() {
        return Err("retained product identity differs from the installation journal".into());
    }
    view.require_path_binding(installation)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer_state::LockedMaintenance;
    use std::{fs, os::unix::fs::symlink};

    fn fixture() -> Selection {
        Selection {
            schema: SCHEMA.into(),
            platform_source_sha: "a".repeat(40),
            platform_release_tag: "v1.2.3".into(),
            platform_run_id: "100".into(),
            platform_run_attempt: "2".into(),
            product_inputs_sha256: "b".repeat(64),
            authorities: Authority::Promoted(promoted_authorities()),
        }
    }

    fn promoted_authorities() -> PlatformReleaseDigests {
        PlatformReleaseDigests {
            operator_inventory_sha256: "c".repeat(64),
            application_admission_sha256: "d".repeat(64),
            platform_admission_sha256: "e".repeat(64),
        }
    }

    fn candidate_fixture() -> Selection {
        Selection {
            schema: CANDIDATE_SCHEMA.into(),
            authorities: Authority::Candidate(CandidateAuthority {
                operator_inventory_sha256: "c".repeat(64),
            }),
            ..fixture()
        }
    }

    fn private_directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    #[test]
    fn retained_operator_roster_follows_the_inventory_version() {
        for (version, dual) in [(1, false), (2, true)] {
            let source = private_directory();
            let destination = private_directory();
            let write = |name: &str, bytes: &[u8]| {
                let subject = source.path().join(name);
                for path in [
                    subject.clone(),
                    sidecar(&subject, PROOFS[0]),
                    sidecar(&subject, PROOFS[1]),
                ] {
                    OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(path)
                        .unwrap()
                        .write_all(bytes)
                        .unwrap();
                }
            };
            write(OPERATOR, b"amd64");
            write(ARM64, b"arm64");
            let inventory =
                format!(r#"{{"schema":"elevenid.platform-operator-inventory/v{version}"}}"#);
            write(OPERATOR_INVENTORY, inventory.as_bytes());
            copy_operator_subjects(source.path(), destination.path()).unwrap();
            assert_eq!(
                fs::read(destination.path().join(OPERATOR)).unwrap(),
                b"amd64"
            );
            let peer = destination.path().join(ARM64);
            assert_eq!(peer.exists(), dual);
            assert_eq!(sidecar(&peer, PROOFS[0]).exists(), dual);
            assert_eq!(sidecar(&peer, PROOFS[1]).exists(), dual);
            if dual {
                let missing_proof = sidecar(&source.path().join(ARM64), PROOFS[0]);
                fs::remove_file(missing_proof).unwrap();
                assert!(copy_operator_subjects(source.path(), private_directory().path()).is_err());
            }
        }
    }

    fn product() -> Identity {
        Identity {
            source_sha: "f".repeat(40),
            release_tag: "v1.1.292".into(),
            inventory_sha256: format!("sha256:{}", "f".repeat(64)),
        }
    }

    #[test]
    fn retained_pair_is_published_only_after_verification_and_cannot_replace() {
        let owner = private_directory();
        let path = owner.path().join("retained");
        assert!(publish::<()>(&path, |_| Err("verification failed".into())).is_err());
        assert!(fs::read_dir(owner.path()).unwrap().next().is_none());
        let (digest, ()) = publish(&path, |_| {
            assert!(!path.exists());
            Ok((fixture(), ()))
        })
        .unwrap();
        let first = read_selection(&path, &digest).unwrap();
        assert_eq!(first.authorities, fixture().authorities);
        assert!(publish(&path, |_| Ok((fixture(), ()))).is_err());
        assert!(read_selection(&path, &"0".repeat(64)).is_err());
        let record = path.join(RECORD);
        let mut tampered = fs::read(&record).unwrap();
        tampered.push(b' ');
        fs::write(record, tampered).unwrap();
        assert!(read_selection(&path, &digest).is_err());
        assert_eq!(fs::read_dir(owner.path()).unwrap().count(), 1);
    }

    #[test]
    fn retaining_a_subject_refuses_links_oversize_and_existing_outputs() {
        let owner = private_directory();
        let source = owner.path().join("source");
        let target = owner.path().join("target");
        let link = owner.path().join("link");
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&source)
            .unwrap()
            .write_all(b"proof")
            .unwrap();
        symlink(&source, &link).unwrap();
        assert!(copy_private(&link, &target, 5).is_err());
        fs::remove_file(&link).unwrap();
        fs::hard_link(&source, &link).unwrap();
        assert!(copy_private(&source, &target, 5).is_err());
        fs::remove_file(&link).unwrap();
        assert!(copy_private(&source, &target, 4).is_err());
        assert!(!target.exists());
        copy_private(&source, &target, 5).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"proof");
        assert!(copy_private(&source, &target, 5).is_err());
    }

    #[test]
    fn reopened_release_requires_the_same_independent_authorities() {
        let owner = private_directory();
        let directory = owner.path().join("retained");
        let (digest, ()) = publish(&directory, |_| Ok((fixture(), ()))).unwrap();
        let verify = |args: &[String]| {
            assert_eq!(args[0], directory.to_str().unwrap());
            assert_eq!(args[3], fixture().platform_source_sha);
            assert_eq!(args[7], fixture().product_inputs_sha256);
            for (index, name) in [
                (8, PRODUCT_INVENTORY),
                (9, PRODUCT_ADMISSION),
                (10, PLATFORM_ADMISSION),
            ] {
                assert_eq!(Path::new(&args[index]), directory.join(name));
            }
            Ok((promoted_authorities(), product()))
        };
        reopen_with(&directory, &digest, "/tools", "/gh", verify).unwrap();
        assert!(reopen_with(&directory, &digest, "/tools", "/gh", |_| {
            let mut changed = promoted_authorities();
            changed.application_admission_sha256 = "f".repeat(64);
            Ok((changed, product()))
        })
        .is_err());
        assert!(
            reopen_with::<()>(&directory, &"0".repeat(64), "/tools", "/gh", |_| {
                panic!("unbound selection must never reach proof verification")
            })
            .is_err()
        );
    }

    #[test]
    fn candidate_and_promoted_authorities_cannot_be_reopened_interchangeably() {
        let owner = private_directory();
        let directory = owner.path().join("retained-candidate");
        let inventory_digest = "c".repeat(64);
        let (digest, ()) = publish(&directory, |_| Ok((candidate_fixture(), ()))).unwrap();
        reopen_candidate_with(&directory, &digest, "/tools", "/gh", |args, expected| {
            assert_eq!(expected, inventory_digest);
            assert_eq!(args.len(), 9);
            assert_eq!(args[8], directory.join(PRODUCT_INVENTORY).to_str().unwrap());
            Ok(())
        })
        .unwrap();
        assert!(
            reopen_with::<()>(&directory, &digest, "/tools", "/gh", |_| {
                panic!("an admitted reopen must never verify a candidate")
            })
            .is_err()
        );

        let promoted = owner.path().join("retained-release");
        let (digest, ()) = publish(&promoted, |_| Ok((fixture(), ()))).unwrap();
        assert!(
            reopen_candidate_with::<()>(&promoted, &digest, "/tools", "/gh", |_, _| {
                panic!("a candidate reopen must never verify an admitted release")
            })
            .is_err()
        );

        let invalid = owner.path().join("wrong-schema");
        let (digest, ()) = publish(&invalid, |_| {
            Ok((
                Selection {
                    schema: CANDIDATE_SCHEMA.into(),
                    ..fixture()
                },
                (),
            ))
        })
        .unwrap();
        assert!(read_selection(&invalid, &digest).is_err());
    }

    #[test]
    fn initializes_and_reopens_only_the_journal_bound_release() {
        let owner = private_directory();
        let installation = owner.path().join("installation");
        let old = owner.path().join("historical");
        assert!(initialize_with::<()>(
            &installation,
            |_| Err("verification failed".into()),
            |_, _| { panic!("unverified release must never prepare a bundle") }
        )
        .is_err());
        assert!(!installation.exists());
        let validation_digest = installer_release::sha256(b"fixture validation");
        initialize_with(
            &installation,
            |directory| {
                assert!(!installation.exists());
                let (sha, product) = publish(directory, |_| Ok((fixture(), product())))?;
                Ok(Initialization {
                    selection_digest: sha,
                    product,
                    runtime: None,
                    payload: (),
                })
            },
            |downloads, ()| {
                write_bundle_validation(downloads, b"fixture validation")?;
                Ok(validation_digest.clone())
            },
        )
        .unwrap();
        let expected =
            installer_release::sha256(&fs::read(installation.join(RETAINED).join(RECORD)).unwrap());
        {
            let view = LockedInspection::open(&installation).unwrap();
            assert_eq!(
                view.journal().platform_selection_sha256(),
                Some(expected.as_str())
            );
            assert_eq!(view.journal().phase(), Phase::Verified);
            assert_eq!(
                view.journal().platform_bundle_validation_sha256(),
                Some(validation_digest.as_str())
            );
            assert!(view.journal().runtime().is_none());
        }
        assert!(InstallerState::resume(&installation, &product()).is_err());
        assert!(LockedMaintenance::open(&installation).is_err());
        check_installation_with(&installation, |view, directory, digest| {
            assert_eq!(directory, installation.join(RETAINED));
            assert_eq!(digest, &expected);
            assert_eq!(
                view.journal().platform_bundle_validation_sha256(),
                Some(validation_digest.as_str())
            );
            read_selection(directory, digest)?;
            Ok((product(), ()))
        })
        .unwrap();
        assert!(check_installation_with(&installation, |_, _, _| {
            Ok((
                Identity {
                    release_tag: "v1.1.293".into(),
                    ..product()
                },
                (),
            ))
        })
        .is_err());
        drop(InstallerState::create(&old, product()).unwrap());
        assert!(check_installation_with::<()>(&old, |_, _, _| panic!(
            "legacy journal has no platform release binding"
        ))
        .is_err());
        let journal_file = installation.join("installation.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&fs::read(&journal_file).unwrap()).unwrap();
        assert_eq!(record["schema"], "elevenid.installer-state/v2");
        let mut without_validation = record.clone();
        without_validation
            .as_object_mut()
            .unwrap()
            .remove("platform_bundle_validation_sha256");
        fs::write(
            &journal_file,
            serde_json::to_vec(&without_validation).unwrap(),
        )
        .unwrap();
        assert!(LockedInspection::open(&installation).is_err());
        record
            .as_object_mut()
            .unwrap()
            .remove("platform_selection_sha256");
        fs::write(journal_file, serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(LockedInspection::open(&installation).is_err());
    }

    #[test]
    fn rootless_preflight_operator_and_creation_receipt_survive_atomic_publication() {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return;
        }
        let owner = private_directory();
        let installation = owner.path().join("installation");
        let executable = owner.path().join("trusted-operator");
        let operator = b"verified fixture operator bytes";
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(&executable)
            .unwrap()
            .write_all(operator)
            .unwrap();
        let digest = installer_release::sha256(operator);
        let port = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let runtime = RuntimeBinding {
            docker_host: format!("unix:///run/user/{uid}/docker.sock"),
            engine_id: "engine-test-123".into(),
            openbao_port: port.local_addr().unwrap().port(),
            profile: RuntimeProfile::Rootless,
        };
        let evidence = encode_preflight(
            &runtime,
            Path::new("/usr/bin/docker"),
            DockerObservation {
                engine_id: runtime.engine_id.clone(),
                os: "linux".into(),
                architecture: "amd64".into(),
                server_version: "29.1.1".into(),
                compose_version: crate::installer_compose::COMPOSE_VERSION.into(),
            },
        )
        .unwrap();
        let mut published = initialize_with(
            &installation,
            |directory| {
                let (selection_digest, product) = publish(directory, |work| {
                    for name in [
                        PRODUCT_INVENTORY,
                        "installer-inventory.json.sigstore.json",
                        "installer-inventory.json.provenance.jsonl",
                    ] {
                        OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .mode(0o600)
                            .open(work.join(name))
                            .unwrap()
                            .write_all(b"fixture")
                            .unwrap();
                    }
                    Ok((candidate_fixture(), product()))
                })?;
                Ok(Initialization {
                    selection_digest,
                    product,
                    payload: (),
                    runtime: Some(PreparedRuntime {
                        runtime: runtime.clone(),
                        evidence,
                        executable,
                        executable_sha256: digest.clone(),
                        port_reservation: port,
                    }),
                })
            },
            |downloads, ()| {
                write_bundle_validation(downloads, b"fixture validation")?;
                Ok(installer_release::sha256(b"fixture validation"))
            },
        )
        .unwrap();
        assert_eq!(
            published
                .runtime
                .as_ref()
                .unwrap()
                .port_reservation
                .local_addr()
                .unwrap()
                .port(),
            runtime.openbao_port
        );
        published
            .state
            .with_inspection(|view| {
                view.require_path_binding(&installation)?;
                verify_retained_runtime(view, &installation, &digest)?;
                let selection = view.journal().platform_selection_sha256().unwrap();
                assert!(candidate_observation(
                    view,
                    &installation.join(RETAINED),
                    selection,
                    &digest
                )
                .is_err());
                Ok(())
            })
            .unwrap();
        published.state.advance(Phase::Provisioning).unwrap();
        assert!(published.state.advance(Phase::Provisioned).is_err());
        drop(published);
        assert!(
            check_installation(&installation, "/tools", "/gh", Pairing::Promoted)
                .is_err_and(|error| error.contains("candidate has no installer admission"))
        );
        let view = LockedInspection::open(&installation).unwrap();
        assert_eq!(view.journal().phase(), Phase::Provisioning);
        assert_eq!(view.journal().runtime(), Some(&runtime));
        require_candidate_selection(&view, &installation).unwrap();
        verify_retained_runtime(&view, &installation, &digest).unwrap();
        let selection = view.journal().platform_selection_sha256().unwrap();
        let report =
            candidate_observation(&view, &installation.join(RETAINED), selection, &digest).unwrap();
        assert_eq!(report["phase"], "provisioning");
        assert_eq!(
            report["installation_id"],
            view.journal().installation_id().to_string()
        );
        assert_eq!(report["engine_id"], runtime.engine_id);
        assert_eq!(report["platform"]["operator_sha256"], digest.as_str());
        assert_eq!(report["platform"]["inventory_sha256"], "c".repeat(64));
        assert_eq!(report["product"], serde_json::to_value(product()).unwrap());
        assert_eq!(report["retained_selection_sha256"], selection);
        assert_eq!(report["installation_ready"], false);
        assert_eq!(report["live_runtime_checked"], false);
        let installed_operator = installation.join("marty-deploy");
        fs::write(&installed_operator, b"changed executable").unwrap();
        assert!(verify_retained_runtime(&view, &installation, &digest).is_err());
        fs::write(&installed_operator, operator).unwrap();
        fs::write(
            installation.join("evidence").join(CREATION_RECEIPT),
            b"changed receipt",
        )
        .unwrap();
        assert!(verify_retained_runtime(&view, &installation, &digest).is_err());
    }
}
