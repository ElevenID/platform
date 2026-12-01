//! Retain the verified selection and its proofs for installation recovery.
//! All bytes are verified in private staging before the directory is published.

use super::{
    check_platform_release, read_private_record, sidecar, CheckedPlatformRelease,
    PlatformReleaseDigests, Result,
};
use crate::{
    installer_host_fs::{self as host_fs, RenameMode},
    installer_release,
    installer_runtime::private_parent,
    installer_state::{Identity, InstallerState, LockedInspection},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{DirBuilder, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

const SCHEMA: &str = "elevenid.retained-platform-installation-release/v1";
const RECORD: &str = "selection.json";
const RETAINED: &str = "retained-release";
const OPERATOR: &str = "marty-deploy-linux-amd64";
const OPERATOR_INVENTORY: &str = "platform-operator-inventory.json";
const PRODUCT_INPUTS: &str = "operator-product-inputs.json";
const PRODUCT_INVENTORY: &str = "installer-inventory.json";
const PRODUCT_ADMISSION: &str = "installer-admission.json";
const PLATFORM_ADMISSION: &str = "platform-installer-admission.json";
const PROOFS: [&str; 2] = [".sigstore.json", ".provenance.jsonl"];
const MAX_RECORD: u64 = 64 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: String,
    platform_source_sha: String,
    platform_release_tag: String,
    platform_run_id: String,
    platform_run_attempt: String,
    product_inputs_sha256: String,
    authorities: PlatformReleaseDigests,
}

fn verifier_args(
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
    args.extend([
        path(&directory.join(PRODUCT_INVENTORY))?,
        path(&directory.join(PRODUCT_ADMISSION))?,
        path(&directory.join(PLATFORM_ADMISSION))?,
    ]);
    Ok(args)
}

pub(super) fn retain(destination: &Path, args: &[String]) -> Result<String> {
    retain_selection(destination, args).map(|(digest, _)| digest)
}

fn retain_selection(destination: &Path, args: &[String]) -> Result<(String, Identity)> {
    let [source, stage, gh, commit, tag, run, attempt, inputs, product_inventory, product_admission, platform_admission] =
        args
    else {
        return Err("retain requires an exact selection and both admission records".into());
    };
    let source = Path::new(source);
    publish(destination, |directory| {
        for (input, name, limit) in [
            (source.join(OPERATOR), OPERATOR, 512 * 1024 * 1024),
            (
                source.join(OPERATOR_INVENTORY),
                OPERATOR_INVENTORY,
                16 * 1024,
            ),
            (
                Path::new(product_inventory).into(),
                PRODUCT_INVENTORY,
                MAX_RECORD,
            ),
            (
                Path::new(product_admission).into(),
                PRODUCT_ADMISSION,
                MAX_RECORD,
            ),
            (
                Path::new(platform_admission).into(),
                PLATFORM_ADMISSION,
                MAX_RECORD,
            ),
        ] {
            let output = directory.join(name);
            copy_private(&input, &output, limit)?;
            for suffix in PROOFS {
                copy_private(
                    &sidecar(&input, suffix),
                    &sidecar(&output, suffix),
                    1024 * 1024,
                )?;
            }
        }
        copy_private(
            &source.join(PRODUCT_INPUTS),
            &directory.join(PRODUCT_INPUTS),
            MAX_RECORD,
        )?;
        let args = verifier_args(directory, stage, gh, [commit, tag, run, attempt, inputs])?;
        let verified = check_platform_release(&args)?;
        Ok((
            Selection {
                schema: SCHEMA.into(),
                platform_source_sha: commit.clone(),
                platform_release_tag: tag.clone(),
                platform_run_id: run.clone(),
                platform_run_attempt: attempt.clone(),
                product_inputs_sha256: inputs.clone(),
                authorities: verified.digests,
            },
            verified.product,
        ))
    })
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
    if selected.schema != SCHEMA {
        return Err("invalid retained release selection schema".into());
    }
    Ok(selected)
}

pub(super) fn reopen(directory: &Path, digest: &str, stage: &str, gh: &str) -> Result<()> {
    reopen_with(directory, digest, stage, gh, check_platform_release).map(|_| ())
}

fn reopen_with(
    directory: &Path,
    digest: &str,
    stage: &str,
    gh: &str,
    verify: impl FnOnce(&[String]) -> Result<CheckedPlatformRelease>,
) -> Result<Identity> {
    const REFUSED: &str = "retained release evidence changed";
    private_parent(directory)?;
    let held = host_fs::directory(directory, REFUSED)?;
    let selected = read_selection(directory, digest)?;
    let args = verifier_args(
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
    let checked = verify(&args)?;
    if checked.digests != selected.authorities {
        return Err(REFUSED.into());
    }
    host_fs::require_directory_binding(directory, &held, REFUSED)?;
    read_selection(directory, digest)?;
    Ok(checked.product)
}

pub(super) fn initialize(installation: &Path, args: &[String]) -> Result<()> {
    initialize_with(installation, |path| retain_selection(path, args))
}

fn initialize_with(
    installation: &Path,
    retain: impl FnOnce(&Path) -> Result<(String, Identity)>,
) -> Result<()> {
    const REFUSED: &str = "cannot publish initialized installation";
    publish_directory(installation, |work| {
        let staged = work.parent().ok_or(REFUSED)?.join(RETAINED);
        let (sha, product) = retain(&staged)?;
        let state = InstallerState::create_platform_initialized(work, product, sha)?;
        move_directory(&staged, &work.join(RETAINED))?;
        state.with_inspection(|view| view.require_path_binding(work))?;
        Ok(())
    })
}

pub(super) fn check_installation(installation: &Path, stage: &str, gh: &str) -> Result<()> {
    check_installation_with(installation, |directory, digest| {
        reopen_with(directory, digest, stage, gh, check_platform_release)
    })
}

fn check_installation_with(
    installation: &Path,
    reopen: impl FnOnce(&Path, &str) -> Result<Identity>,
) -> Result<()> {
    let view = LockedInspection::open(installation)?;
    view.require_path_binding(installation)?;
    let journal = view.journal();
    let digest = journal
        .platform_selection_sha256()
        .ok_or("installation has no retained platform release binding")?;
    let product = reopen(&installation.join(RETAINED), digest)?;
    if &product != journal.identity() {
        return Err("retained product identity differs from the installation journal".into());
    }
    view.require_path_binding(installation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer_state::{LockedMaintenance, Phase};
    use std::{fs, os::unix::fs::symlink};

    fn fixture() -> Selection {
        Selection {
            schema: SCHEMA.into(),
            platform_source_sha: "a".repeat(40),
            platform_release_tag: "v1.2.3".into(),
            platform_run_id: "100".into(),
            platform_run_attempt: "2".into(),
            product_inputs_sha256: "b".repeat(64),
            authorities: PlatformReleaseDigests {
                operator_inventory_sha256: "c".repeat(64),
                application_admission_sha256: "d".repeat(64),
                platform_admission_sha256: "e".repeat(64),
            },
        }
    }

    fn private_directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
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
            Ok(CheckedPlatformRelease {
                digests: fixture().authorities,
                product: product(),
            })
        };
        reopen_with(&directory, &digest, "/tools", "/gh", verify).unwrap();
        assert!(reopen_with(&directory, &digest, "/tools", "/gh", |_| {
            let mut changed = fixture().authorities;
            changed.application_admission_sha256 = "f".repeat(64);
            Ok(CheckedPlatformRelease {
                digests: changed,
                product: product(),
            })
        })
        .is_err());
        assert!(
            reopen_with(&directory, &"0".repeat(64), "/tools", "/gh", |_| {
                panic!("unbound selection must never reach proof verification")
            })
            .is_err()
        );
    }

    #[test]
    fn initializes_and_reopens_only_the_journal_bound_release() {
        let owner = private_directory();
        let installation = owner.path().join("installation");
        let old = owner.path().join("historical");
        assert!(initialize_with(&installation, |_| Err("verification failed".into())).is_err());
        assert!(!installation.exists());
        initialize_with(&installation, |directory| {
            assert!(!installation.exists());
            publish(directory, |_| Ok((fixture(), product())))
        })
        .unwrap();
        let expected =
            installer_release::sha256(&fs::read(installation.join(RETAINED).join(RECORD)).unwrap());
        {
            let view = LockedInspection::open(&installation).unwrap();
            assert_eq!(
                view.journal().platform_selection_sha256(),
                Some(expected.as_str())
            );
            assert_eq!(view.journal().phase(), Phase::Initialized);
            assert!(view.journal().runtime().is_none());
        }
        assert!(InstallerState::resume(&installation, &product()).is_err());
        assert!(LockedMaintenance::open(&installation).is_err());
        check_installation_with(&installation, |directory, digest| {
            assert_eq!(directory, installation.join(RETAINED));
            assert_eq!(digest, &expected);
            read_selection(directory, digest)?;
            Ok(product())
        })
        .unwrap();
        assert!(check_installation_with(&installation, |_, _| {
            Ok(Identity {
                release_tag: "v1.1.293".into(),
                ..product()
            })
        })
        .is_err());
        drop(InstallerState::create(&old, product()).unwrap());
        assert!(check_installation_with(&old, |_, _| panic!(
            "legacy journal has no platform release binding"
        ))
        .is_err());
        let journal_file = installation.join("installation.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&fs::read(&journal_file).unwrap()).unwrap();
        assert_eq!(record["schema"], "elevenid.installer-state/v2");
        record
            .as_object_mut()
            .unwrap()
            .remove("platform_selection_sha256");
        fs::write(journal_file, serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(LockedInspection::open(&installation).is_err());
    }
}
