//! Native verification of private installer artifacts with fixed trust anchors.
//! Callers exclusively own staging and consume the same bytes after verification.
#![cfg(target_os = "linux")]

use crate::installer_release::{
    self as release, APPLICATION_REPOSITORY, APPLICATION_STABLE_WORKFLOW,
    PLATFORM_OPERATOR_WORKFLOW, PLATFORM_REPOSITORY, REPOSITORY,
};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::BTreeSet,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[path = "installer_platform_release_retention.rs"]
mod platform_release_retention;
pub(crate) use platform_release_retention::{bound_platform_operator, require_candidate_selection};
#[path = "installer_platform_operator_inventory.rs"]
mod platform_operator_inventory;
use platform_operator_inventory::{Selection, Version};

pub(crate) fn read_product_inventory(
    view: &crate::installer_state::LockedInspection,
) -> Result<release::Inventory> {
    parse_bound_product_inventory(
        &view.read_evidence("installer-inventory.json")?,
        view.journal(),
    )
}

pub(crate) fn parse_bound_product_inventory(
    bytes: &[u8],
    journal: &crate::installer_state::Journal,
) -> Result<release::Inventory> {
    use crate::installer_state::ExecutionScope;

    let digest = release::sha256(bytes);
    let inventory = if journal.platform_selection_sha256().is_some() {
        release::parse_platform_product_inventory(bytes)?
    } else {
        match journal.execution_scope() {
            ExecutionScope::CandidateTest(_) => release::parse_nightly_inventory(bytes)?,
            ExecutionScope::AcceptanceOnly(scope)
                if scope.authenticated_evidence_sha256.is_some() =>
            {
                if scope
                    .authenticated_evidence()?
                    .get("installer-inventory.json")
                    != Some(&digest)
                {
                    return Err(
                        "retained product inventory differs from authenticated acceptance evidence"
                            .into(),
                    );
                }
                release::parse_platform_product_inventory(bytes)?
            }
            _ => release::parse_inventory(bytes)?,
        }
    };
    if format!("sha256:{digest}") != journal.identity().inventory_sha256
        || inventory.source_sha != journal.identity().source_sha
        || inventory.release_tag != journal.identity().release_tag
    {
        return Err("retained product inventory differs from the journal".into());
    }
    Ok(inventory)
}

pub type Result<T> = std::result::Result<T, String>;
// GitHub CLI pins bind the extracted executable from the pinned v2.103.2
// archive. Cosign v3.1.4 is a raw executable on both architectures.
const COSIGN_ANCHOR: (&str, u64) = if cfg!(target_arch = "aarch64") {
    (
        "ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2",
        136437761,
    )
} else {
    (
        "424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa",
        145688404,
    )
};
const GH_ANCHOR: (&str, u64) = if cfg!(target_arch = "aarch64") {
    (
        "307ecdd8c32c3ebcf3a495cacb70e4e9f4d6f27e6146da642d0b211e3c39ff7e",
        38142112,
    )
} else {
    (
        "cbfdc94f3a5c0713c0d6df3e0a1d88a59a76b0c52332aad7d21d112f9da2cc0e",
        41070752,
    )
};

// This revision covers the complete fixed certificate/output policy, including
// duplicate-field rejection in installer_release::verify_gh_certificate. A
// change to that policy must change this revision. Nothing is persisted across
// transactions, executables, or policy revisions.
const VERIFICATION_POLICY: [&str; 12] = [
    "elevenid.installer-blob-verification/v4",
    crate::installer_release::REPOSITORY,
    APPLICATION_REPOSITORY,
    PLATFORM_REPOSITORY,
    crate::installer_release::REF,
    crate::installer_release::ISSUER,
    "1140864197",
    "1459541945",
    "github-hosted",
    "https://slsa.dev/provenance/v1",
    COSIGN_ANCHOR.0,
    GH_ANCHOR.0,
];

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct VerificationKey {
    subject: (String, u64),
    signature: (String, u64),
    provenance: (String, u64),
    repository: &'static str,
    workflow: String,
    source: String,
    run: u64,
    attempt: u64,
    policy: [&'static str; 12],
}

fn file_digest(path: &Path, limit: u64, executable: bool) -> Result<(String, u64)> {
    if !executable {
        crate::installer_runtime::private_parent(
            path.parent().ok_or("verification parent missing")?,
        )?;
    }
    if !path.is_absolute()
        || path
            .canonicalize()
            .map_err(|_| "verification input unavailable")?
            != path
    {
        return Err("verification inputs must use absolute non-symlink paths".into());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "verification input unavailable")?;
    let m = file
        .metadata()
        .map_err(|_| "verification input unavailable")?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != if executable { 0o700 } else { 0o600 }
        || m.len() == 0
        || m.len() > limit
    {
        return Err("verification input is not private ordinary owned data".into());
    }
    let mut digest = Sha256::new();
    let mut size = 0u64;
    let mut bytes = [0u8; 65536];
    loop {
        let count = file
            .read(&mut bytes)
            .map_err(|_| "cannot read verification input")?;
        if count == 0 {
            break;
        }
        size += count as u64;
        if size > limit {
            return Err("verification input exceeds bound".into());
        }
        digest.update(&bytes[..count]);
    }
    if size != m.len() {
        return Err("verification input changed".into());
    }
    Ok((format!("{:x}", digest.finalize()), size))
}
fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}
fn text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| "verification path is not UTF-8".into())
}

/// Verify the platform subjects and the separately signed stable application inventory.
pub fn verify_platform_operator(args: &[String]) -> Result<()> {
    let (version, selected) = platform_inventory_args(args)?;
    verify_platform_candidate(selected, Some(version)).map(|_| ())
}

fn platform_inventory_args(args: &[String]) -> Result<(Version, &[String])> {
    match args {
        [flag, version, selected @ ..] if flag == "--inventory-version" => match version.as_str() {
            "1" => Ok((Version::V1, selected)),
            "2" => Ok((Version::V2, selected)),
            _ => Err("unsupported platform operator inventory version".into()),
        },
        _ => Ok((Version::V1, args)),
    }
}

struct VerifiedPlatformCandidate {
    tools: VerificationTools,
    product: release::Inventory,
    product_inventory_bytes: Vec<u8>,
    operator_inventory_bytes: Vec<u8>,
    operator_sha256: String,
}

fn verify_platform_candidate(
    args: &[String],
    version: Option<Version>,
) -> Result<VerifiedPlatformCandidate> {
    if version.is_none() && !cfg!(target_arch = "x86_64") {
        return Err("platform product installation currently requires native Linux amd64".into());
    }
    let [directory, stage, gh, source, tag, run, attempt, product_digest, product_inventory] = args
    else {
        return Err("platform operator verification requires the exact paths and selection".into());
    };
    let run = run.parse::<u64>().map_err(|_| "invalid producer run")?;
    let attempt = attempt
        .parse::<u64>()
        .map_err(|_| "invalid producer attempt")?;
    let hex = regex::Regex::new(r"\A[0-9a-f]{64}\z").unwrap();
    if !hex.is_match(product_digest)
        || !regex::Regex::new(r"\Av(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z")
            .unwrap()
            .is_match(tag)
    {
        return Err("invalid platform operator release selection".into());
    }
    let directory = Path::new(directory);
    let inventory_path = directory.join("platform-operator-inventory.json");
    let tools = VerificationTools::new(Path::new(stage), Path::new(gh))?;
    let product_inventory_path = Path::new(product_inventory);
    let product_inventory_bytes = read_private_record(product_inventory_path)?;
    let receipt = read_private_record(&directory.join("operator-product-inputs.json"))?;
    let product =
        release::bind_operator_product(&receipt, product_digest, &product_inventory_bytes)?;
    if tools.verify_with_producer(
        product_inventory_path,
        product_repository(&product)?,
        APPLICATION_STABLE_WORKFLOW,
        &product.source_sha,
        product.build_run_id,
        product.build_run_attempt,
        crate::installer_runtime::run_installer_verifier,
    )? != release::sha256(&product_inventory_bytes)
    {
        return Err("signed application inventory changed".into());
    }
    let verify = |path: &Path| {
        tools.check_tools()?;
        tools.verify_with_producer(
            path,
            PLATFORM_REPOSITORY,
            PLATFORM_OPERATOR_WORKFLOW,
            source,
            run,
            attempt,
            crate::installer_runtime::run_installer_verifier,
        )
    };
    let bytes = read_private_bytes(&inventory_path, 16384)?;
    if verify(&inventory_path)? != crate::installer_release::sha256(&bytes) {
        return Err("platform operator inventory changed".into());
    }
    let version = match version {
        Some(version) => version,
        None => Version::from_inventory(&bytes)?,
    };
    let operators = platform_operator_inventory::parse(
        &bytes,
        version,
        Selection {
            source,
            tag,
            run,
            attempt,
            product_digest,
        },
    )?;
    for asset in std::iter::once(&operators.amd64).chain(operators.arm64.as_ref()) {
        let operator = directory.join(&asset.name);
        check_private_asset(&operator, &asset.sha256, asset.size)?;
        if verify(&operator)? != asset.sha256 {
            return Err("signed platform operator differs from inventory".into());
        }
    }
    let selected_operator = if cfg!(target_arch = "aarch64") {
        operators.arm64.unwrap_or(operators.amd64)
    } else {
        operators.amd64
    };
    Ok(VerifiedPlatformCandidate {
        tools,
        product,
        product_inventory_bytes,
        operator_inventory_bytes: bytes,
        operator_sha256: selected_operator.sha256,
    })
}

fn product_repository(product: &release::Inventory) -> Result<&'static str> {
    match product.repository.as_str() {
        REPOSITORY => Ok(REPOSITORY),
        APPLICATION_REPOSITORY => Ok(APPLICATION_REPOSITORY),
        _ => Err("unsupported application producer".into()),
    }
}

/// Verify Platform release evidence before attaching a runtime.
pub fn verify_platform_release(args: &[String]) -> Result<()> {
    match args {
        [mode, inputs @ ..] if mode == "--check-product-admission" => {
            check_product_admission(inputs)
        }
        [mode, installation, stage, gh] if mode == "--installed" => {
            platform_release_retention::check_installation(
                Path::new(installation),
                stage,
                gh,
                platform_release_retention::Pairing::Promoted,
            )
        }
        [mode, installation, stage, gh] if mode == "--installed-candidate" => {
            platform_release_retention::check_installation(
                Path::new(installation),
                stage,
                gh,
                platform_release_retention::Pairing::Candidate,
            )
        }
        [mode, installation, stage, gh] if mode == "--observe-installed-candidate" => {
            let report =
                platform_release_retention::observe_candidate(Path::new(installation), stage, gh)?;
            println!("{report}");
            Ok(())
        }
        [mode, installation, inputs @ ..] if mode == "--initialize" => {
            platform_release_retention::initialize(Path::new(installation), inputs)
        }
        [mode, installation, docker, host, engine, inputs @ ..]
            if mode == "--initialize-rootless" =>
        {
            platform_release_retention::initialize_rootless(
                Path::new(installation),
                Path::new(docker),
                host,
                engine,
                inputs,
            )
        }
        [mode, directory, digest, stage, gh] if mode == "--retained" => {
            platform_release_retention::reopen(Path::new(directory), digest, stage, gh)
        }
        [mode, directory, inputs @ ..] if mode == "--retain" => {
            let digest = platform_release_retention::retain(Path::new(directory), inputs)?;
            println!("{digest}");
            Ok(())
        }
        _ => check_platform_release(args).map(|_| ()),
    }
}

pub fn install_platform_rootless(args: &[String]) -> Result<()> {
    install_rootless(args, platform_release_retention::Pairing::Promoted)
}

pub fn install_platform_candidate_rootless(args: &[String]) -> Result<()> {
    install_rootless(args, platform_release_retention::Pairing::Candidate)
}

fn install_rootless(args: &[String], pairing: platform_release_retention::Pairing) -> Result<()> {
    let [installation, docker, host, engine, inputs @ ..] = args else {
        return Err("platform installation requires its destination, rootless engine and exact release selection".into());
    };
    let (inputs, assume_yes) = match inputs.split_last() {
        Some((flag, required)) if flag == "--yes" => (required, true),
        _ => (inputs, false),
    };
    platform_release_retention::install_rootless(
        Path::new(installation),
        Path::new(docker),
        host,
        engine,
        inputs,
        assume_yes,
        pairing,
    )
}

pub fn check_platform_rootless(args: &[String]) -> Result<()> {
    let [docker, host, engine, inputs @ ..] = args else {
        return Err(
            "platform compatibility requires the rootless engine and exact release selection"
                .into(),
        );
    };
    platform_release_retention::check_rootless(Path::new(docker), host, engine, inputs)
}

#[derive(Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PlatformReleaseDigests {
    operator_inventory_sha256: String,
    application_admission_sha256: String,
    platform_admission_sha256: String,
}

struct CheckedPlatformRelease {
    product: crate::installer_state::Identity,
    inventory: release::Inventory,
    tools: VerificationTools,
    operator_sha256: String,
}

impl VerifiedPlatformCandidate {
    fn checked(self) -> CheckedPlatformRelease {
        CheckedPlatformRelease {
            product: crate::installer_state::Identity {
                source_sha: self.product.source_sha.clone(),
                release_tag: self.product.release_tag.clone(),
                inventory_sha256: format!(
                    "sha256:{}",
                    release::sha256(&self.product_inventory_bytes)
                ),
            },
            inventory: self.product,
            tools: self.tools,
            operator_sha256: self.operator_sha256,
        }
    }
}

fn check_candidate_pairing(args: &[String], inventory_sha: &str) -> Result<CheckedPlatformRelease> {
    let candidate = verify_platform_candidate(args, None)?;
    if release::sha256(&candidate.operator_inventory_bytes) != inventory_sha {
        return Err("signed candidate inventory differs from the selected digest".into());
    }
    Ok(candidate.checked())
}

fn verify_product_admission(
    candidate: &VerifiedPlatformCandidate,
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>> {
    let bytes = read_private_record(path)?;
    let digest = release::sha256(&bytes);
    if expected_sha256.is_some_and(|expected| expected != digest) {
        return Err("application admission differs from the selected digest".into());
    }
    let admission = release::bind_product_admission(
        &bytes,
        &candidate.product,
        &candidate.product_inventory_bytes,
        &candidate.operator_inventory_bytes,
    )?;
    verify_admission_signature(
        &candidate.tools,
        path,
        &digest,
        product_repository(&candidate.product)?,
        &admission.promotion_source_sha,
        admission.promotion_run_id,
        admission.promotion_run_attempt,
    )?;
    Ok(bytes)
}

fn verify_admission_signature(
    tools: &VerificationTools,
    path: &Path,
    expected_sha256: &str,
    repository: &'static str,
    source: &str,
    run: u64,
    attempt: u64,
) -> Result<()> {
    tools.check_tools()?;
    if tools.verify_with_producer(
        path,
        repository,
        release::PROMOTION_WORKFLOW,
        source,
        run,
        attempt,
        crate::installer_runtime::run_installer_verifier,
    )? != expected_sha256
    {
        return Err("admission changed during verification".into());
    }
    Ok(())
}

fn check_product_admission(args: &[String]) -> Result<()> {
    let [selection @ .., operator_inventory_sha, product_admission, product_admission_sha] = args
    else {
        return Err("product admission verification requires the exact candidate, admission, and selected digests".into());
    };
    let (version, selection) = platform_inventory_args(selection)?;
    let candidate = verify_platform_candidate(selection, Some(version))?;
    if release::sha256(&candidate.operator_inventory_bytes) != *operator_inventory_sha {
        return Err("signed candidate inventory differs from the selected digest".into());
    }
    verify_product_admission(
        &candidate,
        Path::new(product_admission),
        Some(product_admission_sha),
    )?;
    println!("{product_admission_sha}");
    Ok(())
}

fn check_platform_release(
    args: &[String],
) -> Result<(PlatformReleaseDigests, CheckedPlatformRelease)> {
    let [candidate @ .., product_admission, platform_admission] = args else {
        return Err("platform release verification requires both admission records".into());
    };
    let candidate = verify_platform_candidate(candidate, None)?;
    let product_bytes = verify_product_admission(&candidate, Path::new(product_admission), None)?;
    let platform_path = Path::new(platform_admission);
    let platform_bytes = read_private_record(platform_path)?;
    let platform = release::bind_platform_admission(
        &platform_bytes,
        &candidate.operator_inventory_bytes,
        &product_bytes,
    )?;
    verify_admission_signature(
        &candidate.tools,
        platform_path,
        &release::sha256(&platform_bytes),
        PLATFORM_REPOSITORY,
        &platform.promotion_source_sha,
        platform.promotion_run_id,
        platform.promotion_run_attempt,
    )?;
    let digests = PlatformReleaseDigests {
        operator_inventory_sha256: release::sha256(&candidate.operator_inventory_bytes),
        application_admission_sha256: release::sha256(&product_bytes),
        platform_admission_sha256: release::sha256(&platform_bytes),
    };
    Ok((digests, candidate.checked()))
}

pub(crate) fn read_private_record(path: &Path) -> Result<Vec<u8>> {
    read_private_bytes(path, 65536)
}
pub(crate) fn read_private_bytes(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    if maximum > 4 * 1024 * 1024 {
        return Err("invalid evidence bound".into());
    }
    let before = file_digest(path, maximum, false)?;
    let mut bytes = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "cannot read installer record")?
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read installer record")?;
    if bytes.len() as u64 != before.1 || format!("{:x}", Sha256::digest(&bytes)) != before.0 {
        return Err("installer record changed".into());
    }
    Ok(bytes)
}

pub(crate) fn current_operator_digest() -> Result<String> {
    let path = std::env::current_exe().map_err(|_| "cannot locate running installer")?;
    operator_digest(&path)
}
pub(crate) fn operator_digest(path: &Path) -> Result<String> {
    crate::installer_runtime::private_parent(path.parent().ok_or("operator parent missing")?)?;
    Ok(file_digest(path, 536870912, true)?.0)
}

/// Check an inert private asset's exact size and digest before verifier invocation.
/// Executable payload copies remain 0600; this never authenticates provenance.
pub(crate) fn check_private_asset(path: &Path, expected_sha: &str, size: u64) -> Result<()> {
    if size == 0 || size > 536870912 {
        return Err("installer asset size outside verification bound".into());
    }
    let observed = file_digest(path, size, false)?;
    if observed.0 != expected_sha || observed.1 != size {
        return Err("installer asset differs from inventory".into());
    }
    Ok(())
}

/// One acquisition transaction's pinned standard tools and successful checks.
/// Reuse this instance through selection and preparation; never persist or
/// reconstruct its cache from an installation receipt.
pub struct VerificationTools {
    cosign: PathBuf,
    gh: PathBuf,
    staging: PathBuf,
    verified: RefCell<BTreeSet<VerificationKey>>,
}
impl VerificationTools {
    pub fn new(staging: &Path, gh: &Path) -> Result<Self> {
        let tools = Self {
            cosign: staging.join("cosign"),
            gh: gh.to_path_buf(),
            staging: staging.to_path_buf(),
            verified: RefCell::new(BTreeSet::new()),
        };
        tools.check_tools()?;
        Ok(tools)
    }
    fn check_tools(&self) -> Result<()> {
        if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            return Err("installer verifier architecture is unsupported".into());
        }
        for (path, (expected, size)) in [(&self.cosign, COSIGN_ANCHOR), (&self.gh, GH_ANCHOR)] {
            let (actual, count) = file_digest(path, size, true)?;
            if actual != expected || count != size {
                return Err("installer verifier trust anchor differs".into());
            }
        }
        Ok(())
    }

    pub(crate) fn verify_product_asset(
        &self,
        path: &Path,
        inventory: &release::Inventory,
    ) -> Result<String> {
        self.check_tools()?;
        self.verify_with_producer(
            path,
            product_repository(inventory)?,
            release::build_workflow(&inventory.release_tag)?,
            &inventory.source_sha,
            inventory.build_run_id,
            inventory.build_run_attempt,
            crate::installer_runtime::run_installer_verifier,
        )
    }
    /// Verify both blob signature and exact workflow/run/source provenance.
    /// The subject's returned digest must also match the admitted inventory.
    /// Identical content/proofs/policy reuse only this transaction's success;
    /// private-file custody and current bytes are checked even on a cache hit.
    pub fn verify(
        &self,
        subject: &Path,
        workflow: &str,
        source: &str,
        run: u64,
        attempt: u64,
    ) -> Result<String> {
        self.check_tools()?;
        self.verify_with(
            subject,
            workflow,
            source,
            run,
            attempt,
            crate::installer_runtime::run_installer_verifier,
        )
    }

    pub(crate) fn verify_application_asset(
        &self,
        subject: &Path,
        repository: &str,
        workflow: &str,
        source: &str,
        run: u64,
        attempt: u64,
    ) -> Result<String> {
        let repository = match repository {
            REPOSITORY => REPOSITORY,
            APPLICATION_REPOSITORY => APPLICATION_REPOSITORY,
            _ => return Err("unsupported application asset repository".into()),
        };
        self.check_tools()?;
        self.verify_with_producer(
            subject,
            repository,
            workflow,
            source,
            run,
            attempt,
            crate::installer_runtime::run_installer_verifier,
        )
    }

    // The private invocation seam lets tests exercise the real file/cache and
    // certificate checks without executing an unpinned verifier. The public
    // entry above always checks the tools and uses the fixed bounded runner.
    fn verify_with(
        &self,
        subject: &Path,
        workflow: &str,
        source: &str,
        run: u64,
        attempt: u64,
        invoke: impl FnMut(&Path, &[&str], &Path) -> Result<String>,
    ) -> Result<String> {
        self.verify_with_producer(subject, REPOSITORY, workflow, source, run, attempt, invoke)
    }

    fn verify_with_producer(
        &self,
        subject: &Path,
        repository: &'static str,
        workflow: &str,
        source: &str,
        run: u64,
        attempt: u64,
        mut invoke: impl FnMut(&Path, &[&str], &Path) -> Result<String>,
    ) -> Result<String> {
        let application_workflow = matches!(
            workflow,
            APPLICATION_STABLE_WORKFLOW
                | release::APPLICATION_NIGHTLY_WORKFLOW
                | release::PROMOTION_WORKFLOW
                | release::ACCEPTANCE_WORKFLOW
        );
        if !((matches!(repository, REPOSITORY | APPLICATION_REPOSITORY) && application_workflow)
            || (repository == PLATFORM_REPOSITORY
                && matches!(
                    workflow,
                    PLATFORM_OPERATOR_WORKFLOW | release::PROMOTION_WORKFLOW
                )))
            || !regex::Regex::new(r"\A[0-9a-f]{40}\z")
                .unwrap()
                .is_match(source)
            || run == 0
            || attempt == 0
            || run >= 9007199254740992
            || attempt >= 9007199254740992
        {
            return Err("invalid verification identity".into());
        }
        let before = file_digest(subject, 536870912, false)?;
        let signature = sidecar(subject, ".sigstore.json");
        let provenance = sidecar(subject, ".provenance.jsonl");
        let signature_before = file_digest(&signature, 1048576, false)?;
        let provenance_before = file_digest(&provenance, 1048576, false)?;
        // Cache hits retain the path/staging constraints otherwise enforced by
        // constructing arguments and launching the isolated standard tools.
        crate::installer_runtime::private_parent(&self.staging)?;
        for path in [subject, signature.as_path(), provenance.as_path()] {
            text(path)?;
        }
        let key = VerificationKey {
            subject: before.clone(),
            signature: signature_before.clone(),
            provenance: provenance_before.clone(),
            repository,
            workflow: workflow.into(),
            source: source.into(),
            run,
            attempt,
            policy: VERIFICATION_POLICY,
        };
        if !self.verified.borrow().contains(&key) {
            let identity = format!("https://github.com/{repository}/{workflow}@refs/heads/main");
            invoke(
                &self.cosign,
                &[
                    "verify-blob",
                    text(subject)?,
                    "--bundle",
                    text(&signature)?,
                    "--certificate-identity",
                    &identity,
                    "--certificate-oidc-issuer",
                    "https://token.actions.githubusercontent.com",
                ],
                &self.staging,
            )?;
            let signer = format!("{repository}/{workflow}");
            let output = invoke(
                &self.gh,
                &[
                    "attestation",
                    "verify",
                    text(subject)?,
                    "--bundle",
                    text(&provenance)?,
                    "--repo",
                    repository,
                    "--signer-workflow",
                    &signer,
                    "--source-ref",
                    "refs/heads/main",
                    "--source-digest",
                    source,
                    "--deny-self-hosted-runners",
                    "--predicate-type",
                    "https://slsa.dev/provenance/v1",
                    "--format",
                    "json",
                ],
                &self.staging,
            )?;
            crate::installer_release::verify_gh_certificate_for(
                output.as_bytes(),
                repository,
                workflow,
                source,
                run,
                attempt,
            )?;
        }
        if file_digest(subject, 536870912, false)? != before
            || file_digest(&signature, 1048576, false)? != signature_before
            || file_digest(&provenance, 1048576, false)? != provenance_before
        {
            return Err("installer verification inputs changed".into());
        }
        self.verified.borrow_mut().insert(key);
        Ok(before.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_acceptance_inventory_requires_the_authenticated_producer_bytes() {
        use crate::installer_state::{
            AcceptanceScope, Identity, InstallerState, RuntimeBinding, RuntimeProfile,
            ACCEPTANCE_AUTHENTICATED_EVIDENCE,
        };
        use std::os::unix::fs::PermissionsExt;

        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/installer-candidate-records.json"
        ))
        .unwrap();
        let historical = fixture["inventory"].as_str().unwrap().as_bytes();
        let mut renamed: serde_json::Value = serde_json::from_slice(historical).unwrap();
        renamed["repository"] = APPLICATION_REPOSITORY.into();
        let renamed = serde_json::to_vec(&renamed).unwrap();
        let inventory = release::parse_inventory_for(&renamed, APPLICATION_REPOSITORY).unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        for (case, bytes, pin, accepted) in [
            (
                "renamed",
                renamed.as_slice(),
                Some(release::sha256(&renamed)),
                true,
            ),
            (
                "wrong-pin",
                renamed.as_slice(),
                Some(release::sha256(historical)),
                false,
            ),
            ("legacy-renamed", renamed.as_slice(), None, false),
            ("legacy-historical", historical, None, true),
        ] {
            let state = InstallerState::create_candidate_with_runtime(
                &root.path().join(case),
                Identity {
                    source_sha: inventory.source_sha.clone(),
                    release_tag: inventory.release_tag.clone(),
                    inventory_sha256: format!("sha256:{}", release::sha256(bytes)),
                },
                RuntimeBinding {
                    docker_host: format!("unix:///run/user/{}/docker.sock", unsafe {
                        libc::geteuid()
                    }),
                    engine_id: "test-engine-12345678".into(),
                    openbao_port: 18442,
                    profile: RuntimeProfile::Rootless,
                },
                AcceptanceScope {
                    authorization_sha256: "a".repeat(64),
                    context_sha256: "b".repeat(64),
                    consumption_id: "c".repeat(64),
                    authenticated_evidence_sha256: pin.map(|digest| {
                        ACCEPTANCE_AUTHENTICATED_EVIDENCE
                            .into_iter()
                            .map(|name| {
                                let hash = if name == "installer-inventory.json" {
                                    digest.clone()
                                } else {
                                    "a".repeat(64)
                                };
                                (name.into(), hash)
                            })
                            .collect()
                    }),
                },
                uuid::Uuid::new_v4(),
            )
            .unwrap();
            assert_eq!(
                parse_bound_product_inventory(bytes, state.journal()).is_ok(),
                accepted,
                "{case}"
            );
        }
    }

    use serde_json::json;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const WORKFLOW: &str = ".github/workflows/nightly-release.yml";
    const SOURCE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn write_private(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn fixture() -> (tempfile::TempDir, PathBuf, VerificationTools) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let subject = dir.path().join("subject");
        write_private(&subject, b"artifact");
        write_private(&sidecar(&subject, ".sigstore.json"), b"signature");
        write_private(&sidecar(&subject, ".provenance.jsonl"), b"provenance");
        let tools = VerificationTools {
            cosign: dir.path().join("cosign"),
            gh: dir.path().join("gh"),
            staging: dir.path().into(),
            verified: RefCell::new(BTreeSet::new()),
        };
        (dir, subject, tools)
    }

    fn certificate() -> String {
        json!([{"attestation":{},"verificationResult":{"signature":{"certificate":{
            "issuer":crate::installer_release::ISSUER,
            "runnerEnvironment":"github-hosted",
            "sourceRepositoryURI":"https://github.com/ElevenID/marty-ui",
            "sourceRepositoryIdentifier":"1140864197",
            "sourceRepositoryDigest":SOURCE,
            "sourceRepositoryRef":crate::installer_release::REF,
            "buildSignerURI":format!("https://github.com/ElevenID/marty-ui/{WORKFLOW}@refs/heads/main"),
            "runInvocationURI":"https://github.com/ElevenID/marty-ui/actions/runs/42/attempts/2"
        }}}}]).to_string()
    }

    fn verify_counted(
        tools: &VerificationTools,
        subject: &Path,
        calls: &mut usize,
    ) -> Result<String> {
        tools.verify_with(subject, WORKFLOW, SOURCE, 42, 2, |tool, args, staging| {
            *calls += 1;
            assert_eq!(staging, tools.staging.as_path());
            if tool == tools.cosign.as_path() {
                let signature = sidecar(subject, ".sigstore.json");
                assert_eq!(args, [
                    "verify-blob", text(subject)?, "--bundle",
                    text(&signature)?,
                    "--certificate-identity",
                    "https://github.com/ElevenID/marty-ui/.github/workflows/nightly-release.yml@refs/heads/main",
                    "--certificate-oidc-issuer", crate::installer_release::ISSUER,
                ]);
                Ok(String::new())
            } else {
                assert_eq!(tool, tools.gh.as_path());
                let provenance = sidecar(subject, ".provenance.jsonl");
                assert_eq!(args, [
                    "attestation", "verify", text(subject)?, "--bundle",
                    text(&provenance)?,
                    "--repo", crate::installer_release::REPOSITORY,
                    "--signer-workflow", "ElevenID/marty-ui/.github/workflows/nightly-release.yml",
                    "--source-ref", crate::installer_release::REF,
                    "--source-digest", SOURCE, "--deny-self-hosted-runners",
                    "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json",
                ]);
                Ok(certificate())
            }
        })
    }

    #[test]
    fn product_admission_rejects_an_unknown_inventory_version_before_reading_inputs() {
        let args = [
            "--inventory-version",
            "3",
            "inventory-sha256",
            "product-admission",
            "product-admission-sha256",
        ]
        .map(String::from);
        assert_eq!(
            check_product_admission(&args).unwrap_err(),
            "unsupported platform operator inventory version"
        );
    }

    #[test]
    fn transaction_reuses_only_identical_content_proofs_and_policy() {
        let (dir, subject, tools) = fixture();
        let mut calls = 0;
        let digest = verify_counted(&tools, &subject, &mut calls).unwrap();
        assert_eq!(calls, 2);
        assert_eq!(
            verify_counted(&tools, &subject, &mut calls).unwrap(),
            digest
        );
        let copied = dir.path().join("private-copy");
        for suffix in ["", ".sigstore.json", ".provenance.jsonl"] {
            write_private(
                &sidecar(&copied, suffix),
                &std::fs::read(sidecar(&subject, suffix)).unwrap(),
            );
        }
        assert_eq!(verify_counted(&tools, &copied, &mut calls).unwrap(), digest);
        assert_eq!(calls, 2);
        assert_eq!(tools.verified.borrow().len(), 1);
    }

    #[test]
    fn platform_operator_requires_its_workflow_and_repository_identity() {
        let (_directory, subject, tools) = fixture();
        let mut application_calls = 0;
        verify_counted(&tools, &subject, &mut application_calls).unwrap();
        assert!(tools
            .verify_with_producer(
                &subject,
                PLATFORM_REPOSITORY,
                WORKFLOW,
                SOURCE,
                42,
                2,
                |_, _, _| panic!("platform must reject the application workflow")
            )
            .is_err());
        assert!(tools
            .verify_with_producer(
                &subject,
                PLATFORM_REPOSITORY,
                PLATFORM_OPERATOR_WORKFLOW,
                SOURCE,
                42,
                2,
                |_, _, _| Ok(certificate())
            )
            .is_err());
        let platform = certificate()
            .replace(REPOSITORY, PLATFORM_REPOSITORY)
            .replace(WORKFLOW, PLATFORM_OPERATOR_WORKFLOW)
            .replace("1140864197", "1459541945");
        let mut calls = 0;
        tools.verify_with_producer(
            &subject, PLATFORM_REPOSITORY, PLATFORM_OPERATOR_WORKFLOW, SOURCE, 42, 2,
            |tool, args, _| {
                calls += 1;
                if tool == tools.gh {
                    assert!(args.contains(&PLATFORM_REPOSITORY));
                    assert!(args.contains(&"ElevenID/platform/.github/workflows/operator-release.yml"));
                } else {
                    assert!(args.contains(&"https://github.com/ElevenID/platform/.github/workflows/operator-release.yml@refs/heads/main"));
                }
                Ok(platform.clone())
            }
        ).unwrap();
        assert_eq!(calls, 2);
        assert_eq!(tools.verified.borrow().len(), 2);
    }

    #[test]
    fn renamed_application_authorizes_its_own_release_promotion_and_acceptance_roles() {
        let (_directory, subject, tools) = fixture();
        for workflow in [
            APPLICATION_STABLE_WORKFLOW,
            release::APPLICATION_NIGHTLY_WORKFLOW,
            release::PROMOTION_WORKFLOW,
            release::ACCEPTANCE_WORKFLOW,
        ] {
            let application = certificate()
                .replace(REPOSITORY, APPLICATION_REPOSITORY)
                .replace(WORKFLOW, workflow);
            tools
                .verify_with_producer(
                    &subject,
                    APPLICATION_REPOSITORY,
                    workflow,
                    SOURCE,
                    42,
                    2,
                    |_, _, _| Ok(application.clone()),
                )
                .unwrap();
        }
        assert!(tools
            .verify_with_producer(
                &subject,
                APPLICATION_REPOSITORY,
                PLATFORM_OPERATOR_WORKFLOW,
                SOURCE,
                42,
                2,
                |_, _, _| panic!("platform workflow is outside the application scope"),
            )
            .is_err());
    }

    #[test]
    fn platform_build_signature_does_not_authorize_promotion() {
        let (_directory, subject, tools) = fixture();
        let platform = certificate()
            .replace(REPOSITORY, PLATFORM_REPOSITORY)
            .replace(WORKFLOW, PLATFORM_OPERATOR_WORKFLOW)
            .replace("1140864197", "1459541945");
        assert!(tools
            .verify_with_producer(
                &subject,
                PLATFORM_REPOSITORY,
                release::PROMOTION_WORKFLOW,
                SOURCE,
                42,
                2,
                |_, _, _| Ok(platform.clone()),
            )
            .is_err());
        let promoted = platform.replace(PLATFORM_OPERATOR_WORKFLOW, release::PROMOTION_WORKFLOW);
        tools
            .verify_with_producer(
                &subject,
                PLATFORM_REPOSITORY,
                release::PROMOTION_WORKFLOW,
                SOURCE,
                42,
                2,
                |_, _, _| Ok(promoted.clone()),
            )
            .unwrap();
    }

    #[test]
    fn transaction_changed_subject_or_either_proof_requires_verification() {
        for suffix in ["", ".sigstore.json", ".provenance.jsonl"] {
            let (_dir, subject, tools) = fixture();
            let mut calls = 0;
            verify_counted(&tools, &subject, &mut calls).unwrap();
            write_private(&sidecar(&subject, suffix), b"changed");
            let result = tools.verify_with(&subject, WORKFLOW, SOURCE, 42, 2, |_, _, _| {
                calls += 1;
                Err("verification failed".into())
            });
            assert!(result.is_err(), "changed input {suffix} reused success");
            assert_eq!(calls, 3);
            assert_eq!(tools.verified.borrow().len(), 1);
            verify_counted(&tools, &subject, &mut calls).unwrap();
            assert_eq!(calls, 5);
            assert_eq!(tools.verified.borrow().len(), 2);
        }
    }

    #[test]
    fn transaction_expected_workflow_source_run_and_attempt_are_bound() {
        let (_dir, subject, tools) = fixture();
        let mut calls = 0;
        verify_counted(&tools, &subject, &mut calls).unwrap();
        for (workflow, source, run, attempt) in [
            (".github/workflows/cd.yml", SOURCE, 42, 2),
            (WORKFLOW, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 42, 2),
            (WORKFLOW, SOURCE, 43, 2),
            (WORKFLOW, SOURCE, 42, 3),
        ] {
            let mut attempted = 0;
            let result = tools.verify_with(&subject, workflow, source, run, attempt, |_, _, _| {
                attempted += 1;
                Ok(certificate())
            });
            assert!(result.is_err());
            assert_eq!(attempted, 2);
            assert_eq!(tools.verified.borrow().len(), 1);
        }
        assert!(tools
            .verify_with(
                &subject,
                ".github/workflows/unapproved.yml",
                SOURCE,
                42,
                2,
                |_, _, _| panic!("invalid policy reached verifier")
            )
            .is_err());
        verify_counted(&tools, &subject, &mut calls).unwrap();
        assert_eq!(calls, 2);
    }

    #[test]
    fn transaction_failed_tools_or_certificate_never_cache_success() {
        for failure in ["cosign", "gh", "issuer", "duplicate"] {
            let (_dir, subject, tools) = fixture();
            let result = tools.verify_with(&subject, WORKFLOW, SOURCE, 42, 2, |tool, _, _| {
                if tool.file_name().unwrap() == failure {
                    return Err("tool failed".into());
                }
                Ok(match failure {
                    "issuer" => certificate()
                        .replace(crate::installer_release::ISSUER, "https://wrong.invalid"),
                    "duplicate" => certificate().replace(
                        "\"certificate\":{",
                        "\"certificate\":{\"issuer\":\"wrong\",",
                    ),
                    _ => certificate(),
                })
            });
            assert!(result.is_err(), "{failure} was accepted");
            assert!(tools.verified.borrow().is_empty());
            let mut calls = 0;
            verify_counted(&tools, &subject, &mut calls).unwrap();
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn transaction_changed_during_verification_is_not_cached() {
        for suffix in ["", ".sigstore.json", ".provenance.jsonl"] {
            let (_dir, subject, tools) = fixture();
            let result = tools.verify_with(&subject, WORKFLOW, SOURCE, 42, 2, |tool, _, _| {
                if tool == tools.gh.as_path() {
                    write_private(&sidecar(&subject, suffix), b"changed while verifying");
                }
                Ok(certificate())
            });
            assert!(result.is_err());
            assert!(tools.verified.borrow().is_empty());
            let mut calls = 0;
            verify_counted(&tools, &subject, &mut calls).unwrap();
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn transaction_cached_success_still_requires_private_files_and_pinned_tools() {
        let (dir, subject, tools) = fixture();
        let mut calls = 0;
        verify_counted(&tools, &subject, &mut calls).unwrap();
        for path in [
            subject.clone(),
            sidecar(&subject, ".sigstore.json"),
            sidecar(&subject, ".provenance.jsonl"),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(verify_counted(&tools, &subject, &mut calls).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(calls, 2);
        let other_staging = dir.path().join("other-staging");
        std::fs::create_dir(&other_staging).unwrap();
        std::fs::set_permissions(&other_staging, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut tools = tools;
        tools.staging = other_staging;
        assert!(verify_counted(&tools, &subject, &mut calls).is_err());
        tools.staging = dir.path().to_path_buf();
        let non_utf8 = dir
            .path()
            .join(std::ffi::OsString::from_vec(b"subject-\xff".to_vec()));
        for suffix in ["", ".sigstore.json", ".provenance.jsonl"] {
            write_private(
                &sidecar(&non_utf8, suffix),
                &std::fs::read(sidecar(&subject, suffix)).unwrap(),
            );
        }
        assert!(verify_counted(&tools, &non_utf8, &mut calls).is_err());
        assert_eq!(calls, 2);
        assert!(tools.verify(&subject, WORKFLOW, SOURCE, 42, 2).is_err());
        assert_eq!(tools.verified.borrow().len(), 1);
    }

    #[test]
    fn transaction_policy_revision_and_lifetime_cannot_reuse_another_success() {
        let (_dir, subject, tools) = fixture();
        let mut calls = 0;
        verify_counted(&tools, &subject, &mut calls).unwrap();
        let mut prior_policy = tools.verified.borrow().iter().next().unwrap().clone();
        prior_policy.policy[0] = "another-policy";
        tools.verified.borrow_mut().clear();
        tools.verified.borrow_mut().insert(prior_policy);
        verify_counted(&tools, &subject, &mut calls).unwrap();
        assert_eq!(calls, 4);
        let next = VerificationTools {
            verified: RefCell::new(BTreeSet::new()),
            ..tools
        };
        verify_counted(&next, &subject, &mut calls).unwrap();
        assert_eq!(calls, 6);
    }

    #[test]
    fn hash_guard_refuses_links_public_modes_and_oversize() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("subject");
        std::fs::write(&path, b"test").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(file_digest(&path, 4, false).unwrap().1, 4);
        assert!(file_digest(&path, 3, false).is_err());
        let linked = dir.path().join("linked");
        symlink(&path, &linked).unwrap();
        assert!(file_digest(&linked, 4, false).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(file_digest(&path, 4, false).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(file_digest(&path, 4, false).is_err());
    }
    #[test]
    fn unpinned_executable_is_never_launched() {
        let dir = tempfile::tempdir().unwrap();
        let cosign = dir.path().join("cosign");
        std::fs::write(&cosign, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&cosign, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(VerificationTools::new(dir.path(), &dir.path().join("gh")).is_err());
    }
}
