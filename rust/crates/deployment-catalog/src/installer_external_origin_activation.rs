//! Paused-runtime origin selection. Infrastructure hosting and the credential
//! generation remain bound to their original owner and records.
use super::*;
use crate::{
    installer_compose::{self, ComposeReceipt, ComposeSession, GenerationOperation},
    installer_doctor::{self, SavedSession},
    installer_state::Journal,
};
use serde_json::{json, Value};

const INTENT: &str = "external-origin-activation-intent.json";
const ACTIVE: &str = "external-origin-active.json";
const ROLLBACK_INTENT: &str = "external-origin-rollback-intent.json";
const ROLLED_BACK: &str = "external-origin-rolled-back.json";
const CREATE: &str = "external-origin-create";
const CHECKPOINT: &str = "external-origin-checkpoint";
const ROLLBACK_CREATE: &str = "external-origin-rollback-create";
const ROLLBACK_CHECKPOINT: &str = "external-origin-rollback-checkpoint";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: String,
    installation_id: uuid::Uuid,
    engine_id: String,
    project: String,
    hosting_sha256: String,
    parent_sha256: String,
    previous: PublicOrigin,
    replacement: PublicOrigin,
    stage_sha256: String,
    runtime_evidence_sha256: String,
    candidate_env_sha256: String,
    candidate_model_sha256: String,
    candidate_runtime_model_sha256: String,
    rollback_runtime_model_sha256: String,
    services: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    schema: String,
    intent_sha256: String,
    create_sha256: String,
    checkpoint_sha256: String,
}

fn decode_record<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_value(crate::installer_json::decode(bytes).map_err(|_| REFUSED)?)
        .map_err(|_| REFUSED.into())
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| REFUSED.into())
}

fn canonical<T: Serialize>(value: &T) -> Result<String> {
    installer_compose::model_sha256(&serde_json::to_value(value).map_err(|_| REFUSED)?)
}

fn native_name(operation: &str, suffix: &str) -> String {
    format!("generation-compose-{operation}-{suffix}.json")
}

impl Intent {
    fn require_owner(&self, journal: &Journal) -> Result<()> {
        require(
            self.schema == "elevenid.installer-external-origin-activation-intent/v1"
                && self.installation_id == journal.installation_id()
                && self.engine_id == journal.runtime().ok_or(REFUSED)?.engine_id
                && self.project == journal.compose_project()
                && Some(self.hosting_sha256.as_str()) == journal.hosting_selection_sha256()
                && self.services.windows(2).all(|pair| pair[0] < pair[1])
                && self.services.iter().any(|role| role == "auth")
                && self.services.iter().any(|role| role == "gateway"),
        )
    }

    fn prefix(&self) -> String {
        format!("external-origin-{}", self.parent_sha256)
    }

    fn inputs(&self, retained: &ComposeInputs, raw: &[u8]) -> ComposeInputs {
        let mut inputs = retained.clone();
        let evidence = retained.installation.join("evidence");
        inputs.environment = BoundFile {
            path: evidence.join(format!("{}-candidate.env", self.prefix())),
            sha256: self.candidate_env_sha256.clone(),
        };
        for (name, sha256) in [
            (INTENT.to_owned(), digest(raw)),
            (
                format!("{}-staged.json", self.prefix()),
                self.stage_sha256.clone(),
            ),
        ] {
            inputs.bound_inputs.push(BoundFile {
                path: evidence.join(name),
                sha256,
            });
        }
        inputs
    }
}

pub(crate) fn for_inputs(
    inputs: &ComposeInputs,
    journal: &Journal,
    retained: Selection,
) -> Result<Selection> {
    let path = inputs.installation.join("evidence").join(INTENT);
    let mut bound = inputs
        .bound_inputs
        .iter()
        .filter(|record| record.path == path);
    let Some(binding) = bound.next() else {
        return Ok(retained);
    };
    require(bound.next().is_none())?;
    let bytes = private_bytes(&path)?;
    require(digest(&bytes) == binding.sha256)?;
    let intent: Intent = decode(&bytes)?;
    intent.require_owner(journal)?;
    require(intent.project == inputs.project)?;
    let original_candidate = path.with_file_name(format!("{}-candidate.env", intent.prefix()));
    require(digest(&private_bytes(&original_candidate)?) == intent.candidate_env_sha256)?;
    let environment =
        crate::installer_verify::read_private_bytes(&inputs.environment.path, 65_536)?;
    require(digest(&environment) == inputs.environment.sha256)?;
    project_external_origin_environment(
        &environment,
        &intent.replacement,
        &intent.replacement,
        retained.requested_origin().ok_or(REFUSED)?,
    )?;
    retained.with_external_application_origin(&intent.previous, &intent.replacement)
}

fn authorize(
    state: &LockedMaintenance,
    installation: &Path,
    docker: &Path,
    replacement: &PublicOrigin,
) -> Result<()> {
    #[cfg(feature = "installer-development")]
    {
        use crate::installer_state::ExecutionScope;
        let selection = load(state.inspection())?.ok_or(REFUSED)?;
        if matches!(
            state.journal().execution_scope(),
            ExecutionScope::CandidateTest(_)
        ) && selection
            .requested_origin()
            .and_then(PublicOrigin::dns_name)
            .is_some_and(|name| name.ends_with(".test"))
            && replacement
                .dns_name()
                .is_some_and(|name| name.ends_with(".test"))
        {
            crate::installer_operator_upgrade::require_selected_caller(
                state.inspection(),
                installation,
            )?;
            return crate::installer_lifecycle::require_paused_intent(state, installation, docker);
        }
    }
    let _ = replacement;
    crate::installer_operator_upgrade::require_admitted_origin_caller(
        state.inspection(),
        installation,
    )?;
    crate::installer_lifecycle::require_paused_intent(state, installation, docker)
}

fn require_receipt(receipt: &ComposeReceipt, hash: &str, intent: &Intent) -> Result<()> {
    require(
        receipt.schema == "elevenid.installer-compose-operation/v1"
            && receipt.project == intent.project
            && receipt.engine_id == intent.engine_id
            && receipt.configuration_sha256 == hash
            && receipt.command_succeeded
            && receipt.observation_validated
            && receipt.client_exit_code == Some(0)
            && receipt.failure_class.is_none()
            && !receipt.installation_ready,
    )
}

fn verify_completion_links(
    view: &LockedInspection,
    complete: &[u8],
    raw_intent: &[u8],
    create: &str,
    checkpoint: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let complete: Complete = decode_record(complete)?;
    let created_raw = view.read_evidence(&native_name(create, "result"))?;
    let checkpoint_raw = view.read_evidence(&native_name(checkpoint, "result"))?;
    require(
        complete.schema == "elevenid.installer-external-origin-completion/v1"
            && complete.intent_sha256 == digest(raw_intent)
            && complete.create_sha256 == digest(&created_raw)
            && complete.checkpoint_sha256 == digest(&checkpoint_raw),
    )?;
    Ok((created_raw, checkpoint_raw))
}

fn read_completion(
    view: &LockedInspection,
    complete: &[u8],
    raw_intent: &[u8],
    intent: &Intent,
    parent: &SavedSession,
    rollback: bool,
) -> Result<ComposeReceipt> {
    let (create, checkpoint, expected_runtime, expected_model) = if rollback {
        (
            ROLLBACK_CREATE,
            ROLLBACK_CHECKPOINT,
            intent.rollback_runtime_model_sha256.as_str(),
            parent.configuration_sha256.as_str(),
        )
    } else {
        (
            CREATE,
            CHECKPOINT,
            intent.candidate_runtime_model_sha256.as_str(),
            intent.candidate_model_sha256.as_str(),
        )
    };
    let (created_raw, checkpoint_raw) =
        verify_completion_links(view, complete, raw_intent, create, checkpoint)?;
    let created: ComposeReceipt = decode_record(&created_raw)?;
    let checkpoint: ComposeReceipt = decode_record(&checkpoint_raw)?;
    require_receipt(&created, expected_runtime, intent)?;
    require_receipt(&checkpoint, expected_model, intent)?;
    validate_resource_change(&created, &checkpoint, &parent.receipt, intent, rollback)?;
    Ok(checkpoint)
}

fn validate_resource_change(
    created: &ComposeReceipt,
    checkpoint: &ComposeReceipt,
    parent: &ComposeReceipt,
    intent: &Intent,
    rollback: bool,
) -> Result<()> {
    let original = parent.resources.as_ref().ok_or(REFUSED)?;
    let current = checkpoint.resources.as_ref().ok_or(REFUSED)?;
    require(
        created.resources == checkpoint.resources
            && checkpoint.status.len() == current.containers.len()
            && checkpoint
                .status
                .iter()
                .all(|row| matches!(row["State"].as_str(), Some("created" | "exited")))
            && original.networks == current.networks
            && original.volumes == current.volumes
            && original.containers.keys().eq(current.containers.keys())
            && original.containers.iter().all(|(role, old)| {
                let new = &current.containers[role];
                if intent.services.contains(role) {
                    !old.setup
                        && !new.setup
                        && old.id != new.id
                        && old.image == new.image
                        && old.service == new.service
                        && (old.config_hash == new.config_hash) == rollback
                } else {
                    old == new
                }
            }),
    )
}

pub(crate) fn extend_session(
    view: &LockedInspection,
    installation: &Path,
    parent: SavedSession,
) -> Result<SavedSession> {
    let Some(raw) = view.diagnostic_record(INTENT, true)? else {
        for name in [ACTIVE, ROLLBACK_INTENT, ROLLED_BACK] {
            require(view.diagnostic_record(name, true)?.is_none())?;
        }
        return Ok(parent);
    };
    let intent: Intent = decode(&raw)?;
    intent.require_owner(view.journal())?;
    let rolled_back = view.diagnostic_record(ROLLED_BACK, true)?.is_some();
    let rollback_intent = view.diagnostic_record(ROLLBACK_INTENT, true)?;
    if !rolled_back && rollback_intent.is_some() {
        return Err("external-origin rollback is incomplete; keep the runtime paused".into());
    }
    let Some(active) = view.diagnostic_record(ACTIVE, true)? else {
        return Err("external-origin activation is incomplete; keep the runtime paused".into());
    };
    if rolled_back {
        require(rollback_intent.ok_or(REFUSED)? == rollback_intent_bytes(&raw, &digest(&active))?)?;
        if canonical(&parent)? == intent.parent_sha256 {
            read_completion(view, &active, &raw, &intent, &parent, false)?;
        }
    }
    let binding_path = installation.join("evidence").join(INTENT);
    if canonical(&parent)? != intent.parent_sha256 {
        // Credential generations retain the selected origin through their inputs.
        require(
            parent
                .inputs
                .bound_inputs
                .iter()
                .any(|input| input.path == binding_path && input.sha256 == digest(&raw))
                != rolled_back,
        )?;
        verify_completion_links(view, &active, &raw, CREATE, CHECKPOINT)?;
        if rolled_back {
            verify_completion_links(
                view,
                &view.read_evidence(ROLLED_BACK)?,
                &raw,
                ROLLBACK_CREATE,
                ROLLBACK_CHECKPOINT,
            )?;
        }
        for_inputs(&parent.inputs, view.journal(), load(view)?.ok_or(REFUSED)?)?
            .validate_application_model(&parent.model)?;
        return Ok(parent);
    }
    adopt_checkpoint(view, installation, parent, &raw, &intent, rolled_back)
}

fn adopt_checkpoint(
    view: &LockedInspection,
    installation: &Path,
    mut parent: SavedSession,
    raw: &[u8],
    intent: &Intent,
    rolled_back: bool,
) -> Result<SavedSession> {
    let completed = if rolled_back { ROLLED_BACK } else { ACTIVE };
    let receipt = read_completion(
        view,
        &view.read_evidence(completed)?,
        raw,
        intent,
        &parent,
        rolled_back,
    )?;
    if !rolled_back {
        let selection = load(view)?.ok_or(REFUSED)?;
        let (model, _) = selection.project_external_origin(
            &parent.model,
            &intent.previous,
            &intent.replacement,
        )?;
        require(installer_compose::model_sha256(&model)? == intent.candidate_model_sha256)?;
        parent.inputs = intent.inputs(&parent.inputs, raw);
        parent.model = model;
        parent.configuration_sha256 = intent.candidate_model_sha256.clone();
    }
    parent.inputs.services.clear();
    parent.inputs.prior = Some(receipt.clone());
    parent.receipt = receipt;
    installer_compose::verify_input_files(installation, &parent.receipt.input_files)?;
    view.require_unchanged()?;
    Ok(parent)
}

fn plan_activation(
    view: &LockedInspection,
    installation: &Path,
    parent: SavedSession,
    previous: &PublicOrigin,
    replacement: &PublicOrigin,
    expected_runtime: &str,
) -> Result<(Intent, Value)> {
    let plan = external_origin_plan_for_session(
        view,
        installation,
        parent,
        previous.as_str(),
        replacement.as_str(),
    )?;
    let parent_sha256 = plan.report["retained_session_sha256"]
        .as_str()
        .ok_or(REFUSED)?;
    let prefix = format!("external-origin-{parent_sha256}");
    let stage = view.read_evidence(&format!("{prefix}-staged.json"))?;
    require(
        stage
            == external_origin_stage_bytes(
                &plan.report,
                &installer_compose::model_sha256(&plan.report)?,
            )?,
    )?;
    let environment_name = format!("{prefix}-candidate.env");
    let environment = view.read_evidence(&environment_name)?;
    require(environment == plan.environment)?;
    let stage_sha256 = digest(&stage);
    let environment_sha256 = digest(&environment);
    let model_sha256 = plan.report["projected_model_sha256"]
        .as_str()
        .ok_or(REFUSED)?;
    let prepared = view.read_evidence(&format!("{prefix}-prepared.json"))?;
    require(
        decode::<Value>(&prepared)?
            == json!({
                "schema":"elevenid.installer-external-origin-prepared/v1",
                "staged_evidence_sha256":stage_sha256,
                "candidate_environment":environment_name,
                "candidate_environment_sha256":environment_sha256,
                "candidate_model_sha256":model_sha256,
            }),
    )?;
    let runtime = view.read_evidence(&format!("{prefix}-runtime-plan.json"))?;
    require(digest(&runtime) == expected_runtime)?;
    let runtime: Value = decode(&runtime)?;
    require(
        runtime["schema"] == "elevenid.installer-external-origin-runtime-plan/v1"
            && runtime["prepared_evidence_sha256"] == digest(&prepared),
    )?;
    let runtime = runtime["runtime"].clone();
    let journal = view.journal();
    let intent = Intent {
        schema: "elevenid.installer-external-origin-activation-intent/v1".into(),
        installation_id: journal.installation_id(),
        engine_id: journal.runtime().ok_or(REFUSED)?.engine_id.clone(),
        project: journal.compose_project(),
        hosting_sha256: journal.hosting_selection_sha256().ok_or(REFUSED)?.into(),
        parent_sha256: parent_sha256.into(),
        previous: previous.clone(),
        replacement: replacement.clone(),
        stage_sha256,
        runtime_evidence_sha256: expected_runtime.into(),
        candidate_env_sha256: environment_sha256,
        candidate_model_sha256: model_sha256.into(),
        candidate_runtime_model_sha256: runtime["candidate_model_sha256"]
            .as_str()
            .ok_or(REFUSED)?
            .into(),
        rollback_runtime_model_sha256: runtime["rollback_model_sha256"]
            .as_str()
            .ok_or(REFUSED)?
            .into(),
        services: serde_json::from_value(runtime["selected_services"].clone())
            .map_err(|_| REFUSED)?,
    };
    intent.require_owner(journal)?;
    Ok((intent, runtime))
}

fn native_operation(
    state: &LockedMaintenance,
    operation: &str,
    expected_model: &str,
    intent: &Intent,
) -> Result<Option<ComposeReceipt>> {
    let receipt = state.read_evidence(&native_name(operation, "result"))?;
    if let Some(receipt) = receipt {
        let receipt = decode_record(&receipt)?;
        require_receipt(&receipt, expected_model, intent)?;
        return Ok(Some(receipt));
    }
    if state
        .read_evidence(&native_name(operation, "intent"))?
        .is_some()
    {
        return Err(
            "external-origin native operation is uncertain; keep the runtime paused".into(),
        );
    }
    Ok(None)
}

fn recreate(
    state: &mut LockedMaintenance,
    docker: &Path,
    intent: &Intent,
    raw: &[u8],
    retained: &SavedSession,
    mut inputs: ComposeInputs,
    rollback: bool,
) -> Result<Value> {
    let installation = &retained.inputs.installation;
    let (create, checkpoint, runtime_hash, full_hash, terminal) = if rollback {
        (
            ROLLBACK_CREATE,
            ROLLBACK_CHECKPOINT,
            intent.rollback_runtime_model_sha256.as_str(),
            retained.configuration_sha256.as_str(),
            ROLLED_BACK,
        )
    } else {
        (
            CREATE,
            CHECKPOINT,
            intent.candidate_runtime_model_sha256.as_str(),
            intent.candidate_model_sha256.as_str(),
            ACTIVE,
        )
    };
    let binding = state.journal().runtime().ok_or(REFUSED)?.clone();
    let created = if let Some(receipt) = native_operation(state, create, runtime_hash, intent)? {
        receipt
    } else {
        let mut selected = inputs.clone();
        selected.profiles.clear();
        selected.services = intent.services.clone();
        let session = ComposeSession::new_generation(docker, &binding, selected)?;
        require(session.configuration_sha256() == runtime_hash)?;
        session.create_generation_replacements(state, create, GenerationOperation::Activate)?
    };
    require_receipt(&created, runtime_hash, intent)?;
    inputs.services.clear();
    inputs.prior = Some(created);
    if native_operation(state, checkpoint, full_hash, intent)?.is_none() {
        let session = ComposeSession::new_generation(docker, &binding, inputs)?;
        require(session.configuration_sha256() == full_hash)?;
        session.require_paused_project()?;
        session.checkpoint_generation_baseline(
            state,
            checkpoint,
            &intent.services.iter().cloned().collect(),
        )?;
    }
    let complete = encode(&Complete {
        schema: "elevenid.installer-external-origin-completion/v1".into(),
        intent_sha256: digest(raw),
        create_sha256: digest(
            &state
                .read_evidence(&native_name(create, "result"))?
                .ok_or(REFUSED)?,
        ),
        checkpoint_sha256: digest(
            &state
                .read_evidence(&native_name(checkpoint, "result"))?
                .ok_or(REFUSED)?,
        ),
    })?;
    read_completion(
        state.inspection(),
        &complete,
        raw,
        intent,
        retained,
        rollback,
    )?;
    crate::installer_operator_upgrade::persist(state, installation, terminal, &complete)?;
    let session = adopt_checkpoint(
        state.inspection(),
        installation,
        retained.clone(),
        raw,
        intent,
        rollback,
    )?;
    require(session.configuration_sha256 == full_hash)?;
    Ok(json!({
        "schema":"elevenid.installer-external-origin-result/v1",
        "selected_origin": if rollback {intent.previous.as_str()} else {intent.replacement.as_str()},
        "evidence_file":terminal,"evidence_sha256":digest(&complete),
        "paused":true,
    }))
}

pub fn activate_external_origin(
    installation: &Path,
    previous: &str,
    replacement: &str,
    expected_runtime: &str,
    docker: &Path,
) -> Result<Value> {
    crate::installer_command::require_rootless_process()?;
    let mut state = LockedMaintenance::open(installation)?;
    let previous = PublicOrigin::parse(previous)?;
    let replacement = PublicOrigin::parse(replacement)?;
    authorize(&state, installation, docker, &replacement)?;
    require(state.read_evidence(ROLLBACK_INTENT)?.is_none())?;
    let parent = installer_doctor::load_session_before_origin(state.inspection(), installation)?;
    let (intent, planned) = plan_activation(
        state.inspection(),
        installation,
        parent.clone(),
        &previous,
        &replacement,
        expected_runtime,
    )?;
    let raw = encode(&intent)?;
    if let Some(retained) = state.read_evidence(INTENT)? {
        require(retained == raw)?;
    } else {
        let binding = state.journal().runtime().ok_or(REFUSED)?;
        let mut preview_inputs = intent.inputs(&parent.inputs, &raw);
        preview_inputs
            .bound_inputs
            .retain(|file| !file.path.ends_with(INTENT));
        let preview = ExternalOriginPreview {
            previous,
            replacement,
            model_sha256: intent.candidate_model_sha256.clone(),
        };
        require(
            ComposeSession::validate_external_origin_preview(
                docker,
                binding,
                parent.inputs.clone(),
                preview_inputs,
                &preview,
            )? == planned,
        )?;
        let retained = ComposeSession::new_generation(docker, binding, parent.inputs.clone())?;
        retained.require_paused_project()?;
        crate::installer_operator_upgrade::persist(&mut state, installation, INTENT, &raw)?;
    }
    let inputs = intent.inputs(&parent.inputs, &raw);
    recreate(&mut state, docker, &intent, &raw, &parent, inputs, false)
}

fn rollback_intent_bytes(raw: &[u8], activation_sha256: &str) -> Result<Vec<u8>> {
    encode(&json!({
        "schema":"elevenid.installer-external-origin-rollback-intent/v1",
        "intent_sha256":digest(raw),
        "activation_sha256":activation_sha256,
    }))
}

pub fn rollback_external_origin(
    installation: &Path,
    expected_activation: &str,
    docker: &Path,
) -> Result<Value> {
    crate::installer_command::require_rootless_process()?;
    let mut state = LockedMaintenance::open(installation)?;
    let raw = state.read_evidence(INTENT)?.ok_or(REFUSED)?;
    let intent: Intent = decode(&raw)?;
    intent.require_owner(state.journal())?;
    authorize(&state, installation, docker, &intent.replacement)?;
    let active = state.read_evidence(ACTIVE)?.ok_or(REFUSED)?;
    require(digest(&active) == expected_activation)?;
    let parent = installer_doctor::load_session_before_origin(state.inspection(), installation)?;
    require(canonical(&parent)? == intent.parent_sha256)?;
    let candidate = adopt_checkpoint(
        state.inspection(),
        installation,
        parent.clone(),
        &raw,
        &intent,
        false,
    )?;
    if state.read_evidence(ROLLBACK_INTENT)?.is_none() {
        let binding = state.journal().runtime().ok_or(REFUSED)?;
        ComposeSession::new_generation(docker, binding, candidate.inputs.clone())?
            .require_paused_project()?;
    }
    crate::installer_operator_upgrade::persist(
        &mut state,
        installation,
        ROLLBACK_INTENT,
        &rollback_intent_bytes(&raw, expected_activation)?,
    )?;
    let mut inputs = parent.inputs.clone();
    inputs.prior = Some(candidate.receipt);
    recreate(&mut state, docker, &intent, &raw, &parent, inputs, true)
}
