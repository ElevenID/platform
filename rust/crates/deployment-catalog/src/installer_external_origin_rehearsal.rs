//! Opted-in isolated rehearsal of a paused runtime replacement and rollback.
use super::*;
use crate::{
    installer_compose::{self, ComposeSession, GenerationOperation},
    installer_doctor::SavedSession,
    installer_state::ExecutionScope,
};
use serde_json::{json, Value};

const INTENT: &str = "external-origin-rehearsal-intent.json";
const COMPLETE: &str = "external-origin-rehearsal-rollback.json";
const CHECKPOINT: &str = "external-origin-rehearsal-rollback-checkpoint";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: String,
    parent_sha256: String,
    runtime_plan_sha256: String,
    services: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    schema: String,
    intent_sha256: String,
    checkpoint_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<SavedSession>,
}

fn decode_evidence<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_value(crate::installer_json::decode(bytes).map_err(|_| REFUSED)?)
        .map_err(|_| REFUSED.into())
}

fn session_digest(session: &SavedSession) -> Result<String> {
    installer_compose::model_sha256(&serde_json::to_value(session).map_err(|_| REFUSED)?)
}

fn checkpoint_name() -> String {
    format!("generation-compose-{CHECKPOINT}-result.json")
}

fn require_fixture(view: &LockedInspection, installation: &Path) -> Result<()> {
    let hosting = load(view)?.ok_or(REFUSED)?;
    require(
        matches!(
            view.journal().execution_scope(),
            ExecutionScope::CandidateTest(_)
        ) && view.journal().phase() == Phase::Provisioning
            && hosting
                .requested_origin()
                .and_then(PublicOrigin::dns_name)
                .is_some_and(|name| name.ends_with(".test")),
    )?;
    crate::installer_operator_upgrade::require_selected_caller(view, installation)
}

/// Recreate the selected runtime in both directions while the fixture is
/// durably paused. A failed or interrupted run leaves its intent and operation
/// receipts in place so ordinary lifecycle commands cannot start a mixed set.
pub fn rehearse_paused_external_origin(
    installation: &Path,
    previous: &str,
    replacement: &str,
    expected_runtime: &str,
    docker: &Path,
) -> Result<Value> {
    crate::installer_command::require_rootless_process()?;
    let mut state = LockedMaintenance::open(installation)?;
    require_fixture(state.inspection(), installation)?;
    crate::installer_lifecycle::require_paused_intent(&state, installation, docker)?;
    let replacement_origin = PublicOrigin::parse(replacement)?;
    require(
        replacement_origin
            .dns_name()
            .is_some_and(|name| name.ends_with(".test")),
    )?;
    require(state.read_evidence(INTENT)?.is_none() && state.read_evidence(COMPLETE)?.is_none())?;

    let plan =
        external_origin_plan_locked(state.inspection(), installation, previous, replacement)?;
    let prefix = format!(
        "external-origin-{}",
        plan.report["retained_session_sha256"]
            .as_str()
            .ok_or(REFUSED)?
    );
    let read = |name: &str| -> Result<Vec<u8>> {
        state.read_evidence(name)?.ok_or_else(|| REFUSED.into())
    };
    let stage_name = format!("{prefix}-staged.json");
    let stage = read(&stage_name)?;
    let plan_sha256 = installer_compose::model_sha256(&plan.report)?;
    require(stage == external_origin_stage_bytes(&plan.report, &plan_sha256)?)?;
    let prepared_name = format!("{prefix}-prepared.json");
    let prepared = read(&prepared_name)?;
    let record: Value = decode(&prepared)?;
    let environment_name = format!("{prefix}-candidate.env");
    require(
        record["schema"] == "elevenid.installer-external-origin-prepared/v1"
            && record["staged_evidence_sha256"] == digest(&stage)
            && record["candidate_environment"] == environment_name
            && record["candidate_environment_sha256"] == digest(&plan.environment)
            && record["candidate_model_sha256"] == plan.report["projected_model_sha256"]
            && read(&environment_name)? == plan.environment,
    )?;
    let runtime = read(&format!("{prefix}-runtime-plan.json"))?;
    require(digest(&runtime) == expected_runtime)?;
    let runtime: Value = decode(&runtime)?;
    require(
        runtime["schema"] == "elevenid.installer-external-origin-runtime-plan/v1"
            && runtime["prepared_evidence_sha256"] == digest(&prepared),
    )?;

    let parent = plan.session;
    let mut candidate = parent.inputs.clone();
    candidate.environment = BoundFile {
        path: installation.join("evidence").join(&environment_name),
        sha256: digest(&plan.environment),
    };
    candidate.bound_inputs.push(BoundFile {
        path: installation.join("evidence").join(stage_name),
        sha256: digest(&stage),
    });
    let binding = state.journal().runtime().ok_or(REFUSED)?.clone();
    let preview = ExternalOriginPreview {
        previous: PublicOrigin::parse(previous)?,
        replacement: replacement_origin,
        model_sha256: plan.report["projected_model_sha256"]
            .as_str()
            .ok_or(REFUSED)?
            .into(),
    };
    let observed = ComposeSession::validate_external_origin_preview(
        docker,
        &binding,
        parent.inputs.clone(),
        candidate.clone(),
        &preview,
    )?;
    require(observed == runtime["runtime"])?;
    let services: Vec<String> =
        serde_json::from_value(observed["selected_services"].clone()).map_err(|_| REFUSED)?;
    let mut before = parent.inputs.clone();
    before.profiles.clear();
    before.services.clear();
    let retained = ComposeSession::new_generation(docker, &binding, before.clone())?;
    retained.require_paused_project()?;
    let hosting = load(state.inspection())?.ok_or(REFUSED)?;
    let (runtime_preview, _) = preview.for_runtime(&hosting, retained.model())?;
    candidate.profiles.clear();
    candidate.services = services.clone();
    let forward = ComposeSession::new_external_origin_rehearsal(
        docker,
        &binding,
        candidate,
        &runtime_preview,
    )?;
    let intent = serde_json::to_vec(&Intent {
        schema: "elevenid.installer-external-origin-rehearsal-intent/v1".into(),
        parent_sha256: session_digest(&parent)?,
        runtime_plan_sha256: expected_runtime.into(),
        services: services.clone(),
    })
    .map_err(|_| REFUSED)?;
    crate::installer_operator_upgrade::persist(&mut state, installation, INTENT, &intent)?;
    let created = forward.create_generation_replacements(
        &mut state,
        "external-origin-rehearsal-create",
        GenerationOperation::Activate,
    )?;
    before.services = services.clone();
    before.prior = Some(created);
    let rollback = ComposeSession::new_generation(docker, &binding, before)?;
    let restored = rollback.create_generation_replacements(
        &mut state,
        "external-origin-rehearsal-rollback",
        GenerationOperation::Activate,
    )?;
    let mut inputs = parent.inputs.clone();
    inputs.prior = Some(restored);
    inputs.services.clear();
    let session = ComposeSession::new_generation(docker, &binding, inputs.clone())?;
    session.require_paused_project()?;
    require(session.model() == &parent.model)?;
    let receipt = session.checkpoint_generation_baseline(
        &mut state,
        CHECKPOINT,
        &services.iter().cloned().collect(),
    )?;
    let checkpoint = state.read_evidence(&checkpoint_name())?.ok_or(REFUSED)?;
    require(
        serde_json::to_value(&receipt).map_err(|_| REFUSED)?
            == decode_evidence::<Value>(&checkpoint)?,
    )?;
    let complete = serde_json::to_vec(&Complete {
        schema: "elevenid.installer-external-origin-rehearsal-rollback/v2".into(),
        intent_sha256: digest(&intent),
        checkpoint_sha256: digest(&checkpoint),
        session: None,
    })
    .map_err(|_| REFUSED)?;
    crate::installer_operator_upgrade::persist(&mut state, installation, COMPLETE, &complete)?;
    Ok(json!({
        "schema": "elevenid.installer-external-origin-rehearsal-result/v1",
        "runtime_plan_sha256": expected_runtime,
        "rollback_evidence_sha256": digest(&complete),
        "recreated_services": services,
        "paused": true,
    }))
}

pub(crate) fn extend_session(
    view: &LockedInspection,
    installation: &Path,
    parent: SavedSession,
) -> Result<SavedSession> {
    let Some(raw_intent) = view.diagnostic_record(INTENT, true)? else {
        require(view.diagnostic_record(COMPLETE, true)?.is_none())?;
        return Ok(parent);
    };
    let complete: Complete = decode_evidence(
        &view
            .diagnostic_record(COMPLETE, true)?
            .ok_or("external-origin rehearsal is incomplete; keep the fixture paused")?,
    )?;
    let intent: Intent = decode(&raw_intent)?;
    let runtime = view.read_evidence(&format!(
        "external-origin-{}-runtime-plan.json",
        intent.parent_sha256,
    ))?;
    let runtime_plan: Value = decode(&runtime)?;
    require(
        runtime_plan["schema"] == "elevenid.installer-external-origin-runtime-plan/v1"
            && digest(&runtime) == intent.runtime_plan_sha256
            && runtime_plan["runtime"]["selected_services"] == json!(&intent.services),
    )?;
    let checkpoint = view.read_evidence(&checkpoint_name())?;
    let receipt = decode_evidence(&checkpoint)?;
    let mut expected = parent.inputs.clone();
    expected.services.clear();
    expected.prior = Some(receipt);
    let result = SavedSession {
        receipt: expected.prior.clone().ok_or(REFUSED)?,
        inputs: expected,
        ..parent.clone()
    };
    let terminal_matches = match (complete.schema.as_str(), complete.session) {
        ("elevenid.installer-external-origin-rehearsal-rollback/v2", None) => true,
        ("elevenid.installer-external-origin-rehearsal-rollback/v1", Some(session)) => {
            serde_json::to_value(session).map_err(|_| REFUSED)?
                == serde_json::to_value(&result).map_err(|_| REFUSED)?
        }
        _ => false,
    };
    let before = parent.receipt.resources.as_ref().ok_or(REFUSED)?;
    let after = result.receipt.resources.as_ref().ok_or(REFUSED)?;
    let selected: BTreeSet<_> = intent.services.into_iter().collect();
    require(
        intent.schema == "elevenid.installer-external-origin-rehearsal-intent/v1"
            && intent.parent_sha256 == session_digest(&parent)?
            && terminal_matches
            && complete.intent_sha256 == digest(&raw_intent)
            && complete.checkpoint_sha256 == digest(&checkpoint)
            && result.receipt.command_succeeded
            && result.receipt.observation_validated
            && result.receipt.client_exit_code == Some(0)
            && result.receipt.engine_id == parent.receipt.engine_id
            && result.receipt.project == parent.receipt.project
            && result.receipt.configuration_sha256 == parent.configuration_sha256
            && before.networks == after.networks
            && before.volumes == after.volumes
            && before.containers.keys().eq(after.containers.keys())
            && selected.contains("auth")
            && selected.contains("gateway")
            && before.containers.iter().all(|(role, old)| {
                let new = &after.containers[role];
                if selected.contains(role) {
                    !old.setup
                        && !new.setup
                        && old.id != new.id
                        && old.image == new.image
                        && old.config_hash == new.config_hash
                        && old.service == new.service
                } else {
                    old == new
                }
            }),
    )?;
    installer_compose::verify_input_files(installation, &result.receipt.input_files)?;
    view.require_unchanged()?;
    Ok(result)
}
