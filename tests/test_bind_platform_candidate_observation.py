"""Exercise evidence binding with synthetic checkout and observation records."""
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bind_platform_candidate_observation as evidence


def put(path, value):
    data = json.dumps(value).encode()
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir(mode=0o700)
    product = {"source_sha": "a" * 40, "release_tag": "v1.1.292", "inventory_sha256": "b" * 64}
    inputs_sha = put(assets_dir / evidence.RECEIPT, product)
    candidate = evidence.Candidate("v0.1.4", "c" * 40, 98, 2, inputs_sha, "d" * 64)
    assets = {name: (1, "sha256:" + "e" * 64) for name in candidate.asset_limits}
    monkeypatch.setattr(evidence, "verify_tools", lambda gh, cosign: None)
    monkeypatch.setattr(evidence, "staged_assets", lambda *args: assets)
    acquired = {
        "schema": evidence.ACQUISITION_SCHEMA, "phase": "staged", "repository": evidence.REPOSITORY,
        "source_sha": candidate.source, "release_tag": candidate.tag, "run_id": candidate.run,
        "run_attempt": candidate.attempt, "inventory_version": candidate.inventory_version,
        "operator_inventory_sha256": candidate.inventory_sha, "product_inputs_sha256": candidate.inputs_sha,
        "origin": {"artifact_id": 29, "archive_bytes": 123, "archive_digest": "sha256:" + "f" * 64},
        "assets": {name: {"bytes": size, "digest": digest} for name, (size, digest) in assets.items()},
    }
    observed = {
        "schema": evidence.OBSERVATION_SCHEMA, "phase": "provisioning",
        "installation_id": "11111111-2222-4333-8444-555555555555", "installation_revision": 6,
        "engine_id": "engine-01234",
        "platform": {
            "source_sha": candidate.source, "release_tag": candidate.tag, "run_id": candidate.run,
            "run_attempt": candidate.attempt, "inventory_sha256": candidate.inventory_sha,
            "product_inputs_sha256": candidate.inputs_sha, "operator_sha256": "e" * 64,
        },
        "product": {**product, "inventory_sha256": "sha256:" + product["inventory_sha256"]},
        "retained_selection_sha256": "1" * 64, "bundle_validation_sha256": "2" * 64,
        "runtime_preflight_sha256": "3" * 64, "installation_ready": False, "live_runtime_checked": False,
    }
    return acquired, observed, candidate, tmp_path


def bind(inputs, *, phase="staged", observation_sha=None, check_origin=False):
    acquired, observed, candidate, directory = inputs
    acquisition_hash = put(directory / "acquisition.json", acquired)
    observation = directory / "observation.json"
    actual_observation_hash = put(observation, observed)
    return evidence.bind(
        phase=phase, acquisition=directory, acquisition_sha=acquisition_hash,
        observation=observation, observation_sha=observation_sha or actual_observation_hash,
        candidate=candidate, gh=directory / "gh", cosign=directory / "cosign",
        check_origin=check_origin, token="test-token",
    )


@pytest.mark.parametrize("phase", ["staged", "published"])
def test_binds_same_candidate_and_unqualified_checkpoint(inputs, phase):
    acquired, observed, _, directory = inputs
    if phase == "published":
        acquired["phase"] = phase
        acquired["origin"] = {"release_id": 80, "immutable": True, "anonymous": True}
    result = bind(inputs, phase=phase)
    assert result["phase"] == phase
    assert result["platform"] == observed["platform"] and result["product"] == observed["product"]
    assert result["observation_sha256"] == hashlib.sha256((directory / "observation.json").read_bytes()).hexdigest()
    assert result["installation_ready"] is False and result["live_runtime_checked"] is False


@pytest.mark.parametrize(("record", "field", "value"), [
    ("acquired", "phase", "published"),
    ("acquired", "origin", {"release_id": 80, "immutable": True, "anonymous": True}),
    ("acquired", "run_id", True),
    ("acquired", "assets", {}),
    ("observed", "installation_ready", True),
    ("observed", "live_runtime_checked", True),
    ("observed", "phase", "ready"),
    ("observed", "engine_id", "other/engine"),
    ("platform", "operator_sha256", "f" * 64),
    ("platform", "inventory_sha256", "f" * 64),
    ("product", "inventory_sha256", "sha256:" + "f" * 64),
])
def test_refuses_mismatched_or_overclaimed_record(inputs, record, field, value):
    acquired, observed, _, _ = inputs
    records = {"acquired": acquired, "observed": observed,
               "platform": observed["platform"], "product": observed["product"]}
    records[record][field] = value
    with pytest.raises(ValueError):
        bind(inputs)


@pytest.mark.parametrize("phase", ["staged", "published"])
def test_dual_candidate_observation_binds_the_running_amd64_member(inputs, monkeypatch, phase):
    acquired, observed, candidate, directory = inputs
    selected = evidence.Candidate(candidate.tag, candidate.source, candidate.run,
                                  candidate.attempt, candidate.inputs_sha, candidate.inventory_sha,
                                  inventory_version=2)
    assets = {name: (1, "sha256:" + "e" * 64) for name in selected.asset_limits}
    peer = "marty-deploy-linux-arm64"
    assets[peer] = (1, "sha256:" + "9" * 64)
    monkeypatch.setattr(evidence, "staged_assets", lambda *args: assets)
    acquired.update(phase=phase, inventory_version=2,
                    assets={name: {"bytes": size, "digest": digest}
                            for name, (size, digest) in assets.items()})
    if phase == "published":
        acquired["origin"] = {"release_id": 80, "immutable": True, "anonymous": True}
    result = bind((acquired, observed, selected, directory), phase=phase)
    assert result["platform"]["operator_sha256"] == assets[evidence.OPERATOR][1][7:]
    assert result["installation_ready"] is False and result["live_runtime_checked"] is False
    observed["platform"]["operator_sha256"] = assets[peer][1][7:]
    with pytest.raises(ValueError, match="retained observation differs"):
        bind((acquired, observed, selected, directory), phase=phase)


def test_refuses_unselected_operator_observation_bytes(inputs):
    with pytest.raises(ValueError, match="selected digest"):
        bind(inputs, observation_sha="0" * 64)


def test_refuses_changed_authenticated_product_receipt(inputs):
    _, _, _, directory = inputs
    put(directory / "assets" / evidence.RECEIPT, {"source_sha": "0" * 40})
    with pytest.raises(ValueError, match="selected digest"):
        bind(inputs)


def test_current_staged_origin_matches_authoritative_artifact(inputs, monkeypatch):
    acquired, _, selected, _ = inputs
    origin = acquired["origin"].copy()

    def metadata(client, candidate):
        assert client.token == "test-token" and candidate == selected
        return {"id": origin["artifact_id"], "size_in_bytes": origin["archive_bytes"],
                "digest": origin["archive_digest"]}

    monkeypatch.setattr(evidence, "candidate_artifact_metadata", metadata)
    assert bind(inputs, check_origin=True)["phase"] == "staged"
    acquired["origin"]["artifact_id"] += 1
    with pytest.raises(ValueError, match="current Actions artifact metadata"):
        bind(inputs, check_origin=True)


def test_current_published_origin_matches_immutable_asset_metadata(inputs, monkeypatch):
    acquired, _, selected, _ = inputs
    acquired["phase"] = "published"
    acquired["origin"] = {"release_id": 80, "immutable": True, "anonymous": True}
    origin = acquired["origin"].copy()
    assets = {name: (entry["bytes"], entry["digest"]) for name, entry in acquired["assets"].items()}
    observed = assets.copy()

    def listing(client, candidate):
        assert isinstance(client, evidence.AnonymousGithub) and candidate == selected
        return origin, observed

    monkeypatch.setattr(evidence, "published_assets", listing)
    assert bind(inputs, phase="published", check_origin=True)["phase"] == "published"
    observed[evidence.OPERATOR] = (1, "sha256:" + "0" * 64)
    with pytest.raises(ValueError, match="current immutable release"):
        bind(inputs, phase="published", check_origin=True)
