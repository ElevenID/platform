"""Check asset binding independently of the real cryptographic verifier."""
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_stable_installer as stable


@pytest.fixture
def stage(tmp_path):
    tmp_path.chmod(0o700)
    source = "a" * 40
    images = {"gateway": "example/gateway@sha256:" + "b" * 64}
    plugin = "example/openbao@sha256:" + "c" * 64
    lock = {"schema": "marty.selfhost-image-lock/v1", "release": "marty-ui@1.2.3",
            "services": images, "openbao_didcomm_image": plugin}
    entries = []
    for name in stable.ARTIFACT_LIMITS:
        content = json.dumps(lock).encode() if name.endswith("images.json") else name.encode()
        (tmp_path / name).write_bytes(content)
        entries.append({"name": name, "size": len(content),
                        "sha256": hashlib.sha256(content).hexdigest()})
    inventory = {"schema": "elevenid.installer-inventory/v1", "repository": stable.REPOSITORY,
                 "source_sha": source, "release_tag": "v1.2.3", "platform": "linux/amd64",
                 "build_run_id": 42, "build_run_attempt": 2, "artifacts": entries,
                 "images": {**images, "openbao_didcomm_image": plugin}}
    (tmp_path / stable.INVENTORY).write_text(json.dumps(inventory), encoding="utf-8")
    for name in (stable.INVENTORY, *stable.ARTIFACT_LIMITS):
        for suffix in (".provenance.jsonl", ".sigstore.json"):
            (tmp_path / (name + suffix)).write_bytes(b"synthetic proof")
    args = dict(source_sha=source, tag="v1.2.3", run_id=42, run_attempt=2,
                gh=tmp_path / "gh", cosign=tmp_path / "cosign")
    return tmp_path, inventory, args


def test_every_asset_including_inventory_requires_the_original_producer(stage, monkeypatch):
    directory, inventory, args = stage
    calls = []
    monkeypatch.setattr(stable, "verify_subject", lambda subject, proof, **kw: calls.append((subject, proof, kw)))
    assert stable.verify_release(directory, **args) == inventory
    assert [subject.name for subject, _, _ in calls] == [stable.INVENTORY, *stable.ARTIFACT_LIMITS]
    for subject, proof, options in calls:
        assert proof.name == subject.name + ".provenance.jsonl"
        assert options == {**{key: value for key, value in args.items() if key != "tag"},
                           "workflow": stable.WORKFLOW,
                           "producer_repository": stable.REPOSITORY,
                           "signature_bundle": directory / (subject.name + ".sigstore.json")}


def test_renamed_inventory_must_match_the_independently_selected_producer(stage, monkeypatch):
    directory, inventory, args = stage
    renamed = "ElevenID/application"
    calls = []
    monkeypatch.setattr(stable, "verify_subject", lambda *_args, **kw: calls.append(kw))
    with pytest.raises(ValueError, match="inventory identity"):
        stable.verify_release(directory, **args, producer_repository=renamed)
    inventory["repository"] = renamed
    (directory / stable.INVENTORY).write_text(json.dumps(inventory), encoding="utf-8")
    with pytest.raises(ValueError, match="inventory identity"):
        stable.verify_release(directory, **args)
    assert calls == []
    assert stable.verify_release(directory, **args, producer_repository=renamed) == inventory
    assert len(calls) == 5
    assert all(options["producer_repository"] == renamed for options in calls)


@pytest.mark.parametrize("fault", ["digest", "attempt", "duplicate", "image", "signature"])
def test_missing_or_inconsistent_staged_evidence_is_refused(stage, monkeypatch, fault):
    directory, inventory, args = stage
    path = directory / stable.INVENTORY
    monkeypatch.setattr(stable, "verify_subject", lambda *_args, **_kwargs: None)
    if fault == "digest":
        asset = directory / "install.sh"
        asset.write_bytes(b"X" + asset.read_bytes()[1:])
    elif fault == "attempt":
        args["run_attempt"] = 3
    elif fault == "duplicate":
        inventory["artifacts"][1] = inventory["artifacts"][0]
        path.write_text(json.dumps(inventory), encoding="utf-8")
    elif fault == "image":
        inventory["images"]["gateway"] += "0"
        path.write_text(json.dumps(inventory), encoding="utf-8")
    else:
        (directory / "install.sh.sigstore.json").unlink()
    with pytest.raises(ValueError):
        stable.verify_release(directory, **args)
