"""Exercise the closed staging boundary with synthetic payloads."""

import hashlib
import json
import stat
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import stage_operator_product_inputs as operator_inputs


def artifact(directory, *, bad_member=None, bootstrap=False):
    archive = directory / operator_inputs.BUNDLE
    with zipfile.ZipFile(archive, "w") as bundle:
        paths = (*operator_inputs.INPUT_PATHS, operator_inputs.BOOTSTRAP_REQUIRED) if bootstrap else operator_inputs.INPUT_PATHS
        for name in paths:
            member = zipfile.ZipInfo(operator_inputs.BUNDLE_PREFIX + name)
            member.create_system = 3
            mode = stat.S_IFLNK if name == bad_member else stat.S_IFREG
            member.external_attr = (mode | 0o644) << 16
            bundle.writestr(member, name.encode())
        bundle.writestr("unselected", b"never materialized")
    return {
        "name": archive.name,
        "size": archive.stat().st_size,
        "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
    }


@pytest.mark.parametrize("bootstrap", [False, True])
def test_stage_preserves_exact_inputs_and_original_release_identity(tmp_path, monkeypatch, bootstrap):
    directory = tmp_path / "signed"
    directory.mkdir()
    archive = artifact(directory, bootstrap=bootstrap)
    inventory = {
        "repository": "ElevenID/marty-ui",
        "source_sha": "a" * 40,
        "release_tag": "v1.2.3",
        "build_run_id": 42,
        "build_run_attempt": 2,
        "artifacts": [archive],
    }
    (directory / operator_inputs.INVENTORY).write_text(json.dumps(inventory), encoding="utf-8")
    selection = dict(source_sha="a" * 40, tag="v1.2.3", run_id=42, run_attempt=2,
                     gh=tmp_path / "gh", cosign=tmp_path / "cosign")

    def verify(found_directory, **selected):
        assert found_directory == directory
        assert selected == {**selection, "producer_repository": "ElevenID/marty-ui"}
        return inventory

    monkeypatch.setattr(operator_inputs, "verify_release", verify)
    output = tmp_path / "staged"
    receipt = operator_inputs.stage_inputs(directory, output, **selection)
    assert receipt == json.loads((output / operator_inputs.RECEIPT).read_bytes())
    assert receipt["producer_repository"] == inventory["repository"]
    assert receipt["bundle_sha256"] == archive["sha256"]
    expected_paths = set(operator_inputs.INPUT_PATHS)
    if bootstrap:
        expected_paths.add(operator_inputs.BOOTSTRAP_REQUIRED)
    assert receipt["schema"] == "elevenid.operator-product-inputs/v1"
    assert {entry["path"] for entry in receipt["inputs"]} == expected_paths
    for entry in receipt["inputs"]:
        assert (output / entry["path"]).read_bytes() == entry["path"].encode()
    assert not (output / "unselected").exists()
    with pytest.raises(FileExistsError):
        operator_inputs.stage_inputs(directory, output, **selection)


@pytest.mark.parametrize("bootstrap", [False, True])
def test_independent_product_stage_binds_its_inventory_and_receipt_version(tmp_path, monkeypatch, bootstrap):
    directory = tmp_path / "signed"
    directory.mkdir()
    inventory = {
        "repository": "ElevenID/application", "source_sha": "a" * 40,
        "release_tag": "v1.2.3", "build_run_id": 42, "build_run_attempt": 2,
        "artifacts": [artifact(directory, bootstrap=bootstrap)],
    }
    product_inventory = directory / operator_inputs.PRODUCT_INVENTORY
    product_inventory.write_text(json.dumps(inventory), encoding="utf-8")
    selection = dict(source_sha="a" * 40, tag="v1.2.3", run_id=42, run_attempt=2,
                     gh=tmp_path / "gh", cosign=tmp_path / "cosign",
                     producer_repository="ElevenID/application")

    def verify(found_directory, **selected):
        assert found_directory == directory
        assert selected == selection
        return inventory

    monkeypatch.setattr(operator_inputs, "verify_product_release", verify)
    output = tmp_path / "staged"
    receipt = operator_inputs.stage_inputs(directory, output, **selection, product_inventory=True)
    assert receipt["schema"] == "elevenid.operator-product-inputs/v2"
    assert receipt["inventory_sha256"] == hashlib.sha256(product_inventory.read_bytes()).hexdigest()
    assert receipt["producer_repository"] == "ElevenID/application"
    assert receipt == json.loads((output / operator_inputs.RECEIPT).read_bytes())
    assert (output / operator_inputs.BOOTSTRAP_REQUIRED).exists() == bootstrap
    historical_output = tmp_path / "preserved"
    preserved = operator_inputs.stage_inputs(
        directory, historical_output, **selection, product_inventory=True, include_bootstrap_contract=False,
    )
    assert preserved["schema"] == receipt["schema"]
    assert [entry["path"] for entry in preserved["inputs"]] == list(operator_inputs.INPUT_PATHS)
    assert not (historical_output / operator_inputs.BOOTSTRAP_REQUIRED).exists()


def test_bundle_digest_and_member_type_are_checked_again(tmp_path):
    expected = artifact(tmp_path, bad_member=operator_inputs.INPUT_PATHS[0])
    archive = tmp_path / operator_inputs.BUNDLE
    with pytest.raises(ValueError, match="digest differs"):
        operator_inputs.read_bundle_inputs(archive, {**expected, "sha256": "0" * 64})
    with pytest.raises(ValueError, match="invalid operator input member"):
        operator_inputs.read_bundle_inputs(archive, expected)

@pytest.mark.parametrize("bootstrap", [False, True])
def test_nightly_staging_requires_the_signed_bootstrap_member(tmp_path, monkeypatch, bootstrap):
    archive = artifact(tmp_path, bootstrap=bootstrap)
    tag = "v1.2.3-nightly.20261202.1"
    selection = dict(source_sha="a" * 40, tag=tag, run_id=42, run_attempt=2,
                     gh=tmp_path / "gh", cosign=tmp_path / "cosign")
    inventory = {
        "repository": "ElevenID/marty-ui", "source_sha": selection["source_sha"],
        "release_tag": tag, "build_run_id": 42, "build_run_attempt": 2,
        "artifacts": [archive],
    }
    (tmp_path / operator_inputs.INVENTORY).write_text(json.dumps(inventory), encoding="utf-8")

    def verify_nightly(directory, **selected):
        assert directory == tmp_path
        assert selected == {**selection, "producer_repository": "ElevenID/marty-ui"}
        return inventory

    monkeypatch.setattr(operator_inputs, "verify_nightly_release", verify_nightly)
    output = tmp_path / "staged"
    if not bootstrap:
        with pytest.raises(ValueError, match="lacks the required operator inputs"):
            operator_inputs.stage_nightly_bootstrap_inputs(tmp_path, output, **selection)
        assert not output.exists()
        return
    receipt = operator_inputs.stage_nightly_bootstrap_inputs(tmp_path, output, **selection)
    assert receipt["schema"] == "elevenid.operator-product-inputs/v1"
    assert receipt["release_tag"] == tag
    assert operator_inputs.BOOTSTRAP_REQUIRED in {entry["path"] for entry in receipt["inputs"]}
    assert (output / operator_inputs.BOOTSTRAP_REQUIRED).read_bytes() == operator_inputs.BOOTSTRAP_REQUIRED.encode()
