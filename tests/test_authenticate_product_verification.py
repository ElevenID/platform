"""Security boundaries for hosted independent-product report intake."""

import importlib.util
import io
import json
import sys
import tarfile
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location(
    "authenticate_product_verification",
    ROOT / "scripts/authenticate_product_verification.py",
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def run(workflow=MODULE.VERIFIER_WORKFLOW):
    return {
        "id": 4001,
        "repository": {"full_name": MODULE.LEGACY_PRODUCT_REPOSITORY, "id": 1140864197},
        "head_repository": {"id": 1140864197},
        "path": workflow,
        "head_branch": "main",
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "run_attempt": 1,
        "head_sha": "a" * 40,
    }


def artifact():
    return {
        "id": 55,
        "name": "expected",
        "expired": False,
        "digest": "sha256:" + "b" * 64,
        "workflow_run": {
            "id": 4001,
            "repository_id": 1140864197,
            "head_repository_id": 1140864197,
            "head_sha": "a" * 40,
            "head_branch": "main",
        },
    }


def test_run_rejects_successful_foreign_or_non_main_workflow():
    with mock.patch.object(MODULE, "api", return_value=run()):
        assert MODULE.exact_run("4001", MODULE.VERIFIER_WORKFLOW)["id"] == 4001
    for change in (
        {"head_branch": "feature"},
        {"path": MODULE.PRODUCER_WORKFLOW},
        {"repository": {"full_name": "someone/else"}},
        {"conclusion": "failure"},
        {"head_repository": {"id": 1459542519}},
        {"repository": {"full_name": MODULE.LEGACY_PRODUCT_REPOSITORY, "id": 1459542519}},
    ):
        with mock.patch.object(MODULE, "api", return_value={**run(), **change}):
            with pytest.raises(ValueError):
                MODULE.exact_run("4001", MODULE.VERIFIER_WORKFLOW)


def test_renamed_actions_repository_can_return_historical_signer_run():
    renamed = {**run(), "repository": {"full_name": "ElevenID/application", "id": 1140864197}}
    with mock.patch.object(MODULE, "api", return_value=renamed):
        assert MODULE.exact_run("4001", MODULE.VERIFIER_WORKFLOW) == renamed
        assert MODULE.exact_run("4001", MODULE.VERIFIER_WORKFLOW,
                                signed_repository="ElevenID/application") == renamed
    with mock.patch.object(MODULE, "api", return_value=run()):
        with pytest.raises(ValueError):
            MODULE.exact_run("4001", MODULE.VERIFIER_WORKFLOW,
                             signed_repository="ElevenID/application")


def test_artifact_requires_same_run_source_and_exact_name():
    with mock.patch.object(MODULE, "api", return_value={"artifacts": [artifact()]}):
        assert MODULE.exact_artifact(run(), "expected")["id"] == 55
        with pytest.raises(ValueError):
            MODULE.exact_artifact(run(), "other")
    changed = artifact()
    changed["workflow_run"]["head_sha"] = "c" * 40
    with mock.patch.object(MODULE, "api", return_value={"artifacts": [changed]}):
        with pytest.raises(ValueError):
            MODULE.exact_artifact(run(), "expected")


@pytest.mark.parametrize("repository", ["ElevenID/marty-ui", "ElevenID/application"])
def test_signed_subject_rejects_different_verifier_invocation(tmp_path, repository):
    path = tmp_path / "verification.json"
    path.write_bytes(b"exact report\n")
    digest = MODULE.hashlib.sha256(path.read_bytes()).hexdigest()
    certificate = {
        "runInvocationURI": f"https://github.com/{repository}/actions/runs/4001/attempts/1",
        "subjectAlternativeName": (
            f"https://github.com/{repository}/"
            ".github/workflows/product-verification.yml@refs/heads/main"
        ),
        "githubWorkflowSHA": "a" * 40,
        "githubWorkflowRepository": repository,
        "githubWorkflowRef": "refs/heads/main",
        "runnerEnvironment": "github-hosted",
    }
    if repository == "ElevenID/application":
        certificate["sourceRepositoryURI"] = f"https://github.com/{repository}"
        certificate["sourceRepositoryIdentifier"] = "1140864197"
    item = {
        "verificationResult": {
            "signature": {"certificate": certificate},
            "statement": {
                "subject": [{"name": path.name, "digest": {"sha256": digest}}]
            },
        }
    }
    with mock.patch.object(MODULE, "gh", return_value=json.dumps([item]).encode()):
        assert MODULE.signed_subject(path, run(), verifier_repository=repository) == "sha256:" + digest
        wrong_run = {**run(), "id": 4002}
        with pytest.raises(ValueError):
            MODULE.signed_subject(path, wrong_run, verifier_repository=repository)
        path.write_bytes(b"tampered report\n")
        with pytest.raises(ValueError):
            MODULE.signed_subject(path, run(), verifier_repository=repository)

    if repository == "ElevenID/application":
        path.write_bytes(b"exact report\n")
        certificate["sourceRepositoryIdentifier"] = "1459542519"
        with mock.patch.object(MODULE, "gh", return_value=json.dumps([item]).encode()):
            with pytest.raises(ValueError):
                MODULE.signed_subject(path, run(), verifier_repository=repository)


def test_linux_report_requires_matching_platform_and_signed_detail():
    artifact = {"id": 53, "digest": "sha256:" + "a" * 64}
    payload = {"result": "pass", "file_count": 5}
    body = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode()
    detail = {
        "schema": "marty.product-artifact-verification-detail/v2",
        "producer_artifact_id": "53",
        "producer_artifact_digest": artifact["digest"],
        "platform": "linux/amd64",
        "payload": payload,
        "payload_report_sha256": "sha256:" + MODULE.hashlib.sha256(body).hexdigest(),
    }
    MODULE.verify_report_detail(MODULE.LINUX_REPORT, detail, artifact)
    for key, wrong in (
        ("schema", "marty.product-artifact-verification-detail/v1"),
        ("platform", "linux/arm64"),
        ("producer_artifact_id", "54"),
        ("payload", {**payload, "file_count": 6}),
    ):
        with pytest.raises(ValueError):
            MODULE.verify_report_detail(MODULE.LINUX_REPORT, {**detail, key: wrong}, artifact)
    MODULE.verify_report_detail(MODULE.LEGACY_REPORT, {
        "schema": "marty.product-artifact-verification-detail/v1",
        "producer_artifact_id": "53",
        "producer_artifact_digest": artifact["digest"],
    }, artifact)
    with pytest.raises(ValueError):
        MODULE.verify_report_detail(MODULE.LEGACY_REPORT, detail, artifact)


def test_archive_manifest_read_does_not_extract_other_entries(tmp_path):
    archive = tmp_path / "candidate.tar.gz"
    with tarfile.open(archive, "w:gz") as target:
        manifest = b'{"product":"marty-server"}'
        entry = tarfile.TarInfo("product-package.json")
        entry.size = len(manifest)
        target.addfile(entry, io.BytesIO(manifest))
        other = tarfile.TarInfo("../../escape")
        other.size = 5
        target.addfile(other, io.BytesIO(b"never"))
    result = MODULE.package_from_archive(archive, tmp_path / "manifest.json")
    assert result.read_bytes() == manifest
    assert not (tmp_path.parent / "escape").exists()
