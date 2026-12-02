"""Exercise publication with fixture proofs and an in-memory public origin."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import publish_platform_admission as publisher
from test_publish_platform_candidate import ReleaseClient, publisher as release_publisher


class Client(ReleaseClient):
    def __init__(self, publication, inventory):
        super().__init__(publication)
        self.publication = publication
        self.inventory = inventory
        identities = {"id": publisher.REPOSITORY_ID, "full_name": publisher.REPOSITORY}
        self.run = {"id": publication.run, "run_attempt": publication.attempt, "path": publisher.WORKFLOW,
                    "head_sha": publication.source, "head_branch": "main", "event": "workflow_dispatch",
                    "status": "completed", "conclusion": "success", "repository": identities,
                    "head_repository": identities}
        self.archive = {"name": publication.artifact_name, "id": 3, "expired": False, "size_in_bytes": 100,
                        "digest": "sha256:" + "d" * 64, "workflow_run": {
                            "id": publication.run, "head_sha": publication.source, "head_branch": "main",
                            "repository_id": publisher.REPOSITORY_ID, "head_repository_id": publisher.REPOSITORY_ID,
                        }}
        self.operator_release = {"tag_name": publication.platform_tag, "draft": False, "prerelease": True,
                                 "immutable": True, "assets": [{"name": publisher.INVENTORY, "state": "uploaded",
                                                                "size": len(inventory),
                                                                "digest": f"sha256:{publication.inventory_sha}"}]}

    def request(self, path, **kwargs):
        if path.endswith(f"/actions/runs/{self.publication.run}/attempts/{self.publication.attempt}"):
            return self.run
        if "/artifacts?" in path:
            return {"total_count": 1, "artifacts": [self.archive]}
        if path.endswith(f"/releases/tags/{self.publication.platform_tag}"):
            return self.operator_release
        return super().request(path, **kwargs)


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    directory = tmp_path / "assets"
    directory.mkdir(mode=0o700)
    inventory = b'{"repository":"ElevenID/platform","release_tag":"v0.1.6"}'
    inventory_sha = hashlib.sha256(inventory).hexdigest()
    record = {"schema": "elevenid.platform-installer-admission/v1", "repository": publisher.REPOSITORY,
              "platform": "linux/amd64", "status": "accepted",
              "operator_inventory_sha256": inventory_sha, "product_admission_sha256": "c" * 64,
              "promotion_source_sha": "e" * 40, "promotion_run_id": 43, "promotion_run_attempt": 2,
              "acceptance": {"staged": {"sha256": "a" * 64, "run_id": 10, "run_attempt": 1},
                             "published": {"sha256": "b" * 64, "run_id": 11, "run_attempt": 1}}}
    subject = directory / publisher.OUTPUT
    subject.write_bytes(json.dumps(record).encode())
    for suffix in publisher.PROOFS:
        (directory / (publisher.OUTPUT + suffix)).write_bytes(b"proof fixture")
    publication = publisher.AdmissionPublication("v0.1.6", "e" * 40, 43, 2, publisher.digest(subject),
                                                 inventory_sha, "c" * 64)
    client = Client(publication, inventory)
    reads = []

    def coordinate(url, output, size, home):
        assert url.endswith(f"/v0.1.6/{publisher.INVENTORY}") and size == len(inventory)
        output.write_bytes(inventory)

    def public(url, output, maximum, home, run):
        base = "https://github.com/ElevenID/platform/releases/download/installer-admission-v0.1.6/"
        assert url.startswith(base)
        name = url.removeprefix(base)
        assert name in publisher.ASSETS
        data = (directory / name).read_bytes()
        assert maximum == len(data)
        reads.append(name)
        output.write_bytes(data)

    monkeypatch.setattr(publisher, "verify_tools", lambda *args: None)
    monkeypatch.setattr(publisher, "verify_subject", lambda *args, **kwargs: None)
    monkeypatch.setattr(publisher, "anonymous_download", coordinate)
    monkeypatch.setattr(release_publisher, "anonymous_download", public)
    return {"client": client, "directory": directory, "publication": publication, "artifact_id": 3,
            "gh": tmp_path / "gh", "cosign": tmp_path / "cosign"}, reads


def test_publishes_only_the_immutable_admission_coordinate_and_reads_back_on_retry(inputs):
    options, reads = inputs
    client = options["client"]
    result = publisher.publish(**options)
    assert result["release_tag"] == "installer-admission-v0.1.6"
    assert result["anonymous_readback_verified"] is True
    assert client.release["immutable"] and len(client.release["assets"]) == 3
    assert client.operator_release["tag_name"] == "v0.1.6"
    client.mutations.clear()
    assert publisher.publish(**options) == result
    assert client.mutations == []
    assert reads == list(publisher.ASSETS) * 2


def test_resumes_exact_draft_after_policy_recovers(inputs):
    options, _ = inputs
    client = options["client"]
    client.disable_after_upload = True
    with pytest.raises(ValueError, match="enable immutable releases"):
        publisher.publish(**options)
    assert client.release["draft"] and len(client.release["assets"]) == 3
    client.enabled = True
    client.disable_after_upload = False
    client.mutations.clear()
    publisher.publish(**options)
    assert client.mutations == [("PATCH", f"{publisher.REPO}/releases/5")]


@pytest.mark.parametrize("fault", ["wrong-inventory", "wrong-admission", "mutable-operator", "wrong-coordinate", "wrong-artifact", "extra-file"])
def test_refuses_a_changed_pair_or_archive_before_any_mutation(inputs, fault):
    options, reads = inputs
    client = options["client"]
    if fault == "wrong-inventory":
        client.operator_release["assets"][0]["digest"] = "sha256:" + "0" * 64
    elif fault == "wrong-admission":
        options["publication"] = replace(options["publication"], product_admission_sha="0" * 64)
    elif fault == "mutable-operator":
        client.operator_release["immutable"] = False
    elif fault == "wrong-coordinate":
        client.operator_release["tag_name"] = "v0.1.7"
    elif fault == "wrong-artifact":
        client.archive["workflow_run"]["head_repository_id"] = 99
    else:
        (options["directory"] / "extra").write_text("unexpected")
    with pytest.raises(ValueError):
        publisher.publish(**options)
    assert not client.mutations and not reads


def test_readback_failure_can_retry_without_mutation(inputs, monkeypatch):
    options, reads = inputs
    client = options["client"]
    successful_read = release_publisher.anonymous_download

    def report_failure(url, output, maximum, home, run):
        output.write_bytes(b"unexpected anonymous bytes")

    monkeypatch.setattr(release_publisher, "anonymous_download", report_failure)
    with pytest.raises(ValueError, match="anonymous candidate asset differs"):
        publisher.publish(**options)
    assert client.release["immutable"] and not reads
    client.mutations.clear()
    monkeypatch.setattr(release_publisher, "anonymous_download", successful_read)
    assert publisher.publish(**options)["anonymous_readback_verified"]
    assert not client.mutations and reads == list(publisher.ASSETS)
