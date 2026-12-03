"""Exercise the publisher transaction with an in-memory GitHub API."""
from copy import deepcopy
from dataclasses import replace
import hashlib
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import publish_platform_candidate as publisher


CANDIDATE = publisher.Candidate("v1.2.3", "a" * 40, 65, 2, "b" * 64, "c" * 64)


@pytest.mark.parametrize("version, name", [
    (1, "platform-operator-candidate-65-2"),
    (2, "platform-operator-dual-candidate-65-2"),
])
def test_select_artifact_binds_metadata_to_exact_attempt(version, name):
    candidate = replace(CANDIDATE, inventory_version=version)
    repo = publisher.REPOSITORY_ID
    workflow_run = {
        "id": 65, "run_attempt": 2, "path": publisher.PLATFORM_OPERATOR_WORKFLOW,
        "head_sha": CANDIDATE.source, "head_branch": "main", "event": "workflow_dispatch",
        "status": "completed", "conclusion": "success", "repository": {"id": repo},
        "head_repository": {"id": repo},
    }
    artifact = {
        "id": 10, "name": name, "expired": False,
        "workflow_run": {"id": 65, "head_sha": CANDIDATE.source, "head_branch": "main",
                         "repository_id": repo, "head_repository_id": repo},
    }

    class Client:
        def request(self, path):
            if path.endswith("/runs/65/attempts/2"):
                return workflow_run
            assert path.endswith(f"/runs/65/artifacts?name={name}&per_page=100")
            return {"total_count": 1, "artifacts": [artifact]}

    assert publisher.candidate_artifact(Client(), candidate) == 10
    artifact["name"] = "platform-operator-candidate-65-3"
    with pytest.raises(ValueError, match="artifact invocation differs"):
        publisher.candidate_artifact(Client(), candidate)
    artifact["name"] = name
    workflow_run["run_attempt"] = 3
    with pytest.raises(ValueError, match="attempt does not match"):
        publisher.candidate_artifact(Client(), candidate)
    workflow_run["run_attempt"] = 2
    artifact["workflow_run"]["head_repository_id"] = 99
    with pytest.raises(ValueError, match="artifact invocation differs"):
        publisher.candidate_artifact(Client(), candidate)


class ReleaseClient:
    def __init__(self, publication=CANDIDATE):
        self.publication = publication
        self.release = None
        self.tag_commit = None
        self.enabled = True
        self.disable_after_upload = False
        self.mutations = []

    def request(self, path, *, method="GET", body=None, optional=False, policy=False, asset=None):
        if method != "GET":
            self.mutations.append((method, path))
        if path.endswith("/immutable-releases"):
            assert policy and method == "GET"
            return {"enabled": self.enabled}
        if path.endswith(f"/git/ref/tags/{self.publication.tag}"):
            if self.tag_commit is None:
                assert optional
                return None
            return {"ref": f"refs/tags/{self.publication.tag}", "object": {"type": "commit", "sha": self.tag_commit}}
        if path.endswith("/git/refs"):
            assert method == "POST" and body == {"ref": f"refs/tags/{self.publication.tag}", "sha": self.publication.source}
            self.tag_commit = body["sha"]
            return {}
        if path.endswith("/releases?per_page=100&page=1"):
            return [deepcopy(self.release)] if self.release else []
        if path.endswith("/releases"):
            assert method == "POST" and body["draft"] is True and body["make_latest"] == "false"
            self.release = dict(body, id=5, immutable=False, assets=[])
            return deepcopy(self.release)
        if path.endswith("/releases/5/assets"):
            assert method == "POST" and self.release["draft"]
            self.release["assets"].append({"name": asset.name, "state": "uploaded", "size": asset.stat().st_size,
                                           "digest": f"sha256:{publisher.digest(asset)}"})
            if self.disable_after_upload:
                self.enabled = False
            return {}
        assert path.endswith("/releases/5")
        if method == "PATCH":
            assert body == {"draft": False, "prerelease": True, "make_latest": "false"}
            self.release.update(draft=False, immutable=self.enabled)
        return deepcopy(self.release)


@pytest.fixture
def assets(tmp_path, monkeypatch):
    # These fixtures exercise publication state transitions with synthetic assets.
    monkeypatch.setattr(publisher, "require_static_operator", lambda _path: None)
    expected = {}
    for name in publisher.ASSETS:
        data = name.encode("ascii")
        (tmp_path / name).write_bytes(data)
        expected[name] = (len(data), "sha256:" + hashlib.sha256(data).hexdigest())
    return expected


@pytest.fixture
def dual_assets(tmp_path, assets):
    for name in publisher.DUAL_ASSETS.keys() - publisher.ASSETS.keys():
        data = name.encode("ascii")
        (tmp_path / name).write_bytes(data)
        assets[name] = (len(data), "sha256:" + hashlib.sha256(data).hexdigest())
    return assets


def test_publish_checks_complete_draft_and_reuses_matching_immutable_release(tmp_path, assets):
    client = ReleaseClient()
    assert publisher.publish(client, tmp_path, CANDIDATE, assets) == 5
    assert (client.release["prerelease"], client.release["immutable"]) == (True, True)
    assert len(client.release["assets"]) == 7
    assert client.mutations[-1] == ("PATCH", f"{publisher.REPO}/releases/5")
    client.mutations.clear()
    assert publisher.publish(client, tmp_path, CANDIDATE, assets) == 5
    assert not client.mutations


def test_resume_checked_draft_after_immutability_policy_changed(tmp_path, assets):
    client = ReleaseClient()
    client.disable_after_upload = True
    with pytest.raises(ValueError, match="enable immutable releases"):
        publisher.publish(client, tmp_path, CANDIDATE, assets)
    assert client.release["draft"]
    assert len(client.release["assets"]) == 7
    assert all(method != "PATCH" for method, _ in client.mutations)
    client.enabled = True
    client.disable_after_upload = False
    client.mutations.clear()
    assert publisher.publish(client, tmp_path, CANDIDATE, assets) == 5
    assert client.mutations == [("PATCH", f"{publisher.REPO}/releases/5")]


@pytest.mark.parametrize("changed", ["tag", "policy", "asset", "marker"])
def test_refuse_publisher_mutation_when_existing_authority_differs(tmp_path, assets, changed):
    client = ReleaseClient()
    if changed == "tag":
        client.tag_commit = "d" * 40
    if changed == "policy":
        client.enabled = False
    if changed in {"asset", "marker"}:
        client.tag_commit = CANDIDATE.source
        client.release = {"tag_name": CANDIDATE.tag, "id": 5, "draft": True, "prerelease": True,
                          "body": CANDIDATE.marker, "assets": []}
        if changed == "asset":
            client.release["assets"] = [{"name": publisher.INVENTORY, "state": "uploaded",
                                         "size": 1, "digest": "sha256:" + "f" * 64}]
        else:
            client.release["body"] = "Different draft"
    with pytest.raises(ValueError):
        publisher.publish(client, tmp_path, CANDIDATE, assets)
    assert not client.mutations


def test_dynamic_candidate_cannot_mutate_a_release(tmp_path, assets, monkeypatch):
    def reject(path):
        assert path == tmp_path / publisher.OPERATOR
        raise ValueError("operator release must not require a dynamic loader")

    monkeypatch.setattr(publisher, "require_static_operator", reject)
    client = ReleaseClient()
    with pytest.raises(ValueError, match="dynamic loader"):
        publisher.publish(client, tmp_path, CANDIDATE, assets)
    assert not client.mutations
    assert client.tag_commit is None


def test_published_history_remains_verifiable(tmp_path, assets, monkeypatch):
    client = ReleaseClient()
    assert publisher.publish(client, tmp_path, CANDIDATE, assets) == 5
    client.mutations.clear()
    monkeypatch.setattr(publisher, "require_static_operator", lambda _path: pytest.fail("historical release was rebuilt"))
    assert publisher.publish(client, tmp_path, CANDIDATE, assets) == 5
    assert not client.mutations


def test_public_verification_checks_downloaded_bytes_without_credentials(tmp_path, assets):
    def acquire(args, *, env, check):
        assert check and set(env) == {"PATH", "HOME"}
        assert args[:2] == ["curl", "--disable"]
        output = Path(args[args.index("--output") + 1])
        assert args[-1] == f"https://github.com/ElevenID/platform/releases/download/v1.2.3/{output.name}"
        output.write_bytes((tmp_path / output.name).read_bytes())

    publisher.verify_public_assets(CANDIDATE, assets, tmp_path, run=acquire)
    assert not any(tmp_path.glob("anonymous-*"))
    (tmp_path / publisher.OPERATOR).write_bytes(b"different bytes")
    with pytest.raises(ValueError, match="anonymous candidate asset differs"):
        publisher.verify_public_assets(CANDIDATE, assets, tmp_path, run=acquire)
    assert not any(tmp_path.glob("anonymous-*"))


def test_staged_verification_uses_selected_pins_and_refuses_extra_assets(tmp_path, assets, monkeypatch):
    candidate = replace(CANDIDATE, inventory_sha=publisher.digest(tmp_path / publisher.INVENTORY),
                        inputs_sha=publisher.digest(tmp_path / publisher.RECEIPT))
    calls = []
    monkeypatch.setattr(publisher, "verify_operator", lambda *a, **kw: calls.append((a, kw)))
    assert publisher.staged_assets(tmp_path, candidate, Path("/gh"), Path("/cosign")) == assets
    assert calls == [((tmp_path,), {"source_sha": candidate.source, "tag": candidate.tag,
                                   "run_id": candidate.run, "run_attempt": candidate.attempt,
                                   "product_inputs_sha256": candidate.inputs_sha,
                                   "gh": Path("/gh"), "cosign": Path("/cosign"), "inventory_version": 1})]
    (tmp_path / publisher.RECEIPT).write_bytes(b"wrong")
    with pytest.raises(ValueError, match="selected digests"):
        publisher.staged_assets(tmp_path, candidate, Path("/gh"), Path("/cosign"))
    (tmp_path / "installer-admission.json").write_bytes(b"unexpected admission")
    with pytest.raises(ValueError, match="exactly the operator"):
        publisher.staged_assets(tmp_path, candidate, Path("/gh"), Path("/cosign"))


def test_dual_staging_requires_both_exact_operator_proof_sets(tmp_path, dual_assets, monkeypatch):
    candidate = replace(CANDIDATE, inventory_version=2,
                        inventory_sha=publisher.digest(tmp_path / publisher.INVENTORY),
                        inputs_sha=publisher.digest(tmp_path / publisher.RECEIPT))
    calls = []
    monkeypatch.setattr(publisher, "verify_operator", lambda *a, **kw: calls.append(kw["inventory_version"]))
    assert publisher.staged_assets(tmp_path, candidate, Path("/gh"), Path("/cosign")) == dual_assets
    assert calls == [2]
    with pytest.raises(ValueError, match="exactly the operator"):
        publisher.staged_assets(tmp_path, replace(candidate, inventory_version=1), Path("/gh"), Path("/cosign"))
    (tmp_path / (publisher.ARM64_OPERATOR + ".sigstore.json")).unlink()
    with pytest.raises(ValueError, match="exactly the operator"):
        publisher.staged_assets(tmp_path, candidate, Path("/gh"), Path("/cosign"))


def test_dual_publication_checks_both_static_binaries_before_git_writes(tmp_path, dual_assets, monkeypatch):
    candidate = replace(CANDIDATE, inventory_version=2)
    assert "Operator inventory version: 2" in candidate.marker
    assert "Operator inventory version" not in CANDIDATE.marker
    platform_checks = []

    def check_static(path, *, architecture="amd64"):
        platform_checks.append((path.name, architecture))
        if architecture == "arm64":
            raise ValueError("arm64 operator is not static")

    monkeypatch.setattr(publisher, "require_static_operator", check_static)
    client = ReleaseClient()
    with pytest.raises(ValueError, match="arm64 operator is not static"):
        publisher.publish(client, tmp_path, candidate, dual_assets)
    assert platform_checks == [(publisher.OPERATOR, "amd64"), (publisher.ARM64_OPERATOR, "arm64")]
    assert not client.mutations
    monkeypatch.setattr(publisher, "require_static_operator", lambda *args, **kwargs: None)
    assert publisher.publish(client, tmp_path, candidate, dual_assets) == 5
    assert len(client.release["assets"]) == 10


def test_dual_candidate_cannot_replace_published_legacy_release(tmp_path, dual_assets):
    legacy = {name: dual_assets[name] for name in publisher.ASSETS}
    client = ReleaseClient()
    assert publisher.publish(client, tmp_path, CANDIDATE, legacy) == 5
    client.mutations.clear()
    with pytest.raises(ValueError, match="missing exact assets"):
        publisher.publish(client, tmp_path, replace(CANDIDATE, inventory_version=2), dual_assets)
    assert not client.mutations
