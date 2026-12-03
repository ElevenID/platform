"""Test Platform promotion without executing or publishing any release."""
import hashlib
import json
import platform
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prepare_platform_admission as promotion


def write(path, value):
    path.write_bytes(json.dumps(value).encode())
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def setup(tmp_path, monkeypatch):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        pytest.skip("Platform promotion executes its native Linux amd64 verifier")
    tmp_path.chmod(0o700)
    platform_inventory = b"selected Platform operator inventory"
    platform_digest = hashlib.sha256(platform_inventory).hexdigest()
    receipt = {"schema": "elevenid.operator-product-inputs/v2", "producer_repository": "ElevenID/marty-ui",
               "source_sha": "a" * 40, "release_tag": "v1.1.293", "inventory_sha256": "b" * 64}
    candidate = promotion.Candidate("v0.1.6", "c" * 40, 10, 1, "d" * 64, platform_digest, inventory_version=2)
    calls = []
    references = {}
    reports = {}
    for index, phase in enumerate(promotion.PHASES, 20):
        directory = reports[phase] = tmp_path / phase
        directory.mkdir(mode=0o700)
        journey = {"schema": "elevenid.installer-acceptance/v1", "repository": receipt["producer_repository"],
                   "source_sha": receipt["source_sha"], "release_tag": receipt["release_tag"],
                   "source_ref": "refs/heads/main", "workflow": promotion.ACCEPTANCE_WORKFLOW, "phase": phase,
                   "platform": "linux/amd64", "inventory_sha256": "sha256:" + receipt["inventory_sha256"],
                   "harness_source_sha": "f" * 40, "run_id": index, "run_attempt": 2}
        body = {"schema": "elevenid.operator-product-acceptance/v1", "platform_operator_inventory_sha256": platform_digest,
                "installed_journey": journey}
        references[phase] = {"sha256": write(directory / promotion.REPORT, body),
                             "run_id": index, "run_attempt": 2}
        for suffix in promotion.PROOFS:
            (directory / (promotion.REPORT + suffix)).write_bytes(b"proof fixture")
    admission_sha = write(tmp_path / "source-admission", {"acceptance": references})

    def acquire(phase, destination, candidate, gh, cosign):
        assert phase == "published"
        assets = destination / "assets"
        assets.mkdir(parents=True)
        write(assets / promotion.RECEIPT, receipt)
        (assets / promotion.INVENTORY).write_bytes(platform_inventory)
        operator = assets / promotion.OPERATOR
        operator.write_bytes(b"operator fixture")
        return {"assets": {promotion.OPERATOR: {"digest": "sha256:" + promotion.digest(operator)}}}

    def subject(client, repository, tag, name, destination, *, prerelease):
        assert repository == "ElevenID/application"
        calls.append((tag, name, prerelease))
        path = destination / name
        path.write_bytes((tmp_path / "source-admission").read_bytes() if prerelease else b"inventory fixture")
        return path

    class Client:
        def request(self, path):
            if path == "repositories/1140864197":
                return {"id": 1140864197, "full_name": "ElevenID/application"}
            repo, suffix = path.removeprefix("repos/").split("/actions/runs/")
            run, attempt = map(int, suffix.split("/attempts/"))
            app = repo != promotion.PLATFORM
            identity = {"id": 1140864197 if app else 1459541945, "full_name": repo}
            return {"repository": identity, "head_repository": identity, "id": run, "run_attempt": attempt,
                    "path": promotion.ACCEPTANCE_WORKFLOW if app else promotion.WORKFLOW,
                    "head_sha": ("f" if app else "e") * 40, "head_branch": "main", "event": "workflow_dispatch",
                    "status": "completed" if app else "in_progress", "conclusion": "success" if app else None}

    def native(args):
        assert Path(args[0]).stat().st_mode & 0o777 == 0o700
        assert args[1:5] == ["verify-platform-release", "--check-product-admission", "--inventory-version", "2"]
        assert args[-3] == platform_digest and args[-1] == admission_sha
        calls.append("native")
        return admission_sha + "\n"

    def verify(subject, proof, **identity):
        assert identity["producer_repository"] == "ElevenID/marty-ui"
        assert identity["workflow"] == promotion.ACCEPTANCE_WORKFLOW
        calls.append((subject.parent.name, identity["run_id"], identity["run_attempt"]))

    monkeypatch.setattr(promotion, "acquire", acquire)
    monkeypatch.setattr(promotion, "acquire_application_subject", subject)
    monkeypatch.setattr(promotion, "command", native)
    monkeypatch.setattr(promotion, "verify_subject", verify)
    options = {"client": Client(), "candidate": candidate, "application_admission_sha": admission_sha,
               "reports": reports, "gh": tmp_path / "gh", "cosign": tmp_path / "cosign",
               "output": tmp_path / promotion.OUTPUT, "promotion_source": "e" * 40,
               "promotion_run": 43, "promotion_attempt": 1}
    return options, calls


def test_promotes_only_the_verified_pair_and_distinct_report_invocations(setup):
    options, calls = setup
    promotion.prepare(**options)
    record = json.loads(options["output"].read_bytes())
    assert record["operator_inventory_sha256"] == options["candidate"].inventory_sha
    assert record["product_admission_sha256"] == options["application_admission_sha"]
    assert record["promotion_run_id"] == 43
    assert record["acceptance"]["staged"]["sha256"] != record["acceptance"]["published"]["sha256"]
    assert calls == [("v1.1.293", promotion.APP_INVENTORY, False),
                     ("operator-product-admission-v1.1.293", promotion.APP_ADMISSION, True),
                     "native", ("staged", 20, 2), ("published", 21, 2)]
    with pytest.raises(ValueError, match="must be new"):
        promotion.prepare(**options)


def test_refuses_report_substitution_before_any_output(setup):
    options, _ = setup
    path = options["reports"]["published"] / promotion.REPORT
    path.write_bytes((options["reports"]["staged"] / promotion.REPORT).read_bytes())
    with pytest.raises(ValueError, match="differs from the signed application admission"):
        promotion.prepare(**options)
    assert not options["output"].exists()


def test_refuses_native_verification_without_digest_confirmation(setup, monkeypatch):
    options, _ = setup
    monkeypatch.setattr(promotion, "command", lambda args: "unexpected")
    with pytest.raises(ValueError, match="native application admission verification failed"):
        promotion.prepare(**options)
    assert not options["output"].exists()


@pytest.mark.parametrize("fault", ["run", "repo", "branch", "source"])
def test_refuses_incorrect_authoritative_acceptance_invocation(setup, fault):
    options, _ = setup
    client = options["client"]
    original = client.request

    def request(path):
        result = original(path)
        if "/runs/21/" in path:
            if fault == "run":
                result["run_attempt"] += 1
            elif fault == "repo":
                result["head_repository"] = {"id": 1, "full_name": "ElevenID/application"}
            elif fault == "branch":
                result["head_branch"] = "feature"
            else:
                result["head_sha"] = "0" * 40
        return result

    client.request = request
    with pytest.raises(ValueError, match="not the selected protected repository invocation"):
        promotion.prepare(**options)
    assert not options["output"].exists()


def test_chooses_only_digest_bound_anonymous_application_subjects(tmp_path, monkeypatch):
    data = b"selected subject"
    files = [promotion.APP_INVENTORY + suffix for suffix in ("", *promotion.PROOFS)]
    dig = "sha256:" + hashlib.sha256(data).hexdigest()
    release = {"tag_name": "v1.1.293", "draft": False, "immutable": True, "prerelease": False,
               "assets": [{"name": name, "size": len(data), "digest": dig} for name in files]}
    client = type("Client", (), {"request": lambda self, path: release})()
    monkeypatch.setattr(promotion, "anonymous_download", lambda url, output, maximum, home: output.write_bytes(data))
    result = promotion.acquire_application_subject(client, "ElevenID/application", "v1.1.293",
                                                   promotion.APP_INVENTORY, tmp_path, prerelease=False)
    assert result.read_bytes() == data
    assert sorted(path.name for path in tmp_path.iterdir()) == sorted(files)
    release["immutable"] = False
    with pytest.raises(ValueError, match="requires its exact immutable release"):
        promotion.acquire_application_subject(client, "ElevenID/application", "v1.1.293",
                                              promotion.APP_INVENTORY, tmp_path, prerelease=False)
