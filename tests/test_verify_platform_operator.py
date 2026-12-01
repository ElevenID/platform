"""Exercise release identity and artifact binding with simulated verifier output."""
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_installer_provenance as provenance
import verify_platform_operator as verifier


@pytest.fixture
def platform_release(tmp_path):
    tmp_path.chmod(0o700)
    operator = tmp_path / verifier.OPERATOR
    operator.write_bytes(b"synthetic operator fixture")
    identity = dict(source_sha="a" * 40, tag="v1.2.3", run_id=41, run_attempt=2,
                    product_inputs_sha256="b" * 64)
    inventory = verifier.expected_inventory(operator, **identity)
    (tmp_path / verifier.INVENTORY).write_text(json.dumps(inventory), encoding="utf-8")
    for subject in (verifier.INVENTORY, verifier.OPERATOR):
        for suffix in (".sigstore.json", ".provenance.jsonl"):
            (tmp_path / (subject + suffix)).write_text("fixture", encoding="utf-8")
    args = {**identity, "directory": tmp_path, "gh": tmp_path / "gh", "cosign": tmp_path / "cosign"}
    return args, inventory


def test_operator_uses_the_platform_workflow_for_both_subjects(platform_release, monkeypatch):
    args, inventory = platform_release
    calls = []
    monkeypatch.setattr(verifier, "verify_subject", lambda *p, **k: calls.append((p, k)))
    assert verifier.verify_operator(**args) == inventory
    for (subject, proof), authorization in calls:
        assert proof == subject.with_name(subject.name + ".provenance.jsonl")
        assert authorization == {
            "gh": args["gh"], "cosign": args["cosign"],
            "signature_bundle": subject.with_name(subject.name + ".sigstore.json"),
            "workflow": ".github/workflows/operator-release.yml", "producer_repository": "ElevenID/platform",
            "source_sha": args["source_sha"], "run_id": args["run_id"], "run_attempt": args["run_attempt"],
        }
    assert [args[0].name for args, _ in calls] == [verifier.INVENTORY, verifier.OPERATOR]


@pytest.mark.parametrize("field, replacement", [
    ("repository", "ElevenID/application"), ("product_inputs_sha256", "c" * 64),
    ("source_sha", "d" * 40), ("release_tag", "v1.2.4"), ("build_run_attempt", 3),
    ("operator", {"name": "marty-deploy-linux-amd64", "size": 1, "sha256": "0" * 64}),
])
def test_signed_inventory_cannot_redirect_the_exact_binding(platform_release, monkeypatch, field, replacement):
    args, inventory = platform_release
    inventory[field] = replacement
    (args["directory"] / verifier.INVENTORY).write_text(json.dumps(inventory), encoding="utf-8")
    calls = []
    monkeypatch.setattr(verifier, "verify_subject", lambda subject, *p, **k: calls.append(subject.name))
    with pytest.raises(ValueError, match="inventory identity or product inputs differ"):
        verifier.verify_operator(**args)
    assert calls == [verifier.INVENTORY]


def test_platform_certificate_requires_the_platform_repository_id_and_workflow():
    identity = dict(producer_repository="ElevenID/platform", workflow=".github/workflows/operator-release.yml",
                    source_sha="a" * 40, run_id=41, run_attempt=2)
    certificate = {
        "issuer": provenance.ISSUER, "runnerEnvironment": "github-hosted",
        "sourceRepositoryURI": "https://github.com/ElevenID/platform",
        "sourceRepositoryIdentifier": "1459541945", "sourceRepositoryDigest": "a" * 40,
        "sourceRepositoryRef": "refs/heads/main",
        "runInvocationURI": "https://github.com/ElevenID/platform/actions/runs/41/attempts/2",
        "buildSignerURI": "https://github.com/ElevenID/platform/.github/workflows/operator-release.yml@refs/heads/main",
    }
    result = [{"attestation": {}, "verificationResult": {"signature": {"certificate": certificate}}}]
    provenance.verified_certificate(json.dumps(result), **identity)
    for invalid in ({"workflow": ".github/workflows/ci.yml"}, {"producer_repository": "ElevenID/application"}):
        with pytest.raises(ValueError, match="identity"):
            provenance.verified_certificate(json.dumps(result), **{**identity, **invalid})
    certificate["sourceRepositoryIdentifier"] = "1140864197"
    with pytest.raises(ValueError, match="identity"):
        provenance.verified_certificate(json.dumps(result), **identity)
