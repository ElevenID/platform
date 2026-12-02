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


@pytest.fixture
def dual_release(platform_release):
    args, _ = platform_release
    directory = args["directory"]
    arm64 = verifier.OPERATORS["arm64"]
    (directory / arm64).write_bytes(b"arm64 operator fixture")
    for suffix in (".sigstore.json", ".provenance.jsonl"):
        (directory / (arm64 + suffix)).write_text("fixture", encoding="utf-8")
    inventory = verifier.expected_dual_inventory(directory, **{
        name: args[name] for name in ("source_sha", "tag", "run_id", "run_attempt", "product_inputs_sha256")
    })
    (directory / verifier.INVENTORY).write_text(json.dumps(inventory), encoding="utf-8")
    return args, inventory


def test_dual_inventory_requires_both_signed_static_operators(dual_release, monkeypatch):
    args, inventory = dual_release
    signed, checked = [], []
    monkeypatch.setattr(verifier, "verify_subject", lambda subject, *p, **k: signed.append(subject.name))
    monkeypatch.setattr(verifier, "require_static_operator",
                        lambda subject, *, architecture: checked.append((subject.name, architecture)))

    assert verifier.verify_operator(**args, inventory_version=2) == inventory
    assert list(inventory["operators"]) == ["linux/amd64", "linux/arm64"]
    assert signed == [verifier.INVENTORY, "marty-deploy-linux-amd64", "marty-deploy-linux-arm64"]
    assert checked == [("marty-deploy-linux-amd64", "amd64"), ("marty-deploy-linux-arm64", "arm64")]


@pytest.mark.parametrize("change", ["no-arm64", "swapped", "extra", "mutated-binary", "legacy-schema"])
def test_dual_inventory_rejects_incomplete_or_changed_architecture_binding(dual_release, monkeypatch, change):
    args, inventory = dual_release
    operators = inventory["operators"]
    directory = args["directory"]
    if change == "no-arm64":
        operators.pop("linux/arm64")
    elif change == "swapped":
        operators["linux/arm64"], operators["linux/amd64"] = operators["linux/amd64"], operators["linux/arm64"]
    elif change == "extra":
        operators["linux/riscv64"] = operators["linux/amd64"]
    elif change == "mutated-binary":
        (directory / "marty-deploy-linux-arm64").write_bytes(b"changed arm64 operator")
    else:
        inventory["schema"] = "elevenid.platform-operator-inventory/v1"
    (directory / verifier.INVENTORY).write_text(json.dumps(inventory), encoding="utf-8")
    signed = []
    monkeypatch.setattr(verifier, "verify_subject", lambda subject, *p, **k: signed.append(subject.name))
    with pytest.raises(ValueError, match="inventory identity or product inputs differ"):
        verifier.verify_operator(**args, inventory_version=2)
    assert signed == [verifier.INVENTORY]


def test_dual_selection_cannot_fall_back_to_legacy_inventory(platform_release, monkeypatch):
    args, _ = platform_release
    (args["directory"] / "marty-deploy-linux-arm64").write_bytes(b"unsigned extra asset")
    monkeypatch.setattr(verifier, "verify_subject", lambda *p, **k: None)
    with pytest.raises(ValueError, match="inventory identity or product inputs differ"):
        verifier.verify_operator(**args, inventory_version=2)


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
