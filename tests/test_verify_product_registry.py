"""Require the selected product repository for digest-linked registry provenance."""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_product_registry as registry

SOURCE = "a" * 40
PRODUCT = "marty-console"
IMAGE = {"role": "ui", "uri": "ghcr.io/elevenid/marty-console/ui", "digest": "sha256:" + "1" * 64}
PROVENANCE = "https://slsa.dev/provenance/v1"
SBOM = "https://spdx.dev/Document"


@pytest.fixture
def registry_inputs(monkeypatch):
    manifests = {
        IMAGE["digest"]: {
            "schemaVersion": 2, "mediaType": registry.INDEX, "manifests": [
                {"mediaType": registry.MANIFEST, "digest": "sha256:" + "2" * 64,
                 "platform": {"architecture": "amd64", "os": "linux"}},
                {"mediaType": registry.MANIFEST, "digest": "sha256:" + "3" * 64,
                 "platform": {"architecture": "unknown", "os": "unknown"}, "annotations": {
                     "vnd.docker.reference.digest": "sha256:" + "2" * 64,
                     "vnd.docker.reference.type": "attestation-manifest",
                 }},
            ],
        },
        "sha256:" + "2" * 64: {"mediaType": registry.MANIFEST, "config": {"digest": "sha256:" + "4" * 64}},
        "sha256:" + "3" * 64: {"mediaType": registry.MANIFEST, "layers": [
            {"mediaType": "application/vnd.in-toto+json", "digest": "sha256:" + digit * 64,
             "annotations": {"in-toto.io/predicate-type": predicate}}
            for digit, predicate in (("5", SBOM), ("6", PROVENANCE))
        ]},
        "sha256:" + "4" * 64: {"architecture": "amd64", "os": "linux", "config": {"Labels": {
            "io.elevenid.product": PRODUCT, "io.elevenid.qualification": "unqualified",
        }}},
    }
    builder = {"id": None}
    predicates = (
        ("5", SBOM, {"spdxVersion": "SPDX-2.3", "packages": [{"name": "component"}]}),
        ("6", PROVENANCE, {
            "buildDefinition": {"externalParameters": {"request": {"args": {
                "build-arg:MARTY_RELEASE_VERSION": "0.1.0", "build-arg:MARTY_UI_SHA": SOURCE,
                "label:io.elevenid.product": PRODUCT, "label:io.elevenid.qualification": "unqualified",
            }}}},
            "runDetails": {"builder": builder},
        }),
    )
    for digit, predicate, evidence in predicates:
        manifests["sha256:" + digit * 64] = {
            "predicateType": predicate, "subject": [{"digest": {"sha256": "2" * 64}}],
            "predicate": evidence,
        }
    monkeypatch.setattr(registry, "fetch", lambda *args: b'{"token":"test-fixture"}')
    monkeypatch.setattr(registry, "registry_blob", lambda repository, digest, token, **kwargs: manifests[digest])
    return builder


@pytest.mark.parametrize("repository", registry.PRODUCT_REPOSITORIES)
def test_requires_selected_repository_for_registry_provenance(registry_inputs, repository):
    report = {
        "schema": "marty.product-candidate-payload-verification/v1", "result": "pass",
        "product": PRODUCT, "version": "0.1.0", "source_sha": SOURCE,
        "producer_run_id": "42", "producer_run_attempt": "2",
        "archive_sha256": "sha256:" + "7" * 64, "images": [IMAGE],
    }
    if repository != registry.LEGACY_PRODUCT_REPOSITORY:
        report["producer_repository"] = repository
    registry_inputs["id"] = f"https://github.com/{repository}/actions/runs/42/attempts/2"
    verified = registry.verify_report(report, producer_repository=repository)
    assert verified["images"][0]["index_digest"] == IMAGE["digest"]
    if repository == registry.LEGACY_PRODUCT_REPOSITORY:
        assert verified == registry.verify_report(report)
        assert "producer_repository" not in verified
    else:
        assert verified["producer_repository"] == repository
        with pytest.raises(ValueError, match="payload producer repository"):
            registry.verify_report(report)
    other = next(name for name in registry.PRODUCT_REPOSITORIES if name != repository)
    registry_inputs["id"] = f"https://github.com/{other}/actions/runs/42/attempts/2"
    with pytest.raises(ValueError, match="BuildKit provenance source or producer"):
        registry.verify_report(report, producer_repository=repository)
