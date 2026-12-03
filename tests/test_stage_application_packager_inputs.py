from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import sys
import zipfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import stage_application_packager_inputs as inputs


SOURCE = "a" * 40
REPOSITORY = "ElevenID/application"
ASSET = "docker/nginx/template.conf"


def make_archive(path, *, mutation=None):
    payloads = {
        inputs.DESCRIPTOR: json.dumps({"assets": ["docker/nginx"]}).encode(),
        ASSET: b"application fixture",
        **{name: b"required source" for name in inputs.TEST_INPUTS},
    }
    records = [
        {
            "path": name,
            "git_blob": hashlib.sha1(f"blob {len(body)}\0".encode() + body).hexdigest(),
            "mode": "100644",
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        for name, body in sorted(payloads.items())
    ]
    document = {
        "schema": inputs.SCHEMA,
        "source": {"repository": REPOSITORY, "repository_id": 1140864197, "commit": SOURCE},
        "inputs": records,
    }
    if mutation == "member-digest":
        document["inputs"][0]["sha256"] = "0" * 64
    if mutation == "foreign-member":
        payloads["other/file.txt"] = b"outside closure"
    if mutation == "source":
        document["source"]["commit"] = "b" * 40
    if mutation == "descriptor-closure":
        payloads["other/file.txt"] = b"outside closure"
        body = payloads["other/file.txt"]
        document["inputs"].append(
            dict(
                path="other/file.txt",
                git_blob=hashlib.sha1(f"blob {len(body)}\0".encode() + body).hexdigest(),
                mode="100644",
                size=len(body),
                sha256=hashlib.sha256(body).hexdigest(),
            )
        )
    if mutation == "missing-member":
        del payloads[ASSET]
    payloads[inputs.MANIFEST] = json.dumps(document).encode()
    with zipfile.ZipFile(path, "x") as archive:
        for name, body in sorted(payloads.items()):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            mode = stat.S_IFLNK if (mutation, name) == ("link", ASSET) else stat.S_IFREG
            entry.external_attr = (mode | 0o644) << 16
            archive.writestr(entry, body)


def test_verify_then_stage_exact_files(tmp_path, monkeypatch):
    private = tmp_path / "inputs"
    private.mkdir(mode=0o700)
    archive = private / "fixture.zip"
    proof = private / "provenance.jsonl"
    proof.write_bytes(b"test attestation")
    make_archive(archive)
    seen = {}

    def verify(subject, provenance, **identity):
        assert subject.parent == provenance.parent
        assert subject.read_bytes() == archive.read_bytes()
        assert provenance.read_bytes() == proof.read_bytes()
        if not seen:
            assert not (tmp_path / "staged").exists()
        seen.update(identity)

    monkeypatch.setattr(inputs, "verify_subject", verify)
    selection = dict(
        gh=tmp_path / "gh", repository=REPOSITORY, source=SOURCE, run_id=123, run_attempt=2,
        archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
    )
    output = tmp_path / "staged"
    count = inputs.stage(archive, proof, output, **selection)
    assert count == 7
    assert (output / ASSET).read_bytes() == b"application fixture"
    assert not (output / inputs.MANIFEST).exists()
    assert seen == {
        "gh": selection["gh"], "workflow": inputs.WORKFLOW, "source_sha": SOURCE,
        "run_id": 123, "run_attempt": 2, "producer_repository": REPOSITORY,
    }
    with pytest.raises(FileExistsError):
        inputs.stage(archive, proof, output, **selection)
    assert (output / ASSET).read_bytes() == b"application fixture"


@pytest.mark.parametrize("mutation", ["member-digest", "foreign-member", "source", "link", "descriptor-closure", "missing-member"])
def test_refuse_invalid_fixture(tmp_path, mutation):
    archive = tmp_path / "fixture.zip"
    make_archive(archive, mutation=mutation)
    with pytest.raises(ValueError):
        inputs.read_files(archive.read_bytes(), repository=REPOSITORY, source=SOURCE)


def test_digest_or_attestation_failure_leaves_no_stage(tmp_path, monkeypatch):
    private = tmp_path / "inputs"
    private.mkdir(mode=0o700)
    archive = private / "fixture.zip"
    provenance = private / "provenance.jsonl"
    provenance.write_bytes(b"test attestation")
    make_archive(archive)
    output = tmp_path / "staged"
    calls = []

    def reject(*args, **kwargs):
        calls.append(args)
        raise ValueError("invalid fixture attestation")

    monkeypatch.setattr(inputs, "verify_subject", reject)
    selection = dict(gh=tmp_path / "gh", repository=REPOSITORY, source=SOURCE, run_id=123, run_attempt=1)
    with pytest.raises(ValueError, match="SHA-256 differs"):
        inputs.stage(archive, provenance, output, archive_sha256="0" * 64, **selection)
    assert not calls
    with pytest.raises(ValueError, match="invalid fixture attestation"):
        inputs.stage(
            archive, provenance, output, archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
            **selection,
        )
    assert len(calls) == 1
    assert not output.exists()
