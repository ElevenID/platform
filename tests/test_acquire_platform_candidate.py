"""Acquisition keeps the staged and anonymous paths distinct."""
import json
import os
from pathlib import Path
import stat
import sys
import zipfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import acquire_platform_candidate as acquisition
import publish_platform_candidate as publisher


pytestmark = pytest.mark.skipif(os.name != "posix", reason="requires private POSIX staging")


def fixture(version):
    return publisher.Candidate("v0.1.4", "a" * 40, 41, 2, "b" * 64, "c" * 64, version)


@pytest.mark.parametrize("change", [None, "digest", "extra", "link"])
def test_staged_acquisition_requires_exact_archive(tmp_path, monkeypatch, change):
    tmp_path.chmod(0o700)
    candidate = fixture(1)
    archive = tmp_path / "artifact.zip"
    with zipfile.ZipFile(archive, "w") as packed:
        for name in candidate.asset_limits:
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            mode = stat.S_IFLNK if change == "link" and name == publisher.INVENTORY else stat.S_IFREG
            entry.external_attr = (mode | 0o600) << 16
            packed.writestr(entry, name.encode())
        if change == "extra":
            packed.writestr("another-file", b"unbound")
    digest = "0" * 64 if change == "digest" else publisher.digest(archive)
    metadata = {"id": 77, "size_in_bytes": archive.stat().st_size, "digest": f"sha256:{digest}"}
    monkeypatch.setattr(acquisition, "candidate_artifact_metadata", lambda client, selected: metadata)
    monkeypatch.setattr(acquisition, "verify_tools", lambda *tools: None)

    def verify(directory, selected, gh, cosign):
        assert selected == candidate
        return {name: ((directory / name).stat().st_size, f"sha256:{publisher.digest(directory / name)}")
                for name in selected.asset_limits}

    monkeypatch.setattr(acquisition, "staged_assets", verify)
    output = tmp_path / "acquired"
    if change:
        with pytest.raises(ValueError):
            acquisition.acquire("staged", output, candidate, Path("/gh"), Path("/cosign"), archive=archive)
        assert not output.exists()
        return
    record = acquisition.acquire("staged", output, candidate, Path("/gh"), Path("/cosign"), archive=archive)
    assert record["phase"] == "staged" and record["origin"]["artifact_id"] == 77
    assert json.loads((output / "acquisition.json").read_bytes()) == record
    if os.name == "posix":
        assert all(path.stat().st_mode & 0o777 == 0o600 for path in (output / "assets").iterdir())


def test_published_acquisition_requires_immutable_release_and_anonymous_assets(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    candidate = fixture(2)
    source = tmp_path / "fixture"
    source.mkdir()
    expected = {}
    for name in candidate.asset_limits:
        path = source / name
        path.write_bytes(name.encode())
        expected[name] = path.stat().st_size, f"sha256:{publisher.digest(path)}"
    immutable = True

    def public_record(path):
        if path == publisher.REPO:
            return {"id": publisher.REPOSITORY_ID, "full_name": publisher.REPOSITORY}
        if path.endswith("/git/ref/tags/v0.1.4"):
            return {"ref": "refs/tags/v0.1.4", "object": {"type": "commit", "sha": candidate.source}}
        assert path.endswith("/releases/tags/v0.1.4")
        return {"id": 55, "tag_name": candidate.tag, "immutable": immutable, "draft": False,
                "prerelease": True, "assets": [
                    {"name": name, "state": "uploaded", "size": size, "digest": digest}
                    for name, (size, digest) in expected.items()
                ]}

    downloaded = []

    def download(url, destination, maximum, home):
        if url.startswith("https://api.github.com/"):
            destination.write_text(json.dumps(public_record(url.removeprefix("https://api.github.com/"))))
            return
        assert url == f"https://github.com/ElevenID/platform/releases/download/v0.1.4/{destination.name}"
        assert maximum == expected[destination.name][0]
        downloaded.append(destination.name)
        destination.write_bytes((source / destination.name).read_bytes())

    monkeypatch.setattr(acquisition, "verify_tools", lambda *tools: None)
    monkeypatch.setattr(acquisition, "anonymous_download", download)
    monkeypatch.setattr(acquisition, "staged_assets", lambda *a: expected)
    record = acquisition.acquire("published", tmp_path / "public", candidate, Path("/gh"), Path("/cosign"))
    assert record["origin"] == {"release_id": 55, "immutable": True, "anonymous": True}
    assert list(downloaded) == list(expected)
    immutable = False
    downloaded.clear()
    with pytest.raises(ValueError, match="not immutable"):
        acquisition.acquire("published", tmp_path / "refused", candidate, Path("/gh"), Path("/cosign"))
    assert not downloaded and not (tmp_path / "refused").exists()
