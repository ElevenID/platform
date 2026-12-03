"""Acquisition keeps the staged and anonymous paths distinct."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import sys
from urllib.error import HTTPError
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



@pytest.mark.parametrize("failure", [None, "redirect", "overrun", "short", "checksum"])
def test_staged_download_selects_original_archive_and_keeps_token_on_api(tmp_path, monkeypatch, failure):
    tmp_path.chmod(0o700)
    candidate = fixture(1)
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as packed:
        for name in candidate.asset_limits:
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o600) << 16
            packed.writestr(entry, name.encode())
    archive = buffer.getvalue()
    metadata = {"id": 77, "size_in_bytes": len(archive), "digest": f"sha256:{sha256(archive).hexdigest()}"}
    storage = "https://productionresultssa9.blob.core.windows.net/artifact?proof=example"
    if failure == "redirect":
        storage = "https://example.org/artifact?proof=example"

    class Github:
        def __init__(self, token):
            self.token = token
            self.api = self

        def open(self, request, *, timeout):
            if request.full_url.startswith("https://api.github.com/"):
                assert request.full_url == "https://api.github.com/repos/ElevenID/platform/actions/artifacts/77/zip"
                assert request.get_header("Authorization") == "Bearer actions-token"
                raise HTTPError(request.full_url, 302, "Redirect", {"Location": storage}, None)
            assert failure != "redirect"
            assert request.full_url == storage and request.get_header("Authorization") is None
            payload = archive
            if failure == "overrun":
                payload += b"x"
            if failure == "short":
                payload = payload[:-1]
            if failure == "checksum":
                payload = b"x" + payload[1:]
            return BytesIO(payload)

    monkeypatch.setattr(acquisition, "Github", Github)
    monkeypatch.setattr(acquisition, "candidate_artifact_metadata", lambda client, selected: metadata)
    monkeypatch.setattr(acquisition, "verify_tools", lambda *tools: None)
    monkeypatch.setattr(acquisition, "staged_assets", lambda *args: {})
    output = tmp_path / "acquired"

    def acquire():
        return acquisition.acquire("staged", output, candidate, Path("/gh"), Path("/cosign"),
                                   token="actions-token")

    if failure is not None:
        with pytest.raises(ValueError):
            acquire()
        assert not output.exists()
    else:
        assert acquire()["origin"] == {"artifact_id": 77, "archive_bytes": len(archive),
                                       "archive_digest": metadata["digest"]}
        assert {item.name for item in output.iterdir()} == {"assets", "acquisition.json"}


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
