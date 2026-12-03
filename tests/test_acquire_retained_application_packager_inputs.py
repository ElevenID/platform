from __future__ import annotations

import hashlib
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import acquire_retained_application_packager_inputs as retained


SOURCE = "a" * 40
REPOSITORY = "ElevenID/marty-ui"
TAG = f"platform-packager-inputs-{SOURCE}-r123-a2"
OLD_URL = f"https://github.com/{REPOSITORY}/releases/download/{TAG}"
NEW_URL = f"https://github.com/ElevenID/application/releases/download/{TAG}"


@pytest.fixture
def selection():
    payloads = {name: f"fixture {name}".encode() for name in retained.BOUNDS}
    checksums = {name: hashlib.sha256(body).hexdigest() for name, body in payloads.items()}
    identity = {"id": 1140864197, "node_id": "R_kgDORAA0xQ", "full_name": "ElevenID/application"}
    tag_ref = {"ref": f"refs/tags/{TAG}", "object": {"type": "tag", "sha": "b" * 40}}
    tagged_source = {"tag": TAG, "object": {"type": "commit", "sha": SOURCE}}
    release = {
        "tag_name": TAG, "draft": False, "immutable": True, "prerelease": True,
        "assets": [
            {"name": name, "size": len(body), "digest": f"sha256:{checksums[name]}", "state": "uploaded",
             "browser_download_url": f"{OLD_URL}/{name}"}
            for name, body in payloads.items()
        ],
    }
    calls = {
        retained.APPLICATION_API: identity,
        f"{retained.APPLICATION_API}/git/ref/tags/{TAG}": tag_ref,
        f"{retained.APPLICATION_API}/git/tags/" + "b" * 40: tagged_source,
        f"{retained.APPLICATION_API}/releases/tags/{TAG}": release,
    }

    class Client:
        def request(self, path):
            return calls[path]

    options = dict(repository=REPOSITORY, source=SOURCE, run_id=123, run_attempt=2,
                   archive_sha256=checksums[retained.ARCHIVE])
    return Client(), options, payloads, tag_ref, tagged_source, release


def test_retained_release_preserves_historical_producer_after_rename(selection):
    client, options, payloads, _, _, _ = selection
    destination, expected = retained.retained_assets(client, **options)
    assert destination == NEW_URL
    assert expected == {
        name: (len(body), hashlib.sha256(body).hexdigest()) for name, body in payloads.items()
    }


@pytest.mark.parametrize("problem", ["tag-type", "tag-source", "draft", "mutable", "stable", "wrong-asset",
                                    "digest", "size", "foreign-url", "archive-pin"])
def test_reject_untrusted_retained_release_metadata(selection, problem):
    client, options, _, ref, tag, release = selection
    asset = release["assets"][0]
    updates = {
        "tag-type": (ref["object"], "type", "commit"),
        "tag-source": (tag["object"], "sha", "c" * 40),
        "draft": (release, "draft", True),
        "mutable": (release, "immutable", False),
        "stable": (release, "prerelease", False),
        "wrong-asset": (asset, "name", "install.sh"),
        "digest": (asset, "digest", "not-a-digest"),
        "size": (asset, "size", 100_000_000),
        "foreign-url": (asset, "browser_download_url", "https://example.invalid/elsewhere"),
        "archive-pin": (options, "archive_sha256", "f" * 64),
    }
    target, key, value = updates[problem]
    target[key] = value
    with pytest.raises(ValueError):
        retained.retained_assets(client, **options)


@pytest.mark.parametrize("tamper", [False, True])
def test_anonymous_download_before_protected_attestation_staging(selection, tmp_path, monkeypatch, tamper):
    client, options, payloads, _, _, _ = selection
    downloaded = []

    def anonymous(scratch, *, scope):
        assert scope == retained.APPLICATION_API and scratch.is_dir()
        return client

    def download(url, destination, size, home):
        name = destination.name
        assert home == destination.parent
        assert url == f"{NEW_URL}/{name}" and size == len(payloads[name])
        destination.write_bytes(b"altered fixture" if tamper else payloads[name])
        downloaded.append(name)

    def stage(archive, proof, output, **identity):
        assert not tamper
        assert set(downloaded) == set(payloads)
        assert archive.read_bytes() == payloads[retained.ARCHIVE]
        assert proof.read_bytes() == payloads[retained.PROVENANCE]
        assert identity == (options | {"gh": tmp_path / "gh"})
        assert output == tmp_path / "destination"
        return 303

    monkeypatch.setattr(retained, "AnonymousGithub", anonymous)
    monkeypatch.setattr(retained, "anonymous_download", download)
    monkeypatch.setattr(retained, "stage", stage)
    if tamper:
        with pytest.raises(ValueError):
            retained.acquire_retained(tmp_path / "destination", gh=tmp_path / "gh", **options)
    else:
        assert retained.acquire_retained(tmp_path / "destination", gh=tmp_path / "gh", **options) == 303
