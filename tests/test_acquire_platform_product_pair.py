from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import acquire_platform_product_pair as pair


pytestmark = pytest.mark.skipif(os.name != "posix", reason="requires private POSIX staging")


@pytest.mark.parametrize("phase", ["staged", "published"])
@pytest.mark.parametrize("match", [True, False])
@pytest.mark.parametrize("bootstrap", [False, True])
@pytest.mark.parametrize("inventory_version", [1, 2])
def test_pair_requires_exact_platform_product_receipt(
    tmp_path, monkeypatch, phase, match, bootstrap, inventory_version,
):
    tmp_path.chmod(0o700)
    root = tmp_path / "result"
    candidate = pair.Candidate("v0.1.3", "a" * 40, 123, 1, "b" * 64, "c" * 64,
                               inventory_version=inventory_version)
    archive = tmp_path / "staged.zip" if phase == "staged" else None
    inputs = [{"path": pair.BOOTSTRAP_REQUIRED}] if bootstrap else [{"path": ".env.selfhost.production.example"}]
    receipt = json.dumps({"inputs": inputs}).encode()

    def acquire(selected, output, operator, gh, cosign, *, archive=None, token=""):
        assert (selected, operator) == (phase, candidate)
        assert (archive is not None) == (phase == "staged")
        (output / "assets").mkdir(parents=True)
        (output / "assets" / pair.RECEIPT).write_bytes(receipt)
        return {"phase": phase, "operator_inventory_sha256": candidate.inventory_sha}

    def stage(directory, output, **selection):
        assert directory == root / "application"
        assert selection["product_inventory"] is True
        assert selection["include_bootstrap_contract"] == bootstrap
        assert selection["producer_repository"] == "ElevenID/application"
        assert (selection["source_sha"], selection["tag"], selection["run_id"],
                selection["run_attempt"]) == ("d" * 40, "v1.1.292", 456, 2)
        output.mkdir()
        (output / pair.RECEIPT).write_bytes(receipt if match else receipt + b"\n")
        return {"inventory_sha256": "e" * 64}

    monkeypatch.setattr(pair, "acquire", acquire)
    monkeypatch.setattr(pair, "stage_inputs", stage)
    monkeypatch.setattr(pair, "application_assets", lambda *args: {"release_id": 8})

    def execute():
        return pair.acquire_pair(
            phase, root, candidate, tmp_path / "gh", tmp_path / "cosign",
            application_repository="ElevenID/application", application_source="d" * 40,
            application_tag="v1.1.292", application_run=456, application_attempt=2, archive=archive,
        )

    if match:
        assert execute()["application"]["product_inputs"]["inventory_sha256"] == "e" * 64
        assert (root / pair.RECORD).is_file()
        assert {entry.name for entry in root.iterdir()} == {"operator", "application", pair.RECORD}
        with pytest.raises(FileExistsError):
            execute()
        assert (root / pair.RECORD).is_file()
    else:
        with pytest.raises(ValueError, match="receipts differ"):
            execute()
        assert not root.exists()


@pytest.mark.parametrize("change", [None, "bytes", "mutable", "missing", "ambiguous", "asset-shape"])
def test_application_download_uses_retained_route(tmp_path, monkeypatch, change):
    artifact = b"signed bytes"
    digest = "sha256:" + hashlib.sha256(artifact).hexdigest()
    release = {
        "id": 3, "tag_name": "v1.1.292", "draft": False, "prerelease": False, "immutable": True,
        "assets": [{"name": name, "size": len(artifact), "digest": digest, "state": "uploaded"}
                   for name in pair.PRODUCT_ASSETS],
    }

    if change == "mutable":
        release["immutable"] = False
    elif change == "missing":
        release["assets"].pop(0)
    elif change == "ambiguous":
        release["assets"].append(release["assets"][0])
    elif change == "asset-shape":
        release["assets"].append(None)

    class API:
        def __init__(self, scratch, *, scope):
            assert scope == "repositories/1140864197"

        def request(self, path):
            if path == "repositories/1140864197":
                return {"id": 1140864197, "node_id": "R_kgDORAA0xQ", "full_name": "ElevenID/application"}
            assert path == "repositories/1140864197/releases/tags/v1.1.292"
            return release

    def download(url, path, maximum, scratch):
        assert url == f"https://github.com/ElevenID/application/releases/download/v1.1.292/{path.name}"
        assert maximum == len(artifact)
        path.write_bytes(b"wrong bytes!" if change == "bytes" else artifact)

    monkeypatch.setattr(pair, "AnonymousGithub", API)
    monkeypatch.setattr(pair, "anonymous_download", download)
    if change is None:
        origin = pair.application_assets(tmp_path, "ElevenID/marty-ui", "v1.1.292")
        assert origin["download_repository"] == "ElevenID/application"
        assert set(origin["assets"]) == pair.PRODUCT_ASSETS.keys()
    else:
        with pytest.raises(ValueError, match="application release"):
            pair.application_assets(tmp_path, "ElevenID/marty-ui", "v1.1.292")
