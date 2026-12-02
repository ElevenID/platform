from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import sys
import zipfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import stage_kubernetes_openbao_inputs as bootstrap


def fixture(root):
    operator = root / bootstrap.OPERATOR
    operator.write_bytes(b"not an executable\n")
    archive = root / bootstrap.BUNDLE
    with zipfile.ZipFile(archive, "w") as bundle:
        for path in bootstrap.BUNDLE_PATHS:
            member = zipfile.ZipInfo("selfhost-prepared/" + path)
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            bundle.writestr(member, path.encode())

    inventory = {"repository": "ElevenID/marty-ui", "source_sha": "a" * 40,
                 "release_tag": "v1.1.293", "build_run_id": 123, "build_run_attempt": 1,
                 "artifacts": [{"name": path.name, "size": path.stat().st_size,
                                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                               for path in (operator, archive)]}
    return inventory, operator.read_bytes()


def stage(root, output):
    bootstrap.stage(assets=root, runtime_source_sha="a" * 40, release_tag="v1.1.293",
                    build_run_id=123, build_run_attempt=1, gh=root / "gh", cosign=root / "cosign",
                    output=output)


def test_retains_signed_bytes_in_private_files_without_execution(tmp_path, monkeypatch):
    inventory, operator = fixture(tmp_path)
    monkeypatch.setattr(bootstrap, "authenticate_inputs", lambda **_: (inventory, b"inventory"))
    output = tmp_path / "ready"
    stage(tmp_path, output)

    receipt = json.loads((output / bootstrap.RECEIPT).read_bytes())
    assert receipt["inventory_sha256"] == hashlib.sha256(b"inventory").hexdigest()
    assert receipt["bundle_sha256"] == inventory["artifacts"][1]["sha256"]
    assert (output / bootstrap.OPERATOR).read_bytes() == operator
    for path in bootstrap.BUNDLE_PATHS:
        assert (output / path).read_bytes() == path.encode()
    assert all(stat.S_IMODE((output / row["path"]).stat().st_mode) == 0o600 for row in receipt["inputs"])


def test_changed_operator_is_refused_before_creating_output(tmp_path, monkeypatch):
    inventory, _ = fixture(tmp_path)
    monkeypatch.setattr(bootstrap, "authenticate_inputs", lambda **_: (inventory, b"inventory"))
    (tmp_path / bootstrap.OPERATOR).write_bytes(b"replacement bytes")
    output = tmp_path / "unusable"
    with pytest.raises(ValueError, match="authenticated installer operator changed"):
        stage(tmp_path, output)
    assert not output.exists()
