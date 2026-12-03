from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import sys
import zipfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from stage_kubernetes_helm_chart import PATHS, RECEIPT, materialize


REALM = "config/keycloak-kubernetes/11id-realm.json"
CHART_REALM = "files/keycloak/11id-realm.json"
INVENTORY = {"repository": "ElevenID/marty-ui", "source_sha": "a" * 40,
             "release_tag": "v1.1.293", "build_run_id": 123, "build_run_attempt": 1}


def chart_fixture(root):
    chart = root / "template"
    (chart / PATHS).parent.mkdir(parents=True)
    (chart / PATHS).write_text(json.dumps({REALM: CHART_REALM}))
    (chart / "Chart.yaml").write_bytes(b"name: marty\n")
    return chart


def bundle_fixture(root, *, missing=False):
    archive = root / "fixture.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        member = zipfile.ZipInfo("selfhost-prepared/" + REALM)
        member.create_system = 3
        member.external_attr = (stat.S_IFREG | 0o644) << 16
        if not missing:
            bundle.writestr(member, b'{"realm":"11id"}\n')
    raw = archive.read_bytes()
    return archive, {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}


def test_staging_retains_product_bytes_and_source_receipt(tmp_path):
    chart = chart_fixture(tmp_path)
    archive, expected = bundle_fixture(tmp_path)
    output = tmp_path / "ready"
    materialize(chart, archive, expected, output, INVENTORY, b"inventory")
    assert (output / "marty/Chart.yaml").read_bytes() == b"name: marty\n"
    raw = (output / "marty" / CHART_REALM).read_bytes()
    assert raw == b'{"realm":"11id"}\n'
    receipt = json.loads((output / RECEIPT).read_bytes())
    assert receipt["bundle_sha256"] == expected["sha256"]
    assert receipt["inventory_sha256"] == hashlib.sha256(b"inventory").hexdigest()
    assert receipt["inputs"] == [{
        "source": REALM, "chart_path": CHART_REALM,
        "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw),
    }]
    assert not (chart / CHART_REALM).exists()


def test_missing_realm_is_refused_before_writing(tmp_path):
    chart = chart_fixture(tmp_path)
    archive, expected = bundle_fixture(tmp_path, missing=True)
    output = tmp_path / "unusable"
    with pytest.raises(ValueError, match="lacks the required chart inputs"):
        materialize(chart, archive, expected, output, INVENTORY, b"inventory")
    assert not output.exists()


def test_output_cannot_overlap_chart_source(tmp_path):
    chart = chart_fixture(tmp_path)
    archive, expected = bundle_fixture(tmp_path)
    output = chart / "new"
    with pytest.raises(ValueError, match="outside chart source"):
        materialize(chart, archive, expected, output, INVENTORY, b"inventory")
    assert not output.exists()
