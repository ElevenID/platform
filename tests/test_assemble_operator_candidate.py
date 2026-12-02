"""The two native jobs must agree on the selected product inputs."""
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from assemble_operator_candidate import ARM, ARM_ASSETS, INVENTORY, RECEIPT, assemble


@pytest.fixture
def member(tmp_path):
    arm = tmp_path / "arm64"
    output = tmp_path / "subjects"
    for directory in arm, output:
        directory.mkdir(mode=0o700)
        (directory / RECEIPT).write_bytes(b"authenticated common product inputs")
    for artifact in ARM_ASSETS:
        (arm / artifact).write_bytes(artifact.encode())
    (output / INVENTORY).write_bytes(b"initial unsigned legacy inventory")
    (output / "marty-deploy-linux-amd64").write_bytes(b"native amd64 binary")
    identity = dict(source_sha="a" * 40, tag="v0.1.4", run_id=50, run_attempt=1,
                    product_inputs_sha256=hashlib.sha256((output / RECEIPT).read_bytes()).hexdigest())
    return arm, output, identity


def test_join_replaces_unsigned_inventory_and_keeps_original_arm64_proofs(member):
    arm, output, identity = member
    assemble(arm, output, **identity)
    for artifact in ARM_ASSETS:
        assert (output / artifact).read_bytes() == (arm / artifact).read_bytes()
    record = json.loads((output / INVENTORY).read_bytes())
    assert record["schema"] == "elevenid.platform-operator-inventory/v2"
    assert record["product_inputs_sha256"] == identity["product_inputs_sha256"]
    assert set(record["operators"]) == {"linux/amd64", "linux/arm64"}
    assert record["operators"]["linux/arm64"]["sha256"] == hashlib.sha256(ARM.encode()).hexdigest()


@pytest.mark.parametrize("change, reason", [
    ("receipt", "do not share"), ("missing-proof", "roster differs"),
    ("unselected-receipt", "do not share"), ("existing-subject", "output already exists"),
])
def test_join_refuses_invalid_member_before_rewriting_inventory(member, change, reason):
    arm, output, identity = member
    if change == "receipt":
        (arm / RECEIPT).write_bytes(b"different product inputs")
    elif change == "missing-proof":
        (arm / (ARM + ".sigstore.json")).unlink()
    elif change == "unselected-receipt":
        identity["product_inputs_sha256"] = "b" * 64
    else:
        (output / ARM).write_bytes(b"existing subject")
    with pytest.raises(ValueError, match=reason):
        assemble(arm, output, **identity)
    assert (output / INVENTORY).read_bytes() == b"initial unsigned legacy inventory"
