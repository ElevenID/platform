from argparse import Namespace
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import qualify_native_operator as qualification


@pytest.mark.parametrize("competing_mode", ["release_dir", "amd64_tests", "arm64_smoke", "product_inventory"])
def test_nightly_bootstrap_refuses_other_qualification_modes(competing_mode):
    args = Namespace(check_nightly_bootstrap_contract=True, release_dir=None,
                     amd64_tests=False, arm64_smoke=False, product_inventory=False)
    setattr(args, competing_mode, Path("forbidden") if competing_mode == "release_dir" else True)
    with pytest.raises(ValueError, match="checkout-free, unreleased build"):
        qualification.qualify(args)


@pytest.mark.parametrize("identity,same_contract,error", [
    (b"unknown:unreleased\n", True, None),
    (b"other:v0.0.0\n", True, "unreleased build identity"),
    (b"unknown:unreleased\n", False, "differs from the signed nightly"),
])
def test_nightly_bootstrap_readback_checks_identity_and_signed_contract(
    tmp_path, monkeypatch, identity, same_contract, error
):
    expected = {"schema": "marty.kubernetes-bootstrap-required/v1",
                "stack": "kubernetes-production", "required": ["A", "B"]}
    requirement = tmp_path / "requirement.json"
    requirement.write_text(json.dumps(expected), encoding="utf-8")
    executable = tmp_path / "marty-deploy"

    def readback(command, *, cwd):
        assert cwd == tmp_path
        assert command[0] == str(executable)
        if command[1] == "--build-identity":
            return identity
        assert command[1] == "kubernetes-bootstrap-contract"
        return json.dumps(expected if same_contract else {**expected, "required": ["A"]}).encode()

    monkeypatch.setattr(qualification.subprocess, "check_output", readback)
    if error is None:
        qualification.verify_embedded_bootstrap_contract(executable, requirement, tmp_path)
    else:
        with pytest.raises(ValueError, match=error):
            qualification.verify_embedded_bootstrap_contract(executable, requirement, tmp_path)
