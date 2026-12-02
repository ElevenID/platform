"""Verify a platform operator and its independently selected product input binding."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess

from verify_installer_provenance import (
    PLATFORM_OPERATOR_REPOSITORY,
    PLATFORM_OPERATOR_WORKFLOW,
    local_file,
    verify_subject,
)
from verify_product_candidate import read_json, require


INVENTORY = "platform-operator-inventory.json"
OPERATOR = "marty-deploy-linux-amd64"
MAX_OPERATOR = 512 * 1024 * 1024
MAX_INVENTORY = 16 * 1024
MAX_SIDECAR = 1024 * 1024
ELF_MACHINES = {"amd64": "Advanced Micro Devices X86-64", "arm64": "AArch64"}


def require_static_operator(executable: Path, *, architecture: str = "amd64") -> None:
    machine = ELF_MACHINES[architecture]
    output = subprocess.check_output(
        ["readelf", "-h", "-l", "-d", str(executable)],
        env={**os.environ, "LC_ALL": "C"}, text=True,
    )
    if not re.search(rf"^\s*Machine:\s+{re.escape(machine)}\s*$", output, re.MULTILINE):
        raise ValueError(f"operator must be Linux {architecture} ELF")
    if re.search(r"^\s*INTERP\b|\(NEEDED\)", output, re.MULTILINE):
        raise ValueError("operator release must not require a dynamic loader or shared library")


def expected_inventory(operator: Path, *, source_sha: str, tag: str, run_id: int,
                       run_attempt: int, product_inputs_sha256: str) -> dict:
    require(isinstance(source_sha, str) and re.fullmatch(r"[0-9a-f]{40}", source_sha) is not None,
            "invalid platform source commit")
    require(isinstance(tag, str) and re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag) is not None,
            "an exact platform release tag is required")
    for value in (run_id, run_attempt):
        require(type(value) is int and 0 < value < 2**53, "invalid platform producer integer")
    require(isinstance(product_inputs_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", product_inputs_sha256) is not None,
            "an independently selected product input receipt digest is required")

    local_file(operator, private=True, maximum=MAX_OPERATOR)
    size = operator.stat().st_size
    with operator.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "schema": "elevenid.platform-operator-inventory/v1",
        "repository": PLATFORM_OPERATOR_REPOSITORY,
        "source_sha": source_sha,
        "release_tag": tag,
        "build_run_id": run_id,
        "build_run_attempt": run_attempt,
        "platform": "linux/amd64",
        "product_inputs_sha256": product_inputs_sha256,
        "operator": {"name": OPERATOR, "size": size, "sha256": digest},
    }


def verify_operator(directory: Path, *, source_sha: str, tag: str, run_id: int,
                    run_attempt: int, product_inputs_sha256: str, gh: Path, cosign: Path) -> dict:
    """The caller supplies the exact platform invocation and authenticated product input digest."""
    require(directory.is_absolute() and directory.is_dir(), "operator staging must be an absolute directory")
    inventory = directory / INVENTORY
    operator = directory / OPERATOR
    local_file(inventory, private=True, maximum=MAX_INVENTORY)
    expected = expected_inventory(operator, source_sha=source_sha, tag=tag, run_id=run_id,
                                  run_attempt=run_attempt, product_inputs_sha256=product_inputs_sha256)

    def authenticate(subject: Path) -> None:
        provenance = subject.with_name(subject.name + ".provenance.jsonl")
        signature = subject.with_name(subject.name + ".sigstore.json")
        for sidecar in (provenance, signature):
            local_file(sidecar, private=True, maximum=MAX_SIDECAR)
        verify_subject(
            subject, provenance, gh=gh, cosign=cosign, signature_bundle=signature,
            workflow=PLATFORM_OPERATOR_WORKFLOW, producer_repository=PLATFORM_OPERATOR_REPOSITORY,
            source_sha=source_sha, run_id=run_id, run_attempt=run_attempt,
        )

    authenticate(inventory)
    actual = read_json(inventory.read_bytes())
    require(set(actual) == set(expected) and all(
        actual[key] == value and type(actual[key]) is type(value) for key, value in expected.items()
    ), "platform operator inventory identity or product inputs differ")
    require(type(actual["operator"]["size"]) is int, "invalid operator size type")
    authenticate(operator)
    return actual


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "gh", "cosign"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("source-sha", "tag", "product-inputs-sha256"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run-id", "run-attempt"):
        parser.add_argument(f"--{name}", type=int, required=True)
    try:
        verify_operator(**vars(parser.parse_args()))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Platform operator verification failed: {error}\n")


if __name__ == "__main__":
    main()
