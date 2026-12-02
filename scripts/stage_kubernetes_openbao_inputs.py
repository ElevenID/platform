#!/usr/bin/env python3
"""Stage signed product inputs for the disposable Kubernetes OpenBao bootstrap."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import zipfile

from prepare_kubernetes_helm_values import authenticate_inputs, encode, private_directory, write_exclusive
from stage_operator_product_inputs import BOOTSTRAP_REQUIRED, BUNDLE, read_bundle_inputs
from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY
from verify_stable_installer import ARTIFACT_LIMITS


OPERATOR = "marty-deploy-linux-amd64"
RECEIPT = "openbao-bootstrap-inputs.json"
BUNDLE_PATHS = (
    "deploy-config/catalog/kubernetes-application-tokens.json",
    "deploy-config/catalog/kubernetes-secrets.json",
    "docker/openbao-init.sh",
)


def collect_inputs(assets: Path, inventory: dict, *, require_bootstrap_contract: bool) -> dict[str, bytes]:
    entries = {entry["name"]: entry for entry in inventory["artifacts"]}
    paths = (*BUNDLE_PATHS, BOOTSTRAP_REQUIRED) if require_bootstrap_contract else BUNDLE_PATHS
    data = read_bundle_inputs(assets / BUNDLE, entries[BUNDLE], paths=paths,
                              description="OpenBao bootstrap")
    if require_bootstrap_contract:
        requirement = json.loads(data[BOOTSTRAP_REQUIRED])
        if (not isinstance(requirement, dict)
                or requirement.get("schema") != "marty.kubernetes-bootstrap-required/v1"
                or requirement.get("stack") != "kubernetes-production"):
            raise ValueError("signed Kubernetes bootstrap requirement identity differs")
    selected = entries[OPERATOR]
    if not 0 < selected["size"] <= ARTIFACT_LIMITS[OPERATOR]:
        raise ValueError("signed operator size falls outside the installer bound")
    with (assets / OPERATOR).open("rb") as stream:
        operator = stream.read(selected["size"] + 1)
    if len(operator) != selected["size"] or hashlib.sha256(operator).hexdigest() != selected["sha256"]:
        raise ValueError("authenticated installer operator changed")
    data[OPERATOR] = operator
    return data


def stage(*, assets: Path, runtime_source_sha: str, release_tag: str,
          build_run_id: int, build_run_attempt: int, gh: Path, cosign: Path,
          output: Path, producer_repository: str = REPOSITORY,
          require_bootstrap_contract: bool = False) -> None:
    if not output.is_absolute() or ".." in output.parts or not output.name:
        raise ValueError("OpenBao bootstrap staging requires a new absolute output directory")
    inventory, raw = authenticate_inputs(
        assets=assets, runtime_source_sha=runtime_source_sha, release_tag=release_tag,
        build_run_id=build_run_id, build_run_attempt=build_run_attempt, gh=gh, cosign=cosign,
        producer_repository=producer_repository,
    )
    data = collect_inputs(assets, inventory, require_bootstrap_contract=require_bootstrap_contract)
    bundle = next(entry for entry in inventory["artifacts"] if entry["name"] == BUNDLE)
    receipt = {
        "schema": ("elevenid.openbao-bootstrap-inputs/v2" if require_bootstrap_contract
                   else "elevenid.openbao-bootstrap-inputs/v1"),
        "producer_repository": inventory["repository"],
        "source_sha": inventory["source_sha"],
        "release_tag": inventory["release_tag"],
        "build_run_id": inventory["build_run_id"],
        "build_run_attempt": inventory["build_run_attempt"],
        "inventory_sha256": hashlib.sha256(raw).hexdigest(),
        "bundle_sha256": bundle["sha256"],
        "inputs": [
            {"path": path, "sha256": hashlib.sha256(content).hexdigest(), "size": len(content)}
            for path, content in sorted(data.items())
        ],
    }
    parent = private_directory(output.parent)
    try:
        os.mkdir(output.name, mode=0o700, dir_fd=parent)
    finally:
        os.close(parent)
    for path, content in data.items():
        target = output / path
        directory = output
        for part in Path(path).parts[:-1]:
            directory /= part
            directory.mkdir(mode=0o700, exist_ok=True)
        write_exclusive(target, content)
    write_exclusive(output / RECEIPT, encode(receipt))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("assets", "gh", "cosign", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-source-sha", "release-tag"):
        parser.add_argument("--" + name, required=True)
    for name in ("build-run-id", "build-run-attempt"):
        parser.add_argument("--" + name, type=int, required=True)
    parser.add_argument("--producer-repository", choices=PRODUCER_REPOSITORIES, default=REPOSITORY)
    parser.add_argument("--require-bootstrap-contract", action="store_true",
                        help="require the release member for standalone native publication")
    try:
        stage(**vars(parser.parse_args()))
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(1, f"OpenBao bootstrap inputs refused: {error}. Preserve any partial output.\n")


if __name__ == "__main__":
    main()
