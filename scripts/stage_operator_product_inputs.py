"""Stage operator inputs from an authenticated, exact stable self-host bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import stat
import zipfile
from pathlib import Path

from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY
from verify_stable_installer import (
    ARTIFACT_LIMITS, INVENTORY, PRODUCT_INVENTORY, verify_nightly_release, verify_product_release, verify_release,
)


BUNDLE = "prepared-selfhost-bundle.zip"
BUNDLE_PREFIX = "selfhost-prepared/"
RECEIPT = "operator-product-inputs.json"
MAX_INPUT_BYTES = 1024 * 1024
BOOTSTRAP_REQUIRED = "deploy-config/catalog/kubernetes-bootstrap-required.json"
INPUT_PATHS = (
    ".env.selfhost.production.example",
    "deploy-config/catalog/kubernetes-application-tokens.json",
    "deploy-config/catalog/kubernetes-secrets.json",
    "deploy-config/compose/selfhost-installer/compose.generation-managed.yml",
    "deploy-config/compose/selfhost-installer/compose.generation.yml",
    "docker/nginx-selfhost.prod.conf.template",
    "docker/openbao-init.sh",
)


def read_bundle_inputs(bundle_path: Path, expected: dict, *, paths=INPUT_PATHS,
                       description: str = "operator", optional=()) -> dict[str, bytes]:
    prefix_paths = {BUNDLE_PREFIX + path: path for path in (*paths, *optional)}
    with bundle_path.open("rb") as stream:
        if (stream.seek(0, 2) != expected["size"] or expected["size"] > ARTIFACT_LIMITS[BUNDLE]):
            raise ValueError("authenticated operator bundle size differs")
        stream.seek(0)
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected["sha256"]:
            raise ValueError("authenticated operator bundle digest differs")
        stream.seek(0)
        with zipfile.ZipFile(stream) as bundle:
            inputs = {}
            for member in bundle.infolist():
                relative = prefix_paths.get(member.filename)
                if relative is None:
                    continue
                if (relative in inputs or member.create_system != 3
                        or not stat.S_ISREG(member.external_attr >> 16)
                        or not 0 < member.file_size <= MAX_INPUT_BYTES):
                    raise ValueError(f"invalid {description} input member: {relative}")
                inputs[relative] = bundle.read(member)
    if not set(paths).issubset(inputs):
        raise ValueError(f"authenticated bundle lacks the required {description} inputs")
    return inputs


def stage_inputs(directory: Path, output: Path, *, source_sha: str, tag: str, run_id: int,
                 run_attempt: int, gh: Path, cosign: Path, producer_repository: str = REPOSITORY,
                 product_inventory: bool = False, include_bootstrap_contract: bool = True) -> dict:
    """Verify the selected stable inventory, then write the reviewed input subset.

    Keep the source private and exclude concurrent writers, as verify_release requires.
    The receipt is written last and identifies a completed staging directory.
    """
    verify = verify_product_release if product_inventory else verify_release
    inventory = verify(directory, source_sha=source_sha, tag=tag, run_id=run_id,
                       run_attempt=run_attempt, gh=gh, cosign=cosign,
                       producer_repository=producer_repository)
    return write_verified_inputs(
        directory, output, inventory,
        inventory_name=PRODUCT_INVENTORY if product_inventory else INVENTORY,
        receipt_version=2 if product_inventory else 1,
        include_bootstrap_contract=include_bootstrap_contract,
    )


def stage_nightly_test_inputs(directory: Path, output: Path, *, source_sha: str, tag: str,
                              run_id: int, run_attempt: int, gh: Path, cosign: Path) -> dict:
    """Create a fixture receipt for the selected installation-test nightly."""
    inventory = verify_nightly_release(
        directory, source_sha=source_sha, tag=tag, run_id=run_id, run_attempt=run_attempt,
        gh=gh, cosign=cosign,
    )
    return write_verified_inputs(directory, output, inventory)


def stage_nightly_bootstrap_inputs(directory: Path, output: Path, *, source_sha: str, tag: str,
                                   run_id: int, run_attempt: int, gh: Path, cosign: Path,
                                   producer_repository: str = REPOSITORY) -> dict:
    """Verify a nightly and require its signed standalone bootstrap contract."""
    inventory = verify_nightly_release(
        directory, source_sha=source_sha, tag=tag, run_id=run_id, run_attempt=run_attempt,
        gh=gh, cosign=cosign, producer_repository=producer_repository,
    )
    return write_verified_inputs(directory, output, inventory, require_bootstrap_contract=True)


def write_verified_inputs(directory: Path, output: Path, inventory: dict, *,
                          inventory_name: str = INVENTORY, receipt_version: int = 1,
                          include_bootstrap_contract: bool = True, require_bootstrap_contract: bool = False) -> dict:
    archive = next(entry for entry in inventory["artifacts"] if entry["name"] == BUNDLE)
    paths = (*INPUT_PATHS, BOOTSTRAP_REQUIRED) if require_bootstrap_contract else INPUT_PATHS
    optional = (BOOTSTRAP_REQUIRED,) if include_bootstrap_contract and not require_bootstrap_contract else ()
    inputs = read_bundle_inputs(directory / BUNDLE, archive, paths=paths, optional=optional)
    if BOOTSTRAP_REQUIRED in inputs and BOOTSTRAP_REQUIRED not in paths:
        paths = (*paths, BOOTSTRAP_REQUIRED)
    with (directory / inventory_name).open("rb") as stream:
        inventory_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    receipt = {
        "schema": f"elevenid.operator-product-inputs/v{receipt_version}",
        "producer_repository": inventory["repository"],
        "source_sha": inventory["source_sha"],
        "release_tag": inventory["release_tag"],
        "build_run_id": inventory["build_run_id"],
        "build_run_attempt": inventory["build_run_attempt"],
        "inventory_sha256": inventory_digest,
        "bundle_sha256": archive["sha256"],
        "inputs": [
            {"path": name, "sha256": hashlib.sha256(inputs[name]).hexdigest(), "size": len(inputs[name])}
            for name in paths
        ],
    }
    if output.name in {"", ".."}:
        raise ValueError("operator staging requires a new named output directory")
    output = output.parent.resolve(strict=True) / output.name
    output.mkdir(mode=0o700)
    try:
        for name, data in inputs.items():
            target = output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        partial_receipt = output / (RECEIPT + ".tmp")
        partial_receipt.write_text(json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8")
        partial_receipt.rename(output / RECEIPT)
    except OSError:
        shutil.rmtree(output)
        raise
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("directory", "output", "gh", "cosign"):
        parser.add_argument("--" + argument, type=Path, required=True)
    for argument in ("source-sha", "tag"):
        parser.add_argument("--" + argument, required=True)
    for argument in ("run-id", "run-attempt"):
        parser.add_argument("--" + argument, type=int, required=True)
    parser.add_argument("--producer-repository", choices=PRODUCER_REPOSITORIES, default=REPOSITORY)
    parser.add_argument("--product-inventory", action="store_true",
                        help="read the independent product inventory and emit a version 2 receipt")
    try:
        stage_inputs(**vars(parser.parse_args()))
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Operator input staging failed: {error}\n")


if __name__ == "__main__":
    main()
