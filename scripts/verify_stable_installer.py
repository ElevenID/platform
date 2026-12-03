"""Authenticate the original stable installer files staged in a private directory."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re

from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY, local_file, verify_subject
from verify_product_candidate import read_json, require

WORKFLOW = ".github/workflows/cd.yml"
NIGHTLY_WORKFLOW = ".github/workflows/nightly-release.yml"
STABLE_TAG = r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
NIGHTLY_TAG = re.compile(STABLE_TAG + r"-nightly\.(20[0-9]{6})\.[1-9][0-9]*")
INVENTORY = "installer-inventory.json"
ARTIFACT_LIMITS = {
    "install.sh": 64 * 1024,
    "marty-deploy-linux-amd64": 512 * 1024 * 1024,
    "prepared-selfhost-bundle.zip": 256 * 1024 * 1024,
    "prepared-selfhost-images.json": 64 * 1024,
}
PRODUCT_INVENTORY = "operator-product-inventory.json"
PRODUCT_ARTIFACT_LIMITS = {
    name: ARTIFACT_LIMITS[name]
    for name in ("prepared-selfhost-bundle.zip", "prepared-selfhost-images.json")
}
SIDECAR_LIMIT = 1024 * 1024
INVENTORY_FIELDS = {
    "schema", "repository", "source_sha", "release_tag", "platform",
    "build_run_id", "build_run_attempt", "artifacts", "images",
}
DIGEST = re.compile(r"[0-9a-f]{64}")
ROLE = re.compile(r"[a-z0-9][a-z0-9_-]*")
IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}")


def verify_release(directory: Path, *, source_sha: str, tag: str, run_id: int,
                   run_attempt: int, gh: Path, cosign: Path,
                   producer_repository: str = REPOSITORY) -> dict:
    """Return verified inventory for the exact stable installer release."""
    require(re.fullmatch(STABLE_TAG, tag) is not None, "an exact stable release tag is required")
    return _verify(directory, source_sha=source_sha, tag=tag, run_id=run_id,
                   run_attempt=run_attempt, gh=gh, cosign=cosign,
                   producer_repository=producer_repository, workflow=WORKFLOW)


def verify_nightly_release(directory: Path, *, source_sha: str, tag: str, run_id: int,
                           run_attempt: int, gh: Path, cosign: Path,
                           producer_repository: str = REPOSITORY) -> dict:
    """Verify the exact installation-test nightly without admitting it as stable."""
    selected = NIGHTLY_TAG.fullmatch(tag)
    require(selected is not None, "an exact nightly release tag is required")
    datetime.strptime(selected.group(1), "%Y%m%d")
    return _verify(directory, source_sha=source_sha, tag=tag, run_id=run_id,
                   run_attempt=run_attempt, gh=gh, cosign=cosign,
                   producer_repository=producer_repository, workflow=NIGHTLY_WORKFLOW)


def verify_product_release(directory: Path, *, source_sha: str, tag: str, run_id: int,
                           run_attempt: int, gh: Path, cosign: Path,
                           producer_repository: str = REPOSITORY) -> dict:
    """Verify the independent stable product used to build the Platform operator."""
    require(re.fullmatch(STABLE_TAG, tag) is not None, "an exact stable release tag is required")
    return _verify(directory, source_sha=source_sha, tag=tag, run_id=run_id,
                   run_attempt=run_attempt, gh=gh, cosign=cosign,
                   producer_repository=producer_repository, workflow=WORKFLOW,
                   inventory_name=PRODUCT_INVENTORY,
                   schema="elevenid.operator-product-inventory/v1",
                   artifact_limits=PRODUCT_ARTIFACT_LIMITS)


def _verify(directory: Path, *, source_sha: str, tag: str, run_id: int,
            run_attempt: int, gh: Path, cosign: Path, producer_repository: str,
            workflow: str, inventory_name: str = INVENTORY,
            schema: str = "elevenid.installer-inventory/v1",
            artifact_limits: dict[str, int] = ARTIFACT_LIMITS) -> dict:
    """The caller authenticates the tools and excludes concurrent stage writers."""
    require(producer_repository in PRODUCER_REPOSITORIES, "invalid expected installer repository")
    for value in (run_id, run_attempt):
        require(type(value) is int and 0 < value < 2**53, "invalid producer integer")
    local_file(directory / inventory_name, private=True, maximum=64 * 1024)
    inventory = read_json((directory / inventory_name).read_bytes())
    expected = {
        "schema": schema, "repository": producer_repository,
        "source_sha": source_sha, "release_tag": tag, "platform": "linux/amd64",
        "build_run_id": run_id, "build_run_attempt": run_attempt,
    }
    require(set(inventory) == INVENTORY_FIELDS
            and all(inventory[key] == value and type(inventory[key]) is type(value)
                    for key, value in expected.items()), "installer inventory identity differs")
    entries = inventory["artifacts"]
    require(isinstance(entries, list) and len(entries) == len(artifact_limits),
            "installer artifact count differs")
    seen = set()
    for entry in entries:
        require(isinstance(entry, dict) and set(entry) == {"name", "sha256", "size"},
                "invalid installer artifact")
        name, size, digest = entry["name"], entry["size"], entry["sha256"]
        require(isinstance(name, str) and name in artifact_limits and name not in seen,
                "installer artifact allowlist differs")
        seen.add(name)
        require(type(size) is int and 0 < size <= artifact_limits[name]
                and isinstance(digest, str) and DIGEST.fullmatch(digest) is not None,
                "invalid installer artifact size or digest")
        asset = directory / name
        local_file(asset, private=True, maximum=artifact_limits[name])
        require(asset.stat().st_size == size, "installer artifact size differs")
        with asset.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == digest,
                    "installer artifact digest differs")
    image_lock = read_json((directory / "prepared-selfhost-images.json").read_bytes())
    require(set(image_lock) == {"schema", "release", "services", "openbao_didcomm_image"}
            and image_lock["schema"] == "marty.selfhost-image-lock/v1"
            and image_lock["release"] == "marty-ui@" + tag[1:], "installer image lock identity differs")
    services = image_lock["services"]
    require(isinstance(services, dict) and bool(services) and "openbao_didcomm_image" not in services,
            "installer image services differ")
    images = {**services, "openbao_didcomm_image": image_lock["openbao_didcomm_image"]}
    require(inventory["images"] == images and all(ROLE.fullmatch(name) and isinstance(image, str)
            and IMAGE.fullmatch(image) for name, image in images.items()), "installer image inventory differs")
    for name in (inventory_name, *artifact_limits):
        proof, signature = (directory / (name + suffix)
                            for suffix in (".provenance.jsonl", ".sigstore.json"))
        local_file(proof, private=True, maximum=SIDECAR_LIMIT)
        local_file(signature, private=True, maximum=SIDECAR_LIMIT)
        verify_subject(directory / name, proof, gh=gh, cosign=cosign, signature_bundle=signature,
                       workflow=workflow, source_sha=source_sha, run_id=run_id, run_attempt=run_attempt,
                       producer_repository=producer_repository)
    return inventory


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--producer-repository", choices=PRODUCER_REPOSITORIES, default=REPOSITORY,
                        help="expected original signer repository from the selected release record")
    for argument in ("source-sha", "tag"):
        parser.add_argument("--" + argument, required=True)
    for argument in ("run-id", "run-attempt"):
        parser.add_argument("--" + argument, type=int, required=True)
    for argument in ("gh", "cosign"):
        parser.add_argument("--" + argument, type=Path, required=True,
                            help="absolute path to the independently authenticated verifier")
    args = parser.parse_args()
    try:
        inventory = verify_release(**vars(args))
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, f"Stable installer verification failed: {error}\n")
    print(json.dumps(inventory, sort_keys=True))


if __name__ == "__main__":
    main()
