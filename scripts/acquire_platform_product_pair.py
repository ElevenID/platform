"""Authenticate the exact Platform operator and immutable application release before installation."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from acquire_platform_candidate import APPLICATION_API, AnonymousGithub, acquire
from product_package_identity import (
    PRODUCT_REPOSITORIES, product_repository_route,
)
from publish_platform_candidate import Candidate, PROOFS, RECEIPT, anonymous_download, digest
from stage_operator_product_inputs import BOOTSTRAP_REQUIRED, stage_inputs
from verify_product_candidate import require
from verify_stable_installer import ARTIFACT_LIMITS, PRODUCT_INVENTORY


RECORD = "candidate-pair.json"
PRODUCT_SUBJECTS = (PRODUCT_INVENTORY, "prepared-selfhost-bundle.zip", "prepared-selfhost-images.json")
PRODUCT_ASSETS = {
    name + suffix: (
        1024 * 1024 if suffix else 65536 if name == PRODUCT_INVENTORY else ARTIFACT_LIMITS[name]
    )
    for name in PRODUCT_SUBJECTS for suffix in ("", *PROOFS)
}


def application_assets(directory: Path, repository: str, tag: str) -> dict:
    """Acquire and check the independent subject set from the retained release route."""
    require(re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag),
            "independent candidate requires a stable application tag")
    client = AnonymousGithub(directory, scope=APPLICATION_API)
    route = product_repository_route(client.request(APPLICATION_API), producer_repository=repository)
    release_path = f"{APPLICATION_API}/releases/tags/{tag}"
    release = client.request(release_path)
    assets = release.get("assets")
    require(type(release.get("id")) is int and 0 < release["id"] < 2**53
            and release.get("tag_name") == tag
            and release.get("immutable") is True and release.get("draft") is False
            and release.get("prerelease") is False and isinstance(assets, list)
            and all(isinstance(asset, dict) for asset in assets),
            "independent candidate requires its exact immutable application release")
    subjects = {}
    for name, limit in PRODUCT_ASSETS.items():
        matches = [asset for asset in assets if asset.get("name") == name]
        require(len(matches) == 1, "application release subject is missing or ambiguous")
        entry = matches[0]
        size = entry.get("size")
        expected = entry.get("digest")
        require(entry.get("state") == "uploaded" and type(size) is int and 0 < size <= limit
                and isinstance(expected, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", expected),
                "application release subject metadata differs")
        path = directory / name
        anonymous_download(f"https://github.com/{route}/releases/download/{tag}/{name}",
                           path, size, directory)
        path.chmod(0o600)
        require(path.stat().st_size == size and f"sha256:{digest(path)}" == expected,
                "application release subject bytes differ")
        subjects[name] = {"bytes": size, "digest": expected}
    return {"release_id": release["id"], "download_repository": route, "assets": subjects}


def acquire_pair(phase: str, destination: Path, candidate: Candidate, gh: Path, cosign: Path, *,
                 application_repository: str, application_tag: str, application_source: str,
                 application_run: int, application_attempt: int, archive: Path | None = None,
                 token: str = "") -> dict:
    """Produce a paired acquisition checkpoint without starting the operator."""
    candidate.validate()
    require(destination.is_absolute() and destination.parent.resolve(strict=True) == destination.parent,
            "paired acquisition requires an absolute non-symlink output path")
    parent = destination.parent.stat()
    require(parent.st_uid == os.getuid() and parent.st_mode & 0o077 == 0,
            "paired acquisition requires a private output parent")
    destination.mkdir(mode=0o700)
    try:
        operator = destination / "operator"
        operator_record = acquire(phase, operator, candidate, gh, cosign, archive=archive, token=token)
        application = destination / "application"
        application.mkdir(mode=0o700)
        origin = application_assets(application, application_repository, application_tag)
        authenticated_receipt = (operator / "assets" / RECEIPT).read_bytes()
        input_paths = {entry["path"] for entry in json.loads(authenticated_receipt)["inputs"]}
        with tempfile.TemporaryDirectory(prefix="rebuilt-inputs-", dir=destination) as scratch:
            output = Path(scratch) / "inputs"
            selected = stage_inputs(
                application, output, source_sha=application_source, tag=application_tag,
                run_id=application_run, run_attempt=application_attempt, gh=gh, cosign=cosign,
                producer_repository=application_repository, product_inventory=True,
                include_bootstrap_contract=BOOTSTRAP_REQUIRED in input_paths,
            )
            require((output / RECEIPT).read_bytes() == authenticated_receipt,
                    "Platform operator and application input receipts differ")
        record = {
            "schema": "elevenid.platform-product-pair-acquisition/v1",
            "phase": phase, "platform": operator_record,
            "application": {"origin": origin, "product_inputs": selected},
        }
        with (destination / RECORD).open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(record, stream, sort_keys=True)
            stream.write("\n")
        (destination / RECORD).chmod(0o600)
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile):
        shutil.rmtree(destination)
        raise
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("staged", "published"))
    parser.add_argument("--inventory-version", type=int, choices=(1, 2), default=1,
                        help="exact Platform inventory version (default: 1, Linux amd64)")
    for name in ("tag", "source", "inputs-sha", "inventory-sha", "application-tag", "application-source"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run", "attempt", "application-run", "application-attempt"):
        parser.add_argument(f"--{name}", type=int, required=True)
    for name in ("destination", "gh", "cosign"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--application-repository", choices=PRODUCT_REPOSITORIES, required=True)
    parser.add_argument("--archive", type=Path,
                        help="existing original Actions ZIP (staged defaults to authenticated download)")
    args = parser.parse_args()
    candidate = Candidate(args.tag, args.source, args.run, args.attempt, args.inputs_sha,
                          args.inventory_sha, inventory_version=args.inventory_version)
    try:
        acquire_pair(
            args.phase, args.destination, candidate, args.gh, args.cosign,
            application_repository=args.application_repository, application_tag=args.application_tag,
            application_source=args.application_source, application_run=args.application_run,
            application_attempt=args.application_attempt, archive=args.archive,
            token=os.environ.get("GH_TOKEN", "") if args.phase == "staged" else "",
        )
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Platform product pair acquisition failed: {error}\n")


if __name__ == "__main__":
    main()
