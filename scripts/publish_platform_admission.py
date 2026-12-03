"""Publish the exact verified Platform installer admission as immutable metadata."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlencode

from acquire_platform_candidate import verify_tools
from prepare_platform_admission import OUTPUT, PHASES, WORKFLOW, selected_run
from publish_platform_candidate import (
    Github, INVENTORY, MAX_INVENTORY, PROOFS, REPO, REPOSITORY, REPOSITORY_ID, anonymous_download,
    digest, publish_prerelease, verify_public_assets,
)
from verify_installer_provenance import local_file, verify_subject
from verify_product_candidate import read_json, require

ASSETS = {OUTPUT: 65536, **{OUTPUT + suffix: 1024 * 1024 for suffix in PROOFS}}
MAX_ARCHIVE = sum(ASSETS.values()) + 65536


def positive(value):
    return type(value) is int and 0 < value < 2**53


def sha(value, length=64):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is not None


@dataclass(frozen=True)
class AdmissionPublication:
    platform_tag: str
    source: str
    run: int
    attempt: int
    admission_sha: str
    inventory_sha: str
    product_admission_sha: str

    @property
    def tag(self):
        return f"installer-admission-{self.platform_tag}"

    @property
    def artifact_name(self):
        return f"platform-installer-admission-{self.run}-{self.attempt}"

    @property
    def asset_limits(self):
        return ASSETS

    @property
    def marker(self):
        return (f"Signed Platform installer admission for {self.platform_tag}.\n\n"
                f"Promotion: {self.run}/{self.attempt}\nSource: {self.source}\n"
                f"Admission SHA-256: {self.admission_sha}\n"
                f"Operator inventory SHA-256: {self.inventory_sha}\n"
                f"Application admission SHA-256: {self.product_admission_sha}")

    def validate(self):
        require(len(self.platform_tag) <= 160
                and re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", self.platform_tag)
                and sha(self.source, 40) and positive(self.run) and positive(self.attempt)
                and all(sha(value) for value in (self.admission_sha, self.inventory_sha, self.product_admission_sha)),
                "invalid exact Platform admission publication identity")


def select_artifact(client, publication):
    publication.validate()
    selected_run(client, repository=REPOSITORY, repository_id=REPOSITORY_ID, workflow=WORKFLOW,
                 source=publication.source, run=publication.run, attempt=publication.attempt)
    query = urlencode({"name": publication.artifact_name, "per_page": 100})
    listing = client.request(f"{REPO}/actions/runs/{publication.run}/artifacts?{query}")
    require(type(listing.get("total_count")) is int and listing["total_count"] == len(listing["artifacts"]) == 1,
            "exact signed Platform admission artifact required")
    artifact, = listing["artifacts"]
    origin = artifact.get("workflow_run") or {}
    require(artifact.get("name") == publication.artifact_name and artifact.get("expired") is False
            and positive(artifact.get("id")) and positive(artifact.get("size_in_bytes"))
            and artifact["size_in_bytes"] <= MAX_ARCHIVE
            and isinstance(artifact.get("digest"), str) and artifact["digest"].startswith("sha256:")
            and sha(artifact["digest"][7:]) and origin.get("id") == publication.run
            and origin.get("head_sha") == publication.source and origin.get("head_branch") == "main"
            and origin.get("repository_id") == REPOSITORY_ID and origin.get("head_repository_id") == REPOSITORY_ID,
            "signed Platform admission artifact invocation differs")
    return artifact["id"]


def snapshot(directory):
    require({entry.name for entry in directory.iterdir()} == ASSETS.keys(),
            "publication requires exactly the admission and its two proofs")
    assets = {}
    for name, limit in ASSETS.items():
        path = directory / name
        local_file(path, private=True, maximum=limit)
        assets[name] = (path.stat().st_size, f"sha256:{digest(path)}")
    return assets


def verify_admission(directory, publication, gh, cosign):
    before = snapshot(directory)
    subject = directory / OUTPUT
    require(before[OUTPUT][1] == f"sha256:{publication.admission_sha}", "signed Platform admission digest differs")
    record = read_json(subject.read_bytes())
    expected = {"schema": "elevenid.platform-installer-admission/v1", "repository": REPOSITORY,
                "platform": "linux/amd64", "status": "accepted",
                "operator_inventory_sha256": publication.inventory_sha,
                "product_admission_sha256": publication.product_admission_sha,
                "promotion_source_sha": publication.source, "promotion_run_id": publication.run,
                "promotion_run_attempt": publication.attempt}
    require(record.keys() == expected.keys() | {"acceptance"}
            and all(type(record[key]) is type(value) and record[key] == value for key, value in expected.items()),
            "signed Platform admission does not identify the selected promotion and pairing")
    evidence = record["acceptance"]
    require(isinstance(evidence, dict) and evidence.keys() == set(PHASES), "exact installed report phases required")
    for entry in evidence.values():
        require(isinstance(entry, dict) and entry.keys() == {"sha256", "run_id", "run_attempt"}
                and sha(entry["sha256"]) and positive(entry["run_id"]) and positive(entry["run_attempt"]),
                "invalid installed report reference")
    require(evidence["staged"]["sha256"] != evidence["published"]["sha256"], "installed report digest was reused")
    verify_subject(subject, directory / (OUTPUT + PROOFS[1]), gh=gh, workflow=WORKFLOW,
                   source_sha=publication.source, run_id=publication.run, run_attempt=publication.attempt,
                   cosign=cosign, signature_bundle=directory / (OUTPUT + PROOFS[0]), producer_repository=REPOSITORY)
    require(snapshot(directory) == before, "signed Platform admission archive changed during verification")
    return before


def verify_platform_coordinate(client, publication, scratch_parent):
    tag = publication.platform_tag
    release = client.request(f"{REPO}/releases/tags/{tag}")
    require(release.get("tag_name") == tag and release.get("draft") is False and release.get("prerelease") is True
            and release.get("immutable") is True, "selected Platform operator release is not immutable")
    matches = [asset for asset in release["assets"] if asset.get("name") == INVENTORY]
    require(len(matches) == 1, "selected Platform operator release lacks its exact inventory")
    asset, = matches
    size = asset.get("size")
    require(asset.get("state") == "uploaded" and type(size) is int and 0 < size <= MAX_INVENTORY
            and asset.get("digest") == f"sha256:{publication.inventory_sha}",
            "Platform version points to a different operator inventory")
    with tempfile.TemporaryDirectory(prefix="platform-admission-coordinate-", dir=scratch_parent) as directory:
        parent = Path(directory)
        inventory = parent / INVENTORY
        anonymous_download(f"https://github.com/{REPOSITORY}/releases/download/{tag}/{INVENTORY}",
                           inventory, size, parent)
        require(inventory.stat().st_size == size and digest(inventory) == publication.inventory_sha,
                "published Platform operator inventory bytes differ")
        record = read_json(inventory.read_bytes())
        require(record.get("repository") == REPOSITORY and record.get("release_tag") == tag,
                "Platform tag differs from the selected operator inventory")


def publish(client, directory, publication, artifact_id, gh, cosign):
    require(positive(artifact_id) and select_artifact(client, publication) == artifact_id,
            "publication artifact differs from the selected promotion")
    verify_tools(gh, cosign)
    assets = verify_admission(directory, publication, gh, cosign)
    verify_platform_coordinate(client, publication, directory.parent)
    release_id = publish_prerelease(client, directory, publication, assets,
                                    name=f"Platform installer admission {publication.platform_tag}")
    verify_public_assets(publication, assets, directory.parent)
    return {"schema": "elevenid.platform-installer-admission-publication/v1", "repository": REPOSITORY,
            "release_id": release_id, "release_tag": publication.tag, "platform_tag": publication.platform_tag,
            "source_sha": publication.source, "promotion_run_id": publication.run,
            "promotion_run_attempt": publication.attempt, "artifact_id": artifact_id,
            "admission_sha256": publication.admission_sha, "operator_inventory_sha256": publication.inventory_sha,
            "product_admission_sha256": publication.product_admission_sha, "anonymous_readback_verified": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("intake", "publish"))
    for name in ("platform-tag", "source", "admission-sha", "inventory-sha", "product-admission-sha"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run", "attempt"):
        parser.add_argument(f"--{name}", required=True, type=int)
    parser.add_argument("--artifact-id", type=int)
    for name in ("directory", "gh", "cosign"):
        parser.add_argument(f"--{name}", type=Path)
    args = parser.parse_args()
    publication = AdmissionPublication(args.platform_tag, args.source, args.run, args.attempt, args.admission_sha,
                                       args.inventory_sha, args.product_admission_sha)
    client = Github(os.environ.get("GH_TOKEN", ""), os.environ.get("PLATFORM_RELEASE_POLICY_TOKEN", ""))
    try:
        if args.operation == "intake":
            print(f"artifact_id={select_artifact(client, publication)}")
        else:
            require(all((args.directory, args.gh, args.cosign, args.artifact_id)), "publication paths and artifact ID required")
            print(json.dumps(publish(client, args.directory, publication, args.artifact_id, args.gh, args.cosign),
                             sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Platform admission publication refused: {error}\n")


if __name__ == "__main__":
    main()
