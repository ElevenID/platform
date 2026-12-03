"""Bind a Platform candidate acquisition to a retained installation observation."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from uuid import UUID

from acquire_platform_candidate import AnonymousGithub, published_assets, verify_tools
from publish_platform_candidate import (
    Candidate, Github, OPERATOR, RECEIPT, REPOSITORY, candidate_artifact_metadata, staged_assets,
)
from verify_installer_provenance import local_file
from verify_product_candidate import read_json, require

MAX_RECORD = 65536
HEX = re.compile(r"[0-9a-f]{64}")
ACQUISITION_SCHEMA = "elevenid.platform-operator-acquisition/v1"
OBSERVATION_SCHEMA = "elevenid.platform-installed-candidate-observation/v1"
BINDING_SCHEMA = "elevenid.platform-candidate-evidence-binding/v1"


def read_record(path: Path, expected_sha256: str) -> dict:
    local_file(path, private=True, maximum=MAX_RECORD)
    with path.open("rb") as stream:
        data = stream.read(MAX_RECORD + 1)
    require(len(data) <= MAX_RECORD and hashlib.sha256(data).hexdigest() == expected_sha256,
            "candidate evidence record differs from the selected digest")
    return read_json(data)


def positive(value) -> bool:
    return type(value) is int and 0 < value < 2**53


def sha256(value) -> bool:
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def check_current_origin(phase: str, candidate: Candidate, origin: dict, assets: dict, token: str) -> None:
    if phase == "staged":
        metadata = candidate_artifact_metadata(Github(token), candidate)
        require(origin == {
            "artifact_id": metadata["id"], "archive_bytes": metadata["size_in_bytes"],
            "archive_digest": metadata["digest"],
        }, "staged acquisition differs from current Actions artifact metadata")
    else:
        with tempfile.TemporaryDirectory(prefix="platform-binding-origin-") as temporary:
            actual = published_assets(AnonymousGithub(Path(temporary)), candidate)
        require(actual == (origin, assets), "published acquisition differs from current immutable release")


def bind(*, phase: str, acquisition: Path, acquisition_sha: str, observation: Path,
         observation_sha: str, candidate: Candidate, gh: Path, cosign: Path, check_origin: bool = False, token: str = "") -> dict:
    candidate.validate()
    require(phase in ("staged", "published"), "acquisition phase is invalid")
    acquired = read_record(acquisition / "acquisition.json", acquisition_sha)
    observed = read_record(observation, observation_sha)
    platform = {
        "source_sha": candidate.source, "release_tag": candidate.tag, "run_id": candidate.run,
        "run_attempt": candidate.attempt, "inventory_sha256": candidate.inventory_sha,
        "product_inputs_sha256": candidate.inputs_sha,
    }
    expected = {
        **platform, "schema": ACQUISITION_SCHEMA, "phase": phase, "repository": REPOSITORY,
        "inventory_version": candidate.inventory_version,
    }
    expected["operator_inventory_sha256"] = expected.pop("inventory_sha256")
    require(acquired.keys() == expected.keys() | {"origin", "assets"} and
            all(type(acquired[key]) is type(value) and acquired[key] == value
                for key, value in expected.items()), "acquisition selection differs")
    origin = acquired["origin"]
    require(isinstance(origin, dict), "acquisition origin is invalid")
    if phase == "staged":
        require(origin.keys() == {"artifact_id", "archive_bytes", "archive_digest"}
                and positive(origin["artifact_id"]) and positive(origin["archive_bytes"])
                and origin["archive_bytes"] <= sum(candidate.asset_limits.values()) + 1024 * 1024
                and isinstance(origin["archive_digest"], str)
                and origin["archive_digest"].startswith("sha256:")
                and sha256(origin["archive_digest"][7:]), "staged archive identity differs")
    else:
        require(origin.keys() == {"release_id", "immutable", "anonymous"}
                and positive(origin["release_id"]) and origin["immutable"] is True
                and origin["anonymous"] is True, "published acquisition origin differs")

    verify_tools(gh, cosign)
    files = acquisition / "assets"
    assets = staged_assets(files, candidate, gh, cosign)
    require(acquired["assets"] == {name: {"bytes": size, "digest": digest}
                                  for name, (size, digest) in assets.items()}
            and all(type(entry["bytes"]) is int for entry in acquired["assets"].values()),
            "acquisition assets differ from the authenticated candidate")
    if check_origin:
        check_current_origin(phase, candidate, origin, assets, token)
    receipt = read_record(files / RECEIPT, candidate.inputs_sha)
    product = {
        "source_sha": receipt["source_sha"], "release_tag": receipt["release_tag"],
        "inventory_sha256": "sha256:" + receipt["inventory_sha256"],
    }
    platform["operator_sha256"] = assets[OPERATOR][1].removeprefix("sha256:")
    binding = {
        "installation_id", "installation_revision", "engine_id", "retained_selection_sha256",
        "bundle_validation_sha256", "runtime_preflight_sha256",
    }
    require(observed.keys() == binding | {"schema", "phase", "platform", "product",
                                        "installation_ready", "live_runtime_checked"}
            and observed["schema"] == OBSERVATION_SCHEMA and observed["phase"] == "provisioning"
            and observed["installation_ready"] is False and observed["live_runtime_checked"] is False,
            "observation is not the retained provisioning checkpoint")
    observed_platform = observed["platform"]
    require(isinstance(observed_platform, dict) and observed_platform.keys() == platform.keys()
            and all(type(observed_platform[key]) is type(value) and observed_platform[key] == value
                    for key, value in platform.items()) and observed["product"] == product,
            "retained observation differs from the authenticated candidate")
    identity, engine = observed["installation_id"], observed["engine_id"]
    require(isinstance(identity, str) and str(UUID(identity)) == identity
            and isinstance(engine, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:-]{7,127}", engine)
            and positive(observed["installation_revision"])
            and all(sha256(observed[key]) for key in binding if key.endswith("_sha256")),
            "retained installation identity is invalid")
    return {
        "schema": BINDING_SCHEMA, "phase": phase, "acquisition_sha256": acquisition_sha,
        "observation_sha256": observation_sha, "platform": platform, "product": product,
        **{key: observed[key] for key in binding},
        "installation_ready": False, "live_runtime_checked": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("staged", "published"))
    for name in ("tag", "source", "inputs-sha", "inventory-sha", "acquisition-sha", "observation-sha"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run", "attempt"):
        parser.add_argument(f"--{name}", required=True, type=int)
    for name in ("acquisition", "observation", "gh", "cosign"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--inventory-version", choices=(1, 2), default=1, type=int)
    parser.add_argument("--check-current-origin", action="store_true",
                        help="compare the retained origin against current GitHub metadata")
    args = parser.parse_args()
    candidate = Candidate(args.tag, args.source, args.run, args.attempt, args.inputs_sha, args.inventory_sha,
                          inventory_version=args.inventory_version)
    try:
        result = bind(phase=args.phase, acquisition=args.acquisition, acquisition_sha=args.acquisition_sha,
                      observation=args.observation, observation_sha=args.observation_sha,
                      candidate=candidate, gh=args.gh, cosign=args.cosign, check_origin=args.check_current_origin,
                      token=os.environ.get("GH_TOKEN", "") if args.phase == "staged" and args.check_current_origin else "")
    except (KeyError, ValueError, OSError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Platform candidate evidence binding failed: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
