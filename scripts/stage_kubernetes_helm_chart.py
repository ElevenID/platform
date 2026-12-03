#!/usr/bin/env python3
"""Stage a standalone Marty chart from an exact authenticated installer bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import zipfile

from prepare_kubernetes_helm_values import authenticate_inputs, encode, private_directory, write_exclusive
from stage_operator_product_inputs import BUNDLE, read_bundle_inputs
from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY

CHART = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "marty"
PATHS = "files/product-input-paths.json"
RECEIPT = "chart-inputs.json"


def materialize(chart: Path, archive: Path, expected: dict, output: Path, inventory: dict,
                inventory_bytes: bytes) -> None:
    paths = json.loads((chart / PATHS).read_bytes())
    if not paths or len(set(paths.values())) != len(paths):
        raise ValueError("invalid product input mapping")
    for source, target in paths.items():
        for relative in (source, target):
            path = Path(relative)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise ValueError("invalid product input path")
        if not target.startswith(("files/keycloak/", "files/postgres/")) or (chart / target).exists():
            raise ValueError("product input overlaps chart source or is outside the asset directories")
    if any(path.is_symlink() for path in chart.rglob("*")):
        raise ValueError("chart source must contain regular files and directories")
    inputs = read_bundle_inputs(archive, expected, paths=paths, description="chart")
    receipt = {
        "schema": "elevenid.marty-chart-inputs/v1",
        "producer_repository": inventory["repository"],
        "source_sha": inventory["source_sha"],
        "release_tag": inventory["release_tag"],
        "build_run_id": inventory["build_run_id"],
        "build_run_attempt": inventory["build_run_attempt"],
        "inventory_sha256": hashlib.sha256(inventory_bytes).hexdigest(),
        "bundle_sha256": expected["sha256"],
        "inputs": [
            {"source": source, "chart_path": paths[source],
             "sha256": hashlib.sha256(inputs[source]).hexdigest(), "size": len(inputs[source])}
            for source in sorted(paths)
        ],
    }
    if not output.is_absolute() or ".." in output.parts or not output.name:
        raise ValueError("chart staging requires a new absolute output directory")
    if output.is_relative_to(chart.resolve()):
        raise ValueError("chart staging output must be outside chart source")
    parent = private_directory(output.parent)
    try:
        os.mkdir(output.name, mode=0o700, dir_fd=parent)
    finally:
        os.close(parent)
    staged_chart = output / "marty"
    shutil.copytree(chart, staged_chart)
    for source, target in paths.items():
        destination = staged_chart / target
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            stream.write(inputs[source])
    write_exclusive(output / RECEIPT, encode(receipt))


def stage(*, assets: Path, runtime_source_sha: str, release_tag: str,
          build_run_id: int, build_run_attempt: int, gh: Path, cosign: Path,
          output: Path, producer_repository: str = REPOSITORY) -> None:
    inventory, raw = authenticate_inputs(
        assets=assets, runtime_source_sha=runtime_source_sha, release_tag=release_tag,
        build_run_id=build_run_id, build_run_attempt=build_run_attempt, gh=gh, cosign=cosign,
        producer_repository=producer_repository,
    )
    archive = next(entry for entry in inventory["artifacts"] if entry["name"] == BUNDLE)
    materialize(CHART, assets / BUNDLE, archive, output, inventory, raw)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("assets", "gh", "cosign", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-source-sha", "release-tag"):
        parser.add_argument("--" + name, required=True)
    for name in ("build-run-id", "build-run-attempt"):
        parser.add_argument("--" + name, type=int, required=True)
    parser.add_argument("--producer-repository", choices=PRODUCER_REPOSITORIES, default=REPOSITORY)
    try:
        stage(**vars(parser.parse_args()))
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Kubernetes Helm chart staging refused: {error}. Preserve any partial output.\n")


if __name__ == "__main__":
    main()
