"""Acquire raw Application packager inputs from an immutable fixture release."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from acquire_application_packager_inputs import APPLICATION_API, ARCHIVE, BOUNDS, PROVENANCE
from acquire_platform_candidate import AnonymousGithub
from product_package_identity import product_repository_route
from publish_platform_candidate import anonymous_download
from stage_application_packager_inputs import stage
from verify_installer_provenance import PRODUCER_REPOSITORIES, local_file
from verify_product_candidate import require


def retained_assets(
    client: AnonymousGithub, *, repository: str, source: str, run_id: int,
    run_attempt: int, archive_sha256: str,
) -> tuple[str, dict[str, tuple[int, str]]]:
    require(
        repository in PRODUCER_REPOSITORIES
        and re.fullmatch("[0-9a-f]{40}", source) is not None
        and all(type(value) is int and 0 < value < 2**53 for value in (run_id, run_attempt))
        and re.fullmatch("[0-9a-f]{64}", archive_sha256) is not None,
        "invalid retained Application fixture selection",
    )
    download_repository = product_repository_route(
        client.request(APPLICATION_API), producer_repository=repository,
    )
    tag = f"platform-packager-inputs-{source}-r{run_id}-a{run_attempt}"
    ref = client.request(f"{APPLICATION_API}/git/ref/tags/{tag}")
    target = ref.get("object", {})
    require(
        ref.get("ref") == f"refs/tags/{tag}" and target.get("type") == "tag"
        and re.fullmatch("[0-9a-f]{40}", target.get("sha", "")) is not None,
        "fixture release tag is not the selected annotated ref",
    )
    annotated = client.request(f"{APPLICATION_API}/git/tags/{target['sha']}")
    require(
        annotated.get("tag") == tag and annotated.get("object", {}).get("type") == "commit"
        and annotated["object"].get("sha") == source,
        "fixture release tag refers to a different source",
    )
    release = client.request(f"{APPLICATION_API}/releases/tags/{tag}")
    require(
        release.get("tag_name") == tag and release.get("draft") is False
        and release.get("prerelease") is True and release.get("immutable") is True,
        "immutable Application fixture prerelease required",
    )
    release_assets = release.get("assets", [])
    require(
        len(release_assets) == len(BOUNDS) and {asset.get("name") for asset in release_assets} == BOUNDS.keys(),
        "retained fixture release asset roster differs",
    )
    base = f"https://github.com/{download_repository}/releases/download/{tag}"
    original_base = f"https://github.com/{repository}/releases/download/{tag}"
    expected = {}
    for asset in release_assets:
        name, size, digest = asset["name"], asset.get("size"), asset.get("digest")
        require(
            asset.get("state") == "uploaded" and type(size) is int and 0 < size <= BOUNDS[name]
            and isinstance(digest, str) and re.fullmatch("sha256:[0-9a-f]{64}", digest) is not None
            and asset.get("browser_download_url") in (f"{base}/{name}", f"{original_base}/{name}"),
            "retained fixture release asset metadata differs",
        )
        expected[name] = size, digest.removeprefix("sha256:")
    require(expected[ARCHIVE][1] == archive_sha256, "retained fixture archive pin differs")
    return base, expected


def acquire_retained(
    output: Path, *, gh: Path, repository: str, source: str,
    run_id: int, run_attempt: int, archive_sha256: str,
) -> int:
    with tempfile.TemporaryDirectory(prefix="platform-retained-packager-fixture-") as scratch:
        directory = Path(scratch).resolve()
        client = AnonymousGithub(directory, scope=APPLICATION_API)
        base, assets = retained_assets(
            client, repository=repository, source=source, run_id=run_id, run_attempt=run_attempt,
            archive_sha256=archive_sha256,
        )
        for name, (size, sha256) in assets.items():
            destination = directory / name
            anonymous_download(f"{base}/{name}", destination, size, directory)
            local_file(destination, maximum=size, private=True)
            with destination.open("rb") as stream:
                require(
                    destination.stat().st_size == size and hashlib.file_digest(stream, "sha256").hexdigest() == sha256,
                    "retained fixture asset bytes differ",
                )
        return stage(
            directory / ARCHIVE, directory / PROVENANCE, output,
            gh=gh, repository=repository, source=source, run_id=run_id,
            run_attempt=run_attempt, archive_sha256=archive_sha256,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", choices=PRODUCER_REPOSITORIES, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--gh", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        count = acquire_retained(**vars(args))
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        parser.exit(1, f"Could not acquire retained Application packager inputs: {error}\n")
    print(f"Staged {count} Application inputs from the immutable fixture release")


if __name__ == "__main__":
    main()
