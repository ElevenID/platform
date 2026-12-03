"""Acquire a selected Application packager fixture from GitHub Actions."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import tempfile
import zipfile

from acquire_platform_candidate import APPLICATION_API, download_actions_archive, extract_actions_archive
from product_package_identity import PRODUCT_REPOSITORY_ID, product_repository_route
from publish_platform_candidate import Github
from stage_application_packager_inputs import ARCHIVE_LIMIT, PROVENANCE_LIMIT, WORKFLOW, stage
from verify_installer_provenance import PRODUCER_REPOSITORIES
from verify_product_candidate import require


ARCHIVE = "platform-packager-inputs.zip"
PROVENANCE = ARCHIVE + ".provenance.jsonl"
BOUNDS = {ARCHIVE: ARCHIVE_LIMIT, PROVENANCE: PROVENANCE_LIMIT}
REPO_ID = int(PRODUCT_REPOSITORY_ID)


@dataclass(frozen=True)
class Selection:
    repository: str
    source: str
    run_id: int
    run_attempt: int
    artifact_id: int
    artifact_sha256: str
    archive_sha256: str

    def validate(self) -> None:
        require(
            self.repository in PRODUCER_REPOSITORIES
            and re.fullmatch("[0-9a-f]{40}", self.source) is not None
            and all(type(number) is int and 0 < number < 2**53
                    for number in (self.run_id, self.run_attempt, self.artifact_id))
            and all(re.fullmatch("[0-9a-f]{64}", digest) is not None
                    for digest in (self.artifact_sha256, self.archive_sha256)),
            "invalid Application fixture selection",
        )

    @property
    def artifact_name(self) -> str:
        return f"platform-packager-inputs-{self.source}-{self.run_attempt}"


def artifact_metadata(client: Github, selected: Selection) -> dict:
    selected.validate()
    product_repository_route(client.request(APPLICATION_API), producer_repository=selected.repository)
    run = client.request(f"{APPLICATION_API}/actions/runs/{selected.run_id}/attempts/{selected.run_attempt}")
    require(
        run.get("id") == selected.run_id
        and run.get("run_attempt") == selected.run_attempt
        and run.get("path") == WORKFLOW
        and run.get("head_sha") == selected.source
        and run.get("head_branch") == "main"
        and run.get("event") == "workflow_dispatch"
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and run.get("repository", {}).get("id") == REPO_ID
        and run.get("head_repository", {}).get("id") == REPO_ID,
        "Application fixture workflow attempt differs",
    )
    artifact = client.request(f"{APPLICATION_API}/actions/artifacts/{selected.artifact_id}")
    origin = artifact.get("workflow_run", {})
    require(
        artifact.get("id") == selected.artifact_id
        and artifact.get("name") == selected.artifact_name
        and artifact.get("digest") == f"sha256:{selected.artifact_sha256}"
        and artifact.get("expired") is False
        and origin.get("id") == selected.run_id
        and origin.get("repository_id") == REPO_ID
        and origin.get("head_repository_id") == REPO_ID
        and origin.get("head_branch") == "main"
        and origin.get("head_sha") == selected.source,
        "Application fixture artifact differs or has expired",
    )
    return artifact


def acquire(client: Github, selection: Selection, gh: Path, output: Path) -> dict:
    metadata = artifact_metadata(client, selection)
    with tempfile.TemporaryDirectory(prefix="platform-application-artifact-") as scratch:
        directory = Path(scratch).resolve()
        original = directory / "actions-original.zip"
        download_actions_archive(client, APPLICATION_API, metadata, BOUNDS, original)
        result = extract_actions_archive(original, directory, BOUNDS, metadata)
        result["input_count"] = stage(
            directory / ARCHIVE, directory / PROVENANCE, output,
            gh=gh, repository=selection.repository, source=selection.source,
            run_id=selection.run_id, run_attempt=selection.run_attempt,
            archive_sha256=selection.archive_sha256,
        )
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", choices=PRODUCER_REPOSITORIES, required=True)
    for name in ("source", "artifact-sha256", "archive-sha256"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run-id", "run-attempt", "artifact-id"):
        parser.add_argument(f"--{name}", type=int, required=True)
    parser.add_argument("--gh", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    selected = Selection(
        args.repository, args.source, args.run_id, args.run_attempt,
        args.artifact_id, args.artifact_sha256, args.archive_sha256,
    )
    try:
        result = acquire(Github(os.environ.get("GH_TOKEN", "")), selected, args.gh, args.output)
    except (ValueError, OSError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Could not acquire Application packager inputs: {error}\n")
    print(f"Staged {result['input_count']} Application inputs from artifact {result['artifact_id']}")


if __name__ == "__main__":
    main()
