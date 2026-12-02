"""Select the exact Actions artifacts for staged and published installed reports."""
from __future__ import annotations

import argparse
import os
import re

from prepare_platform_admission import ACCEPTANCE_WORKFLOW, PHASES, selected_run
from publish_platform_candidate import Github
from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY_ID
from verify_product_candidate import require


def select(client, selections):
    repo_id = int(REPOSITORY_ID)
    repository = client.request(f"repositories/{repo_id}")
    name = repository.get("full_name")
    require(repository.get("id") == repo_id and name in PRODUCER_REPOSITORIES,
            "retained application repository identity differs")
    outputs = {"repository": name}
    for phase in PHASES:
        selection = selections[phase]
        require(re.fullmatch(r"[1-9][0-9]{0,15}:[1-9][0-9]{0,15}", selection),
                "installed report requires an exact run and attempt")
        run, attempt = map(int, selection.split(":"))
        record = selected_run(client, repository=name, repository_id=repo_id, workflow=ACCEPTANCE_WORKFLOW,
                              run=run, attempt=attempt)
        listing = client.request(f"repos/{name}/actions/runs/{run}/artifacts?per_page=100")
        roster = listing["artifacts"]
        require(type(listing["total_count"]) is int and len(roster) == listing["total_count"] <= 100,
                "installed report artifact listing is incomplete")
        matches = [asset for asset in roster if asset.get("name") == f"installer-acceptance-{phase}-{run}-{attempt}"]
        require(len(matches) == 1, "exact installed report artifact missing or ambiguous")
        asset = matches[0]
        artifact_id = asset.get("id")
        origin = asset.get("workflow_run") or {}
        require(type(artifact_id) is int and 0 < artifact_id < 2**53 and asset.get("expired") is False
                and type(asset.get("size_in_bytes")) is int and 0 < asset["size_in_bytes"] <= 4 * 1024 * 1024
                and isinstance(asset.get("digest"), str) and re.fullmatch(r"sha256:[0-9a-f]{64}", asset["digest"])
                and origin.get("id") == run and origin.get("head_sha") == record["head_sha"]
                and origin.get("repository_id") == repo_id and origin.get("head_repository_id") == repo_id,
                "installed report artifact provenance or custody differs")
        outputs[f"{phase}_run"] = run
        outputs[f"{phase}_artifact_id"] = artifact_id
    require(outputs["staged_artifact_id"] != outputs["published_artifact_id"], "installed report artifact was reused")
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for phase in PHASES:
        parser.add_argument(f"--{phase}", required=True)
    args = parser.parse_args()
    try:
        outputs = select(Github(os.environ.get("APPLICATION_ACCEPTANCE_READ_TOKEN", "")), vars(args))
    except (ValueError, KeyError, TypeError, OSError) as error:
        parser.exit(1, f"Installed report acquisition refused: {error}\n")
    for name, value in outputs.items():
        print(f"{name}={value}")


if __name__ == "__main__":
    main()
