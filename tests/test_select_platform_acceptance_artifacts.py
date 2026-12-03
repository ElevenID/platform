import copy
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import select_platform_acceptance_artifacts as selection


class GitHub:
    def __init__(self):
        self.repo = {"id": 1140864197, "full_name": "ElevenID/application"}
        self.responses = {"repositories/1140864197": self.repo}
        for phase, run, attempt in (("staged", 20, 2), ("published", 21, 3)):
            path = f"repos/ElevenID/application/actions/runs/{run}"
            self.responses[f"{path}/attempts/{attempt}"] = {
                "repository": self.repo, "head_repository": self.repo, "head_sha": "a" * 40, "id": run,
                "run_attempt": attempt, "head_branch": "main", "path": selection.ACCEPTANCE_WORKFLOW,
                "status": "completed", "conclusion": "success", "event": "workflow_dispatch",
            }
            self.responses[f"{path}/artifacts?per_page=100"] = {"total_count": 1, "artifacts": [{
                "id": run + 100, "name": f"installer-acceptance-{phase}-{run}-{attempt}", "expired": False,
                "size_in_bytes": 1200, "digest": "sha256:" + "b" * 64,
                "workflow_run": {"id": run, "head_sha": "a" * 40, "repository_id": 1140864197,
                                 "head_repository_id": 1140864197},
            }]}

    def request(self, path):
        return self.responses[path]


def test_selects_two_reports_from_exact_application_attempts():
    chosen = selection.select(GitHub(), {"staged": "20:2", "published": "21:3"})
    assert chosen == {"repository": "ElevenID/application", "staged_run": 20, "staged_artifact_id": 120,
                      "published_run": 21, "published_artifact_id": 121}


@pytest.mark.parametrize("fault", ["shape", "head-repo", "wrong-attempt", "expired", "ambiguous", "reused"])
def test_rejects_artifacts_outside_the_selected_attempts(fault):
    client = GitHub()
    invocation = {"staged": "20:2", "published": "21:3"}
    listing = client.responses["repos/ElevenID/application/actions/runs/21/artifacts?per_page=100"]
    artifact = listing["artifacts"][0]
    if fault == "shape":
        invocation["published"] = "21"
    elif fault == "head-repo":
        artifact["workflow_run"]["head_repository_id"] = 99
    elif fault == "wrong-attempt":
        artifact["name"] = "installer-acceptance-published-21-2"
    elif fault == "expired":
        artifact["expired"] = True
    elif fault == "ambiguous":
        listing["artifacts"].append(copy.deepcopy(artifact))
        listing["total_count"] += 1
    else:
        artifact["id"] = 120
    with pytest.raises(ValueError):
        selection.select(client, invocation)
