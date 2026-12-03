from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import acquire_application_packager_inputs as acquire


@pytest.fixture
def valid():
    selected = acquire.Selection(
        "ElevenID/marty-ui", "a" * 40, 123, 2, 321, "b" * 64, "c" * 64,
    )
    repository = {
        "id": 1140864197, "full_name": "ElevenID/application", "node_id": "R_kgDORAA0xQ",
    }
    run = {
        "id": selected.run_id, "run_attempt": selected.run_attempt, "path": acquire.WORKFLOW,
        "head_sha": selected.source, "head_branch": "main", "event": "workflow_dispatch",
        "status": "completed", "conclusion": "success", "repository": repository,
        "head_repository": repository,
    }
    artifact = {
        "id": selected.artifact_id, "name": selected.artifact_name, "size_in_bytes": 1234,
        "digest": f"sha256:{selected.artifact_sha256}", "expired": False,
        "workflow_run": {
            "id": selected.run_id, "repository_id": repository["id"], "head_repository_id": repository["id"],
            "head_branch": "main", "head_sha": selected.source,
        },
    }
    metadata = {
        acquire.APPLICATION_API: repository,
        f"{acquire.APPLICATION_API}/actions/runs/123/attempts/2": run,
        f"{acquire.APPLICATION_API}/actions/artifacts/321": artifact,
    }

    class Client:
        def request(self, path):
            return metadata[path]

    return selected, Client(), run, artifact


def test_historical_producer_routes_through_renamed_repository(valid):
    selected, client, _, artifact = valid
    assert acquire.artifact_metadata(client, selected) == artifact
    renamed = replace(selected, repository="ElevenID/application")
    assert acquire.artifact_metadata(client, renamed) == artifact


@pytest.mark.parametrize(
    ("record", "key", "value"),
    (
        ("run", "status", "in_progress"),
        ("run", "run_attempt", 1),
        ("run", "head_branch", "backfill"),
        ("run", "path", ".github/workflows/other.yml"),
        ("run", "head_repository", {"id": 1}),
        ("artifact", "id", 10),
        ("artifact", "expired", True),
        ("artifact", "digest", "sha256:" + "e" * 64),
        ("artifact", "name", "platform-packager-inputs-" + "a" * 40 + "-1"),
        ("artifact", "workflow_run", {"head_repository_id": 1}),
    ),
)
def test_refuse_mismatched_run_or_artifact(valid, record, key, value):
    selected, client, run, artifact = valid
    (run if record == "run" else artifact)[key] = value
    with pytest.raises(ValueError):
        acquire.artifact_metadata(client, selected)


def test_acquisition_stages_only_bounded_exact_members(valid, tmp_path, monkeypatch):
    selection, client, _, artifact = valid
    calls = []

    def download(actual_client, scope, metadata, bounds, original):
        assert (actual_client, scope, metadata) == (client, acquire.APPLICATION_API, artifact)
        assert set(bounds) == {"platform-packager-inputs.zip", "platform-packager-inputs.zip.provenance.jsonl"}
        calls.append("download")

    def extract(original, directory, bounds, metadata):
        assert (original.parent, bounds, metadata) == (directory, acquire.BOUNDS, artifact)
        calls.append("extract")
        return {"artifact_id": 321}

    def stage(archive, provenance, output, **identity):
        assert archive.parent == provenance.parent
        assert (archive.name, provenance.name) == (acquire.ARCHIVE, acquire.PROVENANCE)
        assert (output, identity["run_id"], identity["run_attempt"]) == (tmp_path / "target", 123, 2)
        assert identity["archive_sha256"] == selection.archive_sha256
        calls.append("stage")
        return 303

    monkeypatch.setattr(acquire, "download_actions_archive", download)
    monkeypatch.setattr(acquire, "extract_actions_archive", extract)
    monkeypatch.setattr(acquire, "stage", stage)
    assert acquire.acquire(client, selection, tmp_path / "gh", tmp_path / "target") == {
        "artifact_id": 321, "input_count": 303,
    }
    assert calls == ["download", "extract", "stage"]
