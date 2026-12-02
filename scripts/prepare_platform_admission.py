"""Prepare the unsigned Platform admission from immutable, authenticated release evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from acquire_platform_candidate import acquire
from publish_platform_candidate import (
    Candidate, Github, INVENTORY, OPERATOR, PROOFS, RECEIPT, REPOSITORY as PLATFORM,
    anonymous_download, digest,
)
from verify_installer_provenance import (
    PLATFORM_OPERATOR_REPOSITORY_ID, PRODUCER_REPOSITORIES, REPOSITORY_ID,
    command, local_file, verify_subject,
)
from verify_product_candidate import read_json, require

WORKFLOW = ".github/workflows/installer-promote.yml"
ACCEPTANCE_WORKFLOW = ".github/workflows/installer-acceptance.yml"
APP_INVENTORY = "operator-product-inventory.json"
APP_ADMISSION = "operator-product-admission.json"
REPORT = "installer-acceptance.json"
OUTPUT = "platform-installer-admission.json"
PHASES = ("staged", "published")


def selected_run(client, *, repository, repository_id, workflow, run, attempt, source=None, active=False):
    require(type(run) is int and 0 < run < 2**53 and type(attempt) is int and 0 < attempt < 2**53,
            "invalid promotion or acceptance invocation")
    record = client.request(f"repos/{repository}/actions/runs/{run}/attempts/{attempt}")
    identity = record.get("repository") or {}
    head = record.get("head_repository") or {}
    identities = PRODUCER_REPOSITORIES if repository_id == int(REPOSITORY_ID) else (repository,)
    require(identity.get("id") == repository_id and identity.get("full_name") in identities
            and head.get("id") == repository_id and head.get("full_name") in identities
            and type(record.get("id")) is int and record["id"] == run
            and type(record.get("run_attempt")) is int and record["run_attempt"] == attempt
            and record.get("path") == workflow and isinstance(record.get("head_sha"), str)
            and re.fullmatch(r"[0-9a-f]{40}", record["head_sha"])
            and (source is None or record["head_sha"] == source)
            and record.get("head_branch") == "main" and record.get("event") == "workflow_dispatch"
            and record.get("status") == ("in_progress" if active else "completed")
            and record.get("conclusion") == (None if active else "success"),
            "promotion or acceptance is not the selected protected repository invocation")
    return record


def acquire_application_subject(client, repository, tag, name, destination, *, prerelease):
    release = client.request(f"repos/{repository}/releases/tags/{tag}")
    require(release.get("tag_name") == tag and release.get("draft") is False
            and release.get("immutable") is True and release.get("prerelease") is prerelease,
            "application subject requires its exact immutable release")
    for suffix in ("", *PROOFS):
        filename = name + suffix
        matches = [item for item in release["assets"] if item.get("name") == filename]
        limit = 1024 * 1024 if suffix else 65536
        require(len(matches) == 1, "application release subject or proof is missing or ambiguous")
        entry = matches[0]
        size = entry.get("size")
        expected = entry.get("digest")
        require(type(size) is int and 0 < size <= limit and isinstance(expected, str)
                and re.fullmatch(r"sha256:[0-9a-f]{64}", expected), "invalid immutable asset metadata")
        output = destination / filename
        anonymous_download(f"https://github.com/{repository}/releases/download/{tag}/{filename}",
                           output, size, destination)
        output.chmod(0o600)
        require(output.stat().st_size == size and f"sha256:{digest(output)}" == expected,
                "anonymous application asset differs from its immutable release")
    return destination / name


def verify_installed_report(client, *, directory, phase, evidence, receipt, operator_digest, repository, gh, cosign):
    path = directory / REPORT
    require({item.name for item in directory.iterdir()} == {REPORT, *(REPORT + suffix for suffix in PROOFS)},
            "installed report directory does not match the exact proof roster")
    local_file(path, private=True, maximum=256 * 1024)
    raw = path.read_bytes()
    require(len(raw) <= 256 * 1024 and hashlib.sha256(raw).hexdigest() == evidence["sha256"],
            "installed report differs from the signed application admission")
    report = read_json(raw)
    require(report.keys() == {"schema", "platform_operator_inventory_sha256", "installed_journey"}
            and report["schema"] == "elevenid.operator-product-acceptance/v1"
            and report["platform_operator_inventory_sha256"] == operator_digest,
            "installed report does not identify the exact Platform operator")
    journey = report["installed_journey"]
    signer = receipt["producer_repository"]
    expected = {"schema": "elevenid.installer-acceptance/v1", "repository": signer,
                "source_sha": receipt["source_sha"], "release_tag": receipt["release_tag"],
                "source_ref": "refs/heads/main", "workflow": ACCEPTANCE_WORKFLOW,
                "phase": phase, "platform": "linux/amd64", "inventory_sha256": "sha256:" + receipt["inventory_sha256"],
                "run_id": evidence["run_id"], "run_attempt": evidence["run_attempt"]}
    require(isinstance(journey, dict) and all(type(journey.get(key)) is type(value) and journey[key] == value
                                            for key, value in expected.items()),
            "installed report phase, application product or invocation differs")
    source = journey["harness_source_sha"]
    selected_run(client, repository=repository, repository_id=int(REPOSITORY_ID), workflow=ACCEPTANCE_WORKFLOW,
                 source=source, run=evidence["run_id"], attempt=evidence["run_attempt"])
    signature = path.with_name(REPORT + PROOFS[0])
    provenance = path.with_name(REPORT + PROOFS[1])
    for proof in (signature, provenance):
        local_file(proof, private=True, maximum=1024 * 1024)
    verify_subject(path, provenance, gh=gh, cosign=cosign, signature_bundle=signature, workflow=ACCEPTANCE_WORKFLOW,
                   source_sha=source, run_id=evidence["run_id"], run_attempt=evidence["run_attempt"],
                   producer_repository=signer)
    require(path.read_bytes() == raw, "installed report changed during verification")


def prepare(*, client, candidate, application_admission_sha, reports, gh, cosign, output,
            promotion_source, promotion_run, promotion_attempt, application_client=None):
    if application_client is None:
        application_client = client
    candidate.validate()
    require(os.name == "posix" and os.uname().sysname == "Linux" and os.uname().machine == "x86_64",
            "Platform promotion requires native Linux amd64")
    require(re.fullmatch(r"[0-9a-f]{64}", application_admission_sha), "exact application admission digest required")
    require(output.name == OUTPUT and output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and output.parent.stat().st_uid == os.getuid() and output.parent.stat().st_mode & 0o077 == 0
            and not os.path.lexists(output), "Platform admission output must be new in a private directory")
    require(cosign.name == "cosign", "native verifier requires the pinned cosign filename")
    selected_run(client, repository=PLATFORM, repository_id=int(PLATFORM_OPERATOR_REPOSITORY_ID),
                 workflow=WORKFLOW, source=promotion_source, run=promotion_run, attempt=promotion_attempt, active=True)

    with tempfile.TemporaryDirectory(prefix="platform-admission-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        acquisition = scratch / "candidate"
        acquired = acquire("published", acquisition, candidate, gh, cosign)
        platform = acquisition / "assets"
        receipt = read_json((platform / RECEIPT).read_bytes())
        tag, signer = receipt["release_tag"], receipt["producer_repository"]
        require(receipt["schema"] == "elevenid.operator-product-inputs/v2" and signer in PRODUCER_REPOSITORIES
                and len(tag) <= 160 and re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag),
                "Platform promotion requires an independent stable application product")
        identity = application_client.request(f"repositories/{REPOSITORY_ID}")
        repository = identity.get("full_name")
        require(identity.get("id") == int(REPOSITORY_ID) and repository in PRODUCER_REPOSITORIES,
                "retained application repository identity differs")
        app = scratch / "application"
        app.mkdir(mode=0o700)
        inventory = acquire_application_subject(application_client, repository, tag, APP_INVENTORY, app, prerelease=False)
        admission = acquire_application_subject(application_client, repository, f"operator-product-admission-{tag}",
                                                APP_ADMISSION, app, prerelease=True)

        selected = platform / OPERATOR
        executable = scratch / OPERATOR
        shutil.copyfile(selected, executable)
        require(f"sha256:{digest(executable)}" == acquired["assets"][OPERATOR]["digest"], "private operator copy differs from verified candidate")
        executable.chmod(0o700)
        args = [str(executable), "verify-platform-release", "--check-product-admission",
                "--inventory-version", str(candidate.inventory_version),
                str(platform), str(cosign.parent), str(gh), candidate.source, candidate.tag, str(candidate.run),
                str(candidate.attempt), candidate.inputs_sha, str(inventory), candidate.inventory_sha,
                str(admission), application_admission_sha]
        require(command(args).strip() == application_admission_sha, "native application admission verification failed")
        require(digest(platform / INVENTORY) == candidate.inventory_sha and digest(admission) == application_admission_sha,
                "verified Platform or application selection changed")
        references = read_json(admission.read_bytes())["acceptance"]
        for phase in PHASES:
            verify_installed_report(application_client, directory=reports[phase], phase=phase, evidence=references[phase],
                                    receipt=receipt, operator_digest=candidate.inventory_sha,
                                    repository=repository, gh=gh, cosign=cosign)
        record = {"schema": "elevenid.platform-installer-admission/v1", "repository": PLATFORM,
                  "platform": "linux/amd64", "status": "accepted", "operator_inventory_sha256": candidate.inventory_sha,
                  "product_admission_sha256": application_admission_sha, "promotion_source_sha": promotion_source,
                  "promotion_run_id": promotion_run, "promotion_run_attempt": promotion_attempt, "acceptance": references}
        with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
            json.dump(record, stream, sort_keys=True)
            stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tag", "source", "inputs-sha", "inventory-sha", "application-admission-sha", "promotion-source"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run", "attempt", "promotion-run", "promotion-attempt"):
        parser.add_argument(f"--{name}", required=True, type=int)
    for name in ("gh", "cosign", "staged", "published", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--inventory-version", type=int, choices=(1, 2), required=True)
    args = parser.parse_args()
    candidate = Candidate(args.tag, args.source, args.run, args.attempt, args.inputs_sha, args.inventory_sha,
                          inventory_version=args.inventory_version)
    try:
        application_token = os.environ.get("APPLICATION_ACCEPTANCE_READ_TOKEN")
        prepare(client=Github(os.environ.get("GH_TOKEN", "")), candidate=candidate,
                application_client=Github(application_token) if application_token else None,
                application_admission_sha=args.application_admission_sha,
                reports={"staged": args.staged, "published": args.published},
                gh=args.gh, cosign=args.cosign, output=args.output, promotion_source=args.promotion_source,
                promotion_run=args.promotion_run, promotion_attempt=args.promotion_attempt)
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Platform promotion preflight refused: {error}\n")


if __name__ == "__main__":
    main()
