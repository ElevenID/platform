#!/usr/bin/env python3
"""Bind gh-verified producer attestations to exact product payload and images.

The caller must first run `gh attestation verify` with the exact repository,
signer workflow, source digest/ref, and hosted-runner constraints. JSON files
alone are not proof of signature verification or a successful Actions run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import runpy
from pathlib import Path

CANDIDATE = runpy.run_path(str(Path(__file__).with_name("verify_product_candidate.py")))
LEGACY_PRODUCT_REPOSITORY = CANDIDATE["LEGACY_PRODUCT_REPOSITORY"]
PRODUCT_REPOSITORIES = CANDIDATE["PRODUCT_REPOSITORIES"]
APPLICATION_REPOSITORY_ID = "1140864197"
PRODUCER_WORKFLOW = ".github/workflows/product-packages.yml"
PRODUCER_REF = "refs/heads/main"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_json(path: Path):
    raw = path.read_bytes()
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    return json.loads(raw.decode(encoding))


def verified_statement(path: Path, source: str, run: str, attempt: str, *,
                       producer_repository: str = LEGACY_PRODUCT_REPOSITORY) -> dict:
    require(producer_repository in PRODUCT_REPOSITORIES, "unknown product producer repository")
    entries = read_json(path)
    require(isinstance(entries, list) and len(entries) == 1,
            "expected one verified producer attestation")
    result = entries[0]["verificationResult"]
    cert = result["signature"]["certificate"]
    repository_uri = f"https://github.com/{producer_repository}"
    workflow = f"{repository_uri}/{PRODUCER_WORKFLOW}@{PRODUCER_REF}"
    invocation = f"{repository_uri}/actions/runs/{run}/attempts/{attempt}"
    require(cert.get("subjectAlternativeName") == workflow
            and cert.get("githubWorkflowRepository") == producer_repository
            and cert.get("githubWorkflowRef") == PRODUCER_REF
            and cert.get("sourceRepositoryDigest") == source
            and cert.get("sourceRepositoryRef") == "refs/heads/main"
            and cert.get("runnerEnvironment") == "github-hosted"
            and cert.get("runInvocationURI") == invocation,
            "attestation certificate identity differs")
    if producer_repository != LEGACY_PRODUCT_REPOSITORY:
        require(cert.get("sourceRepositoryURI") == repository_uri
                and cert.get("sourceRepositoryIdentifier") == APPLICATION_REPOSITORY_ID,
                "attestation application repository identity differs")
    statement = result["statement"]
    require(statement.get("predicateType") == "https://slsa.dev/provenance/v1"
            and statement.get("predicate", {}).get("runDetails", {})
                .get("metadata", {}).get("invocationId") == invocation,
            "attested producer invocation differs")
    return statement


def verify(payload_path: Path, registry_path: Path, checksum_path: Path,
           attestations: Path, *,
           producer_repository: str = LEGACY_PRODUCT_REPOSITORY) -> dict:
    require(producer_repository in PRODUCT_REPOSITORIES, "unknown product producer repository")
    payload = read_json(payload_path)
    registry = read_json(registry_path)
    require(payload.get("result") == registry.get("result") == "pass"
            and registry.get("product") == payload.get("product")
            and registry.get("archive_sha256") == payload.get("archive_sha256"),
            "payload and registry reports differ")
    require(payload.get("producer_repository", LEGACY_PRODUCT_REPOSITORY) == producer_repository,
            "payload producer repository differs from the selected producer")
    require(registry.get("producer_repository", LEGACY_PRODUCT_REPOSITORY) == producer_repository,
            "registry producer repository differs from the selected producer")
    run = payload["producer_run_id"]
    attempt = payload["producer_run_attempt"]
    source = payload["source_sha"]
    archive_subject = {
        "name": "product-package.tar.gz",
        "digest": {"sha256": payload["archive_sha256"][7:]},
    }
    checksum_subject = {
        "name": "product-package.tar.gz.sha256",
        "digest": {"sha256": hashlib.sha256(checksum_path.read_bytes()).hexdigest()},
    }
    for name in ("archive.json", "checksum.json"):
        statement = verified_statement(attestations / name, source, run, attempt,
                                       producer_repository=producer_repository)
        require(archive_subject in statement.get("subject", [])
                and checksum_subject in statement.get("subject", []),
                "archive attestation subjects differ")
    registry_roles = {image["role"]: image for image in registry["images"]}
    require(set(registry_roles) == {image["role"] for image in payload["images"]},
            "registry image roles differ from package")
    for image in payload["images"]:
        role = image["role"]
        require(registry_roles[role]["uri"] == image["uri"]
                and registry_roles[role]["index_digest"] == image["digest"],
                "registry image digest differs from package")
        statement = verified_statement(attestations / f"{role}.json", source,
                                       run, attempt, producer_repository=producer_repository)
        require({"name": image["uri"],
                 "digest": {"sha256": image["digest"][7:]}}
                in statement.get("subject", []),
                "signed image digest differs from package")
    return {
        "schema": "marty.product-producer-attestation-verification/v1",
        **({"producer_repository": producer_repository}
           if producer_repository != LEGACY_PRODUCT_REPOSITORY else {}),
        "product": payload["product"],
        "source_sha": source,
        "producer_run_id": run,
        "producer_run_attempt": attempt,
        "archive_sha256": payload["archive_sha256"],
        "image_roles": sorted(registry_roles),
        "result": "pass",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer-repository", choices=PRODUCT_REPOSITORIES,
                        default=LEGACY_PRODUCT_REPOSITORY)
    parser.add_argument("--payload-report", type=Path, required=True)
    parser.add_argument("--registry-report", type=Path, required=True)
    parser.add_argument("--checksum", type=Path, required=True)
    parser.add_argument("--attestations", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.payload_report, args.registry_report, args.checksum,
                    args.attestations, producer_repository=args.producer_repository)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
