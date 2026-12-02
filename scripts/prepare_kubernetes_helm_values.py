#!/usr/bin/env python3
"""Project authenticated installer images into Kubernetes development values.

The complete prepared installer inputs and their Sigstore/SLSA sidecars must be
in a private, caller-owned directory, with no concurrent writer. Runtime source,
tag and producer invocation are independent required inputs, never inferred from
an unverified record. The existing installer validators and pinned verifiers
authenticate the same bytes before either output is written.

Outputs are JSON (accepted by Helm as values): --output for the Marty chart and
--openbao-output for the official OpenBao chart. Both paths must be new files in
private directories. Preserve any partial output on failure. The OpenBao chart
0.30.6 requires registry/repository:tag, so its override uses tag@sha256; the digest
is unchanged. The installer UI is ui-selfhost, not the separate ui image.

This performs no deployment, artifact execution, admission, candidate dispatch,
or Kubernetes qualification. Chart source is separate caller-supplied metadata;
runtime signatures do not authenticate the chart. Retain the original evidence
and perform the target's admission/acceptance steps before runtime mutation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY, local_file
from verify_product_candidate import require
from verify_stable_installer import (
    ARTIFACT_LIMITS, INVENTORY, STABLE_TAG, verify_nightly_release, verify_release,
)


IMAGE_URIS = {
    "ui": "ghcr.io/elevenid/marty-ui-oss/ui",
    "services": "ghcr.io/elevenid/marty-ui-oss/services",
    "migrations": "ghcr.io/elevenid/marty-ui-oss/migrations",
    "openbao_didcomm": "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm",
    "keycloak": "ghcr.io/elevenid/marty-ui-oss/keycloak",
}
UI_SELFHOST = "ghcr.io/elevenid/marty-ui-oss/ui-selfhost"
TOOLS = {
    'cosign': ('424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa', 145688404),
    'gh': ('cbfdc94f3a5c0713c0d6df3e0a1d88a59a76b0c52332aad7d21d112f9da2cc0e', 41070752),
}

ROLE_INPUTS = {
    "ui": "ui",
    "services": "gateway",
    "migrations": "db-migrate",
    "keycloak": "keycloak",
    "openbao_didcomm": "openbao_didcomm_image",
}
UPSTREAM_IMAGES = {
    "postgres": "docker.io/library/postgres",
    "redis": "docker.io/library/redis",
}
RECORD_LIMIT = 65536
PROOF_LIMIT = 4 * 1024 * 1024


def private_directory(path: Path) -> int:
    require(path.is_absolute() and ".." not in path.parts,
                    "installer directory path invalid")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            require(info.st_uid in (0, os.geteuid())
                            and (not info.st_mode & 0o022
                                 or info.st_uid == 0 and info.st_mode & stat.S_ISVTX),
                            "installer directory ancestor is untrusted")
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                        "installer directory must be private and caller-owned")
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_file(path: Path, maximum: int, executable=False):
    local_file(path, private=True, maximum=maximum)
    parent = private_directory(path.parent)
    os.close(parent)
    info = path.lstat()
    require(info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == (0o700 if executable else 0o600),
                    'private file mode or links differ')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        total = 0
        for chunk in iter(lambda: stream.read(65536), b''):
            total += len(chunk)
            require(total <= maximum, 'input exceeds bound')
            digest.update(chunk)
    require(total == info.st_size, 'input changed')
    return digest.hexdigest(), total


def write_exclusive(path: Path, raw: bytes) -> None:
    # Linux workflow only; leave every partial file in place on uncertainty.
    require(os.name == "posix" and path.is_absolute() and ".." not in path.parts,
                    "private absolute Linux output required")
    parent = private_directory(path.parent)
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        try:
            os.fsync(parent)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def encode(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def _images(inventory: dict) -> dict[str, str]:
    """Internal projection of the already bound installer service image map."""
    selected = inventory["images"]
    repositories = {**IMAGE_URIS, "ui": UI_SELFHOST}
    images = {}
    for role, name in ROLE_INPUTS.items():
        reference = selected.get(name)
        require(isinstance(reference, str) and re.fullmatch(
            re.escape(repositories[role]) + r"@sha256:[0-9a-f]{64}", reference) is not None,
            f"installer image role {role} is missing or has a different repository")
        images[role] = reference
    require(len({image.split("@", 1)[1] for image in images.values()}) == len(images),
                    "installer image role digests are not distinct")
    # Preserve aliases that the native installer relies on. The Helm chart uses
    # one shared services image and one Keycloak image, including its jobs.
    for service in ("gateway", "issuance", "issuance-native", "issuance-migrations", "signing-keys"):
        require(selected.get(service) == images["services"],
                        "native service and issuance image bindings differ")
    for service in ("keycloak", "keycloak-configurator"):
        require(selected.get(service) == images["keycloak"],
                        "Keycloak configurator image binding differs")
    for service, role in (("db-migrate", "migrations"), ("kms-initialize", "migrations"), ("ui", "ui")):
        require(selected.get(service) == images[role], "dedicated installer image binding differs")
    # Reject a split digest elsewhere in the signed service map instead of
    # silently collapsing it to the gateway's selected image.
    by_repository = {image.split("@", 1)[0]: image for image in images.values()}
    for image in selected.values():
        repository = image.split("@", 1)[0]
        require(repository not in by_repository or image == by_repository[repository],
                        "installer aliases contain different image digests")
    return images


def authenticate_inputs(*, assets: Path, runtime_source_sha: str, release_tag: str,
                        build_run_id: int, build_run_attempt: int, gh: Path, cosign: Path,
                        producer_repository: str = REPOSITORY) -> tuple[dict, bytes]:
    require(os.name == "posix" and os.uname().sysname == "Linux"
            and os.uname().machine == "x86_64", "Linux amd64 file handling is required")
    # Reuse the same bounded, single-link, caller-private file checks and verifier
    # executable trust anchors as the installer candidate transport.
    observed = {}
    for name in (INVENTORY, *ARTIFACT_LIMITS):
        for suffix in ("", ".sigstore.json", ".provenance.jsonl"):
            maximum = PROOF_LIMIT if suffix else RECORD_LIMIT if name == INVENTORY else ARTIFACT_LIMITS[name]
            path = assets / (name + suffix)
            observed[path] = private_file(path, maximum)
    for name, path in (("gh", gh), ("cosign", cosign)):
        actual = private_file(path, TOOLS[name][1], executable=True)
        require(actual == TOOLS[name], "verifier trust anchor differs")
        observed[path] = actual

    inventory_bytes = (assets / INVENTORY).read_bytes()
    verifier = verify_release if re.fullmatch(STABLE_TAG, release_tag) else verify_nightly_release
    inventory = verifier(assets, source_sha=runtime_source_sha, tag=release_tag,
                         run_id=build_run_id, run_attempt=build_run_attempt, gh=gh, cosign=cosign,
                         producer_repository=producer_repository)
    for path, before in observed.items():
        require(private_file(path, before[1], executable=path in (gh, cosign)) == before,
                        "verified installer evidence or tool changed")

    require((assets / INVENTORY).read_bytes() == inventory_bytes, "verified installer inventory changed")
    return inventory, inventory_bytes


def prepare(*, assets: Path, runtime_source_sha: str, release_tag: str,
            build_run_id: int, build_run_attempt: int, chart_source_sha: str,
            gh: Path, cosign: Path, output: Path, openbao_output: Path,
            producer_repository: str = REPOSITORY) -> tuple[dict, dict]:
    """Authenticate the existing installer artifact closure, then project it.

    The CLI always uses the real pinned executables.
    """
    require(os.name == "posix" and os.uname().sysname == "Linux"
            and os.uname().machine == "x86_64", "Linux amd64 file handling is required")
    require(re.fullmatch(r"[0-9a-f]{40}", runtime_source_sha) is not None
            and re.fullmatch(r"[0-9a-f]{40}", chart_source_sha) is not None,
            "exact runtime and chart commits are required")
    require(output != openbao_output, "Helm values outputs must be different files")
    for path in (output, openbao_output):
        require(path.is_absolute() and ".." not in path.parts,
                        "absolute Helm values output paths are required")
        require(not path.exists() and not path.is_symlink(), "Helm values output already exists")

    inventory, inventory_bytes = authenticate_inputs(
        assets=assets, runtime_source_sha=runtime_source_sha, release_tag=release_tag,
        build_run_id=build_run_id, build_run_attempt=build_run_attempt, gh=gh, cosign=cosign,
        producer_repository=producer_repository,
    )
    images = _images(inventory)
    upstream = {}
    for service, repository in UPSTREAM_IMAGES.items():
        reference = inventory["images"].get(service)
        require(isinstance(reference, str) and re.fullmatch(
            re.escape(repository) + r"@sha256:[0-9a-f]{64}", reference) is not None,
            f"installer infrastructure image {service} is missing or has a different repository")
        upstream[service] = {"image": reference}

    values = {
        "images": images,
        **upstream,
        "release": {
            "runtimeSourceSha": runtime_source_sha,
            "chartSourceSha": chart_source_sha,
            "tag": release_tag,
            "buildRunId": build_run_id,
            "buildRunAttempt": build_run_attempt,
            "inventorySha256": hashlib.sha256(inventory_bytes).hexdigest(),
            "imageLockSha256": next(entry["sha256"] for entry in inventory["artifacts"]
                                    if entry["name"] == "prepared-selfhost-images.json"),
            "operatorSha256": next(entry["sha256"] for entry in inventory["artifacts"]
                                   if entry["name"] == "marty-deploy-linux-amd64"),
        },
    }
    repository, digest = images["openbao_didcomm"].split("@", 1)
    registry, repository = repository.split("/", 1)
    openbao_values = {"server": {"image": {
        "registry": registry,
        "repository": repository,
        # Upstream 0.30.6 inserts a colon unconditionally. An OCI tag@digest
        # reference retains the exact authenticated digest; the tag is only
        # descriptive (the current signed Marty plugin uses OpenBao 2.5.5).
        "tag": "2.5.5@" + digest,
        "pullPolicy": "IfNotPresent",
    }}}
    write_exclusive(output, encode(values))
    write_exclusive(openbao_output, encode(openbao_values))
    return values, openbao_values


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("assets", "gh", "cosign", "output", "openbao-output"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("runtime-source-sha", "chart-source-sha", "release-tag"):
        parser.add_argument("--" + name, required=True)
    for name in ("build-run-id", "build-run-attempt"):
        parser.add_argument("--" + name, required=True, type=int)
    parser.add_argument("--producer-repository", choices=PRODUCER_REPOSITORIES, default=REPOSITORY)
    try:
        prepare(**vars(parser.parse_args(argv)))
    except (ValueError, OSError) as error:
        parser.exit(1, f"Kubernetes Helm values refused: {error}. Preserve any partial output.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
