"""Verify Platform candidate acquisition independently of publication and installation."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request
import zipfile

from product_package_identity import PRODUCT_REPOSITORY_ID
from publish_platform_candidate import (
    Candidate, Github, METADATA_MAX, REPO, REPOSITORY, REPOSITORY_ID, anonymous_download,
    candidate_artifact_metadata, check_release, check_tag, digest, staged_assets,
)
from verify_installer_provenance import local_file
from verify_product_candidate import read_json, require


APPLICATION_API = f"repositories/{PRODUCT_REPOSITORY_ID}"

TOOLS = {
    "x86_64": {
        "gh": ("cbfdc94f3a5c0713c0d6df3e0a1d88a59a76b0c52332aad7d21d112f9da2cc0e", 41070752),
        "cosign": ("424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa", 145688404),
    },
    "aarch64": {
        "gh": ("307ecdd8c32c3ebcf3a495cacb70e4e9f4d6f27e6146da642d0b211e3c39ff7e", 38142112),
        "cosign": ("ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2", 136437761),
    },
}


def verify_tools(gh: Path, cosign: Path) -> None:
    require(os.name == "posix" and os.uname().sysname == "Linux"
            and os.uname().machine in TOOLS, "Platform acquisition requires native Linux amd64 or arm64")
    anchors = TOOLS[os.uname().machine]
    for name, path in (("gh", gh), ("cosign", cosign)):
        expected, size = anchors[name]
        local_file(path, private=True, maximum=size)
        require(path.stat().st_size == size and digest(path) == expected, "acquisition verifier trust anchor differs")


class AnonymousGithub:
    def __init__(self, scratch: Path, *, scope: str = REPO):
        self.scratch = scratch
        require(scope in (REPO, APPLICATION_API), "invalid public release API scope")
        self.scope = scope

    def request(self, path: str, *, optional: bool = False) -> dict:
        require(not optional and (path == self.scope or path.startswith(self.scope + "/")),
                "invalid public release API request")
        with tempfile.TemporaryDirectory(prefix="api-", dir=self.scratch) as temporary:
            record = Path(temporary) / "response.json"
            anonymous_download("https://api.github.com/" + path, record, METADATA_MAX, temporary)
            local_file(record, private=True, maximum=METADATA_MAX)
            return read_json(record.read_bytes())


def actions_archive_size(bounds: dict, metadata: dict) -> int:
    size = metadata.get("size_in_bytes")
    digest = metadata.get("digest")
    require(type(size) is int and 0 < size <= sum(bounds.values()) + 1024 * 1024
            and isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest),
            "invalid staged Actions archive digest or size")
    return size


def staged_archive_size(candidate: Candidate, metadata: dict) -> int:
    return actions_archive_size(candidate.asset_limits, metadata)


def download_staged_archive(client: Github, candidate: Candidate, metadata: dict, archive: Path) -> None:
    download_actions_archive(client, REPO, metadata, candidate.asset_limits, archive)


def download_actions_archive(client: Github, scope: str, metadata: dict, bounds: dict, archive: Path) -> None:
    """Get the original ZIP without sending the GitHub credential to artifact storage."""
    size = actions_archive_size(bounds, metadata)
    require(scope in (REPO, APPLICATION_API), "invalid Actions archive repository")
    require(type(metadata.get("id")) is int and 0 < metadata["id"] < 2**53, "invalid Actions artifact ID")
    require(client.token, "GitHub credential is required")
    request = Request(
        f"https://api.github.com/{scope}/actions/artifacts/{metadata['id']}/zip",
        headers={"Authorization": f"Bearer {client.token}", "X-GitHub-Api-Version": "2026-03-10"},
    )
    try:
        with client.api.open(request, timeout=30):
            raise ValueError("GitHub did not redirect to Actions archive storage")
    except HTTPError as error:
        with error:
            location = error.headers.get("Location", "")
            require(error.code == 302, f"GitHub refused staged archive download ({error.code})")
    target = urlsplit(location)
    require(target.scheme == "https"
            and re.fullmatch(r"productionresultssa[0-9]+\.blob\.core\.windows\.net", target.netloc)
            and target.path and target.query and not target.fragment,
            "invalid Actions archive storage redirect")
    deadline = monotonic() + 180
    try:
        with client.api.open(Request(location), timeout=20) as response, archive.open("xb") as stream:
            remaining = size
            while chunk := response.read1(min(1024 * 1024, remaining + 1)):
                remaining -= len(chunk)
                require(remaining >= 0 and monotonic() <= deadline,
                        "Actions archive download exceeded its size or time bound")
                stream.write(chunk)
            require(remaining == 0 and monotonic() <= deadline, "incomplete Actions archive download")
    except (URLError, TimeoutError):
        raise ValueError("Actions archive storage download failed") from None


def extract_staged(archive: Path, directory: Path, candidate: Candidate, metadata: dict) -> dict:
    return extract_actions_archive(archive, directory, candidate.asset_limits, metadata)


def extract_actions_archive(archive: Path, directory: Path, bounds: dict, metadata: dict) -> dict:
    size = actions_archive_size(bounds, metadata)
    digest = metadata["digest"]
    local_file(archive, maximum=size)
    descriptor = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == size,
                "staged archive is not the exact sized GitHub artifact")
        observed = f"sha256:{hashlib.file_digest(stream, 'sha256').hexdigest()}"
        require(observed == digest, "staged archive bytes differ from GitHub metadata")
        stream.seek(0)
        with zipfile.ZipFile(stream) as packed:
            entries = packed.infolist()
            require(len(entries) == len(bounds) and {info.filename for info in entries} == bounds.keys(),
                    "staged archive asset roster differs")
            for info in entries:
                require(info.create_system == 3 and stat.S_ISREG(info.external_attr >> 16)
                        and not info.flag_bits & 1 and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        and 0 < info.file_size <= bounds[info.filename],
                        "staged archive member is not bounded ordinary data")
                path = directory / info.filename
                with packed.open(info) as source, path.open("xb") as target:
                    shutil.copyfileobj(source, target)
                path.chmod(0o600)
        stream.seek(0)
        require(f"sha256:{hashlib.file_digest(stream, 'sha256').hexdigest()}" == digest,
                "staged archive changed while being acquired")
    return {"artifact_id": metadata["id"], "archive_bytes": size, "archive_digest": digest}


def published_assets(client, candidate: Candidate) -> tuple[dict, dict]:
    repository = client.request(REPO)
    require(repository.get("id") == REPOSITORY_ID and repository.get("full_name") == REPOSITORY,
            "public Platform repository identity differs")
    check_tag(client, candidate)
    release = client.request(f"{REPO}/releases/tags/{candidate.tag}")
    bounds = candidate.asset_limits
    expected = {}
    for asset in release["assets"]:
        name, size, digest = asset.get("name"), asset.get("size"), asset.get("digest")
        require(name in bounds and name not in expected and type(size) is int and 0 < size <= bounds[name]
                and isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest),
                "invalid or unexpected public release asset")
        expected[name] = (size, digest)
    require(expected.keys() == bounds.keys(), "public release asset roster differs")
    check_release(release, candidate, expected, draft=False)
    return {"release_id": release["id"], "immutable": True, "anonymous": True}, expected


def acquire(phase: str, destination: Path, candidate: Candidate, gh: Path, cosign: Path, *,
            archive: Path | None = None, token: str = "") -> dict:
    candidate.validate()
    require(phase in ("staged", "published") and (archive is None or phase == "staged"),
            "only staged acquisition takes an original Actions archive")
    require(destination.is_absolute() and destination.parent.resolve(strict=True) == destination.parent,
            "candidate acquisition needs an absolute non-symlink output path")
    verify_tools(gh, cosign)
    parent = destination.parent.stat()
    require(parent.st_uid == os.getuid() and parent.st_mode & 0o077 == 0,
            "candidate acquisition needs a private output parent")
    destination.mkdir(mode=0o700)
    try:
        directory = destination / "assets"
        directory.mkdir(mode=0o700)
        if phase == "staged":
            client = Github(token)
            metadata = candidate_artifact_metadata(client, candidate)
            if archive is None:
                with tempfile.TemporaryDirectory(prefix="archive-", dir=destination) as scratch:
                    original = Path(scratch) / "candidate.zip"
                    download_staged_archive(client, candidate, metadata, original)
                    origin = extract_staged(original, directory, candidate, metadata)
            else:
                origin = extract_staged(archive, directory, candidate, metadata)
            assets = staged_assets(directory, candidate, gh, cosign)
        else:
            client = AnonymousGithub(destination)
            origin, expected = published_assets(client, candidate)
            base = f"https://github.com/{REPOSITORY}/releases/download/{candidate.tag}"
            for name, (size, _) in expected.items():
                path = directory / name
                anonymous_download(f"{base}/{name}", path, size, destination)
                path.chmod(0o600)
            assets = staged_assets(directory, candidate, gh, cosign)
            require(assets == expected and published_assets(client, candidate) == (origin, expected),
                    "anonymous candidate files differ from immutable release metadata")
        result = {
            "schema": "elevenid.platform-operator-acquisition/v1",
            "phase": phase, "origin": origin, "repository": REPOSITORY,
            "source_sha": candidate.source, "release_tag": candidate.tag, "run_id": candidate.run,
            "run_attempt": candidate.attempt, "inventory_version": candidate.inventory_version,
            "operator_inventory_sha256": candidate.inventory_sha,
            "product_inputs_sha256": candidate.inputs_sha,
            "assets": {name: {"bytes": size, "digest": digest} for name, (size, digest) in assets.items()},
        }
        with (destination / "acquisition.json").open("x", encoding="utf-8", newline="\n") as receipt:
            json.dump(result, receipt, sort_keys=True)
            receipt.write("\n")
        (destination / "acquisition.json").chmod(0o600)
    except (KeyError, ValueError, OSError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile):
        shutil.rmtree(destination)
        raise
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("staged", "published"))
    for name in ("tag", "source", "inputs-sha", "inventory-sha"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run", "attempt"):
        parser.add_argument(f"--{name}", required=True, type=int)
    for name in ("destination", "gh", "cosign"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--archive", type=Path,
                        help="existing original Actions ZIP (staged defaults to authenticated download)")
    parser.add_argument("--inventory-version", choices=(1, 2), default=1, type=int)
    args = parser.parse_args()
    candidate = Candidate(args.tag, args.source, args.run, args.attempt, args.inputs_sha, args.inventory_sha,
                          inventory_version=args.inventory_version)
    try:
        acquire(args.phase, args.destination, candidate, args.gh, args.cosign,
                archive=args.archive, token=os.environ.get("GH_TOKEN", "") if args.phase == "staged" else "")
    except (KeyError, ValueError, OSError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Platform candidate acquisition failed: {error}\n")


if __name__ == "__main__":
    main()
