"""Verify and stage an Application packager fixture for Platform CI."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
import zipfile

from verify_installer_provenance import (
    PRODUCER_REPOSITORIES,
    REPOSITORY_ID,
    local_file,
    verify_subject,
)


WORKFLOW = ".github/workflows/platform-packager-inputs.yml"
SCHEMA = "elevenid.platform-packager-inputs/v1"
MANIFEST = "platform-packager-inputs.json"
DESCRIPTOR = "deploy-config/bundles/selfhost.json"
TEST_INPUTS = {
    "deploy-config/compose/selfhost-cloudflare/compose.cloudflare.yml",
    "deploy-config/catalog/secrets.json",
    "deploy-config/stacks/selfhost-production.json",
    "release/stack-lock.json",
    "services/entrypoint.sh",
}
CONTENT_LIMIT = 32 * 1024 * 1024
ARCHIVE_LIMIT = CONTENT_LIMIT + 2 * 1024 * 1024
PROVENANCE_LIMIT = 4 * 1024 * 1024


def relative_path(name: str) -> bool:
    path = PurePosixPath(name)
    return (
        bool(path.parts)
        and not path.is_absolute()
        and path.as_posix() == name
        and not any(part == ".." or part.casefold() == ".git" for part in path.parts)
        and not any(ord(char) < 32 or char in "\\:" for char in name)
    )


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON property: {key}")
        result[key] = value
    return result


def read_files(raw: bytes, *, repository: str, source: str) -> dict[str, tuple[bytes, int]]:
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        names = {entry.filename: entry for entry in entries}
        if (
            len({entry.filename.casefold() for entry in entries}) != len(entries)
            or any(
                not relative_path(entry.filename)
                or entry.create_system != 3
                or not stat.S_ISREG(entry.external_attr >> 16)
                or entry.compress_type != zipfile.ZIP_STORED
                for entry in entries
            )
            or sum(entry.file_size for entry in entries) > ARCHIVE_LIMIT
            or MANIFEST not in names
        ):
            raise ValueError("invalid raw packager archive members")
        manifest = json.loads(archive.read(MANIFEST), object_pairs_hook=unique_object)
        expected_source = {"repository": repository, "repository_id": int(REPOSITORY_ID), "commit": source}
        if (
            not isinstance(manifest, dict)
            or set(manifest) != {"schema", "source", "inputs"}
            or manifest["schema"] != SCHEMA
            or manifest["source"] != expected_source
            or not isinstance(manifest["inputs"], list)
        ):
            raise ValueError("packager fixture source or schema differs")

        inputs = {}
        validated_bytes = 0
        for record in manifest["inputs"]:
            if not isinstance(record, dict) or set(record) != {"path", "git_blob", "mode", "size", "sha256"}:
                raise ValueError("invalid packager input record")
            path = record["path"]
            if not isinstance(path, str) or path == MANIFEST or path in inputs or path not in names:
                raise ValueError("packager input roster differs")
            mode = record["mode"]
            size = record["size"]
            if mode not in ("100644", "100755") or type(size) is not int or size != names[path].file_size:
                raise ValueError(f"packager input size or mode differs: {path}")
            permission = int(mode, 8) & 0o777
            if names[path].external_attr >> 16 != (stat.S_IFREG | permission):
                raise ValueError(f"packager input mode differs: {path}")
            payload = archive.read(path)
            git_header = f"blob {len(payload)}\0".encode()
            if (
                hashlib.sha256(payload).hexdigest() != record["sha256"]
                or hashlib.sha1(git_header + payload, usedforsecurity=False).hexdigest() != record["git_blob"]
            ):
                raise ValueError(f"packager input digest differs: {path}")
            inputs[path] = (payload, permission)
            validated_bytes += size

    if set(names) != {*inputs, MANIFEST} or validated_bytes > CONTENT_LIMIT:
        raise ValueError("packager input roster or size differs")
    if not ({DESCRIPTOR} | TEST_INPUTS) <= inputs.keys():
        raise ValueError("packager archive lacks mandatory source inputs")
    descriptor = json.loads(inputs[DESCRIPTOR][0], object_pairs_hook=unique_object)
    assets = descriptor.get("assets") if isinstance(descriptor, dict) else None
    if not isinstance(assets, list) or not assets or not all(isinstance(p, str) and relative_path(p) for p in assets):
        raise ValueError("invalid raw packager descriptor assets")
    requested = {DESCRIPTOR, *TEST_INPUTS, *assets}
    provided = set(inputs)
    if (
        any(not any(name == path or name.startswith(path + "/") for name in provided) for path in requested)
        or any(not any(name == path or name.startswith(path + "/") for path in requested) for name in provided)
    ):
        raise ValueError("packager archive differs from the raw descriptor closure")
    return inputs


def read_bounded(path: Path, limit: int) -> bytes:
    local_file(path, maximum=limit, private=True)
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise ValueError("packager source exceeds the read limit")
    return raw


def stage(
    archive: Path,
    provenance: Path,
    output: Path,
    *,
    gh: Path,
    repository: str,
    source: str,
    run_id: int,
    run_attempt: int,
    archive_sha256: str,
) -> int:
    if repository not in PRODUCER_REPOSITORIES or not re.fullmatch("[0-9a-f]{40}", source):
        raise ValueError("invalid Application producer selection")
    raw = read_bounded(archive, ARCHIVE_LIMIT)
    if hashlib.sha256(raw).hexdigest() != archive_sha256:
        raise ValueError("packager archive SHA-256 differs")
    bundle = read_bounded(provenance, PROVENANCE_LIMIT)
    with tempfile.TemporaryDirectory(prefix="platform-packager-verified-") as scratch:
        snapshot = Path(scratch).resolve()
        subject = snapshot / "platform-packager-inputs.zip"
        proof = snapshot / "platform-packager-inputs.zip.provenance.jsonl"
        subject.write_bytes(raw)
        proof.write_bytes(bundle)
        verify_subject(
            subject, proof, gh=gh, workflow=WORKFLOW,
            source_sha=source, run_id=run_id, run_attempt=run_attempt,
            producer_repository=repository,
        )

    files = read_files(raw, repository=repository, source=source)
    if output.name in {"", ".", ".."}:
        raise ValueError("packager staging requires a new named output directory")
    output = output.parent.resolve(strict=True) / output.name
    output.mkdir(mode=0o700)
    try:
        for path, (body, mode) in files.items():
            target = output / path
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as destination:
                destination.write(body)
            target.chmod(mode)
    except OSError:
        shutil.rmtree(output)
        raise
    return len(files)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--provenance", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--gh", type=Path, required=True)
    parser.add_argument("--repository", choices=PRODUCER_REPOSITORIES, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--archive-sha256", required=True)
    args = parser.parse_args()
    try:
        count = stage(**vars(args))
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Could not stage Application packager inputs: {error}\n")
    print(f"Staged {count} verified Application packager inputs at {args.output}")


if __name__ == "__main__":
    main()
