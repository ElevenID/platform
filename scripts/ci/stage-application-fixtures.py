"""Stage the pinned application product fixture closure for Platform CI."""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile

SOURCE = "c31f35aa3cef6c3665d3bc22576520fa8aeca6d3"
REPOSITORIES = ("ElevenID/marty-ui", "ElevenID/application")
MANIFEST = "deploy-config/bundles/selfhost.json"
CATALOG = (
    "deploy-config/catalog/artifacts.json",
    "deploy-config/catalog/secrets.json",
    "deploy-config/catalog/services.json",
    "deploy-config/stacks",
)
TEST_INPUTS = (
    # The native Compose source-assembly cases read this standalone overlay.
    "deploy-config/compose/selfhost-cloudflare/compose.cloudflare.yml",
    "release/stack-lock.json",
    "scripts/load-secrets-env.sh",
    "services/entrypoint.sh",
    "rust/services/signing-keys/Dockerfile",
    "rust/services/signing-keys/tests/fixtures/registry_vectors.json",
    "scripts/ui-selfhost-start.sh",
    "ui/index.html",
)


def git(repository: Path, *arguments: str, capture: bool = False) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repository), *arguments], check=True, capture_output=capture,
    ).stdout or b""


def stage(repository: str, destination: Path) -> None:
    if repository not in REPOSITORIES:
        raise ValueError("unsupported application fixture repository")
    with tempfile.TemporaryDirectory(prefix="application-fixture-git-", dir=destination.parent) as temporary:
        source = Path(temporary)
        git(source, "init", "--bare", "--quiet")
        git(source, "fetch", "--no-tags", "--depth=1", f"https://github.com/{repository}.git", SOURCE)
        if git(source, "rev-parse", "FETCH_HEAD", capture=True).decode().strip() != SOURCE:
            raise ValueError("application fixture commit differs")
        manifest = json.loads(git(source, "show", f"{SOURCE}:{MANIFEST}", capture=True))
        paths = {MANIFEST, *CATALOG, *TEST_INPUTS, *manifest["assets"]}
        # The CLI validates Compose references from every catalog stack.
        stack_root = "deploy-config/stacks"
        stack_names = git(source, "ls-tree", "-z", "--name-only", f"{SOURCE}:{stack_root}", capture=True)
        for name in stack_names.decode().split("\0"):
            if name.endswith(".json"):
                stack = json.loads(git(source, "show", f"{SOURCE}:{stack_root}/{name}", capture=True))
                paths.update(stack.get("compose_files", []))
        for name in sorted(paths):
            path = PurePosixPath(name)
            if (path.is_absolute() or not path.parts or path.as_posix() != name
                    or any(part in {"..", ".git"} for part in path.parts)):
                raise ValueError(f"invalid application fixture path: {name}")
        archive = source / "fixtures.tar"
        git(source, "--literal-pathspecs", "archive", "--format=tar", f"--output={archive}", SOURCE, "--", *sorted(paths))
        destination.mkdir(mode=0o700)
        with tarfile.open(archive) as bundle:
            bundle.extractall(destination, filter="data")
        print(f"Staged application fixture closure from {repository} at {SOURCE}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, choices=REPOSITORIES)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        stage(args.repository, args.output.resolve())
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"Application fixture staging failed: {error}\n")
    except subprocess.CalledProcessError:
        parser.exit(1, "Application fixture Git operation failed\n")


if __name__ == "__main__":
    main()
