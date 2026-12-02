"""Publish the exact signed platform operator candidate for anonymous qualification."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from verify_installer_provenance import (
    PLATFORM_OPERATOR_REPOSITORY,
    PLATFORM_OPERATOR_REPOSITORY_ID,
    PLATFORM_OPERATOR_WORKFLOW,
    local_file,
)
from verify_platform_operator import (
    INVENTORY, OPERATOR, OPERATORS, MAX_INVENTORY, MAX_OPERATOR, MAX_SIDECAR,
    require_static_operator, verify_operator,
)
from verify_product_candidate import require


REPOSITORY = PLATFORM_OPERATOR_REPOSITORY
REPOSITORY_ID = int(PLATFORM_OPERATOR_REPOSITORY_ID)
REPO = f"repos/{REPOSITORY}"
RECEIPT = "operator-product-inputs.json"
PROOFS = (".sigstore.json", ".provenance.jsonl")
ASSETS = {
    OPERATOR: MAX_OPERATOR,
    INVENTORY: MAX_INVENTORY,
    RECEIPT: 65536,
    **{name + suffix: MAX_SIDECAR for name in (OPERATOR, INVENTORY) for suffix in PROOFS},
}
ARM64_OPERATOR = OPERATORS["arm64"]
DUAL_ASSETS = ASSETS | {
    ARM64_OPERATOR: MAX_OPERATOR,
    **{ARM64_OPERATOR + suffix: MAX_SIDECAR for suffix in PROOFS},
}
METADATA_MAX = 4 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Github:
    def __init__(self, token: str, policy_token: str = ""):
        self.token = token
        self.policy_token = policy_token
        self.api = build_opener(ProxyHandler({}), NoRedirect())

    def request(self, path, *, method="GET", body=None, optional=False, policy=False, asset=None):
        if policy:
            require(path == f"{REPO}/immutable-releases" and method == "GET" and body is None
                    and asset is None and self.policy_token, "immutable release policy credential is required")
        token = self.policy_token if policy else self.token
        require(bool(token), "GitHub credential is required")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2026-03-10"}
        url = f"https://api.github.com/{path}"
        if asset is not None:
            url = f"https://uploads.github.com/{path}?{urlencode({'name': asset.name})}"
            headers.update({"Content-Type": "application/octet-stream", "Content-Length": str(asset.stat().st_size)})
        elif body is not None:
            body = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            if asset is None:
                return self.read(url, method, body, headers)
            with asset.open("rb") as stream:
                return self.read(url, method, stream, headers)
        except HTTPError as error:
            if error.code == 404 and optional:
                return None
            raise ValueError(f"GitHub {method} refused candidate publication request ({error.code})") from None

    def read(self, url, method, body, headers):
        with self.api.open(Request(url, data=body, headers=headers, method=method), timeout=120) as response:
            data = response.read(METADATA_MAX + 1)
        require(len(data) <= METADATA_MAX, "GitHub response exceeds publication bound")
        return json.loads(data)


@dataclass(frozen=True)
class Candidate:
    tag: str
    source: str
    run: int
    attempt: int
    inputs_sha: str
    inventory_sha: str
    inventory_version: int = 1

    def validate(self):
        require(len(self.tag) <= 160 and re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", self.tag),
                "exact stable platform tag required")
        require(re.fullmatch(r"[0-9a-f]{40}", self.source), "exact platform source required")
        require(all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (self.inputs_sha, self.inventory_sha)),
                "exact product input and operator inventory digests required")
        require(0 < self.run < 2**53 and 0 < self.attempt < 2**53, "exact platform invocation required")
        require(type(self.inventory_version) is int and self.inventory_version in (1, 2),
                "unsupported platform operator inventory version")

    @property
    def asset_limits(self):
        return ASSETS if self.inventory_version == 1 else DUAL_ASSETS

    @property
    def artifact_name(self):
        prefix = "platform-operator-candidate" if self.inventory_version == 1 else "platform-operator-dual-candidate"
        return f"{prefix}-{self.run}-{self.attempt}"

    @property
    def marker(self):
        body = (f"Platform operator candidate for installed-journey qualification.\n\n"
                f"Build: {self.run}/{self.attempt}\nSource: {self.source}\n"
                f"Operator inventory SHA-256: {self.inventory_sha}\nProduct inputs SHA-256: {self.inputs_sha}")
        return body if self.inventory_version == 1 else body + "\nOperator inventory version: 2"


def candidate_artifact_metadata(client, candidate: Candidate) -> dict:
    candidate.validate()
    run_path = f"{REPO}/actions/runs/{candidate.run}"
    run = client.request(f"{run_path}/attempts/{candidate.attempt}")
    require(run.get("id") == candidate.run and run.get("run_attempt") == candidate.attempt
            and run.get("path") == PLATFORM_OPERATOR_WORKFLOW and run.get("head_sha") == candidate.source
            and run.get("head_branch") == "main" and run.get("event") == "workflow_dispatch"
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and run.get("repository", {}).get("id") == REPOSITORY_ID
            and run.get("head_repository", {}).get("id") == REPOSITORY_ID,
            "candidate workflow attempt does not match the selected successful platform build")
    name = candidate.artifact_name
    listing = client.request(f"{run_path}/artifacts?{urlencode({'name': name, 'per_page': 100})}")
    require(listing.get("total_count") == 1 and len(listing["artifacts"]) == 1, "exact candidate artifact required")
    artifact, = listing["artifacts"]
    origin = artifact.get("workflow_run", {})
    require(artifact.get("name") == name and artifact.get("expired") is False
            and type(artifact.get("id")) is int and 0 < artifact["id"] < 2**53
            and origin.get("id") == candidate.run and origin.get("head_sha") == candidate.source
            and origin.get("repository_id") == REPOSITORY_ID and origin.get("head_repository_id") == REPOSITORY_ID
            and origin.get("head_branch") == "main", "candidate artifact invocation differs")
    return artifact


def candidate_artifact(client, candidate: Candidate) -> int:
    return candidate_artifact_metadata(client, candidate)["id"]


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def staged_assets(directory, candidate, gh, cosign):
    candidate.validate()
    limits = candidate.asset_limits
    require({entry.name for entry in directory.iterdir()} == limits.keys(),
            "candidate artifact must contain exactly the operator, inventory, receipt, and proofs")
    for name, limit in limits.items():
        local_file(directory / name, private=True, maximum=limit)
    require(digest(directory / INVENTORY) == candidate.inventory_sha
            and digest(directory / RECEIPT) == candidate.inputs_sha, "candidate artifact differs from selected digests")
    verify_operator(directory, source_sha=candidate.source, tag=candidate.tag, run_id=candidate.run,
                    run_attempt=candidate.attempt, product_inputs_sha256=candidate.inputs_sha,
                    gh=gh, cosign=cosign, inventory_version=candidate.inventory_version)
    return {name: ((directory / name).stat().st_size, f"sha256:{digest(directory / name)}") for name in limits}


def check_tag(client, candidate, *, create=False):
    path = f"{REPO}/git/ref/tags/{candidate.tag}"
    ref = client.request(path, optional=create)
    if ref is None:
        client.request(f"{REPO}/git/refs", method="POST",
                       body={"ref": f"refs/tags/{candidate.tag}", "sha": candidate.source})
        ref = client.request(path)
    require(ref.get("ref") == f"refs/tags/{candidate.tag}", "platform tag differs")
    target = ref.get("object", {})
    for _ in range(5):
        sha = target.get("sha")
        require(isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha), "invalid platform tag object")
        if target.get("type") == "commit":
            require(sha == candidate.source, "platform tag points to a different source")
            return
        require(target.get("type") == "tag", "platform tag does not resolve to a commit")
        target = client.request(f"{REPO}/git/tags/{sha}").get("object", {})
    raise ValueError("platform tag chain exceeds bound")


def find_release(client, tag):
    # List releases with the publication token so interrupted drafts are visible.
    found = None
    for page in range(1, 101):
        releases = client.request(f"{REPO}/releases?per_page=100&page={page}")
        for release in releases:
            if release.get("tag_name") == tag:
                require(found is None, "multiple releases own the candidate tag")
                found = release
        if len(releases) < 100:
            return found
    raise ValueError("platform release listing exceeds bound")


def check_release(release, candidate, expected, *, draft):
    require(type(release.get("id")) is int and 0 < release["id"] < 2**53
            and release.get("tag_name") == candidate.tag and release.get("draft") is draft
            and release.get("prerelease") is True, "release identity differs from the selected candidate")
    if draft:
        require(release.get("body") == candidate.marker, "candidate draft belongs to another publication")
    else:
        require(release.get("immutable") is True, "published candidate is not immutable")
    observed = {}
    for asset in release["assets"]:
        name = asset.get("name")
        require(name in expected and name not in observed and asset.get("state") == "uploaded"
                and type(asset.get("size")) is int
                and (asset["size"], asset.get("digest")) == expected[name],
                "release contains a different candidate asset")
        observed[name] = expected[name]
    require(draft or observed == expected, "published candidate is missing exact assets")
    return observed


def publish(client, directory, candidate, expected):
    def validate_new():
        # Existing immutable releases retain their original verification.
        # Refuse superseded dynamic artifacts before changing a draft.
        require_static_operator(directory / OPERATOR)
        if candidate.inventory_version == 2:
            require_static_operator(directory / ARM64_OPERATOR, architecture="arm64")

    return publish_prerelease(client, directory, candidate, expected,
                              name=f"Platform operator candidate {candidate.tag}", validate_new=validate_new)


def publish_prerelease(client, directory, candidate, expected, *, name, validate_new=None):
    candidate.validate()
    require(expected.keys() == candidate.asset_limits.keys(), "publication asset roster differs from selected inventory")
    release = find_release(client, candidate.tag)
    if release is not None and release.get("draft") is False:
        check_tag(client, candidate)
        check_release(release, candidate, expected, draft=False)
        return release["id"]

    if validate_new is not None:
        validate_new()

    def require_immutable():
        require(client.request(f"{REPO}/immutable-releases", policy=True).get("enabled") is True,
                "repository must enable immutable releases")

    require_immutable()
    check_tag(client, candidate, create=release is None)
    if release is None:
        release = client.request(f"{REPO}/releases", method="POST", body={
            "tag_name": candidate.tag, "target_commitish": candidate.source,
            "name": name, "body": candidate.marker,
            "draft": True, "prerelease": True, "make_latest": "false",
        })
    observed = check_release(release, candidate, expected, draft=True)
    release_id = release["id"]
    path = f"{REPO}/releases/{release_id}"
    for name in expected:
        if name not in observed:
            client.request(f"{path}/assets", method="POST", asset=directory / name)

    draft = client.request(path)
    require(draft.get("id") == release_id and check_release(draft, candidate, expected, draft=True) == expected,
            "draft does not contain the exact candidate assets")
    check_tag(client, candidate)
    require_immutable()
    client.request(path, method="PATCH", body={"draft": False, "prerelease": True, "make_latest": "false"})
    published = client.request(path)
    require(published.get("id") == release_id, "published candidate release ID differs")
    check_release(published, candidate, expected, draft=False)
    check_tag(client, candidate)
    return release_id


def anonymous_download(url, output, maximum, home, run=subprocess.run):
    run(["curl", "--disable", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
         "--connect-timeout", "20", "--max-time", "180", "--max-filesize", str(maximum),
         "--output", str(output), url],
        env={"PATH": "/usr/bin:/bin", "HOME": str(home)}, check=True)


def verify_public_assets(candidate, expected, directory, run=subprocess.run):
    """Read the exact immutable asset URLs using anonymous HTTPS."""
    with tempfile.TemporaryDirectory(prefix="anonymous-", dir=directory) as scratch:
        for name, (size, sha) in expected.items():
            output = Path(scratch) / name
            url = f"https://github.com/{REPOSITORY}/releases/download/{candidate.tag}/{name}"
            anonymous_download(url, output, size, scratch, run=run)
            require(output.stat().st_size == size and f"sha256:{digest(output)}" == sha,
                    "anonymous candidate asset differs from the signed archive")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("intake", "publish"))
    for name in ("tag", "source", "inputs-sha", "inventory-sha"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run", "attempt"):
        parser.add_argument(f"--{name}", type=int, required=True)
    parser.add_argument("--inventory-version", type=int, choices=(1, 2), default=1)
    parser.add_argument("--artifact-id", type=int)
    for name in ("directory", "gh", "cosign"):
        parser.add_argument(f"--{name}", type=Path)
    args = parser.parse_args()
    candidate = Candidate(args.tag, args.source, args.run, args.attempt, args.inputs_sha, args.inventory_sha,
                          inventory_version=args.inventory_version)
    try:
        client = Github(os.environ.get("GH_TOKEN", ""), os.environ.get("PLATFORM_RELEASE_POLICY_TOKEN", ""))
        artifact_id = candidate_artifact(client, candidate)
        if args.mode == "intake":
            print(f"artifact_id={artifact_id}")
            return
        require(artifact_id == args.artifact_id, "downloaded candidate artifact identity changed")
        require(all((args.directory, args.gh, args.cosign)), "private artifact directory and pinned verifiers required")
        assets = staged_assets(args.directory, candidate, args.gh, args.cosign)
        release_id = publish(client, args.directory, candidate, assets)
        verify_public_assets(candidate, assets, args.directory.parent)
        print(json.dumps({"release_id": release_id, "tag": candidate.tag, "source": candidate.source,
                          "build_run": candidate.run, "build_attempt": candidate.attempt, "artifact_id": artifact_id,
                          "product_inputs_sha256": candidate.inputs_sha,
                          "operator_inventory_sha256": candidate.inventory_sha, "prerelease": True, "immutable": True,
                          "assets": {name: {"size": size, "digest": sha} for name, (size, sha) in assets.items()},
                          "anonymous_assets_verified": True},
                         sort_keys=True))
    except (KeyError, TypeError, OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Platform candidate publication failed: {error}\n")


if __name__ == "__main__":
    main()
