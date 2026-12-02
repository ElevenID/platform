"""Validate existing v1 product package identities without producer source.

Extracted from marty-ui product_package_plan.py and compose_product_packages.py.
This structural check does not authenticate signatures or qualify a release.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

LEGACY_PRODUCT_REPOSITORY = "ElevenID/marty-ui"
PRODUCT_REPOSITORIES = (LEGACY_PRODUCT_REPOSITORY, "ElevenID/application")
PRODUCT_REPOSITORY_ID = "1140864197"
PRODUCT_REPOSITORY_NODE = "R_kgDORAA0xQ"

PRODUCTS = {
    "marty-server": ("server-v", {"services", "migrations", "openbao-didcomm", "keycloak"}),
    "marty-console": ("console-v", {"ui"}),
}
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")
PINNED_IMAGE = re.compile(r"[a-z0-9][a-z0-9:._/-]*@sha256:[0-9a-f]{64}")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def product_repository_route(identity: dict, *, producer_repository: str) -> str:
    """Resolve the download route while leaving the original signer selected."""
    require(producer_repository in PRODUCT_REPOSITORIES, "unknown product producer repository")
    require(
        isinstance(identity, dict)
        and identity.get("id") == int(PRODUCT_REPOSITORY_ID)
        and identity.get("node_id") == PRODUCT_REPOSITORY_NODE
        and identity.get("full_name") in PRODUCT_REPOSITORIES,
        "retained product repository identity differs",
    )
    current = identity["full_name"]
    require(
        current == producer_repository or producer_repository == LEGACY_PRODUCT_REPOSITORY,
        "selected product producer has no current repository route",
    )
    return current


def package_images(
    package: dict, *, producer_repository: str = LEGACY_PRODUCT_REPOSITORY
) -> dict[str, str]:
    require(producer_repository in PRODUCT_REPOSITORIES, "unknown product producer repository")
    require(
        package.get("schema") == "marty.product-package/v1",
        "product package schema is invalid",
    )
    product = package.get("product")
    require(product in PRODUCTS, "product package identity is invalid")
    require(
        VERSION.fullmatch(str(package.get("version"))) is not None,
        "product version is invalid",
    )
    prefix, roles = PRODUCTS[product]
    require(
        package.get("tag") == prefix + package["version"],
        "product tag differs from its version",
    )
    source = package.get("source", {})
    require(
        source.get("repository") == producer_repository
        and SHA.fullmatch(str(source.get("commit"))) is not None,
        "product source is invalid",
    )
    require(
        package.get("api") == {"http": "v1", "mip": "0.5.0"},
        "product API contract is incompatible",
    )
    images = package.get("images", [])
    require(
        len(images) == len(roles) and {image.get("role") for image in images} == roles,
        "product image role set differs",
    )
    refs = {}
    for image in images:
        uri = "ghcr.io/elevenid/" + product + "/" + image["role"]
        require(
            image.get("uri") == uri and image.get("platform") == "linux/amd64",
            "product image identity differs",
        )
        ref = uri + "@" + str(image.get("digest"))
        require(
            PINNED_IMAGE.fullmatch(ref) is not None,
            "product image must be digest-pinned",
        )
        refs[image["role"]] = ref
    return refs


def main() -> None:
    parser = argparse.ArgumentParser(description="Resolve product repository routing from ID-based GitHub metadata.")
    parser.add_argument("--producer-repository", choices=PRODUCT_REPOSITORIES, required=True)
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(65537)
        require(0 < len(raw) <= 65536, "repository metadata exceeds bound")
        print(product_repository_route(json.loads(raw), producer_repository=args.producer_repository))
    except (ValueError, OSError):
        parser.exit(1, "Product repository route refused.\n")


if __name__ == "__main__":
    main()
