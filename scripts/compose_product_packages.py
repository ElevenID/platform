#!/usr/bin/env python3
"""Render digest-bound product composition; never install or start services."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import runpy
from copy import deepcopy
from pathlib import Path
from urllib.parse import urlsplit

PACKAGE = runpy.run_path(str(Path(__file__).with_name("product_package_identity.py")))
EVIDENCE = runpy.run_path(str(Path(__file__).with_name("product_evidence_intake.py")))
PINNED_IMAGE = PACKAGE["PINNED_IMAGE"]
package_images = PACKAGE["package_images"]
LEGACY_PRODUCT_REPOSITORY = PACKAGE["LEGACY_PRODUCT_REPOSITORY"]
PRODUCT_REPOSITORIES = PACKAGE["PRODUCT_REPOSITORIES"]
require = PACKAGE["require"]
SHARED_SERVICES = {
    "revocation-profile-migrate": "revocation_profile",
    "issuance-migrations": "issuance_native",
    "gateway": "gateway",
    "auth": "auth",
    "organization": "organization",
    "credential-template": "credential_template",
    "trust-profile": "trust_profile",
    "issuance": "issuance_native",
    "issuance-native": "issuance_native",
    "applicant": "applicant",
    "notification": "notification",
    "compliance-profile": "compliance_profile",
    "presentation-policy": "presentation_policy",
    "deployment-profile": "deployment_profile",
    "signing-keys": "signing_keys",
    "flow": "flow",
    "verification": "verification",
    "revocation-profile": "revocation_profile",
    "device-registration": "device_registration",
    "event-stream": "event_stream",
}
REMOVED_SERVICES = {
    "ui",
    "console",
    "cloudflared",
    "cloudflared-beta",
    "tunnel-nginx-proxy",
}

SERVER_RUNTIME_FILES = (
    "docker/nginx-selfhost.prod.conf.template",
    "docker/init-databases.sh",
    "scripts/nginx-entrypoint-selfhost.sh",
    "scripts/load-openbao-token-and-start.sh",
    "scripts/load-secrets-env.sh",
    "scripts/keycloak-selfhost-start.sh",
    "scripts/setup-keycloak.sh",
    "scripts/setup-keycloak-selfhost-production.sh",
    "config/keycloak/11id-realm.json",
    "config/keycloak/themes/11id/account/messages/messages_de.properties",
    "config/keycloak/themes/11id/account/messages/messages_en.properties",
    "config/keycloak/themes/11id/account/messages/messages_es.properties",
    "config/keycloak/themes/11id/account/messages/messages_fr.properties",
    "config/keycloak/themes/11id/account/messages/messages_ja.properties",
    "config/keycloak/themes/11id/account/messages/messages_nl.properties",
    "config/keycloak/themes/11id/account/resources/css/elevenid.css",
    "config/keycloak/themes/11id/account/resources/img/elevenid.svg",
    "config/keycloak/themes/11id/account/resources/img/favicon.ico",
    "config/keycloak/themes/11id/account/theme.properties",
    "config/keycloak/themes/11id/email/html/template.ftl",
    "config/keycloak/themes/11id/email/theme.properties",
    "config/keycloak/themes/11id/login/auth-layout.ftl",
    "config/keycloak/themes/11id/login/auth-options.ftl",
    "config/keycloak/themes/11id/login/login-update-password.ftl",
    "config/keycloak/themes/11id/login/login-username.ftl",
    "config/keycloak/themes/11id/login/login.ftl",
    "config/keycloak/themes/11id/login/messages/messages_de.properties",
    "config/keycloak/themes/11id/login/messages/messages_en.properties",
    "config/keycloak/themes/11id/login/messages/messages_es.properties",
    "config/keycloak/themes/11id/login/messages/messages_fr.properties",
    "config/keycloak/themes/11id/login/messages/messages_ja.properties",
    "config/keycloak/themes/11id/login/messages/messages_nl.properties",
    "config/keycloak/themes/11id/login/register.ftl",
    "config/keycloak/themes/11id/login/resources/css/auth-layout.css",
    "config/keycloak/themes/11id/login/resources/css/marty.css",
    "config/keycloak/themes/11id/login/resources/img/favicon.ico",
    "config/keycloak/themes/11id/login/template.ftl",
    "config/keycloak/themes/11id/login/theme.properties",
)
LOGIN_LAYOUT_FILES = {
    "config/keycloak/themes/11id/login/auth-layout.ftl",
    "config/keycloak/themes/11id/login/resources/css/auth-layout.css",
}
ACCOUNT_THEME_PREFIX = "config/keycloak/themes/11id/account/"
ACCOUNT_THEME_RUNTIME_FILES = frozenset(SERVER_RUNTIME_FILES) - LOGIN_LAYOUT_FILES
LEGACY_RUNTIME_FILES = frozenset(
    path for path in ACCOUNT_THEME_RUNTIME_FILES if not path.startswith(ACCOUNT_THEME_PREFIX)
) | {"config/keycloak/themes/11id/login/error.ftl"}
SERVER_RUNTIME_LAYOUTS = (LEGACY_RUNTIME_FILES, ACCOUNT_THEME_RUNTIME_FILES, frozenset(SERVER_RUNTIME_FILES))
SERVER_RUNTIME_MOUNTS = {
    "edge": {
        "/etc/nginx/conf.d/default.conf.template": "docker/nginx-selfhost.prod.conf.template",
        "/docker-entrypoint.d/40-render-selfhost.sh": "scripts/nginx-entrypoint-selfhost.sh",
    },
    "postgres": {
        "/docker-entrypoint-initdb.d/init-databases.sh": "docker/init-databases.sh",
    },
    "issuance": {
        "/app/load-openbao-token-and-start.sh": "scripts/load-openbao-token-and-start.sh",
    },
    "issuance-migrations": {
        "/app/load-secrets-env.sh": "scripts/load-secrets-env.sh",
    },
    "keycloak": {
        "/opt/keycloak/data/import": "config/keycloak",
        "/opt/keycloak/themes": "config/keycloak/themes",
        "/scripts/load-secrets-env.sh": "scripts/load-secrets-env.sh",
        "/scripts/keycloak-selfhost-start.sh": "scripts/keycloak-selfhost-start.sh",
    },
    "keycloak-configurator": {
        "/scripts/setup-keycloak.sh": "scripts/setup-keycloak.sh",
        "/scripts/setup-keycloak-selfhost-production.sh": "scripts/setup-keycloak-selfhost-production.sh",
        "/scripts/load-secrets-env.sh": "scripts/load-secrets-env.sh",
    },
}


def source_file(root: Path, relative: str) -> Path:
    require(isinstance(relative, str) and bool(relative), "source path is required")
    path = (root / relative).resolve()
    require(path.is_relative_to(root.resolve()) and path.is_file(), "source path escapes or is missing")
    return path


def verify_runtime_files(root: Path, package: dict, build_plan: dict) -> None:
    canonical = json.dumps(build_plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(package.get("build_plan_sha256") == "sha256:" + hashlib.sha256(canonical).hexdigest(),
            "runtime build plan differs from the selected package")
    require(
        build_plan.get("schema") == "marty.product-build-plan/v1"
        and all(build_plan.get(field) == package[field] for field in ("product", "version", "tag", "api"))
        and build_plan.get("source_sha") == package["source"]["commit"]
        and build_plan.get("repository") == package["source"]["repository"],
        "runtime build plan identity differs from the selected package",
    )
    entries = build_plan.get("runtime_files")
    require(isinstance(entries, list), "runtime build plan has no file inventory")
    hashes = {}
    for entry in entries:
        require(isinstance(entry, dict) and set(entry) == {"path", "sha256", "source_sha256"}
                and isinstance(entry["path"], str) and entry["path"] not in hashes,
                "invalid or duplicate runtime file in build plan")
        hashes[entry["path"]] = entry["sha256"]
    require(hashes.keys() in SERVER_RUNTIME_LAYOUTS, "unsupported server runtime layout")

    require(root.is_dir() and not root.is_symlink(), "invalid packaged runtime directory")
    actual = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "packaged runtime contains a link")
        if not path.is_dir():
            require(path.is_file(), "packaged runtime contains an unsupported entry")
            actual.add(path.relative_to(root).as_posix())
    require(actual == hashes.keys(), "packaged runtime files differ from the build plan")
    for relative, digest in hashes.items():
        require(EVIDENCE["file_digest"](root / relative) == digest,
                f"packaged runtime digest differs for {relative}")


def metadata(package: dict) -> dict:
    canonical = json.dumps(package, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return {
        "product": package["product"],
        "version": package["version"],
        "source": package["source"],
        "api": package["api"],
        "package_sha256": "sha256:" + hashlib.sha256(canonical).hexdigest(),
    }


RETIRED_WORKER = re.compile(
    r"(?<![\w-])(?:marty[-_])?canvas[-_]sync[-_]worker(?![\w-])", re.IGNORECASE
)


def reject_retired_provider_worker(services: dict) -> None:
    for name, service in services.items():
        require(isinstance(service, dict), "server service is invalid")
        environment = service.get("environment")
        markers = [name, service.get("container_name")]
        if isinstance(environment, dict):
            markers.append(environment.get("SERVICE_NAME"))
        for field in ("entrypoint", "command"):
            value = service.get(field)
            markers.extend(value if isinstance(value, list) else [value])
        require(
            not any(isinstance(marker, str) and RETIRED_WORKER.search(marker) for marker in markers),
            "retired provider worker cannot be composed into the platform product",
        )


def server_composition(
    base: dict, package: dict, runtime_dir: Path | None = None, *, build_plan: dict | None = None,
    producer_repository: str = LEGACY_PRODUCT_REPOSITORY,
) -> dict:
    images = package_images(package, producer_repository=producer_repository)
    require(
        package["product"] == "marty-server",
        "server composition requires the server package",
    )
    require("include" not in base, "base must resolve source includes")
    require(build_plan is None or runtime_dir is not None, "a build plan requires a packaged runtime directory")
    result = deepcopy(base)
    services = result.get("services", {})
    reject_retired_provider_worker(services)
    require(
        {"edge", "gateway", "auth", "keycloak", "flow"} <= set(services),
        "server base lacks required backend services",
    )
    for name in REMOVED_SERVICES:
        services.pop(name, None)
    edge = services["edge"]
    require(
        isinstance(edge.get("depends_on", {}), dict),
        "base must be a normalized Compose model",
    )
    edge.get("depends_on", {}).pop("ui", None)
    edge.setdefault("environment", {})["SELFHOST_CONSOLE_ENABLED"] = "false"
    edge["environment"].pop("UI_UPSTREAM", None)
    for name, service in services.items():
        require(
            "extends" not in service and "include" not in service,
            "base must resolve source includes and extensions",
        )
        dependencies = service.get("depends_on", {})
        require(
            not set(dependencies) & REMOVED_SERVICES,
            "backend depends on removed console/tunnel services",
        )
        for field in ("network_mode", "pid", "ipc"):
            require(
                service.get(field)
                not in {"service:" + item for item in REMOVED_SERVICES},
                "backend shares a removed service namespace",
            )
        for field in ("links", "volumes_from"):
            require(
                not any(
                    item.split(":", 1)[0] in REMOVED_SERVICES
                    for item in service.get(field, [])
                ),
                "backend references a removed service",
            )
        environment = service.setdefault("environment", {})
        require(
            isinstance(environment, dict),
            "base environments must be normalized mappings",
        )
        role = None
        if name in SHARED_SERVICES:
            role = "services"
            environment["SERVICE_NAME"] = SHARED_SERVICES[name]
        elif name in {"db-migrate", "kms-initialize"}:
            role = "migrations"
        elif name in {"keycloak", "keycloak-configurator"}:
            role = "keycloak"
        elif name == "openbao":
            role = "openbao-didcomm"
        if role:
            service.pop("build", None)
            service["image"] = images[role]
            service["pull_policy"] = "missing"
            environment["MARTY_RELEASE_VERSION"] = package["version"]
            environment["MARTY_UI_SHA"] = package["source"]["commit"]
        else:
            require("build" not in service, "unbound service retains a source build")
            image = str(service.get("image", ""))
            require(
                PINNED_IMAGE.fullmatch(image) is not None,
                "external runtime images must be digest-pinned",
            )
            require(
                not image.startswith("ghcr.io/elevenid/marty-"),
                "unmapped Marty service depends on another product image",
            )
        for mount in service.get("volumes", []):
            require(isinstance(mount, dict), "base mounts must be normalized")
            if mount.get("type") == "bind":
                require(
                    "ui"
                    not in str(mount.get("source", "")).replace("\\", "/").split("/"),
                    "backend retains frontend source assets",
                )
    if runtime_dir is not None:
        if build_plan is None:
            for relative in SERVER_RUNTIME_FILES:
                source_file(runtime_dir, relative)
        else:
            verify_runtime_files(runtime_dir, package, build_plan)
        for name, service in services.items():
            targets = SERVER_RUNTIME_MOUNTS.get(name, {})
            for mount in service.get("volumes", []):
                if mount.get("type") == "bind" and mount.get("target") in targets:
                    mount["source"] = str((runtime_dir / targets[mount["target"]]).resolve())
    for kind in ("secrets", "configs"):
        used = {
            ref["source"] if isinstance(ref, dict) else ref
            for service in services.values()
            for ref in service.get(kind, [])
        }
        if kind in result:
            result[kind] = {
                name: value for name, value in result[kind].items() if name in used
            }
    result["name"] = "marty-server"
    result["x-marty-product"] = metadata(package)
    return result


def console_composition(
    package: dict, origin: str, port: int = 3002, *,
    producer_repository: str = LEGACY_PRODUCT_REPOSITORY,
) -> dict:
    images = package_images(package, producer_repository=producer_repository)
    require(
        package["product"] == "marty-console",
        "console composition requires the console package",
    )
    require(
        isinstance(origin, str)
        and len(origin) <= 2048
        and re.fullmatch(
            r"https?://(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:]+\])(?::[0-9]+)?",
            origin,
        )
        is not None,
        "server origin must not contain credentials, path, query or fragment",
    )
    parts = urlsplit(origin)
    require(
        parts.port is None or 1 <= parts.port <= 65535, "server origin port is invalid"
    )
    require(type(port) is int and 1 <= port <= 65535, "console port is invalid")
    return {
        "name": "marty-console",
        "x-marty-product": metadata(package),
        "services": {
            "console": {
                "image": images["ui"],
                "pull_policy": "missing",
                "environment": {
                    "MARTY_SERVER_ORIGIN": origin,
                    "UI_ENABLED_SECTIONS": "${UI_ENABLED_SECTIONS-public,console}",
                },
                "ports": [f"127.0.0.1:{port}:80"],
                "restart": "unless-stopped",
            }
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--producer-repository", choices=PRODUCT_REPOSITORIES,
                        default=LEGACY_PRODUCT_REPOSITORY)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--runtime-dir", type=Path)
    parser.add_argument("--build-plan", type=Path, help="Bind the packaged server runtime to its verified v1 build plan")
    parser.add_argument("--server-origin")
    parser.add_argument("--console-port", type=int, default=3002)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    package = (
        EVIDENCE["read_json"](args.package) if args.build_plan is not None
        else json.loads(args.package.read_bytes())
    )
    if package.get("product") == "marty-server":
        require(
            args.base is not None and args.server_origin is None,
            "server composition needs only a normalized base model",
        )
        result = server_composition(
            json.loads(args.base.read_bytes()), package, args.runtime_dir,
            build_plan=EVIDENCE["read_json"](args.build_plan) if args.build_plan is not None else None,
            producer_repository=args.producer_repository,
        )
    else:
        require(
            args.base is None and args.runtime_dir is None and args.build_plan is None
            and args.server_origin is not None,
            "console composition needs only a public server origin",
        )
        result = console_composition(
            package, args.server_origin, args.console_port, producer_repository=args.producer_repository
        )
    args.output.write_text(
        json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
