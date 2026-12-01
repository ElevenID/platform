"""Exercise the extracted renderer with portable v1 package data."""

import copy
import json
import runpy
import subprocess
import sys
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "compose_product_packages.py"
RENDERER = runpy.run_path(str(SCRIPT))
DIGEST = "sha256:" + "a1" * 32


def package(product, tag_prefix, roles):
    return {
        "schema": "marty.product-package/v1",
        "product": product,
        "version": "2.3.4",
        "tag": tag_prefix + "2.3.4",
        "source": {"repository": "ElevenID/marty-ui", "commit": "b" * 40},
        "api": {"http": "v1", "mip": "0.5.0"},
        "images": [
            {
                "role": role,
                "uri": f"ghcr.io/elevenid/{product}/{role}",
                "digest": DIGEST,
                "platform": "linux/amd64",
            }
            for role in roles
        ],
    }


@pytest.fixture
def server_inputs():
    return (
        {
            "services": {
                "edge": {
                    "image": f"nginx@{DIGEST}",
                    "depends_on": {"ui": {}, "gateway": {}},
                    "environment": {"UI_UPSTREAM": "ui"},
                    "volumes": [{
                        "type": "bind",
                        "source": "/old/nginx.conf",
                        "target": "/etc/nginx/conf.d/default.conf.template",
                    }],
                },
                "gateway": {"build": {"context": "."}},
                "auth": {"build": {"context": "."}},
                "keycloak": {"build": {"context": "."}},
                "flow": {"build": {"context": "."}},
                "ui": {},
                "cloudflared": {},
            },
        },
        package("marty-server", "server-v", ["services", "migrations", "keycloak", "openbao-didcomm"]),
    )


def test_server_rebinds_only_the_packaged_runtime_and_preserves_the_input(server_inputs, tmp_path):
    base, selected = server_inputs
    for relative in RENDERER["SERVER_RUNTIME_FILES"]:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("runtime fixture\n", encoding="utf-8")
    original = copy.deepcopy(base)
    model = RENDERER["server_composition"](base, selected, tmp_path)
    assert base == original
    assert model["name"] == "marty-server"
    assert set(model["services"]) == {"edge", "gateway", "auth", "keycloak", "flow"}
    edge = model["services"]["edge"]
    assert edge["environment"] == {"SELFHOST_CONSOLE_ENABLED": "false"}
    assert edge["depends_on"] == {"gateway": {}}
    assert edge["volumes"][0]["source"] == str(tmp_path / "docker/nginx-selfhost.prod.conf.template")
    assert model["services"]["gateway"]["image"] == f"ghcr.io/elevenid/marty-server/services@{DIGEST}"
    assert all("build" not in service for service in model["services"].values())


@pytest.mark.parametrize("name, service", [
    ("worker", {"command": ["marty-canvas-sync-worker"]}),
    ("unmapped", {"image": "postgres:latest"}),
    ("unmapped", {"image": f"ghcr.io/elevenid/marty-other/database@{DIGEST}"}),
])
def test_server_rejects_unowned_or_mutable_workloads(server_inputs, name, service):
    base, selected = server_inputs
    base["services"][name] = service
    original = copy.deepcopy(base)
    with pytest.raises(ValueError):
        RENDERER["server_composition"](base, selected)
    assert base == original


def test_console_cli_is_independent_and_requires_an_origin(tmp_path):
    package_path = tmp_path / "package.json"
    selected = package("marty-console", "console-v", ["ui"])
    package_path.write_text(json.dumps(selected), encoding="utf-8")
    output = tmp_path / "output.json"
    command = [sys.executable, str(SCRIPT), "--package", str(package_path), "--output", str(output)]
    result = subprocess.run(command + ["--server-origin", "https://api.example.test/path"], cwd=tmp_path, capture_output=True)
    assert result.returncode != 0
    assert not output.exists()
    subprocess.run(command + ["--server-origin", "https://api.example.test"], cwd=tmp_path, check=True)
    model = json.loads(output.read_bytes())
    assert model["name"] == "marty-console"
    assert model["services"] == {"console": {
        "image": f"ghcr.io/elevenid/marty-console/ui@{DIGEST}",
        "pull_policy": "missing",
        "environment": {
            "MARTY_SERVER_ORIGIN": "https://api.example.test",
            "UI_ENABLED_SECTIONS": "${UI_ENABLED_SECTIONS-public,console}",
        },
        "ports": ["127.0.0.1:3002:80"],
        "restart": "unless-stopped",
    }}
