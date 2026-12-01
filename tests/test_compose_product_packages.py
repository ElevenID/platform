"""Exercise the extracted renderer with portable v1 package data."""

import copy
import hashlib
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


def test_console_cli_requires_explicit_application_producer(tmp_path):
    selected = package("marty-console", "console-v", ["ui"])
    selected["source"]["repository"] = "ElevenID/application"
    package_path = tmp_path / "package.json"
    package_path.write_text(json.dumps(selected), encoding="utf-8")
    output = tmp_path / "output.json"
    command = [
        sys.executable, str(SCRIPT), "--package", str(package_path),
        "--output", str(output), "--server-origin", "https://api.example.test",
    ]

    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode != 0
    assert "product source is invalid" in result.stderr
    assert not output.exists()

    subprocess.run(command + ["--producer-repository", "ElevenID/application"], cwd=tmp_path, check=True)
    assert json.loads(output.read_bytes())["services"]["console"]["image"] == (
        f"ghcr.io/elevenid/marty-console/ui@{DIGEST}"
    )


def prepare_runtime(root, selected, layout):
    entries = []
    for relative in sorted(layout):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        data = relative.encode()
        path.write_bytes(data)
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        entries.append({"path": relative, "sha256": digest, "source_sha256": digest})
    plan = {
        "schema": "marty.product-build-plan/v1",
        "repository": selected["source"]["repository"],
        "source_sha": selected["source"]["commit"],
        **{field: selected[field] for field in ("product", "version", "tag", "api")},
        "runtime_files": entries,
    }
    selected["build_plan_sha256"] = "sha256:" + hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return plan


@pytest.mark.parametrize("layout,count", tuple(zip(RENDERER["SERVER_RUNTIME_LAYOUTS"], (27, 36, 38))))
def test_server_rebinds_each_versioned_runtime_layout(tmp_path, server_inputs, layout, count):
    base, selected = server_inputs
    plan = prepare_runtime(tmp_path, selected, layout)
    assert len(plan["runtime_files"]) == count
    model = RENDERER["server_composition"](base, selected, tmp_path, build_plan=plan)
    source = model["services"]["edge"]["volumes"][0]["source"]
    assert Path(source).is_relative_to(tmp_path)


def test_server_refuses_changed_runtime_or_plan(tmp_path, server_inputs):
    base, selected = server_inputs
    plan = prepare_runtime(tmp_path, selected, RENDERER["LEGACY_RUNTIME_FILES"])
    changed = {**plan, "version": "2.3.5"}
    with pytest.raises(ValueError, match="differs from the selected package"):
        RENDERER["server_composition"](base, selected, tmp_path, build_plan=changed)
    runtime_file = tmp_path / plan["runtime_files"][0]["path"]
    runtime_file.write_bytes(b"changed after staging")
    with pytest.raises(ValueError, match="runtime digest differs"):
        RENDERER["server_composition"](base, selected, tmp_path, build_plan=plan)
    (tmp_path / "extra.txt").write_bytes(b"unexpected mount content")
    with pytest.raises(ValueError, match="runtime files differ"):
        RENDERER["server_composition"](base, selected, tmp_path, build_plan=plan)
