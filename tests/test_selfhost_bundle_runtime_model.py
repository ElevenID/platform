"""Require qualification of the extracted bundle against the product runtime model."""

from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXECUTABLE = "rust/crates/selfhost-bundle/tests/executable_bundle.rs"
SHARED = "rust/crates/selfhost-bundle/src/acceptance/extracted_bundle.rs"
ADAPTER = "rust/crates/selfhost-bundle/src/acceptance/resolved_selfhost_runtime.rs"
NAME = (
    "actual_cli_packages_and_renders_extracted_bundle_with_contained_asset_references"
)


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def compact(value):
    return re.sub(r"\s+", "", value)


def assert_connected(reader):
    source = reader(EXECUTABLE)
    matches = re.findall(
        rf"(?P<attributes>(?:^#\[[^\n]*\]\s*)+)^fn {NAME}\(\) \{{(?P<body>.*?)^\}}",
        source,
        re.MULTILINE | re.DOTALL,
    )
    assert len(matches) == 1
    attributes, body = matches[0]
    assert attributes.strip() == "#[test]"
    assert "return" not in body
    assert "use marty_selfhost_bundle::acceptance::{" in source
    assert "resolved_selfhost_runtime," in source
    assert body.count("resolved_selfhost_runtime::qualify(&repo, &extracted);") == 1
    assert body.index("ExtractedBundle::create(&repo, command())") < body.index(
        "resolved_selfhost_runtime::qualify"
    )
    shared = reader(SHARED)
    assert "ZipArchive::new" in shared
    assert "assert_contained_references(&extracted, &rendered)" in shared
    adapter = reader(ADAPTER)
    for required in [
        "crate::process::compose",
        "ClosedSelfhostModel::from_rendered(&expected, actual, &secret_directory)",
        "negative_controls(model, &expected, secret_directory, &endpoints)",
        "let prepared = prepare(repo, extracted)",
        "normalize_model(raw_model.clone(), extracted)",
        "prepared.verify_sources()",
        "MARTY_SELFHOST_BUNDLE_TEST_COMPOSE",
        "837fd1d35bf6a494f41b5b5988269a7be79de337cf1a1a6ff0e45ab51bb4e9be",
        '"docker-compose.selfhost.prod.yml", "docker-compose.selfhost.bundle.override.yml"',
        '&["docker-compose.yml"]',
        "self.source_hashes, hashes(&self.source_root)",
    ]:
        assert compact(required) in compact(adapter)
    workflow = reader(".github/workflows/ci.yml")
    assert "-p marty-selfhost-bundle --features product-integration" in workflow
    assert 'export MARTY_SELFHOST_BUNDLE_TEST_COMPOSE="$RUNNER_TEMP/compose-render-v5.4.0"' in workflow
    stage = workflow.index("- name: Stage the pinned application product fixtures")
    packager = workflow.index("- name: Qualify the platform packager with the application inputs")
    assert stage < packager
    assert "python3 scripts/ci/stage-application-fixtures.py" in workflow[stage:packager]
    assert '--output "$scratch/product-inputs"' in workflow[stage:packager]
    assert 'export MARTY_SELFHOST_BUNDLE_TEST_REPO="$scratch/product-inputs"' in workflow[packager:]
    assert "          bash scripts/ci/install-compose-renderer.sh\n" in workflow


def test_actual_extracted_runtime_model_is_mandatory():
    assert_connected(read)


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "ignored",
        "disconnected",
        "module",
        "fake-render",
        "no-negatives",
        "no-source",
        "no-extracted",
        "pin",
        "export",
        "external-renderer",
        "fixture-output",
        "workspace",
    ],
)
def test_disconnected_or_weakened_runtime_model_gate_refuses(fault):
    def changed(name):
        source = read(name)
        if name == EXECUTABLE:
            if fault == "missing":
                return source.replace(f"fn {NAME}", "fn absent")
            if fault == "ignored":
                return source.replace(f"fn {NAME}", f"#[ignore]\nfn {NAME}")
            if fault == "disconnected":
                return source.replace(
                    "resolved_selfhost_runtime::qualify(&repo, &extracted);", ""
                )
            if fault == "module":
                return source.replace("resolved_selfhost_runtime,", "")
        if name == ADAPTER:
            for key, original in {
                "fake-render": "crate::process::compose",
                "no-negatives": "negative_controls(model, &expected, secret_directory, &endpoints)",
                "no-source": '"docker-compose.selfhost.prod.yml", "docker-compose.selfhost.bundle.override.yml"',
                "no-extracted": '&["docker-compose.yml"]',
                "pin": "837fd1d35bf6a494f41b5b5988269a7be79de337cf1a1a6ff0e45ab51bb4e9be",
            }.items():
                if fault == key:
                    return compact(source).replace(compact(original), "absent")
        if name == ".github/workflows/ci.yml":
            if fault == "external-renderer":
                return source.replace(
                    "bash scripts/ci/install-compose-renderer.sh",
                    "bash product-inputs/scripts/ci/install-compose-renderer.sh",
                )
            if fault == "export":
                return source.replace(
                    "export MARTY_SELFHOST_BUNDLE_TEST_COMPOSE=", "export ABSENT="
                )
            if fault == "fixture-output":
                return source.replace('--output "$scratch/product-inputs"', '--output "$scratch/other"')
            if fault == "workspace":
                return source.replace(
                    "-p marty-selfhost-bundle --features product-integration",
                    "-p marty-selfhost-bundle"
                )
        return source

    with pytest.raises(AssertionError):
        assert_connected(changed)


def test_hosted_fixture_replay_uses_the_same_packager_and_compose_inputs():
    workflow = read(".github/workflows/ci.yml")
    protection = workflow.index("- name: Require protected fixture replay")
    historical = workflow.index("- name: Stage the pinned application product fixtures")
    authenticated = workflow.index("- name: Stage the attested Application packager fixture")
    native = workflow.index("- name: Compile native operator tests and run the CLI and verifier suites")
    packager = workflow.index("- name: Qualify the platform packager with the application inputs")
    assert protection < historical < authenticated < native < packager
    assert '"$PLATFORM_REF_PROTECTED" == true' in workflow[protection:historical]
    assert "github.event_name != 'workflow_dispatch'" in workflow[historical:authenticated]
    replay = workflow[authenticated:native]
    assert "if: github.event_name == 'workflow_dispatch'" in replay
    assert "scripts/acquire_application_packager_inputs.py" in replay
    assert "scripts/acquire_retained_application_packager_inputs.py" in replay
    assert "retained-release)" in replay
    assert '--artifact-id "$FIXTURE_ARTIFACT"' in replay
    assert '--artifact-sha256 "$FIXTURE_ARTIFACT_SHA256"' in replay
    assert '--archive-sha256 "$FIXTURE_ARCHIVE_SHA256"' in replay
    assert '--output "$scratch/product-inputs"' in replay
    assert '--test-packager-source-dir "$scratch/product-inputs"' in workflow[native:packager]
    assert 'MARTY_SELFHOST_BUNDLE_TEST_REPO="$scratch/product-inputs"' in workflow[packager:]
    assert "format('replay-{0}'," in workflow


@pytest.mark.parametrize("result", ["success", "failure", "cancelled", "skipped", ""])
def test_required_check_rejects_incomplete_native_qualification(result):
    import os
    import subprocess

    workflow = read(".github/workflows/ci.yml")
    workers, gate = workflow.split("\n  rust-contracts:\n")
    assert "lane: [static, fixtures]" in workers
    assert "fail-fast: false" in workers
    assert "name: Rust platform contracts" in gate
    assert "needs: native-qualification" in gate
    assert "if: always()" in gate
    assert "NATIVE_RESULT: ${{ needs.native-qualification.result }}" in gate
    command = gate.split("        run: ", 1)[1].strip()
    completed = subprocess.run(["sh", "-c", command], check=False,
                               env={**os.environ, "NATIVE_RESULT": result})
    assert (completed.returncode == 0) == (result == "success")
