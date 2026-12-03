"""Build and smoke-test the native operator from authenticated release inputs."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from stage_operator_product_inputs import (
    BOOTSTRAP_REQUIRED, BUNDLE, RECEIPT, read_bundle_inputs, stage_inputs,
    stage_nightly_bootstrap_inputs, stage_nightly_test_inputs,
)
from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY, verify_subject
from verify_stable_installer import INVENTORY as PRODUCT_INVENTORY
from verify_platform_operator import (
    INVENTORY, OPERATOR, OPERATORS, expected_inventory, release_identity, require_static_operator,
)


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "rust/crates/deployment-catalog/Cargo.toml"
RELEASE_TARGET = "x86_64-unknown-linux-musl"
ARM64_TARGET = "aarch64-unknown-linux-musl"
ACME_FIXTURE_ENV = "MARTY_OPERATOR_TEST_SIGNED_ACME_DIR"
ACME_FIXTURE_PATHS = (
    "deploy-config/compose/selfhost-installer/compose.acme.yml",
    "deploy-config/compose/selfhost-installer/compose.acme-runtime.yml",
)


FEATURE_FIXTURE_ENV = "MARTY_OPERATOR_TEST_SIGNED_FEATURE_DIR"
FEATURE_FIXTURE_TAG = "v1.1.293-nightly.20261202.46820053353"
FEATURE_FIXTURE_SOURCE = "07e1c687e9749f5bd8a9441e6459610b5f5f30d5"
FEATURE_FIXTURE_RUN = 46822229490
FEATURE_FIXTURE_ATTEMPT = 1
FEATURE_FIXTURE_PATHS = (
    "docker-compose.yml",
    "docker-compose.selfhost.openbao.yml",
    "deploy-config/compose/selfhost-installer/compose.bootstrap.yml",
    "deploy-config/compose/selfhost-installer/compose.external-application-oidc.yml",
    "deploy-config/compose/selfhost-installer/compose.external-oidc.yml",
    "deploy-config/compose/selfhost-installer/compose.installer.yml",
    "deploy-config/compose/selfhost-installer/compose.runtime.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.agent-runtime.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.agent-trust.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.database.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.delegated-use-owners.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.delegated-use-runtime.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.delegated-use.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.feature-signing.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.identities-renew.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.identities.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.runtime.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.workflow-associations.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.workflow-flow-https.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.workflow-issuance.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.workflow-observations.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.workflow-prerequisite.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.workflow-public-verification.yml",
    "deploy-config/compose/selfhost-installer/feature-profile/compose.workflow-wallet.yml",
)


DEVELOPMENT_FIXTURE_ENV = "MARTY_OPERATOR_TEST_SIGNED_DEVELOPMENT_DIR"
DEVELOPMENT_FIXTURE_PATHS = (
    "deploy-config/compose/selfhost-installer/compose.bootstrap.yml",
    "deploy-config/compose/selfhost-installer/compose.installer.yml",
    "deploy-config/compose/selfhost-installer/compose.runtime.yml",
    "docker/openbao-selfhost-installer.hcl",
)
DEVELOPMENT_CASES = (
    "installer_development_image::tests::development_artifact_rejects_wrong_role_source_platform_and_unbound_build_facts",
    "installer_development_image::tests::development_native_identity_accepts_config_or_exact_descriptor_without_repository_aliases",
    "installer_development_image::tests::development_native_identity_rejects_image_platform_code_and_entrypoint_drift",
    "installer_development_image::tests::development_readback_binds_exact_artifact_bytes_and_native_identity",
    "installer_development_image::tests::development_archive_hash_is_checked_before_import_and_layer_changes_one_role",
    "installer_compose_development_tests::local_development_layers_preserve_authenticated_original_and_refuse_replacement",
)


def qualify_development(
    cargo: list[str], build_options: list[str], env: dict[str, str], recipe: str,
    archive: Path, bundle_digest: str, destination: Path,
) -> None:
    fixtures = read_bundle_inputs(
        archive, {"size": archive.stat().st_size, "sha256": bundle_digest},
        paths=DEVELOPMENT_FIXTURE_PATHS, description="development test fixture",
    )
    write_compose_fixtures(fixtures, destination)
    result = subprocess.run(
        [*cargo, "test", *build_options, "--features", "installer-development", "--lib", "--",
         "--exact", "--color", "never", *DEVELOPMENT_CASES],
        cwd=ROOT, env={**env, "MARTY_OPERATOR_DEVELOPMENT_RECIPE_SHA256": recipe,
                       DEVELOPMENT_FIXTURE_ENV: str(destination)},
        stdout=subprocess.PIPE, text=True, encoding="utf-8",
    )
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    cases = sorted(line for line in result.stdout.splitlines() if line.startswith("test ") and line.endswith(" ... ok"))
    if cases != sorted(f"test {name} ... ok" for name in DEVELOPMENT_CASES):
        raise ValueError("development qualification did not execute the reviewed case set")



def qualify_operator_upgrade(cargo: list[str], build_options: list[str], env: dict[str, str]) -> None:
    suite = "installer_operator_upgrade::tests::"
    result = subprocess.run(
        [*cargo, "test", *build_options, "--lib", suite, "--", "--color", "never"],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True, encoding="utf-8",
    )
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    # Libtest can exit successfully without finding any tests for a filter.
    required = {
        f"test {suite}compatibility_rejects_wrong_owner_model_runtime_contract_and_replay ... ok",
        f"test {suite}interrupted_first_intent_remains_inert_and_resumes_only_a_matching_prefix ... ok",
        f"test {suite}lost_selector_response_retains_predecessor_until_observation_and_never_replays ... ok",
    }
    if not required.issubset(result.stdout.splitlines()):
        raise ValueError("retained operator upgrade qualification missed required tests")


def stage_acme_fixtures(archive: Path, bundle_digest: str, destination: Path) -> None:
    fixtures = read_bundle_inputs(
        archive, {"size": archive.stat().st_size, "sha256": bundle_digest},
        paths=ACME_FIXTURE_PATHS, description="ACME test fixture",
    )
    write_compose_fixtures(fixtures, destination)


def write_compose_fixtures(fixtures: dict[str, bytes], destination: Path) -> None:
    destination.mkdir(mode=0o700)
    for name, payload in fixtures.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)


def stage_feature_fixtures(directory: Path, destination: Path, *, gh: Path, cosign: Path) -> None:
    for name in (PRODUCT_INVENTORY, BUNDLE):
        verify_subject(
            directory / name, directory / (name + ".provenance.jsonl"),
            gh=gh, cosign=cosign, signature_bundle=directory / (name + ".sigstore.json"),
            workflow=".github/workflows/nightly-release.yml", source_sha=FEATURE_FIXTURE_SOURCE,
            run_id=FEATURE_FIXTURE_RUN, run_attempt=FEATURE_FIXTURE_ATTEMPT, producer_repository=REPOSITORY,
        )
    inventory = json.loads((directory / PRODUCT_INVENTORY).read_bytes())
    if (inventory["repository"], inventory["source_sha"], inventory["release_tag"],
            inventory["build_run_id"], inventory["build_run_attempt"]) != (
            REPOSITORY, FEATURE_FIXTURE_SOURCE, FEATURE_FIXTURE_TAG,
            FEATURE_FIXTURE_RUN, FEATURE_FIXTURE_ATTEMPT):
        raise ValueError("signed feature fixture inventory does not identify the pinned nightly")
    matches = [entry for entry in inventory["artifacts"] if entry["name"] == BUNDLE]
    if len(matches) != 1:
        raise ValueError("signed feature fixture requires one bundle inventory entry")
    fixtures = read_bundle_inputs(
        directory / BUNDLE, matches[0], paths=FEATURE_FIXTURE_PATHS, description="feature test fixture",
    )
    write_compose_fixtures(fixtures, destination)


def qualify(args: argparse.Namespace) -> str:
    nightly_bootstrap = args.check_nightly_bootstrap_contract
    if nightly_bootstrap and (
        args.release_dir is not None or args.amd64_tests or args.arm64_smoke or args.product_inventory
    ):
        raise ValueError("nightly bootstrap qualification requires a checkout-free, unreleased build")
    release = args.release_dir is not None
    recipe = args.development_recipe_sha256
    if recipe is not None and (not args.amd64_tests or release or re.fullmatch(r"[0-9a-f]{64}", recipe) is None):
        raise ValueError("development qualification requires a SHA-256 and the non-release amd64 fixture suite")
    static_target = None
    if args.arm64_smoke:
        if release:
            raise ValueError("arm64 smoke cannot prepare a release")
        if os.name != "posix" or os.uname().sysname != "Linux" or os.uname().machine != "aarch64":
            raise ValueError("operator arm64 smoke requires native Linux arm64")
        static_target = ARM64_TARGET
    if release:
        if args.amd64_tests:
            raise ValueError("release preparation and amd64 tests require separate invocations")
        architecture, machine, static_target = (
            ("arm64", "aarch64", ARM64_TARGET) if args.arm64_release_member
            else ("amd64", "x86_64", RELEASE_TARGET)
        )
        if os.name != "posix" or os.uname().sysname != "Linux" or os.uname().machine != machine:
            raise ValueError(f"operator release preparation requires native Linux {architecture}")
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        if revision != args.platform_source_sha:
            raise ValueError("operator checkout differs from the selected platform revision")
        if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT):
            raise ValueError("operator release checkout must be clean")
    with tempfile.TemporaryDirectory(prefix="platform-operator-") as scratch:
        inputs = Path(scratch) / "inputs"
        selection = dict(source_sha=args.source_sha, tag=args.tag, run_id=args.run_id,
                         run_attempt=args.run_attempt, gh=args.gh, cosign=args.cosign,
                         producer_repository=args.producer_repository)
        if nightly_bootstrap:
            product_receipt = stage_nightly_bootstrap_inputs(args.directory, inputs, **selection)
        else:
            product_receipt = stage_inputs(args.directory, inputs, **selection,
                                           product_inventory=args.product_inventory)
        receipt_digest = hashlib.sha256((inputs / RECEIPT).read_bytes()).hexdigest()
        env = os.environ.copy()
        for name in ("MARTY_DEPLOY_SOURCE_SHA", "MARTY_DEPLOY_RELEASE_TAG", "MARTY_OPERATOR_TEST_PRODUCT_REPO"):
            env.pop(name, None)
        env.pop(ACME_FIXTURE_ENV, None)
        env.pop(FEATURE_FIXTURE_ENV, None)
        env.pop(DEVELOPMENT_FIXTURE_ENV, None)
        env.update(
            MARTY_OPERATOR_PRODUCT_INPUTS_DIR=str(inputs),
            MARTY_OPERATOR_PRODUCT_INPUTS_SHA256=receipt_digest,
            CARGO_PROFILE_DEV_DEBUG="0",
            CARGO_PROFILE_TEST_DEBUG="0",
        )
        target = args.target_dir.resolve()
        cargo = ["cargo", "+1.95.0"]
        build_options = ["--locked", "--manifest-path", str(MANIFEST), "--target-dir", str(target)]
        if release:
            env.update(MARTY_DEPLOY_SOURCE_SHA=revision, MARTY_DEPLOY_RELEASE_TAG=args.platform_tag)
        if static_target:
            env[f"CC_{static_target.replace('-', '_')}"] = "musl-gcc"
            build_options.extend(["--release", "--target", static_target])
        subprocess.run([*cargo, "build", *build_options, "--bin", "marty-deploy"], cwd=ROOT, env=env, check=True)
        profile = target / static_target / "release" if static_target else target / "debug"
        executable = profile / ("marty-deploy.exe" if os.name == "nt" else "marty-deploy")
        if release:
            require_static_operator(executable, architecture=architecture)
        if args.arm64_smoke:
            require_static_operator(executable, architecture="arm64")
            identity = subprocess.check_output([str(executable), "--build-identity"], cwd=scratch, text=True)
            if identity != "unknown:unreleased\n":
                raise ValueError("operator arm64 smoke binary must have an unreleased build identity")
            subprocess.run([*cargo, "test", *build_options, "--test", "frozen_cli"],
                           cwd=ROOT, env=env, check=True)
        expected = json.loads((ROOT / "contracts/deployment-catalog-cli-help.json").read_bytes())
        for command in ("root", "kubernetes-application-token-contract"):
            arguments = [] if command == "root" else [command]
            output = subprocess.check_output([str(executable), *arguments, "--help"], cwd=scratch)
            if output.decode("utf-8") != expected[command]:
                raise ValueError(f"native operator help differs for {command}")
        if nightly_bootstrap:
            verify_embedded_bootstrap_contract(executable, inputs / BOOTSTRAP_REQUIRED, Path(scratch))
        if release:
            identity = subprocess.check_output([str(executable), "--build-identity"], cwd=scratch, text=True)
            if identity != f"{revision}:{args.platform_tag}\n":
                raise ValueError("operator binary build identity differs")
            selection = dict(source_sha=revision, tag=args.platform_tag, run_id=args.platform_run_id,
                             run_attempt=args.platform_run_attempt, product_inputs_sha256=receipt_digest)
            release_identity(**selection)
            output = args.release_dir.parent.resolve(strict=True) / args.release_dir.name
            output.mkdir(mode=0o700)
            shutil.copyfile(executable, output / OPERATORS[architecture])
            shutil.copyfile(inputs / RECEIPT, output / RECEIPT)
            if not args.arm64_release_member:
                inventory = expected_inventory(output / OPERATOR, **selection)
                with (output / INVENTORY).open("x", encoding="utf-8", newline="\n") as stream:
                    stream.write(json.dumps(inventory, sort_keys=True) + "\n")
        if args.arm64_smoke or args.amd64_tests:
            env.update(
                MARTY_OPERATOR_TEST_RELEASE_ASSETS=str(args.directory.resolve(strict=True)),
                MARTY_OPERATOR_TEST_GH=str(args.gh.resolve(strict=True)),
                MARTY_OPERATOR_TEST_VERIFIER_STAGE=str(args.cosign.resolve(strict=True).parent),
            )
            subprocess.run(
                [*cargo, "test", *build_options, "--features", "product-replay-test",
                 "--test", "signed_product_replay", "--", "--ignored"],
                cwd=ROOT, env=env, check=True,
            )
        if args.amd64_tests:
            if recipe is not None:
                qualify_development(
                    cargo, build_options, env, recipe, args.directory / BUNDLE,
                    product_receipt["bundle_sha256"], Path(scratch) / "signed-development-fixtures",
                )
            compose_fixtures = Path(scratch) / "signed-acme-fixtures"
            stage_acme_fixtures(args.directory / BUNDLE, product_receipt["bundle_sha256"], compose_fixtures)
            env[ACME_FIXTURE_ENV] = str(compose_fixtures)
            feature_fixtures = Path(scratch) / "signed-feature-fixtures"
            stage_feature_fixtures(args.test_feature_release_dir, feature_fixtures, gh=args.gh, cosign=args.cosign)
            env[FEATURE_FIXTURE_ENV] = str(feature_fixtures)
            nightly_inputs = Path(scratch) / "nightly-environment-inputs"
            stage_nightly_test_inputs(
                args.test_feature_release_dir, nightly_inputs, source_sha=FEATURE_FIXTURE_SOURCE,
                tag=FEATURE_FIXTURE_TAG, run_id=FEATURE_FIXTURE_RUN, run_attempt=FEATURE_FIXTURE_ATTEMPT,
                gh=args.gh, cosign=args.cosign,
            )
            subprocess.run(
                [*cargo, "test", *build_options, "--lib", "--",
                 "installer_application_env::tests",
                 "installer_ingress_config::tests", "installer_settings::tests"],
                cwd=ROOT, check=True, env={
                    **env,
                    "MARTY_OPERATOR_PRODUCT_INPUTS_DIR": str(nightly_inputs),
                    "MARTY_OPERATOR_PRODUCT_INPUTS_SHA256": hashlib.sha256(
                        (nightly_inputs / RECEIPT).read_bytes()).hexdigest(),
                },
            )
            recovery_build = Path(scratch) / "recovery-test-artifacts.json"
            with recovery_build.open("x", encoding="utf-8") as records:
                subprocess.run(
                    [*cargo, "test", *build_options, "--lib", "--no-run", "--message-format=json"],
                    cwd=ROOT, env=env, stdout=records, check=True,
                )
            recovery_command = [
                "bash", str(ROOT / "scripts/ci/qualify-installer-recovery-fixtures.sh"),
                str(recovery_build), str(target),
            ]
            if args.ownership_transfer:
                recovery_command.append("--ownership-transfer")
            subprocess.run(recovery_command, cwd=ROOT, env={**env, "RUNNER_TEMP": scratch}, check=True)
            subprocess.run([*cargo, "test", *build_options, "--test", "frozen_cli"], cwd=ROOT, env=env, check=True)
            subprocess.run([*cargo, "test", *build_options, "--lib", "installer_verify::"],
                           cwd=ROOT, env=env, check=True)
            qualify_operator_upgrade(cargo, build_options, env)
            subprocess.run([*cargo, "test", *build_options, "--lib", "installer_release::tests"],
                           cwd=ROOT, env=env, check=True)
            subprocess.run([*cargo, "test", *build_options, "--lib", "installer_state::tests"],
                           cwd=ROOT, env=env, check=True)
            subprocess.run([*cargo, "test", *build_options, "--lib", "installer_fetch::tests"],
                           cwd=ROOT, env=env, check=True)
            subprocess.run([*cargo, "test", *build_options, "--lib", "installer_rootless_storage_canary::tests"],
                           cwd=ROOT, env=env, check=True)
            subprocess.run(
                [*cargo, "test", *build_options, "--lib",
                 "installer_compose::feature_limits_tests::complete_feature_profile_fits_closed_layer_and_evidence_boundaries",
                 "--", "--exact"],
                cwd=ROOT, env=env, check=True,
            )
            subprocess.run(
                ["bash", str(ROOT / "scripts/ci/qualify-installer-compose-model.sh"), str(target),
                 str(args.test_packager_source_dir.resolve(strict=True))],
                cwd=ROOT, env={**env, "RUNNER_TEMP": scratch}, check=True,
            )
    return receipt_digest


def verify_embedded_bootstrap_contract(executable: Path, requirement: Path, scratch: Path) -> None:
    identity = subprocess.check_output([str(executable), "--build-identity"], cwd=scratch)
    if identity != b"unknown:unreleased\n":
        raise ValueError("nightly bootstrap operator must have an unreleased build identity")
    expected = json.loads(requirement.read_bytes())
    output = subprocess.check_output([str(executable), "kubernetes-bootstrap-contract"], cwd=scratch)
    if json.loads(output) != expected:
        raise ValueError("native operator bootstrap contract differs from the signed nightly")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("directory", "target-dir", "gh", "cosign"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    lanes = parser.add_mutually_exclusive_group()
    lanes.add_argument("--check-nightly-bootstrap-contract", action="store_true",
                       help="verify a signed nightly's compiled bootstrap contract in an unreleased build")
    lanes.add_argument("--amd64-tests", action="store_true", help="run the native amd64 fixture suites")
    lanes.add_argument("--arm64-smoke", action="store_true", help="qualify an unreleased static native arm64 binary")
    parser.add_argument("--ownership-transfer", action="store_true",
                        help="qualify the root-only synthetic transfer in a Docker container")
    parser.add_argument("--release-dir", type=Path, help="prepare a new directory of unsigned release subjects")
    parser.add_argument("--arm64-release-member", action="store_true",
                        help="prepare just the native arm64 member and verified product receipt")
    for flag in ("platform-source-sha", "platform-tag"):
        parser.add_argument(f"--{flag}")
    for flag in ("platform-run-id", "platform-run-attempt"):
        parser.add_argument(f"--{flag}", type=int)
    for flag in ("source-sha", "tag"):
        parser.add_argument(f"--{flag}", required=True)
    for flag in ("run-id", "run-attempt"):
        parser.add_argument(f"--{flag}", type=int, required=True)
    parser.add_argument("--producer-repository", choices=PRODUCER_REPOSITORIES, default=REPOSITORY)
    parser.add_argument("--product-inventory", action="store_true",
                        help="use the independent stable product inventory for this release build")
    parser.add_argument("--test-feature-release-dir", type=Path,
                        help="use the pinned signed nightly for amd64 feature-profile fixtures")
    parser.add_argument("--test-packager-source-dir", type=Path,
                        help="use the pinned source subset for the amd64 Compose packager tests")
    parser.add_argument("--development-recipe-sha256",
                        help="reviewed Signing Keys recipe digest for unsigned amd64 fixture tests")
    args = parser.parse_args()
    if args.amd64_tests != (args.test_feature_release_dir is not None):
        parser.error("the amd64 fixture suite requires its pinned signed nightly")
    if args.amd64_tests != (args.test_packager_source_dir is not None):
        parser.error("the amd64 fixture suite requires its pinned packager source subset")
    if args.ownership_transfer and not args.amd64_tests:
        parser.error("ownership transfer qualification requires the amd64 product fixture lane")
    if args.amd64_tests and args.release_dir is not None:
        parser.error("release preparation and amd64 tests require separate invocations")
    release = (args.release_dir, args.platform_source_sha, args.platform_tag,
               args.platform_run_id, args.platform_run_attempt)
    if any(value is not None for value in release) and any(value is None for value in release):
        parser.error("release preparation requires the output directory, platform source, tag, run, and attempt")
    if args.arm64_release_member and args.release_dir is None:
        parser.error("an arm64 release member requires release preparation")
    if args.product_inventory and not args.release_dir:
        parser.error("independent product inventory requires release preparation")
    try:
        receipt = qualify(args)
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Native operator qualification failed: {error}\n")
    print(f"Native operator CLI qualified with product input receipt sha256:{receipt}")


if __name__ == "__main__":
    main()
