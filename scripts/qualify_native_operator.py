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

from stage_operator_product_inputs import RECEIPT, stage_inputs
from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY
from verify_platform_operator import (
    INVENTORY, OPERATOR, OPERATORS, expected_inventory, release_identity, require_static_operator,
)


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "rust/crates/deployment-catalog/Cargo.toml"
RELEASE_TARGET = "x86_64-unknown-linux-musl"
ARM64_TARGET = "aarch64-unknown-linux-musl"


DEVELOPMENT_CASES = (
    "installer_development_image::tests::development_artifact_rejects_wrong_role_source_platform_and_unbound_build_facts",
    "installer_development_image::tests::development_native_identity_accepts_config_or_exact_descriptor_without_repository_aliases",
    "installer_development_image::tests::development_native_identity_rejects_image_platform_code_and_entrypoint_drift",
    "installer_development_image::tests::development_readback_binds_exact_artifact_bytes_and_native_identity",
    "installer_development_image::tests::development_archive_hash_is_checked_before_import_and_layer_changes_one_role",
    "installer_compose_development_tests::local_development_layers_preserve_authenticated_original_and_refuse_replacement",
)


def qualify_development(cargo: list[str], build_options: list[str], env: dict[str, str], recipe: str) -> None:
    result = subprocess.run(
        [*cargo, "test", *build_options, "--features", "installer-development", "--lib", "--",
         "--exact", "--color", "never", *DEVELOPMENT_CASES],
        cwd=ROOT, env={**env, "MARTY_OPERATOR_DEVELOPMENT_RECIPE_SHA256": recipe},
        stdout=subprocess.PIPE, text=True, encoding="utf-8",
    )
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    lines = result.stdout.splitlines()
    cases = sorted(line for line in lines if line.startswith("test ") and line.endswith(" ... ok"))
    if cases != sorted(f"test {name} ... ok" for name in DEVELOPMENT_CASES):
        raise ValueError("development qualification did not execute the reviewed case set")


def qualify(args: argparse.Namespace) -> str:
    recipe = args.development_recipe_sha256
    if recipe is not None and (
        args.test_product_repo is None or args.arm64_smoke or args.release_dir is not None
        or re.fullmatch(r"[0-9a-f]{64}", recipe) is None
    ):
        raise ValueError("development qualification requires a SHA-256 and a non-release product fixture build")
    release = args.release_dir is not None
    static_target = None
    if args.arm64_smoke:
        if release:
            raise ValueError("arm64 smoke cannot prepare a release")
        if os.name != "posix" or os.uname().sysname != "Linux" or os.uname().machine != "aarch64":
            raise ValueError("operator arm64 smoke requires native Linux arm64")
        static_target = ARM64_TARGET
    if release:
        if args.test_product_repo is not None:
            raise ValueError("release preparation and product-fixture tests require separate invocations")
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
        stage_inputs(
            args.directory, inputs, source_sha=args.source_sha, tag=args.tag,
            run_id=args.run_id, run_attempt=args.run_attempt, gh=args.gh,
            cosign=args.cosign, producer_repository=args.producer_repository,
        )
        receipt_digest = hashlib.sha256((inputs / RECEIPT).read_bytes()).hexdigest()
        env = os.environ.copy()
        for name in ("MARTY_DEPLOY_SOURCE_SHA", "MARTY_DEPLOY_RELEASE_TAG", "MARTY_OPERATOR_TEST_PRODUCT_REPO"):
            env.pop(name, None)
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
        expected = json.loads((ROOT / "contracts/deployment-catalog-cli-help.json").read_bytes())
        for command in ("root", "kubernetes-application-token-contract"):
            arguments = [] if command == "root" else [command]
            output = subprocess.check_output([str(executable), *arguments, "--help"], cwd=scratch)
            if output.decode("utf-8") != expected[command]:
                raise ValueError(f"native operator help differs for {command}")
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
        if args.arm64_smoke or args.test_product_repo is not None:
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
        if args.test_product_repo is not None and not args.arm64_smoke:
            product = args.test_product_repo.resolve(strict=True)
            if not (product / "deploy-config/catalog/services.json").is_file():
                raise ValueError("operator test fixtures require a product root with its service catalog")
            env["MARTY_OPERATOR_TEST_PRODUCT_REPO"] = str(product)
            if recipe is not None:
                qualify_development(cargo, build_options, env, recipe)
            recovery_build = Path(scratch) / "recovery-test-artifacts.json"
            with recovery_build.open("x", encoding="utf-8") as records:
                subprocess.run(
                    [*cargo, "test", *build_options, "--no-run", "--message-format=json"],
                    cwd=ROOT, env=env, stdout=records, check=True,
                )
            subprocess.run(
                ["bash", str(ROOT / "scripts/ci/qualify-installer-recovery-fixtures.sh"),
                 str(recovery_build), str(target)],
                cwd=ROOT, env={**env, "RUNNER_TEMP": scratch}, check=True,
            )
            subprocess.run([*cargo, "test", *build_options, "--test", "frozen_cli"], cwd=ROOT, env=env, check=True)
            subprocess.run([*cargo, "test", *build_options, "--lib", "installer_verify::"],
                           cwd=ROOT, env=env, check=True)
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
                ["bash", str(ROOT / "scripts/ci/qualify-installer-compose-model.sh"), str(target)],
                cwd=ROOT, env={**env, "RUNNER_TEMP": scratch}, check=True,
            )
    return receipt_digest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("directory", "target-dir", "gh", "cosign"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    parser.add_argument("--test-product-repo", type=Path, help="compile and run tests with a pinned product fixture checkout")
    parser.add_argument("--development-recipe-sha256",
                        help="reviewed Signing Keys recipe digest for unsigned product fixture tests")
    parser.add_argument("--arm64-smoke", action="store_true", help="qualify an unreleased static native arm64 binary")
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
    args = parser.parse_args()
    release = (args.release_dir, args.platform_source_sha, args.platform_tag,
               args.platform_run_id, args.platform_run_attempt)
    if any(value is not None for value in release) and any(value is None for value in release):
        parser.error("release preparation requires the output directory, platform source, tag, run, and attempt")
    if args.arm64_release_member and args.release_dir is None:
        parser.error("an arm64 release member requires release preparation")
    try:
        receipt = qualify(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Native operator qualification failed: {error}\n")
    print(f"Native operator CLI qualified with product input receipt sha256:{receipt}")


if __name__ == "__main__":
    main()
