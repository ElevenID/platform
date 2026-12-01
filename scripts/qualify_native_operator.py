"""Build and smoke-test the native operator from authenticated release inputs."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from stage_operator_product_inputs import RECEIPT, stage_inputs
from verify_installer_provenance import PRODUCER_REPOSITORIES, REPOSITORY


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "rust/crates/deployment-catalog/Cargo.toml"


def qualify(args: argparse.Namespace) -> str:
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
        )
        target = args.target_dir.resolve()
        cargo = ["cargo", "+1.95.0"]
        build_options = ["--locked", "--manifest-path", str(MANIFEST), "--target-dir", str(target)]
        subprocess.run([*cargo, "build", *build_options, "--bin", "marty-deploy"], cwd=ROOT, env=env, check=True)
        executable = target / "debug" / ("marty-deploy.exe" if os.name == "nt" else "marty-deploy")
        expected = json.loads((ROOT / "contracts/deployment-catalog-cli-help.json").read_bytes())
        for command in ("root", "kubernetes-application-token-contract"):
            arguments = [] if command == "root" else [command]
            output = subprocess.check_output([str(executable), *arguments, "--help"], cwd=scratch)
            if output.decode("utf-8") != expected[command]:
                raise ValueError(f"native operator help differs for {command}")
        if args.test_product_repo is not None:
            product = args.test_product_repo.resolve(strict=True)
            if not (product / "deploy-config/catalog/services.json").is_file():
                raise ValueError("operator test fixtures require a product root with its service catalog")
            env["MARTY_OPERATOR_TEST_PRODUCT_REPO"] = str(product)
            env["CARGO_PROFILE_TEST_DEBUG"] = "0"
            subprocess.run([*cargo, "test", *build_options, "--no-run"], cwd=ROOT, env=env, check=True)
            subprocess.run([*cargo, "test", *build_options, "--test", "frozen_cli"], cwd=ROOT, env=env, check=True)
    return receipt_digest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("directory", "target-dir", "gh", "cosign"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    parser.add_argument("--test-product-repo", type=Path, help="compile tests and run the frozen CLI suite")
    for flag in ("source-sha", "tag"):
        parser.add_argument(f"--{flag}", required=True)
    for flag in ("run-id", "run-attempt"):
        parser.add_argument(f"--{flag}", type=int, required=True)
    parser.add_argument("--producer-repository", choices=PRODUCER_REPOSITORIES, default=REPOSITORY)
    args = parser.parse_args()
    try:
        receipt = qualify(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Native operator qualification failed: {error}\n")
    print(f"Native operator CLI qualified with product input receipt sha256:{receipt}")


if __name__ == "__main__":
    main()
