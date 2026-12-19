"""CI contract: reuse host dependency objects without reusing a release binary."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text()


def step(name):
    start = f"      - name: {name}\n"
    assert WORKFLOW.count(start) == 1
    return WORKFLOW.split(start, 1)[1].split("\n      - name:", 1)[0]


def script(name):
    body = step(name).split("        run: |\n", 1)[1]
    return "\n".join(line[10:] for line in body.splitlines()
                     if line.startswith("          ")) + "\n"


class HostQualificationReuse(unittest.TestCase):
    def test_host_builds_share_one_private_directory_and_profile(self):
        workspace = step("Test the independent Rust workspace")
        packager = step("Qualify the platform packager with the application inputs")
        for block in (workspace, packager):
            self.assertIn("matrix.lane == 'fixtures'", block)
            self.assertIn("steps.scope.outputs.native-unaffected != 'true'", block)
            self.assertIn(' --target-dir "$scratch/target"', block)
            self.assertIn("CARGO_INCREMENTAL: '0'", block)
            self.assertIn("CARGO_PROFILE_DEV_DEBUG: '0'", block)
            self.assertIn("CARGO_PROFILE_TEST_DEBUG: '0'", block)
        self.assertIn("--workspace", workspace)
        self.assertIn("-p marty-selfhost-bundle --features product-integration", packager)
        fixture = step("Compile native operator tests and run the CLI and verifier suites")
        self.assertIn('--target-dir "$scratch/target"', fixture)
        self.assertIn("--amd64-tests", fixture)
        self.assertIn("--ownership-transfer", fixture)
        static = step("Qualify the static operator from authenticated product inputs")
        self.assertIn("matrix.lane == 'static'", static)
        self.assertIn('--release-dir "$scratch/unsigned-subjects"', static)
        self.assertNotIn("--amd64-tests", static)

    def test_scratch_created_before_work_and_retired_even_after_failure(self):
        create = "Create private native qualification scratch"
        workspace = "Test the independent Rust workspace"
        cleanup = "Retire native operator qualification scratch"
        self.assertLess(WORKFLOW.index(create), WORKFLOW.index(workspace))
        self.assertIn("always()", step(cleanup))
        with tempfile.TemporaryDirectory() as temp:
            envfile = Path(temp) / "env"
            environment = {**os.environ, "RUNNER_TEMP": temp, "GITHUB_ENV": str(envfile)}
            subprocess.run(["bash", "-c", script(create)], env=environment, check=True)
            key, value = envfile.read_text().strip().split("=", 1)
            self.assertEqual(key, "MARTY_OPERATOR_QUALIFICATION_SCRATCH")
            scratch = Path(value)
            self.assertEqual(scratch.parent, Path(temp))
            self.assertEqual(scratch.stat().st_mode & 0o777, 0o700)
            (scratch / "target").mkdir()
            (scratch / "target" / "partial-build").touch()
            subprocess.run(["bash", "-c", script(cleanup)],
                           env={**environment, key: value}, check=True)
            self.assertFalse(scratch.exists())

    def test_fixture_build_inputs_invalidate_cargo_fingerprints(self):
        build = (ROOT / "rust/crates/deployment-catalog/build.rs").read_text()
        for key in ("MARTY_OPERATOR_PRODUCT_INPUTS_DIR", "MARTY_OPERATOR_PRODUCT_INPUTS_SHA256",
                    "MARTY_DEPLOY_SOURCE_SHA", "MARTY_DEPLOY_RELEASE_TAG"):
            self.assertIn(key, build)
        for marker in ("cargo:rerun-if-env-changed={INPUT_DIR}",
                       "cargo:rerun-if-env-changed={RECEIPT_DIGEST}",
                       "cargo:rerun-if-env-changed=MARTY_DEPLOY_SOURCE_SHA",
                       "cargo:rerun-if-env-changed=MARTY_DEPLOY_RELEASE_TAG",
                       "cargo:rerun-if-changed={}"):
            self.assertIn(marker, build)
        self.assertIn("operator product input digest or size differs", build)


if __name__ == "__main__":
    unittest.main()
