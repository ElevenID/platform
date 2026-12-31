# ElevenID platform

Installation, deployment, release distribution and product lifecycle management.

Platform owns the installer bootstrap, native deployment operator, and the
workflows that build signed operator candidates and publish their verified bytes.
[ElevenID/marty-ui](https://github.com/ElevenID/marty-ui) owns the application
sources and produces the versioned product inputs consumed by Platform.

Historical installers keep their original application download URLs,
provenance and signer. The independent bootstrap can verify a Platform-signed
operator paired with an immutable application product release and its matching
admission. A signed build candidate still needs immutable publication and
installed qualification before it can be admitted for normal installation.

## Installer entry point

Run the help command from this checkout. The first line begins with
`Usage: install.sh`; it needs no Docker daemon.

```sh
sh install.sh --help
```

The reference deployment host runs Ubuntu 26.04.1 LTS on amd64. Use a regular
non-root account with no-new-privileges and an already-running, same-user
rootless Docker daemon. On that prepared host, the limited host check is:

```sh
/usr/bin/setpriv --no-new-privs -- sh /absolute/platform/install.sh --check-host
```

That check makes no release downloads and creates no installation. It checks
bootstrap prerequisites and rootless connectivity; Compose, resources, release
availability and application readiness are separate gates. Normal installation
still requires an existing signed admission. An explicitly selected nightly
candidate remains unqualified and does not acquire Ready status.

The bootstrap downloads and verifies the native deployment operator and its
release metadata. It does not clone or build the application source. The
selected operator owns provisioning and retained installation state, including
managed OpenBao, TLS, external OIDC and lifecycle operations. Platform builds
that operator from its own source and authenticated application product inputs.
New Platform operator candidates and their release qualification target Linux
amd64. The independent bootstrap verifies historical application operators and
dual-architecture inventories under their original provenance.
Paired acquisition defaults to the AMD64 inventory. Use `--inventory-version 2`
when re-verifying a historical dual-architecture candidate.

The [external OIDC](docs/installer-external-oidc.md) and
[application settings](docs/installer-application-settings.md) references point
to the matching source revision until those operator contracts are extracted.

## Artifact consumers

| Entry point | Responsibility | Result boundary |
| --- | --- | --- |
| `scripts/check_product_artifact_manifest.py` | Validate the existing product descriptor schema and immutable artifact references | Structural validity only |
| `scripts/verify_product_candidate.py` | Check bounded tar contents, checksums, product identity and exact source/run/attempt | Payload verification only |
| `scripts/verify_product_registry.py` | Check digest-linked OCI manifests, SPDX inventory and BuildKit provenance | Requires separate signed producer verification |
| `scripts/verify_product_attestations.py` | Bind already verified certificates and subjects to the exact candidate | Caller must first run the constrained cryptographic verifier |
| `scripts/product_evidence_intake.py` | Bind a verifier report to the exact candidate | Pending authenticated promotion |
| `scripts/authenticate_product_verification.py` | Authenticate the successful producer/verifier runs, artifacts and signed reports through `gh` | Pending runtime qualification |
| `scripts/compose_product_packages.py` | Render server and console Compose models from selected v1 packages and, for the server, a normalized base model | Offline rendering after package verification |
| `scripts/verify_installer_provenance.py` | Verify a locally staged installer subject using caller-authenticated verifier binaries | No installation or release authorization |
| `scripts/verify_stable_installer.py` | Verify a stable installer set against an exact producer attempt and signed inventory | Artifact authenticity and identity |

For a stable installer set, stage the inventory, four installer payloads, and their signature and provenance sidecars in a private directory. Pass the expected release tag, source commit, run and attempt, and the authenticated verifier binaries. Keep the files under the same custody through consumption. Installation admission and lifecycle qualification remain separate.

The command-line consumers expose `--help`. Descriptor validation needs
`jsonschema`; the other imported Python tools use the standard library. Online
report authentication additionally needs a trusted `gh` executable and read
access to the named public workflow artifacts. The local installer verifier
requires absolute paths to independently authenticated `gh` and, when used,
`cosign` executables.

## Installer trial diagnostics

Run `python3 scripts/installer_resource_probe.py --help` for the bounded Linux resource sampler. Its records describe host observations during an engineering trial. The deployment controller owns trial acceptance.

## Development

Python 3.11 or newer is required. Run the independent checks from this checkout:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -q
sh -n install.sh
```

Linux bootstrap tests use a POSIX shell, core utilities, `jq` and `setpriv` where
available. Platform/process-specific tests skip when their real preconditions
are unavailable. Test downloads, Docker observations and signature responses
are synthetic; the suite does not deploy a stack or qualify a live release.
CI runs on Ubuntu 26.04 LTS AMD64. The Python check runs from this checkout.
The static operator build and the native installer fixture suites run in
parallel, with a required check that waits for both. Each native job
authenticates the selected product inputs independently.
[Platform checks](https://github.com/ElevenID/platform/actions/workflows/ci.yml)

## Migration status

Platform has published the immutable
[v0.1.5 Linux AMD64 operator candidate](https://github.com/ElevenID/platform/releases/tag/v0.1.5).
Its signed inventory binds historical Application v1.1.292 product inputs.
Stable paired installation still needs a signed admission and installed
qualification for fresh install, upgrade, rollback, and recovery.
Application publication, deployment catalogs and Helm consumers migrate through
their existing compatibility gates. Historical package descriptors and original
release proofs remain supported.

See the [extraction record](docs/extraction.md),
[ownership and follow-up work](docs/ownership.md), and
[hashed source map](migration/source-map.json). Application development remains
in `marty-ui`; the public website lives in `website`, and the separate Canvas
integration lives in `canvas-integration`.

## License and origin

AGPL-3.0-only. [LICENSE](LICENSE) is copied unchanged from the source repository.
Original authorship and source-history links are retained in
[ORIGIN.md](ORIGIN.md) and the source map.
