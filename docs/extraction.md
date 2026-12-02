# First platform extraction

## Scope and source

The source snapshot is
[`ElevenID/marty-ui@9e098423b5d98bc1bb50147f6cf1412973256144`](https://github.com/ElevenID/marty-ui/tree/9e098423b5d98bc1bb50147f6cf1412973256144).
The target is a source-independent installer entry point and artifact consumer.
No existing source file is deleted, renamed or redirected by this PR.

`install.sh` is already a self-contained bootstrap for immutable signed
artifacts. It does not depend on repository-relative runtime files or a complete
application checkout. It is copied without a byte change, including the
complete-download terminator, Linux/rootless process checks, isolated Docker
configuration, pinned verifier downloads, admission/channel checks, certificate
identity, source/run/attempt checks and operator handoff. The trusted producer
repository, numeric public repository identifier and release URLs stay intact.

Seven existing Python consumer modules, their two schemas, and the original
license are copied. The only consumer wiring change removes a transitive
dependency on the product build planner: `product_evidence_intake.py` now calls
`product_package_identity.py`. That small module contains the existing package
identity and immutable-image validation from `compose_product_packages.py`,
using the same product/version/source constants from `product_package_plan.py`.
It neither builds packages nor renders a deployment.

The source map lists byte-identical and adapted paths separately. Producer
identity is not replaced with this destination repository's name: that would
invalidate the meaning of the currently signed evidence.

## Independent validation

Local extraction validation completed with Python 3.12:

| Check | Observed result |
| --- | --- |
| Imported consumer/bootstrap suite with portable test data | 256 passed, 3 skipped |
| Shell syntax check | Passed |
| `install.sh` comparison with pinned source | Byte-identical |
| Original server producer archive consumed by extracted verifier | Passed: 47 files, 36 runtime files |
| Original console producer archive consumed by extracted verifier | Passed: 10 files, no server runtime files |

The skipped tests require a process without no-new-privileges, or a root
process. The available test process already had no-new-privileges and was
non-root. The real non-root shell tests still exercised isolated Docker config,
same-user socket pinning, inherited-environment exclusion and cleanup using
synthetic Docker/download responses.

The original producer compatibility experiment ran the original
`product_package_plan.py` against the pinned source tree, with explicitly
synthetic image receipts, then passed the resulting archives to the extracted
consumer. Only the summary is committed in
[`migration/product-builder-compatibility.json`](../migration/product-builder-compatibility.json).
The experiment's runtime assets and source-dependent builder are not copied into
this repository. The committed fixture builder creates small synthetic archives
for repeatable offline tests. Those fixtures and mock certificate responses are
not authentic signed release evidence.

The original producer-dependent guide-generation test stays in `marty-ui`.
Its generator is not part of this slice. The remaining Linux bootstrap tests
are carried here. CI uses Python 3.11 on Ubuntu, checks out only `platform`,
executes the tests, and performs no release publication or deployment.

## Gates still required

1. Authenticate a live selected release through this checkout and qualify its
   complete fresh install on the existing isolated environment.
2. Extract and build the native operator with its reviewed crate dependencies,
   installer data contracts and lifecycle tests. Keep application services,
   protocol implementations and the Canvas worker with their owners.
3. Version the cross-repository aggregate release manifest and compatibility
   contract, including minimum installer version. Preserve each component's
   original producer workflow/run/attempt and signature evidence.
4. Qualify independent operator packaging, signing, release admission and
   channel promotion before changing any pinned trust identity or release URL.
5. Qualify existing-install upgrade, rollback, backup and recovery, rootless
   reboot behavior, OpenBao, TLS, external OIDC and selected Kubernetes paths.
6. Retire source copies only after the destination becomes the qualified owner
   and active source PRs have been reconciled.

No live cryptographic verification, new release, production deployment, resource
expansion or installed-state migration is claimed by the local test results.

## Bootstrap reconciliation on November 30

The platform bootstrap incorporates the external PostgreSQL and feature profile inputs from source PRs [#2060](https://github.com/ElevenID/marty-ui/pull/2060) and [#2099](https://github.com/ElevenID/marty-ui/pull/2099). The current script matches [the reviewed application source](https://github.com/ElevenID/marty-ui/blob/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3/install.sh) at Git blob `3f7bb46f2e9c533555acada3d6d8b44eb05a2b64`. The source map above describes the initial import. The argument validation and operator handoff tests accompany this update.

## Platform operator provenance

The standalone operator verifier requires an exact platform release tag,
source commit, workflow run and attempt, and the digest of the independently
authenticated product input receipt. It checks the binary and its inventory
against the GitHub-hosted `ElevenID/platform` operator release workflow on
`refs/heads/main` and repository ID `1459541945`.

The application bundle and historical installer retain their existing
producer checks. A platform operator release and bootstrap cutover still
require protected signing and installer lifecycle qualification.

## Retained stable installer verification

On December 1, 2026, the platform verifier at `3c55dc7b` authenticated the
[immutable v1.1.292 installer](https://github.com/ElevenID/marty-ui/releases/tag/v1.1.292).
GitHub recorded the successful protected-main [producer attempt](https://github.com/ElevenID/marty-ui/actions/runs/44026007182/attempts/1)
in `.github/workflows/cd.yml` at source `ab8c96626100418f8a88a883380e807a575fbe16`.

The verification used the Linux amd64 `gh` 2.103.2 and Cosign 3.1.4 binaries
from the platform bootstrap. Both downloads matched their pinned sizes and
SHA-256 digests. Each of the five listed subjects passed SLSA provenance
verification for the original producer invocation and separate Cosign signature
verification. The signed inventory digest is
`32f356b91c175b41d811114d6ca1f96052cf2386ad0bb2420aecbe695206714c`.
Each inventory entry matched the retained subject's bytes.

| Inventory entry | Bytes | SHA-256 |
| --- | ---: | --- |
| `install.sh` | 28669 | `2cfa72bc75b4a74582d7f51aabf95ea13244016a283e138f70c77b9ad2bd3bf7` |
| `marty-deploy-linux-amd64` | 30551624 | `3dd9d0b6fafda39e40773601c079be60773e2f7c1dc9d26175041f8dc1b2092a` |
| `prepared-selfhost-bundle.zip` | 719949 | `2aee0c8ed81cd167098236deea1220f8c2ed29de6f883f0d89bc1407f0f33ee9` |
| `prepared-selfhost-images.json` | 4117 | `c260bc05631df28f0057561776ff266d2778e9a0ee35b9e3558fc56fa37a53dc` |

This verifies retained release bytes and historical trust from the platform
checkout. Host install, image execution, promotion, upgrade and recovery
remain part of the deployment qualification.

## Stable bundle reproduction

On December 1, 2026, the extracted packager at
[`59fc7be`](https://github.com/ElevenID/platform/tree/59fc7be14161c7a2b25e09a4a0dc7c41a85efb15)
rebuilt the immutable [v1.1.292 self-host bundle](https://github.com/ElevenID/marty-ui/releases/tag/v1.1.292).
It used the original product tree at `ab8c96626100418f8a88a883380e807a575fbe16`,
the previously authenticated image lock, Rust 1.95.0 and the source-pinned
Compose 5.4.0 renderer. Cargo built the packager offline with the platform
lockfile on Ubuntu-24.04 WSL. Compose rendered configuration without starting
containers.

The rebuilt ZIP matched the retained digest
`2aee0c8ed81cd167098236deea1220f8c2ed29de6f883f0d89bc1407f0f33ee9`.
All 277 entries matched in path, mode and content. The initial Windows archive
applied CRLF conversion to 215 inputs and consequently changed the generated
bundle inventory. The passing run archived the same Git tree with
`core.autocrlf=false`, preserving the producer's source bytes.

The original signed bundle and image lock retain the exact result. The run
retired its task-owned Linux compiler target, extracted inputs and generated
archive, along with the Windows staging copies. Windows C: reported
29,145,858,048 free bytes after staging and 29,306,048,512 after closeout.
Host installation, image execution, upgrade and rollback remain subject to
runtime qualification.

### Stable installer signer during the application rename

The installer verifier can select the expected original signer repository from
an independently reviewed release record. Use `--producer-repository` with the
stable installer verifier. The default is `ElevenID/marty-ui`; the only other
accepted value is `ElevenID/application`. The inventory, workflow URI, run
invocation and certificate must match the selected name. Both names require
repository ID `1140864197` in the attested certificate. This changes the
verifier interface. The current bootstrap still selects the original signer.

The retained v1.1.292 files passed the updated verifier with their original
signer. Selecting `ElevenID/application` for those same files refused the
inventory before subject verification. A release produced under the future
name still needs signed release qualification.

## Independent server and console composition

The platform renderer inherits the server and console composition logic from
[`compose_product_packages.py`](https://github.com/ElevenID/marty-ui/blob/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3/scripts/compose_product_packages.py)
and the v1 packaged runtime file and mount contracts from
[`product_package_plan.py`](https://github.com/ElevenID/marty-ui/blob/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3/scripts/product_package_plan.py).
It uses the extracted package identity validator and runs with the Python
standard library. The application package builder still ships its historical
renderer as part of the existing archive format.

Authenticate the chosen package and verify its archive before rendering.
Provide the normalized base model and, when remapping binds, the verified
server archive's `runtime/` directory. The console renderer takes the
verified console package and the selected public server origin. Both outputs
retain the original product repository and digest-pinned image identities.
Rendering writes Compose JSON. Runtime admission and release promotion use
their existing separate checks.

The original application packager at `c31f35aa` assembled the inputs for a
local comparison using synthetic image receipts. The platform and application
renderers wrote byte-identical Compose JSON for the 27-service server with its
packaged runtime mounts and the single-service console. The pinned standalone
Compose 5.4.0 accepted both outputs in config-only mode.

### Retained server runtime layouts

Use `--build-plan <verified-package>/build-plan.json` with
`--runtime-dir <verified-package>/runtime` to bind the bind-mount inputs to
the selected package. The renderer checks the plan digest and source identity,
the exact layout and the SHA-256 of each staged file. The accepted v1 layouts
match producer sources `c049998a` (27 files), `9e098423` (36 files), and
`c31f35aa` (38 files). All three use the same mount map. The archive verifier
accepts all three counts and continues to verify the frozen plan and inventory.

An offline recovery rehearsal used the original authenticated
[server package](https://github.com/ElevenID/marty-ui/actions/runs/40442951077/attempts/1)
and [console package](https://github.com/ElevenID/marty-ui/actions/runs/40442957415/attempts/1)
from `c049998a`. Both downloaded archives matched their authenticated report
digests and passed payload verification. The historical Compose base was
normalized without the retired Canvas worker and with synthetic external
infrastructure image pins. Its OpenBao endpoint was external. The 27-service
server output matched the historical renderer byte for byte, including the
three package image pins it uses. The console preserved its single signed
image pin and differed only by the current `UI_ENABLED_SECTIONS` setting.
Standalone Compose 5.4.0 accepted both outputs in config-only mode. Installation,
server-console compatibility and recovery qualification require runtime evidence.

## Frozen CLI behavior fixtures

Platform owns the two frozen deployment-catalog CLI behavior fixtures under
`contracts/`. Their bytes come from application revision
`c31f35aa3cef6c3665d3bc22576520fa8aeca6d3`. The behavior corpus is Git blob
`d22e51401f761771e68162232a55215548fe70e7` and the legacy Python reference is
`5cd9e919a4d1444f255351a5392c30b636d6c7da`. The 34 cases retain their original
legacy digest and expected outputs. The tests still take a pinned product
fixture root for the catalogs and product file paths exercised by the CLI.
Application CI and the application script-closure check still consume their
original copies.
