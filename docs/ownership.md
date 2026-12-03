# Ownership boundaries and next extractions

This is a responsibility review for the first platform slice, not an assertion
that every installer-related source file is ready to move. The imported paths
are explicitly allowlisted in `migration/source-map.json`.

| Source area | Responsibility | Destination decision |
| --- | --- | --- |
| `install.sh` | Signed artifact acquisition and native-operator bootstrap | Copied unchanged into platform now |
| Product payload, registry, attestation and report consumers | Verify immutable component artifacts and evidence | Copied into platform now |
| `verify_installer_provenance.py` | Verify private staged installer subjects | Copied unchanged into platform now |
| Product package/artifact schemas | Existing consumer contracts | Copied with existing schema identities |
| `product_package_plan.py`, `product_image_build.py`, `product-packages.yml` | Build application-owned product images and packages from source | Remain with application producer; only identity validation extracted |
| `rust/crates/deployment-catalog/` | Mixed deployment catalog, native operator and installer state/lifecycle | Review module and crate dependencies before a separate operator extraction |
| `rust/crates/acme-client/`, `selfhost-bundle/`, `selfhost-identity/`, `release-evidence/` | Installer-related shared libraries with product dependencies | Inspect consumers and package boundaries before transferring ownership |
| `installer_release.py`, `installer_promote.py`, `installer_channel.py`, publish/admission helpers | Installer release orchestration and trust policy | Next platform-owned candidate, with entire import closure and release qualification |
| Candidate/acceptance runner and VM tooling | Qualification orchestration and isolated environment policy | Platform candidate after active PR reconciliation; preserve automatic stop and resource limits |
| `deploy-config/host/`, selected installer Compose overlays | Host/TLS setup and deployment orchestration | Platform candidate after native operator/assets contract exists |
| `deploy-config/catalog/services.json`, runtime configs and container entrypoints | Product runtime definition | Consume application-owned versioned artifacts instead of transplanting services |
| `deploy/helm/marty/` | Deployment templates mixed with copied application/Keycloak runtime assets | Split orchestration from producer-owned assets; qualify chart before handoff |
| `deploy/k3s/`, `k8s/oracle/` | Environment-specific deployment recipes | Review maintained profiles and private operational assumptions before selection |
| `openbao/didcomm-authcrypt/backend/`, protocol JWE implementation | Service/protocol implementation | Stay with service owner; platform consumes signed images |
| `openbao/didcomm-authcrypt/cmd/selfhost-*`, `internal/openbaocontrol/` | Mixed custody/lifecycle helpers built in the plugin module | Explicit source/build boundary review; do not copy the entire OpenBao subtree |
| `manage-ui.sh`, development Compose and source-build helpers | Existing development and legacy workflow | Preserve current owner while development layout work continues |
| Canvas implementation, fixtures and producer | Independent integration | Keep `ElevenID/canvas-integration`; platform may consume a qualified artifact |
| Private commerce/subscriptions implementation and producer | Private component | Keep isolated; public platform only consumes its approved public contract |
| `SELFHOST_*` and deployment guides | Mixed product/operator instructions | Move only with the matching qualified implementation and corrected links |

## Active work to reconcile

These source PRs were active when the migration was inspected. The extraction
pins main; it does not imply approval or incorporation of their branches.

| Source PR | Overlap to revisit before the next slice |
| --- | --- |
| [#1968](https://github.com/ElevenID/marty-ui/pull/1968) | Installer startup acceptance and candidate rendezvous |
| [#1967](https://github.com/ElevenID/marty-ui/pull/1967) | Release ordering in `cd.yml` |
| [#1920](https://github.com/ElevenID/marty-ui/pull/1920) | Development Compose layout |
| [#1910](https://github.com/ElevenID/marty-ui/pull/1910) | Kubernetes chart, Canvas/OB3 and renewal tooling |
| [#1710](https://github.com/ElevenID/marty-ui/pull/1710) | Rootless VM qualification and rendezvous |
| [#1683](https://github.com/ElevenID/marty-ui/pull/1683) | Purge/diagnostics work with existing conflicts |
| [#1783](https://github.com/ElevenID/marty-ui/pull/1783) | Public verification website work; coordinate with `website`, not this platform slice |

Before removal of any source copy, refresh these PRs and record whether each
landed change belongs in platform, application, website or Canvas. Keep the
original release workflows operational until replacement workflows qualify.

## Disposable installer trial diagnostics

Platform owns the standalone Linux resource sampler and its fixture suite.
Both are byte-identical to the [source checkpoint](https://github.com/ElevenID/marty-ui/tree/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3).
The sampler uses the Python standard library and emits bounded JSON lines.
The existing disposable qualification runbook still consumes the original path.
Move that consumer only when its pinned trial procedure is requalified.

The native operator needs a different extraction boundary. Its Cargo manifest
references six sibling crates directly in production and selfhost-bundle for
tests. The workspace also supplies pinned Core crypto and MMF KMS dependencies.
The executable embeds application-owned data at compile time, including the
signing-keys service Dockerfile, OpenBao initializer, Kubernetes application
token catalog and nginx template. Building from the crate directory alone
cannot reproduce the operator. The next operator slice must identify the
versioned product inputs and check their bytes against the accepted build
before replacing those includes. The source deployment worker retains the
current build and release paths.

[Operator dependencies](https://github.com/ElevenID/marty-ui/blob/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3/rust/crates/deployment-catalog/Cargo.toml)

## Native operator build and artifact ownership

The inventory below is pinned to [marty-ui c31f35aa](https://github.com/ElevenID/marty-ui/tree/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3).
It covers literal external Rust includes and direct local Cargo dependencies.
Runtime inputs still need to be checked against the bundle manifest and actual
operator commands.

| Input | Destination and acceptance |
| --- | --- |
| ACME client crate | Platform owns the only direct caller, the deployment catalog. Move the client with its remote account tests and retain its OpenBao HTTP dependency through a pinned shared contract. Cargo uses the locally vendored instant-acme 0.8.5 fork. Preserve its license and checked-in patches for external signing, prepared account registration, and durable response metadata. |
| Managed key reference and selfhost identity | Shared with signing-keys and the Passport keyless edge respectively. Keep the service-facing crate identities and qualify a pinned dependency for the operator. |
| OpenBao HTTP, signing grant, and Passport auth | Shared libraries with live service callers. Preserve the existing service APIs and provenance when making them available to the platform workspace. |
| Selfhost bundle crate | Used for the operator tests, the selfhost acceptance harness, and nightly packaging. Qualify the packager and operator against the same versioned bundle contract. |
| Kubernetes application token and secret catalogs | Product-owned catalog data. Supply approved versioned bytes to the platform build and validate the resulting Kubernetes plans. |
| nginx template and OpenBao initializer | nginx ingress configuration is platform orchestration. OpenBao initialization also creates application authority. Audit its product contract and lifecycle tests before transferring the initializer. |
| Production Compose, environment example, installer Compose overlays and OpenBao HCL | Included by tests for settings, ingress, and the development model. Migrate orchestration fixtures alongside their tests. The production Compose and environment example require a product-specific contract. |
| Signing-keys service Dockerfile | The development signing image descriptor carries its SHA-256, and the operator compares it with the digest of the embedded Dockerfile. Supply the expected digest through an authenticated product build input. Test rejection of a descriptor with the wrong digest and preserve the development-only identity. |
| Certificate fixtures | Move public test fixtures with their test consumers. Trace the shared CA fixture through the ingress provisioning module before treating it as test-only. |

The [nightly release producer](https://github.com/ElevenID/marty-ui/blob/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3/.github/workflows/nightly-release.yml)
builds the packager and musl operator, tests Compose compatibility, checks the
embedded source/tag identity and seals native artifacts for that exact workflow
attempt. The application CI and CD workflows, local deployment wrapper and
installer ownership qualification scripts also build directly from the current
Cargo workspace. Replace these consumers with independently built exact
artifacts in batches. Keep verification of previous producers and use the
original release evidence to exercise installation and recovery across the
transition.


## ACME client extraction

The platform Rust workspace builds the ACME client with a pinned source
snapshot of the shared OpenBao HTTP transport. Both crates and the patched
instant-acme dependency are imported byte-for-byte from the source checkpoint
above. The original Apache license and upstream patch record accompany
instant-acme. The workspace lock selects the subset required by these crates
from the original application lock.

The platform workspace owns ACME client development after the operator's
caller is migrated. The OpenBao transport has service consumers in the
application repository and needs a shared versioned dependency before
independent changes can be adopted by both repositories. Keep the existing
operator and service consumer paths until their replacements qualify. The
platform CI tests the extracted crates and remote-account fixtures from its
own checkout. Live issuer and installer qualification use their existing
acceptance procedures.


## Self-host bundle packager extraction

The platform Rust workspace builds the self-host bundle packager and the
secret-closure CLI. Their sources, package contract tests, and two reference
fixtures come from the pinned application source above. The package tests
exercise synthetic bundle inputs and recorded Python parity. The packager
accepts the product input directory through its existing `--repo-root` option.

Application CI still owns the tests that consume the full production bundle
descriptor, Compose overlays, Kubernetes recovery assets, and service
fixtures. The nightly native archive and prepared customer bundle are also
still produced there. Before switching those consumers, qualify the extracted
CLI against an exact versioned product input set in the executable, rendering,
secret-closure, and recovery tests. Preserve the original nightly and
customer bundle evidence through the transition.

The product integration CI runs the executable, installer layer, recovery
asset and secret-closure tests against the pinned application checkout. It
checks the source commit before using the application inputs and verifies the
standalone Compose renderer through the existing digest-pinned installer.
The independent Rust workspace tests run before CI checks out the product
inputs. This qualifies test consumption from a separate source tree. Nightly
adoption still requires the versioned release input, producer and retained
recovery checks.

The platform also owns the packager's frozen Python-reference assertions and
source-level checks that connect the real extracted bundle to the deployment
runtime model. The required product-integration lane runs the executable and
renderer against pinned application inputs. The application retains the
public-image, database, and service acceptance checks.

## Native operator inputs from a signed product bundle

`scripts/stage_operator_product_inputs.py` authenticates the selected stable
installer and stages seven reviewed operator inputs from its bundle into a
new private directory. The receipt records their sizes and digests together
with the original producer, source, run, attempt, inventory and bundle. The
command stages files for a build. It starts no workloads.

The original signed v1.1.292 bundle from source `ab8c9662` supplied the
environment example, two Kubernetes catalogs, two Compose generation overlays,
nginx template and OpenBao initializer. All seven matched the exact embedded
source bytes. The CLI help and the Signing Keys Dockerfile are absent from
that archive. The CLI help stays with the operator. The development image
contract still needs a separately authenticated Signing Keys recipe digest.
The native operator build verifies the staged receipt digest and each input's
size and digest before embedding the inputs. The platform copy requires this
input directory for every build. Its unsigned development mode also requires
the separately pinned Signing Keys recipe digest.

## Native operator source

`rust/crates/deployment-catalog` has a separate Cargo manifest and lockfile
because its binary requires authenticated product inputs at compile time.
The workspace-level tests can still build the other platform crates without
obtaining a product release. The required Linux Rust job authenticates the
immutable v1.1.292 installer, builds the operator using only the seven staged
inputs, and compares its CLI help to the frozen contract before checking out
application fixtures. The same job compiles the operator test targets against
that pinned fixture checkout and runs the frozen CLI suite. Test fixture paths
are scoped to test compilation and invocation. Feature-profile bounds tests
read both generation Compose overlays from the same signed inputs embedded
in the operator. The other test-only files still come from the pinned checkout.

Protected CI qualifies the Linux amd64 operator against an authenticated
application bundle and its signed receipt. It stages the pinned application
test inputs for the separate CLI, unit and packager suites. The historical
dual-architecture inventory remains verifiable with both original binaries
and their proofs.

The operator uses only public-key conversion from Marty Core. The standalone
lockfile requires public Marty Core and MMF Git sources. It excludes the
private SSI fork and the ECDSA implementation.

The initial source combines application PR heads `c2da8cce` (shared crates),
`9620dff2` (packager), and `a416b4dc` (verified build inputs). Application
installer and service acceptance runs continue on their existing source and
deployment fixtures.

The platform operator candidate workflow authenticates an exact immutable
application release and checks its product receipt against the independently
selected digest. It builds the Linux amd64 operator with the platform commit
and tag embedded, then signs and verifies the binary and its inventory using
both the Python and native verifiers. Native trust is scoped to the platform
operator workflow and uses a producer-bound transaction cache. The workflow
keeps these subjects in the workflow run for release qualification.
Fresh install, upgrade, rollback, and recovery remain release gates.

The native verifier accepts a promoted pairing only with two independently
authenticated admission records. The application promotion authenticates the
selected stable product inventory. Its original operator digest remains bound
to that inventory for historical verification. A separate platform promotion
binds the exact platform operator inventory and exact application admission
bytes by digest, with distinct staged and published acceptance references.
The operator-build workflow authenticates the candidate binary and inventory.
The dedicated platform promotion workflow authorizes the pairing.

The internal `verify-platform-release` command checks this pairing in private
staging. It takes the same inputs as `verify-platform-operator`, followed by
the application admission and platform admission paths. A publishing workflow
and the installation and retained-state consumers must qualify the new
admission before the bootstrap selects this path.

Pass `--retain DIRECTORY` before the selection inputs to publish a new private
directory containing the verified executable, release and admission records,
proofs, and a selection record. The command prints the selection record's
SHA-256 for the caller to retain independently. The form
`verify-platform-release --retained DIRECTORY SHA256 TOOLS_DIR GH` authenticates
the retained evidence again and checks it against that independently retained
digest. The application and platform admission identities remain separate.

The form `verify-platform-release --initialize INSTALLATION` followed by the
same selection inputs downloads the signed application bundle and image lock
from the selected product release. It verifies their signatures, digests,
archive inventory, and image roles before publishing a new Verified version 2
journal, the application payloads and the retained release evidence together.
The journal binds the signed application identity, platform selection, and
bundle validation. Historical version 1 journals retain their existing format.
The form
`verify-platform-release --installed INSTALLATION TOOLS_DIR GH` reopens the
installation under its journal lock and rechecks the prepared bundle and
retained release against the journal.

The form `verify-platform-release --initialize-rootless INSTALLATION DOCKER
HOST ENGINE` followed by the selection inputs also binds a rootless runtime
on a fresh installation. It verifies the running platform executable against
the signed operator, runs the existing Docker and Compose preflight, and
retains the executable, runtime observation and creation receipt before the
installation directory is published. The journal binds that evidence and
reopening verifies it. This preflight path ends at Verified.

The internal `install-platform-rootless INSTALLATION DOCKER HOST ENGINE` command
takes the same release inputs and continues a fresh prepared installation in
one invocation. It retains the installation lock, creation capabilities and
loopback port across publication. It rechecks the signed product and exact
running operator, observes the same rootless engine again, and runs the shared
storage canary and managed application startup. It preserves Provisioning
state for installed-journey qualification. The original installer and its
historical release records continue through their existing entry point.

Use the platform bootstrap's `--platform-release TAG` selector for an exact
stable platform release with managed rootless defaults. The bootstrap reads
the platform promotion from `installer-admission-TAG`, then verifies the
platform operator, its application input receipt, and the exact application
promotion named by the platform admission. The application receipt can name
the historical `ElevenID/marty-ui` producer or its adopted
`ElevenID/application` identity. Both the bootstrap and the native operator
check the signed identities before native provisioning starts.

`--check-compatibility --platform-release TAG` performs the release checks
and reads Docker and Compose compatibility without creating an installation.
A fresh installation prompts for confirmation or accepts explicit `--yes`.
Promotion, published pair selection and the installed journeys still require
qualification with the deployment owner before adopting the platform path.

For pre-promotion qualification, the deployment owner can invoke
`install-platform-candidate-rootless INSTALLATION DOCKER HOST ENGINE` from the
private executable copy of the candidate. Pass the nine
`verify-platform-operator` arguments in the same order, followed by the
independently selected platform operator inventory SHA-256 and optional
`--yes`. The same input form works with staged workflow artifacts and with
the exact artifact bytes acquired from the immutable candidate release.
For a dual-architecture candidate, keep both signed binaries and their sidecars
in the acquisition directory. The native installer reads the inventory version
after authenticating it and executes only the amd64 binary. The observer
captures the acquisition phase independently of this command.

The candidate command authenticates the exact platform build and immutable
application inventory and checks that the running binary matches the signed
operator. It then uses the same private product bundle verification, rootless
storage canary and managed startup as the admitted installer. It retains a
candidate selection and holds the journal at Provisioning after startup.
`verify-platform-release --installed-candidate INSTALLATION TOOLS_DIR GH`
rechecks the candidate under the journal lock. The promoted reopen command
requires the two signed admission records and rejects the candidate selection.

Use `verify-platform-release --observe-installed-candidate INSTALLATION
TOOLS_DIR GH` to emit a JSON checkpoint from the same locked verification.
It binds the installation and engine IDs, exact operator and product inventory,
retained selection, bundle validation and runtime preflight. The installation
must be rootless and in Provisioning. The checkpoint gives the deployment
observer a verified binding for independently collected live journey evidence.

Before Platform promotion, run
`verify-platform-release --check-product-admission` followed by the nine
`verify-platform-operator` arguments, the independently selected SHA-256 of
the Platform operator inventory, the private application admission path, and
the independently selected SHA-256 of that admission. For a dual inventory,
place `--inventory-version 2` before the nine arguments. Keep the admission's
original Sigstore and provenance sidecars in the same private directory. The
command checks the exact operator candidate, product inventory, and original
application promotion signer, then prints the verified application admission
digest. Run the staged and published installed journeys separately before
signing a Platform admission.

This source interface supplies a candidate installation for the acceptance
observer. Admission still requires independently authenticated installed
journey results from the staged and published acquisitions.

The protected-main Publish immutable platform operator candidate workflow
selects a successful operator build by its source, run and attempt. It
authenticates the archived candidate against the selected application input
receipt and operator inventory digests. It publishes the seven Linux amd64
version 1 assets as an immutable prerelease at the exact tag. It then
downloads each asset anonymously and records its digest. A matching draft can
resume after an interruption. A matching immutable release is verified again.
Conflicting tags, drafts and assets require reconciliation before publication.

The publisher uses `PLATFORM_RELEASE_POLICY_TOKEN` with platform repository
Administration read access for the immutable-release policy lookup. GitHub
Actions uses its repository token for release content. The archived
publication receipt identifies the exact producer, release and assets for the
deployment owner's published-phase acquisition. The installed-journey
observer still acquires the candidate independently on the qualification host.

For a new promotion preflight, pass `--check-current-origin` to the
acquisition-to-observation binder. It compares the staged archive identity
with its successful Actions attempt or checks the anonymous immutable release
and its complete asset roster. Staged preflight uses `GH_TOKEN` for read-only
Actions metadata. Historical verification can still bind retained records
without requiring the Actions artifact to remain online.

The protected Platform promotion producer requires the exact application
admission and separately authenticated staged and published installed-journey
reports for that pairing. It must bind both report digests and their workflow
attempts to the selected operator inventory and application admission. Stable
selection reads the resulting signed Platform admission from a separate
installer-admission tag. The immutable operator prerelease remains available
for exact historical verification.

## Shared identity crates

The platform workspace builds `marty-managed-key-reference` and
`marty-selfhost-identity` from the [reviewed application source](https://github.com/ElevenID/marty-ui/tree/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3).
The nine imported files preserve their original bytes. The last source changes
were `ff0ca087` for managed key references and `ee9367e7` for self-host identity.
Both use the platform lockfile, with the application's URL and UUID versions.

[Application PR #2136](https://github.com/ElevenID/marty-ui/pull/2136) switched
Signing Keys and the Passport keyless edge to the Platform crates and retired
their local copies. The application workspace pins all six shared Platform
dependencies to [the reviewed Platform commit](https://github.com/ElevenID/platform/tree/2e969b576bb9e719b99308050cc19cc1b331c8cc).
The main and feature-probe lockfiles resolve their Platform packages to that
same commit.

## Passport tenant keyring configuration

The installer and Passport service share one decoder for the deployed
organization-to-key JSON object. The decoder uses the same pinned MMF
constant-time comparison, rejects duplicate organizations and secrets, and
redacts secret values from debug output. Its behavior comes from the
[application keyring](https://github.com/ElevenID/marty-ui/blob/c31f35aa3cef6c3665d3bc22576520fa8aeca6d3/rust/crates/passport-auth/src/lib.rs).

The application uses Platform's `marty-passport-tenant-config` decoder.
It owns request authentication, principal construction, and the opt-in
internal service credential.

## AWS signing grant configuration

The installer and signing service share the deployment schema, canonical
signing origins, immutable regional KMS key validation, and bounded file
reader. The platform crate uses the application's pinned MMF validator with
AWS SDK support disabled. The crate parses configuration without making AWS
requests.

The application uses Platform's `marty-signing-grant-config` crate and owns
grant route authorization, minting, verification, and replay handling.

## Application operator retirement

The application CD, nightly and CI workflows still build its local
`marty-deployment-catalog` operator. The local developer wrapper and the
Compose, recovery and ownership checks also use that source. Migrate the
publication lanes to a qualified Platform operator and move or replace the
source-based checks before removing the application crate. Use the same
selected product inputs for the affected checks and verify installed fresh
installation, upgrade, rollback and recovery with the deployment owner.
[Application PR #2140](https://github.com/ElevenID/marty-ui/pull/2140) tracks
the embedded product input boundary.

## Kubernetes OpenBao bootstrap inputs

The Platform command `scripts/stage_kubernetes_openbao_inputs.py` stages the
exact installer operator, OpenBao initializer, and two Kubernetes catalogs from
one independently selected stable or nightly application installer build. It
uses the same source, tag, run, attempt, asset directory and pinned verifier
arguments as the Helm values projection. Supply a new absolute output directory
in a private caller-owned parent. A completed directory has an
`openbao-bootstrap-inputs.json` receipt with the exact inventory, archive and
file digests. The operator and initializer remain non-executable.

Use `--require-bootstrap-contract` when preparing for standalone native
publication. It requires the dedicated Kubernetes bootstrap requirement
in the signed bundle and stages its exact bytes in a version 2 receipt.
The standalone native operator must match that contract before cluster writes.

The application transport still owns fresh namespace initialization,
credential provisioning, renewal and recovery. Its migration must compare the
signed catalogs with the native operator contracts before any cluster writes
and preserve the existing lifecycle tests.

### Acquiring the selected operator and product

On the qualification host, use the Platform and Application tags, source
commits, run IDs and attempts from the independently reviewed selection.
The Platform selection also supplies the expected product input receipt and
operator inventory digests. Select the original Application signer even when
its retained repository ID resolves to the renamed download route.

Use an absolute destination that does not exist inside a private, caller-owned
directory. Supply the pinned GitHub CLI and Cosign for the qualification host
architecture. The staged phase reads the exact original GitHub Actions ZIP
using a read-only Actions credential in `GH_TOKEN`. Pass `--archive` to use a
retained original ZIP with the same authenticated artifact metadata. The
published phase acquires the operator anonymously from the immutable Platform
prerelease. Both phases acquire the immutable stable Application release by
retained repository ID and compare its rebuilt input receipt byte for byte
with the receipt authenticated by the Platform operator inventory.

```sh
python3 scripts/acquire_platform_product_pair.py "$phase" \
  --tag "$platform_tag" --source "$platform_source" \
  --run "$platform_run" --attempt "$platform_attempt" --inventory-version 1 \
  --inputs-sha "$product_inputs_sha256" --inventory-sha "$operator_inventory_sha256" \
  --application-repository "$application_signer" --application-tag "$application_tag" \
  --application-source "$application_source" --application-run "$application_run" \
  --application-attempt "$application_attempt" --destination "$phase_destination" \
  --gh "$pinned_gh" --cosign "$pinned_cosign"
```

Run this command with a separate destination for each phase. Use inventory
version 2 to verify an exact historical dual-architecture selection. Retain
`candidate-pair.json`, `operator/acquisition.json` and the authenticated
subjects for the matching installed observation. These files establish
acquisition and product identity. Installed readiness requires separate
fresh-install, upgrade, rollback and recovery evidence.

### Binding candidate acquisition to the retained installation

Keep the acquisition directory and the native
`verify-platform-release --observe-installed-candidate` output for each
phase. Select both record digests independently from the acquisition and
installed observation. Run `scripts/bind_platform_candidate_observation.py`
with the phase, exact candidate build selection, both record digests and
paths, and the same pinned gh and Cosign inputs used for acquisition. The
command prints a bound checkpoint after authenticating the acquired
operator subjects again and comparing the exact product and operator
selections with the retained observation.

Archive that checkpoint alongside the separate observations of fresh
install, upgrade, rollback and recovery. It records Provisioning state
and leaves installation readiness and live runtime qualification to
those observed lifecycle results.
