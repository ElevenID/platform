#!/bin/sh
# GitHub-hosted bootstrap. Keep all execution inside main so incomplete piped
# downloads cannot start installation. The signed operator is verified before
# execution; it verifies remaining payloads before runtime provisioning.
main() (
    set -eu
    umask 077
    fail() { printf 'Marty installer: %s\n' "$*" >&2; exit 1; }
    usage() {
        printf '%s\n' \
            'Usage: install.sh [--check-host | --check-compatibility] [--channel nightly|stable | --version TAG | --candidate-test NIGHTLY_TAG | --platform-release TAG] [--candidate-repository OWNER/REPO] [--install-dir PATH | --export-platform-operator SHA256] [--foundation-file PATH | --external-oidc-file PATH] [--external-postgres-file PATH] [--hosting-file PATH] [--settings-file PATH] [--feature-profile-file PATH] [--acme-staging-roots PATH] [--yes]' \
            'Supported host: Linux amd64, a regular non-root user, and no-new-privileges. Installation and host checks require an already-running rootless Docker daemon.' \
            'Run a downloaded copy with: /usr/bin/setpriv --no-new-privs -- sh /absolute/install.sh [options]' \
            '--check-host checks bootstrap tools, platform, process privileges, and rootless Docker connectivity, then exits without downloads or installation.' \
            'It creates and removes a private temporary Docker configuration. It does not check Compose, resources, images, release availability, or installation readiness.' \
            '--check-compatibility downloads and authenticates the selected operator, runs its read-only Docker/Compose compatibility checks, then exits without creating an installation.' \
            'Compatibility checking cannot be combined with --check-host, --yes, or installation input paths; it does not check resources, payloads, images, or application readiness.' \
            '--candidate-test requires an exact published nightly tag and grants no Ready status; --channel and --version require signed installer admission.' \
            '--platform-release TAG selects an exact stable platform operator and its signed application pairing for managed rootless installation.' \
            '--export-platform-operator SHA256 writes the authenticated Linux amd64 executable to stdout. Use it with --platform-release TAG for an approved independent operator and application pair.' \
            'Redirect the output into private storage. Export verifies the exact requested digest and requires no Docker connection.' \
            '--candidate-repository requires the exact nightly inventory to use the specified application signer. By default, either approved signer for the retained repository is accepted.' \
            'Managed OpenBao is the default; --foundation-file is optional. Host setup is separate: the installer does not use sudo or install OS packages.' \
            '--external-oidc-file selects external login with managed OpenBao using a private JSON file at an absolute path; it cannot be combined with --foundation-file or host/compatibility checks. See docs/installer-external-oidc.md.' \
            '--external-postgres-file selects a preprovisioned TLS PostgreSQL endpoint and private password file; it requires --external-oidc-file. See docs/installer-external-postgres.md.' \
            '--settings-file accepts a private typed JSON application policy and private optional credential-file references; see docs/installer-application-settings.md.' \
            '--feature-profile-file selects an explicit private feature profile for a fresh managed local PostgreSQL installation; it cannot be combined with external PostgreSQL, an AWS foundation, or host/compatibility checks. See docs/native-dev-feature-profile.md.'
    }
    # Candidate rootless entry must not execute even platform probes with
    # inherited root identity, capabilities, or privilege-gaining exec rights.
    # This uses shell builtins before any external command in that path.
    require_rootless_process() {
        [ -r /proc/self/status ] || fail 'Linux /proc/self/status is required; only Linux amd64 is supported'
        seen_uid= seen_gid= seen_nnp= seen_eff= seen_prm= seen_amb=
        while read -r key first second third fourth extra; do
            case "$key" in
                Uid:)
                    [ -z "$seen_uid" ] && [ -z "$extra" ] && [ -n "$first" ] &&
                        [ "$first" = "$second" ] && [ "$first" = "$third" ] &&
                        [ "$first" = "$fourth" ] && [ "$first" != 0 ] || fail 'Rootless process UID differs or is root; use a regular non-root login without sudo'
                    seen_uid=$first ;;
                Gid:)
                    [ -z "$seen_gid" ] && [ -z "$extra" ] && [ -n "$first" ] &&
                        [ "$first" = "$second" ] && [ "$first" = "$third" ] &&
                        [ "$first" = "$fourth" ] && [ "$first" != 0 ] || fail 'Rootless process GID differs or is root; use a regular non-root login without sudo'
                    seen_gid=$first ;;
                NoNewPrivs:)
                    [ -z "$seen_nnp" ] && [ "$first" = 1 ] && [ -z "$second" ] ||
                        fail 'Rootless trial requires no-new-privileges; run the whole command under /usr/bin/setpriv --no-new-privs -- without sudo (see --help)'
                    seen_nnp=1 ;;
                CapEff:|CapPrm:|CapAmb:)
                    case "$first" in 0000000000000000) ;; *) fail 'Rootless process has capabilities; use a regular login with no effective, permitted, or ambient capabilities' ;; esac
                    [ -z "$second" ] || fail 'Rootless capability record differs'
                    case "$key" in
                        CapEff:) [ -z "$seen_eff" ] || fail 'Repeated capability record'; seen_eff=1 ;;
                        CapPrm:) [ -z "$seen_prm" ] || fail 'Repeated capability record'; seen_prm=1 ;;
                        CapAmb:) [ -z "$seen_amb" ] || fail 'Repeated capability record'; seen_amb=1 ;;
                    esac ;;
            esac
        done < /proc/self/status || fail 'Linux process privilege state unavailable'
        [ -n "$seen_uid" ] && [ -n "$seen_gid" ] && [ "$seen_nnp" = 1 ] &&
            [ "$seen_eff" = 1 ] && [ "$seen_prm" = 1 ] && [ "$seen_amb" = 1 ] ||
            fail 'Rootless process privilege state incomplete'
    }
    # Host-specific behavior stays behind the selected platform adapter.
    linux_required_tools() {
        set -- curl sha256sum mktemp tar gzip chmod rm wc cut grep mkdir env
        if [ -n "$export_operator_sha" ]; then
            set -- "$@" cat
        else
            set -- "$@" docker id
        fi
        for tool do
            command -v "$tool" >/dev/null 2>&1 || fail "Required tool is missing: $tool; install trusted host prerequisites before retrying"
        done
    }
    linux_rootless_preflight() {
        select_docker_binary
        uid=$(id -u) || fail 'Installer UID unavailable'
        case "$uid" in ''|0|*[!0-9]*) fail 'Rootless installer UID invalid' ;; esac
        [ "$uid" = "$seen_uid" ] || fail 'Installer UID changed'
        [ -z "${DOCKER_CONTEXT:-}" ] || fail 'Docker context override is refused for rootless trial; unset DOCKER_CONTEXT and use the same-user rootless socket'
        docker_endpoint="unix:///run/user/$uid/docker.sock"
        [ -z "${DOCKER_HOST:-}" ] || [ "$DOCKER_HOST" = "$docker_endpoint" ] ||
            fail 'Docker endpoint differs from user-owned rootless socket'
        unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION
        export DOCKER_HOST="$docker_endpoint"
        isolated_docker info >/dev/null 2>&1 || fail "User-owned rootless Docker Engine unavailable at $docker_endpoint; start the existing rootless daemon for this user before retrying"
        security_options=$(isolated_docker info --format '{{range .SecurityOptions}}{{println .}}{{end}}') ||
            fail 'Rootless Docker mode unavailable'
        [ "$(printf '%s\n' "$security_options" | grep -cx 'name=rootless' || :)" = 1 ] ||
            fail 'Exact rootless Docker mode required'
        if printf '%s\n' "$security_options" | grep -Eq '^name=userns(,|$)|^name=rootless,'; then
            fail 'Ambiguous Docker user namespace mode'
        fi
        docker_engine_id=$(isolated_docker info --format '{{.ID}}') || fail 'Docker Engine identity unavailable'
        [ -n "$docker_engine_id" ] || fail 'Docker Engine identity unavailable'
    }
    select_docker_binary() {
        docker_bin=$(command -v docker) || fail 'Docker client unavailable'
        case "$docker_bin" in /*) ;; *) fail 'Docker client must have an absolute path' ;; esac
    }
    isolated_docker() {
        env -i PATH=/usr/bin:/bin HOME="$stage/home" DOCKER_CONFIG="$stage/config" \
            DOCKER_HOST="$docker_endpoint" "$docker_bin" "$@"
    }
    linux_digest() { sha256sum < "$1" | cut -d ' ' -f 1; }
    select_platform() {
        host_os=$(uname -s) || fail 'Cannot detect host operating system'
        host_arch=$(uname -m) || fail 'Cannot detect host architecture'
        # Each supported adapter owns the complete, reviewed trust-anchor tuple.
        # Never construct verifier URLs or hashes from untrusted host strings.
        unset platform operator_asset requirements preflight digest_adapter jq_url jq_sha jq_size
        unset cosign_url cosign_sha cosign_size gh_url gh_sha gh_size gh_member
        case "$host_os:$host_arch" in
            Linux:x86_64|Linux:amd64)
                platform=linux/amd64
                operator_asset=marty-deploy-linux-amd64
                requirements=linux_required_tools
                preflight=linux_rootless_preflight
                digest_adapter=linux_digest
                jq_url=https://github.com/jqlang/jq/releases/download/jq-1.8.1/jq-linux-amd64
                jq_sha=020468de7539ce70ef1bceaf7cde2e8c4f2ca6c3afb84642aabc5c97d9fc2a0d
                jq_size=2255816
                cosign_url=https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-linux-amd64
                cosign_sha=424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa
                cosign_size=145688404
                gh_url=https://github.com/cli/cli/releases/download/v2.103.2/gh_2.103.2_linux_amd64.tar.gz
                gh_sha=62ccf747115ddc61237efffdde66a3c8f70ba249433dc64f70801089b59c59c8
                gh_size=15031001
                gh_member=gh_2.103.2_linux_amd64/bin/gh
                ;;
            *) fail "Unsupported platform: $host_os/$host_arch. Currently supported: Linux amd64" ;;
        esac
    }
    channel=nightly
    version=
    platform_version=
    export_operator_sha=
    selection=
    destination=
    foundation_file=
    external_oidc_file=
    external_postgres_file=
    hosting_file=
    settings_file=
    feature_profile_file=
    acme_staging_roots=
    yes=false
    check_host=false
    check_compatibility=false
    complete=false
    candidate_test=false
    candidate_repository=
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --bootstrap-complete) [ "$#" -eq 1 ] || fail 'Invalid bootstrap terminator'; complete=true; shift ;;
            --help|-h) usage; exit 0 ;;
            --yes) yes=true; shift ;;
            --check-host) check_host=true; shift ;;
            --check-compatibility) [ "$check_compatibility" = false ] || fail 'Repeated compatibility check'; check_compatibility=true; shift ;;
            --channel|--version|--candidate-test|--candidate-repository|--platform-release|--export-platform-operator|--install-dir|--foundation-file|--external-oidc-file|--external-postgres-file|--hosting-file|--settings-file|--feature-profile-file|--acme-staging-roots)
                [ "$#" -ge 2 ] && [ -n "$2" ] || fail "Missing value for $1"
                case "$2" in --*) fail "Missing value for $1" ;; esac
                case "$1" in
                    --channel) [ -z "$selection" ] || fail 'Choose one release selector'; channel=$2; selection=channel ;;
                    --version) [ -z "$selection" ] || fail 'Choose one release selector'; version=$2; selection=version ;;
                    --candidate-test) [ -z "$selection" ] || fail 'Choose one release selector'; version=$2; selection=candidate; candidate_test=true ;;
                    --platform-release) [ -z "$selection" ] || fail 'Choose one release selector'; platform_version=$2; selection=platform ;;
                    --export-platform-operator) [ -z "$export_operator_sha" ] || fail 'Repeated platform operator export'; export_operator_sha=$2 ;;
                    --candidate-repository) [ -z "$candidate_repository" ] || fail 'Repeated candidate repository'; candidate_repository=$2 ;;
                    --install-dir) [ -z "$destination" ] || fail 'Repeated installation directory'; destination=$2 ;;
                    --foundation-file) [ -z "$foundation_file" ] || fail 'Repeated foundation input'; foundation_file=$2 ;;
                    --external-oidc-file) [ -z "$external_oidc_file" ] || fail 'Repeated external OIDC input'; external_oidc_file=$2 ;;
                    --external-postgres-file) [ -z "$external_postgres_file" ] || fail 'Repeated external PostgreSQL input'; external_postgres_file=$2 ;;
                    --hosting-file) [ -z "$hosting_file" ] || fail 'Repeated hosting input'; hosting_file=$2 ;;
                    --settings-file) [ -z "$settings_file" ] || fail 'Repeated application settings input'; settings_file=$2 ;;
                    --feature-profile-file) [ -z "$feature_profile_file" ] || fail 'Repeated feature profile input'; feature_profile_file=$2 ;;
                    --acme-staging-roots) [ -z "$acme_staging_roots" ] || fail 'Repeated ACME staging roots input'; acme_staging_roots=$2 ;;
                esac
                shift 2 ;;
            *) fail "Unknown option: $1" ;;
        esac
    done
    [ "$complete" = true ] || fail 'Incomplete bootstrap download; retry the original command'
    if [ -n "$candidate_repository" ]; then
        [ "$candidate_test" = true ] || fail 'Candidate repository requires --candidate-test'
        case "$candidate_repository" in
            ElevenID/marty-ui|ElevenID/application) ;;
            *) fail 'Unsupported candidate repository' ;;
        esac
    fi
    if [ -n "$platform_version" ]; then
        case "$platform_version" in
            *[!v0-9.]*) fail 'Platform selection requires an exact stable release tag' ;;
        esac
        [ "${#platform_version}" -le 160 ] || fail 'Platform selection requires an exact stable release tag'
        [ -z "$foundation_file$external_oidc_file$external_postgres_file$hosting_file$settings_file$feature_profile_file$acme_staging_roots" ] ||
            fail 'Platform release selection currently supports the managed rootless defaults'
        case "$destination" in ''|/*) ;; *) fail 'Platform installation directory must be absolute' ;; esac
    fi
    if [ -n "$export_operator_sha" ]; then
        [ "$selection" = platform ] && [ "$check_host" = false ] && [ "$check_compatibility" = false ] &&
            [ "$yes" = false ] && [ -z "$destination" ] ||
            fail 'Operator export requires --platform-release and cannot be combined with installation or host checks'
        case "$export_operator_sha" in
            *[!0-9a-f]*) fail 'Operator export requires an exact lowercase SHA-256 digest' ;;
        esac
        [ "${#export_operator_sha}" -eq 64 ] || fail 'Operator export requires an exact lowercase SHA-256 digest'
    fi
    case "$external_oidc_file" in ''|/*) ;; *) fail 'External OIDC input path must be absolute' ;; esac
    case "$external_postgres_file" in ''|/*) ;; *) fail 'External PostgreSQL input path must be absolute' ;; esac
    case "$feature_profile_file" in ''|/*) ;; *) fail 'Feature profile input path must be absolute' ;; esac
    [ -z "$external_postgres_file" ] || [ -n "$external_oidc_file" ] ||
        fail 'External PostgreSQL input requires --external-oidc-file'
    [ -z "$external_oidc_file" ] || [ -z "$foundation_file" ] ||
        fail 'External OIDC input cannot be combined with --foundation-file'
    [ -z "$feature_profile_file" ] || [ -z "$external_postgres_file$foundation_file" ] ||
        fail 'Feature profile requires fresh managed local PostgreSQL and cannot be combined with external PostgreSQL or a foundation'
    [ "$check_host" = false ] || [ -z "$external_oidc_file" ] ||
        fail 'Host checking cannot be combined with external OIDC input'
    [ "$check_host" = false ] || [ -z "$feature_profile_file" ] ||
        fail 'Host checking cannot be combined with a feature profile'
    if [ "$check_compatibility" = true ]; then
        [ "$check_host" = false ] && [ "$yes" = false ] &&
            [ -z "$destination$foundation_file$external_oidc_file$external_postgres_file$hosting_file$settings_file$feature_profile_file$acme_staging_roots" ] ||
            fail 'Compatibility checking cannot be combined with --check-host, --yes, or installation input paths'
    fi
    case "$channel" in nightly|stable) ;; *) fail 'Channel must be nightly or stable' ;; esac
    require_rootless_process
    select_platform
    if [ -n "$platform_version" ]; then
        printf '%s\n' "$platform_version" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' ||
            fail 'Platform selection requires an exact stable release tag'
    fi
    if [ -n "$version" ]; then
        printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-nightly\.20[0-9]{6}\.[1-9][0-9]*)?$' || fail 'Invalid version'
    fi
    if [ "$candidate_test" = true ]; then
        case "$version" in *-nightly.*) ;; *) fail 'Candidate testing requires an exact nightly tag' ;; esac
    fi
    # Check dependencies before creating staging or installing its cleanup trap.
    "$requirements"
    stage=
    platform_parent=
    create_stage() {
        stage=$(mktemp -d /tmp/marty-installer.XXXXXXXX) || fail 'Cannot create private download directory; /tmp must be writable with enough free space'
        trap 'rm -rf -- "$stage"; if [ -n "$platform_parent" ]; then rmdir -- "$platform_parent" 2>/dev/null || :; fi' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        mkdir "$stage/config" "$stage/cache" "$stage/home"
    }
    create_stage
    # The first Docker observation must not read ambient context or plugin
    # configuration. The operator uses its own isolated configuration too.
    if [ -z "$export_operator_sha" ]; then
        export DOCKER_CONFIG="$stage/config"
        "$preflight"
    fi
    if [ "$check_host" = true ]; then
        printf '%s\n' \
            "Marty bootstrap host checks passed: Linux amd64, non-root UID $uid, no-new-privileges, zero effective/permitted/ambient capabilities, and rootless Docker connectivity." \
            'Only bootstrap tools and host checks ran; Compose, resources, images, release availability, and installation readiness were not checked.' \
            'Next: use the same release selector with --check-compatibility to authenticate the operator and check its exact Docker/Compose requirements before installation.' \
            'The private temporary Docker configuration will be removed on exit. No downloads, Docker mutations, or installation were performed.'
        return
    fi
    # Never consume or send a caller's GitHub credentials during public bootstrap.
    unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN GH_DEBUG
    export GH_CONFIG_DIR="$stage/config" GH_HOST=github.com GH_PROMPT_DISABLED=1
    export XDG_CACHE_HOME="$stage/cache" COSIGN_YES=true
    fetch() {
        # curlrc is disabled; restrict both the initial and redirected protocols.
        if download_status=$(curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --connect-timeout 20 --max-time 600 --retry 2 --max-filesize "$3" \
            --header "Accept: ${4:-*/*}" --write-out '%{http_code}' --output "$2" "$1"); then
            :
        else
            case "$download_status" in
                404)
                    case "$1" in
                        https://api.github.com/repositories/1140864197/contents/*.json\?ref=installer-channel)
                            fail 'No public installer channel is available for this selection. An explicitly published nightly may be tested with --candidate-test TAG; normal installation still requires signed admission' ;;
                        https://github.com/ElevenID/marty-ui/releases/download/installer-admission-*/*|\
                        https://github.com/ElevenID/application/releases/download/installer-admission-*/*)
                            fail 'No public signed installer admission is available for this version. --version requires accepted admission; --candidate-test NIGHTLY_TAG is a separate unqualified test path' ;;
                        *) fail 'Required public release asset is unavailable (HTTP 404); check the exact published release tag and its required assets' ;;
                    esac ;;
                401|403|429)
                    fail 'Public download access was denied or rate-limited; check public release access and GitHub anonymous rate limits. This bootstrap does not use GitHub credentials' ;;
                *) fail 'Download failed; check HTTPS connectivity, host CA trust, available temporary space, and public GitHub access' ;;
            esac
        fi
        [ "$(wc -c < "$2")" -le "$3" ] || fail 'Downloaded asset exceeds its size limit'
    }
    digest() { "$digest_adapter" "$1"; }
    pinned() {
        fetch "$1" "$2" "$4"
        [ "$(digest "$2")" = "$3" ] || fail 'Verification tool digest mismatch'
    }
    pinned "$jq_url" "$stage/jq" "$jq_sha" "$jq_size"
    chmod 700 "$stage/jq"
    jq="$stage/jq"
    "$jq" --version >/dev/null 2>&1 || fail 'Pinned jq cannot execute; Linux amd64 and executable temporary storage under /tmp are required'
    verifiers_ready=false
    prepare_verifiers() {
        [ "$verifiers_ready" = false ] || return 0
        # Missing release metadata must not trigger the large verifier downloads.
        pinned "$cosign_url" "$stage/cosign" "$cosign_sha" "$cosign_size"
        pinned "$gh_url" "$stage/gh.tar.gz" "$gh_sha" "$gh_size"
        tar -xzf "$stage/gh.tar.gz" -C "$stage" "$gh_member" || fail 'Cannot unpack the pinned GitHub verifier; check tar, gzip, and available temporary space'
        gh="$stage/$gh_member"
        chmod 700 "$stage/cosign" "$gh"
        verifiers_ready=true
    }
    repo=
    # Download through the retained identity and verify each record against its producer.
    run_field() {
        "$jq" -er --arg key "$2" '.[$key] | select(type == "number" and . > 0 and . < 9007199254740992 and floor == .)' "$1"
    }
    resolve_application_route() {
        fetch https://api.github.com/repositories/1140864197 "$stage/application-repository.json" 65536
        application_route=$("$jq" -er '
            select(type == "object" and .id == 1140864197 and .node_id == "R_kgDORAA0xQ")
            | .full_name
            | select(. == "ElevenID/marty-ui" or . == "ElevenID/application")
        ' "$stage/application-repository.json") || fail 'Retained application release route differs'
        application_base="https://github.com/$application_route/releases/download"
    }
    require_application_signer() {
        case "$application_route:$1" in
            ElevenID/marty-ui:ElevenID/marty-ui|ElevenID/application:ElevenID/marty-ui|ElevenID/application:ElevenID/application) ;;
            *) fail 'Retained application release route differs from selected signer' ;;
        esac
    }
    verify() {
        signer_repo=${6:-$repo}
        case "$signer_repo:$2" in
            ElevenID/marty-ui:cd.yml|ElevenID/marty-ui:nightly-release.yml|ElevenID/marty-ui:installer-promote.yml|\
            ElevenID/application:cd.yml|ElevenID/application:nightly-release.yml|ElevenID/application:installer-promote.yml) signer_repo_id=1140864197 ;;
            ElevenID/platform:operator-release.yml|ElevenID/platform:installer-promote.yml) signer_repo_id=1459541945 ;;
            *) fail 'Unsupported installer signing role' ;;
        esac
        prepare_verifiers
        env -i PATH=/usr/bin:/bin HOME="$stage/home" XDG_CACHE_HOME="$stage/cache" \
            "$stage/cosign" verify-blob "$1" --bundle "$1.sigstore.json" \
            --certificate-identity "https://github.com/$signer_repo/.github/workflows/$2@refs/heads/main" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null || fail 'Blob signature verification failed; no deployment operator was executed'
        env -i PATH=/usr/bin:/bin HOME="$stage/home" XDG_CACHE_HOME="$stage/cache" \
            GH_CONFIG_DIR="$stage/config" GH_HOST=github.com GH_PROMPT_DISABLED=1 \
            "$gh" attestation verify "$1" --bundle "$1.provenance.jsonl" --repo "$signer_repo" \
            --signer-workflow "$signer_repo/.github/workflows/$2" --source-ref refs/heads/main \
            --source-digest "$3" --deny-self-hosted-runners \
            --predicate-type https://slsa.dev/provenance/v1 --format json > "$1.verified.json" || fail 'Provenance verification failed; no deployment operator was executed'
        "$jq" -e --arg source "$3" \
            --arg signer "https://github.com/$signer_repo/.github/workflows/$2@refs/heads/main" \
            --arg repository "https://github.com/$signer_repo" --arg repository_id "$signer_repo_id" \
            --arg invocation "https://github.com/$signer_repo/actions/runs/$4/attempts/$5" '
            type == "array" and length == 1 and
            (.[0].verificationResult.signature.certificate |
                .issuer == "https://token.actions.githubusercontent.com"
                and .runnerEnvironment == "github-hosted"
                and .sourceRepositoryURI == $repository
                and .sourceRepositoryIdentifier == $repository_id
                and .sourceRepositoryDigest == $source
                and .sourceRepositoryRef == "refs/heads/main"
                and .buildSignerURI == $signer
                and .runInvocationURI == $invocation)' "$1.verified.json" >/dev/null || fail 'Verified provenance identity differs from the exact source, workflow, or invocation'
    }
    signed_download() {
        fetch "$1" "$2" "$3"
        fetch "$1.sigstore.json" "$2.sigstore.json" 1048576
        fetch "$1.provenance.jsonl" "$2.provenance.jsonl" 1048576
    }
    export_platform_operator() {
        [ "$operator_schema" = elevenid.platform-operator-inventory/v2 ] &&
            [ "$product_admission_schema" = elevenid.operator-product-admission/v1 ] ||
            fail 'Operator export requires an independently admitted Platform and application pair'
        [ "$operator_sha" = "$export_operator_sha" ] ||
            fail 'Authenticated Platform operator differs from the requested export digest'
        cat -- "$stage/marty-deploy"
    }
    select_platform_release() {
        platform_repo=ElevenID/platform
        platform_base="https://github.com/$platform_repo/releases/download"
        promotion="$stage/platform-installer-admission.json"
        operator_inventory="$stage/platform-operator-inventory.json"
        product_inputs="$stage/operator-product-inputs.json"
        signed_download "$platform_base/installer-admission-$platform_version/platform-installer-admission.json" "$promotion" 65536
        "$jq" -e '
            .schema == "elevenid.platform-installer-admission/v1" and .repository == "ElevenID/platform"
            and .platform == "linux/amd64" and .status == "accepted"
            and (.operator_inventory_sha256 | test("^[0-9a-f]{64}$"))
            and (.product_admission_sha256 | test("^[0-9a-f]{64}$"))
        ' "$promotion" >/dev/null || fail 'Invalid platform admission'
        promotion_source=$("$jq" -er '.promotion_source_sha | select(test("^[0-9a-f]{40}$"))' "$promotion")
        promotion_run=$(run_field "$promotion" promotion_run_id)
        promotion_attempt=$(run_field "$promotion" promotion_run_attempt)
        verify "$promotion" installer-promote.yml "$promotion_source" "$promotion_run" "$promotion_attempt" "$platform_repo"

        signed_download "$platform_base/$platform_version/platform-operator-inventory.json" "$operator_inventory" 16384
        operator_inventory_sha=$("$jq" -er '.operator_inventory_sha256' "$promotion")
        [ "$(digest "$operator_inventory")" = "$operator_inventory_sha" ] ||
            fail 'Platform inventory differs from its admission'
        "$jq" -e --arg tag "$platform_version" --arg asset "$operator_asset" '
            def valid_operator($name):
                keys == ["name", "sha256", "size"] and .name == $name
                and (.size | type == "number" and . > 0 and . <= 536870912 and floor == .)
                and (.sha256 | test("^[0-9a-f]{64}$"));
            .repository == "ElevenID/platform" and .release_tag == $tag
            and (.product_inputs_sha256 | test("^[0-9a-f]{64}$"))
            and (if .schema == "elevenid.platform-operator-inventory/v1" then
                .platform == "linux/amd64" and (.operator | valid_operator($asset))
            elif .schema == "elevenid.platform-operator-inventory/v2" then
                keys == ["build_run_attempt", "build_run_id", "operators", "product_inputs_sha256",
                         "release_tag", "repository", "schema", "source_sha"]
                and (.operators | keys == ["linux/amd64", "linux/arm64"])
                and (.operators["linux/amd64"] | valid_operator($asset))
                and (.operators["linux/arm64"] | valid_operator("marty-deploy-linux-arm64"))
            else false end)
        ' "$operator_inventory" >/dev/null || fail 'Invalid selected platform operator inventory'
        platform_source=$("$jq" -er '.source_sha | select(test("^[0-9a-f]{40}$"))' "$operator_inventory")
        platform_run=$(run_field "$operator_inventory" build_run_id)
        platform_attempt=$(run_field "$operator_inventory" build_run_attempt)
        verify "$operator_inventory" operator-release.yml "$platform_source" "$platform_run" "$platform_attempt" "$platform_repo"
        operator_schema=$("$jq" -er '.schema' "$operator_inventory")

        inputs_sha=$("$jq" -er '.product_inputs_sha256' "$operator_inventory")
        fetch "$platform_base/$platform_version/operator-product-inputs.json" "$product_inputs" 65536
        [ "$(digest "$product_inputs")" = "$inputs_sha" ] || fail 'Application input receipt differs from signed platform selection'
        case "$("$jq" -er '.schema' "$product_inputs")" in
            elevenid.operator-product-inputs/v1)
                product_admission_name=installer-admission
                product_inventory_name=installer-inventory
                product_admission_schema=elevenid.installer-admission/v1
                ;;
            elevenid.operator-product-inputs/v2)
                product_admission_name=operator-product-admission
                product_inventory_name=operator-product-inventory
                product_admission_schema=elevenid.operator-product-admission/v1
                ;;
            *) fail 'Unsupported authenticated application product receipt' ;;
        esac
        product_repo=$("$jq" -er '
            .producer_repository | select(. == "ElevenID/marty-ui" or . == "ElevenID/application")
        ' "$product_inputs")
        product_tag=$("$jq" -er '.release_tag | select(length <= 160 and test("\\Av(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\z"))' "$product_inputs")
        product_source=$("$jq" -er '.source_sha | select(test("^[0-9a-f]{40}$"))' "$product_inputs")
        product_run=$(run_field "$product_inputs" build_run_id)
        product_attempt=$(run_field "$product_inputs" build_run_attempt)
        product_inventory_sha=$("$jq" -er '.inventory_sha256 | select(test("^[0-9a-f]{64}$"))' "$product_inputs")
        resolve_application_route
        require_application_signer "$product_repo"
        product_base=$application_base
        product_admission="$stage/$product_admission_name.json"
        product_inventory="$stage/$product_inventory_name.json"
        signed_download "$product_base/$product_admission_name-$product_tag/$product_admission_name.json" "$product_admission" 65536
        [ "$(digest "$product_admission")" = "$("$jq" -er '.product_admission_sha256' "$promotion")" ] ||
            fail 'Application admission differs from the signed platform pairing'
        "$jq" -e --arg repository "$product_repo" --arg tag "$product_tag" --arg source "$product_source" \
            --arg sha "$product_inventory_sha" --argjson run "$product_run" --argjson attempt "$product_attempt" \
            --arg schema "$product_admission_schema" --arg operator_inventory_sha "$operator_inventory_sha" '
            .schema == $schema and .repository == $repository
            and .release_tag == $tag and .source_sha == $source and .status == "accepted"
            and (if $schema == "elevenid.installer-admission/v1" then .platform == "linux/amd64"
                 else .platform_operator_inventory_sha256 == $operator_inventory_sha end)
            and .inventory_sha256 == $sha
            and .build_run_id == $run and .build_run_attempt == $attempt
        ' "$product_admission" >/dev/null || fail 'Application admission does not match the selected product'
        product_promotion=$("$jq" -er '.promotion_source_sha | select(test("^[0-9a-f]{40}$"))' "$product_admission")
        product_promotion_run=$(run_field "$product_admission" promotion_run_id)
        product_promotion_attempt=$(run_field "$product_admission" promotion_run_attempt)
        verify "$product_admission" installer-promote.yml "$product_promotion" "$product_promotion_run" "$product_promotion_attempt" "$product_repo"
        if [ "$product_admission_schema" = elevenid.operator-product-admission/v1 ]; then
            "$jq" -ne --slurpfile product "$product_admission" --slurpfile platform "$promotion" '
                ($product | length == 1) and ($platform | length == 1)
                and ($product[0].acceptance | type == "object")
                and $product[0].acceptance == $platform[0].acceptance
            ' >/dev/null || fail 'Platform admission does not match the application installed report references'
        fi
        signed_download "$product_base/$product_tag/$product_inventory_name.json" "$product_inventory" 65536
        [ "$(digest "$product_inventory")" = "$product_inventory_sha" ] || fail 'Application inventory differs from its signed selection'
        verify "$product_inventory" cd.yml "$product_source" "$product_run" "$product_attempt" "$product_repo"

        signed_download "$platform_base/$platform_version/$operator_asset" "$stage/$operator_asset" 536870912
        operator_record=$("$jq" -cer 'if .schema == "elevenid.platform-operator-inventory/v1"
                              then .operator else .operators["linux/amd64"] end' "$operator_inventory")
        operator_sha=$(printf '%s\n' "$operator_record" | "$jq" -er '.sha256')
        operator_size=$(printf '%s\n' "$operator_record" | "$jq" -er '.size')
        [ "$(digest "$stage/$operator_asset")" = "$operator_sha" ] &&
            [ "$(wc -c < "$stage/$operator_asset")" = "$operator_size" ] ||
            fail 'Platform operator differs from its admitted inventory'
        verify "$stage/$operator_asset" operator-release.yml "$platform_source" "$platform_run" "$platform_attempt" "$platform_repo"
        if [ "$operator_schema" = elevenid.platform-operator-inventory/v2 ]; then
            peer=marty-deploy-linux-arm64
            signed_download "$platform_base/$platform_version/$peer" "$stage/$peer" 536870912
            peer_sha=$("$jq" -er '.operators["linux/arm64"].sha256' "$operator_inventory")
            peer_size=$("$jq" -er '.operators["linux/arm64"].size' "$operator_inventory")
            [ "$(digest "$stage/$peer")" = "$peer_sha" ] &&
                [ "$(wc -c < "$stage/$peer")" = "$peer_size" ] ||
                fail 'Platform arm64 operator differs from its admitted inventory'
            verify "$stage/$peer" operator-release.yml "$platform_source" "$platform_run" "$platform_attempt" "$platform_repo"
        fi
        cp -- "$stage/$operator_asset" "$stage/marty-deploy"
        [ "$(digest "$stage/marty-deploy")" = "$operator_sha" ] || fail 'Executable copy differs from verified platform operator'
        chmod 700 "$stage/marty-deploy"
        [ "$("$stage/marty-deploy" --build-identity)" = "$platform_source:$platform_version" ] || fail 'Platform operator build identity differs'
    }
    if [ -n "$platform_version" ]; then
        command -v cp >/dev/null 2>&1 || fail 'Platform selection requires cp'
        if [ -z "$export_operator_sha" ]; then
            command -v rmdir >/dev/null 2>&1 || fail 'Platform installation requires rmdir'
        fi
        select_platform_release
        if [ -n "$export_operator_sha" ]; then
            export_platform_operator
            return
        fi
        set -- "$stage" "$stage" "$gh" "$platform_source" "$platform_version" "$platform_run" "$platform_attempt" \
            "$inputs_sha" "$product_inventory" "$product_admission" "$promotion"
        if [ "$check_compatibility" = true ]; then
            "$stage/marty-deploy" check-platform-rootless "$docker_bin" "$docker_endpoint" "$docker_engine_id" "$@"
            return
        fi
        if [ -z "$destination" ]; then
            case "${HOME:-}" in /*) ;; *) fail 'Platform default installation requires an absolute HOME' ;; esac
            platform_parent=$(mktemp -d "$HOME/.marty-platform.XXXXXXXX") || fail 'Cannot create private platform installation parent'
            destination="$platform_parent/installation"
        fi
        [ "$yes" = false ] || set -- "$@" --yes
        "$stage/marty-deploy" install-platform-rootless "$destination" "$docker_bin" "$docker_endpoint" "$docker_engine_id" "$@"
        return
    fi
    if [ "$candidate_test" = true ]; then
        printf '%s\n' 'Marty candidate test: unqualified nightly; installation Ready is not granted.' >&2
        resolve_application_route
        candidate_base=$application_base
        signed_download "$candidate_base/$version/installer-inventory.json" "$stage/installer-inventory.json" 65536
        candidate_repo=$("$jq" -er '.repository' "$stage/installer-inventory.json")
        require_application_signer "$candidate_repo"
        [ -z "$candidate_repository" ] || [ "$candidate_repository" = "$candidate_repo" ] ||
            fail 'Candidate inventory differs from the requested signer'
        source=$("$jq" -er '.source_sha | select(test("^[0-9a-f]{40}$"))' "$stage/installer-inventory.json")
        build_run=$(run_field "$stage/installer-inventory.json" build_run_id)
        build_attempt=$(run_field "$stage/installer-inventory.json" build_run_attempt)
        "$jq" -e --arg tag "$version" --arg asset "$operator_asset" --arg repository "$candidate_repo" '
            .schema == "elevenid.installer-inventory/v1" and .repository == $repository
            and .platform == "linux/amd64" and .release_tag == $tag
            and ([.artifacts[] | select(.name == $asset)] | length == 1)
        ' "$stage/installer-inventory.json" >/dev/null || fail 'Candidate inventory identity differs'
        verify "$stage/installer-inventory.json" nightly-release.yml "$source" "$build_run" "$build_attempt" "$candidate_repo"
        operator_sha=$("$jq" -er --arg asset "$operator_asset" '.artifacts[] | select(.name == $asset) | .sha256 | select(test("^[0-9a-f]{64}$"))' "$stage/installer-inventory.json")
        signed_download "$candidate_base/$version/$operator_asset" "$stage/marty-deploy" 536870912
        [ "$(digest "$stage/marty-deploy")" = "$operator_sha" ] || fail 'Candidate operator digest differs'
        verify "$stage/marty-deploy" nightly-release.yml "$source" "$build_run" "$build_attempt" "$candidate_repo"
        chmod 700 -- "$stage/marty-deploy"
        [ "$("$stage/marty-deploy" --build-identity)" = "$source:$version" ] || fail 'Candidate operator build identity differs'
        set -- candidate-test --version "$version" --verified-inventory "$stage/installer-inventory.json" \
            --verification-tools "$stage" --gh-bin "$gh" \
            --docker-host "$docker_endpoint" --docker-engine-id "$docker_engine_id" --docker-bin "$docker_bin" \
            --runtime-profile rootless
        [ -z "$destination" ] || set -- "$@" --install-dir "$destination"
        [ -z "$foundation_file" ] || set -- "$@" --foundation-file "$foundation_file"
        [ -z "$external_oidc_file" ] || set -- "$@" --external-oidc-file "$external_oidc_file"
        [ -z "$external_postgres_file" ] || set -- "$@" --external-postgres-file "$external_postgres_file"
        [ -z "$hosting_file" ] || set -- "$@" --hosting-file "$hosting_file"
        [ -z "$settings_file" ] || set -- "$@" --settings-file "$settings_file"
        [ -z "$feature_profile_file" ] || set -- "$@" --feature-profile-file "$feature_profile_file"
        [ -z "$acme_staging_roots" ] || set -- "$@" --acme-staging-roots "$acme_staging_roots"
        [ "$yes" = false ] || set -- "$@" --yes
        [ "$check_compatibility" = false ] || set -- "$@" --check-compatibility
        "$stage/marty-deploy" "$@"
        return
    fi
    # The unsigned pointer locates immutable metadata; it grants no authority.
    # Resolve the branch by numeric repository ID so the historical pointer
    # survives a repository rename. Signed records still name their producer.
    select_channel() {
        pointer_url="https://api.github.com/repositories/1140864197/contents/$channel.json?ref=installer-channel"
        fetch "$pointer_url" "$stage/channel-pointer.json" 65536 application/vnd.github.raw+json
        "$jq" -e --arg channel "$channel" '
            type == "object" and keys == ["channel","generation","record_sha256","repository","schema"]
            and .schema == "elevenid.installer-channel-pointer/v1"
            and (.repository == "ElevenID/marty-ui" or .repository == "ElevenID/application")
            and .channel == $channel
            and (.generation | type == "number" and . > 0 and . < 9007199254740992 and floor == .)
            and (.record_sha256 | type == "string" and test("^[0-9a-f]{64}$"))
        ' "$stage/channel-pointer.json" >/dev/null || fail 'Invalid channel pointer'
        repo=$("$jq" -er '.repository' "$stage/channel-pointer.json")
        resolve_application_route
        require_application_signer "$repo"
        base=$application_base
        generation=$("$jq" -er '.generation | tostring' "$stage/channel-pointer.json")
        signed_download "$base/installer-channel-$channel-$generation/installer-channel.json" "$stage/channel.json" 65536
        [ "$(digest "$stage/channel.json")" = "$("$jq" -er '.record_sha256' "$stage/channel-pointer.json")" ] || fail 'Channel record differs from pointer'
        [ "$("$jq" -er '.generation | tostring' "$stage/channel.json")" = "$generation" ] || fail 'Channel generation differs from pointer'
    }
    recheck_channel_pointer() {
        fetch "$pointer_url" "$stage/channel-pointer-recheck.json" 65536 application/vnd.github.raw+json
        [ "$(digest "$stage/channel-pointer.json")" = "$(digest "$stage/channel-pointer-recheck.json")" ] || fail 'Channel changed during download; retry the original command'
    }
    if [ -z "$version" ]; then
        select_channel
        promotion_source=$("$jq" -er '.promotion_source_sha | select(test("^[0-9a-f]{40}$"))' "$stage/channel.json")
        verify "$stage/channel.json" installer-promote.yml "$promotion_source" \
            "$(run_field "$stage/channel.json" promotion_run_id)" "$(run_field "$stage/channel.json" promotion_run_attempt)" "$repo"
        "$jq" -e --arg channel "$channel" --arg repository "$repo" '
            .schema == "elevenid.installer-channel/v1" and .repository == $repository
            and .channel == $channel and (.generation | type == "number" and . > 0 and floor == .)
            and (.admission_sha256 | test("^[0-9a-f]{64}$"))
            and (.issued_at | type == "number" and floor == .)
            and (.expires_at | type == "number" and floor == .)
            and .issued_at <= now and .expires_at > now
            and .expires_at > .issued_at and .expires_at - .issued_at <= 604800' "$stage/channel.json" >/dev/null
        version=$("$jq" -er '.release_tag' "$stage/channel.json")
        printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-nightly\.20[0-9]{6}\.[1-9][0-9]*)?$' || fail 'Invalid channel version'
        case "$channel:$version" in nightly:*-nightly.*|stable:v*) ;; *) fail 'Channel tier differs' ;; esac
        case "$channel:$version" in stable:*-nightly.*) fail 'Channel tier differs' ;; esac
    else
        resolve_application_route
        base=$application_base
    fi
    signed_download "$base/installer-admission-$version/installer-admission.json" "$stage/admission.json" 65536
    if [ -z "$repo" ]; then
        repo=$("$jq" -er '.repository' "$stage/admission.json")
        require_application_signer "$repo"
    fi
    source=$("$jq" -er '.source_sha | select(test("^[0-9a-f]{40}$"))' "$stage/admission.json")
    promotion_source=$("$jq" -er '.promotion_source_sha | select(test("^[0-9a-f]{40}$"))' "$stage/admission.json")
    verify "$stage/admission.json" installer-promote.yml "$promotion_source" \
        "$(run_field "$stage/admission.json" promotion_run_id)" "$(run_field "$stage/admission.json" promotion_run_attempt)" "$repo"
    "$jq" -e --arg tag "$version" --arg platform "$platform" --arg repository "$repo" '
        .schema == "elevenid.installer-admission/v1" and .repository == $repository
        and .release_tag == $tag and .platform == $platform and .status == "accepted"
        and (.operator_sha256 | test("^[0-9a-f]{64}$"))
        and (.inventory_sha256 | test("^[0-9a-f]{64}$"))' "$stage/admission.json" >/dev/null
    if [ -f "$stage/channel.json" ]; then
        [ "$(digest "$stage/admission.json")" = "$("$jq" -er '.admission_sha256' "$stage/channel.json")" ] || fail 'Channel admission changed during download'
        [ "$source" = "$("$jq" -er '.source_sha' "$stage/channel.json")" ] || fail 'Channel source differs'
    fi
    case "$version" in *-nightly.*) workflow=nightly-release.yml ;; *) workflow=cd.yml ;; esac
    signed_download "$base/$version/$operator_asset" "$stage/marty-deploy" 536870912
    [ "$(digest "$stage/marty-deploy")" = "$("$jq" -er '.operator_sha256' "$stage/admission.json")" ] || fail 'Operator digest differs from admitted version'
    verify "$stage/marty-deploy" "$workflow" "$source" \
        "$(run_field "$stage/admission.json" build_run_id)" "$(run_field "$stage/admission.json" build_run_attempt)" "$repo"
    if [ -f "$stage/channel.json" ]; then
        recheck_channel_pointer
    fi
    chmod 700 "$stage/marty-deploy"
    [ "$("$stage/marty-deploy" --build-identity)" = "$source:$version" ] || fail 'Operator build identity differs'
    set -- install --version "$version" --verified-admission "$stage/admission.json" \
        --verification-tools "$stage" --gh-bin "$gh" \
        --docker-host "$docker_endpoint" --docker-engine-id "$docker_engine_id" --docker-bin "$docker_bin" \
        --runtime-profile rootless
    [ -z "$destination" ] || set -- "$@" --install-dir "$destination"
    [ -z "$foundation_file" ] || set -- "$@" --foundation-file "$foundation_file"
    [ -z "$external_oidc_file" ] || set -- "$@" --external-oidc-file "$external_oidc_file"
    [ -z "$external_postgres_file" ] || set -- "$@" --external-postgres-file "$external_postgres_file"
    [ -z "$hosting_file" ] || set -- "$@" --hosting-file "$hosting_file"
    [ -z "$settings_file" ] || set -- "$@" --settings-file "$settings_file"
    [ -z "$feature_profile_file" ] || set -- "$@" --feature-profile-file "$feature_profile_file"
    [ -z "$acme_staging_roots" ] || set -- "$@" --acme-staging-roots "$acme_staging_roots"
    if [ -f "$stage/channel.json" ]; then
        set -- "$@" --channel "$channel" --verified-channel "$stage/channel.json"
    fi
    [ "$yes" = false ] || set -- "$@" --yes
    [ "$check_compatibility" = false ] || set -- "$@" --check-compatibility
    # Operator re-verifies admission/inventory and owns persistent state. Keep
    # staging alive until it exits; no exec, so the cleanup trap also runs.
    "$stage/marty-deploy" "$@"
)
main "$@" --bootstrap-complete
