"""Execute early bootstrap refusals; these are not installation/crypto proof."""
import os
import json
import re
import shutil
import subprocess
import time
import hashlib
import shlex
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
SHELL = (r"C:\Program Files\Git\usr\bin\sh.exe" if os.name == "nt" else shutil.which("sh"))


def run(args=(), source=None):
    command = [SHELL, str(SCRIPT), *args] if source is None else [SHELL, "-s", "--", *args]
    environment = dict(os.environ)
    if os.name == "nt":
        environment["PATH"] = str(Path(SHELL).parent) + os.pathsep + environment.get("PATH", "")
    return subprocess.run(command, input=source, capture_output=True, text=True, timeout=15, env=environment)


def simulated_process(source):
    """Keep adapter/argument fixtures independent of the host's /proc policy."""
    target = '    require_rootless_process\n    select_platform'
    assert source.count(target) == 1
    source = source.replace(target, '    seen_uid=1000 # synthetic non-root process\n    select_platform')
    target = '        select_docker_binary\n'
    assert source.count(target) == 1
    source = source.replace(target, '        docker_bin=/usr/bin/docker # synthetic pinned client\n')
    target = '''    isolated_docker() {
        env -i PATH=/usr/bin:/bin HOME="$stage/home" DOCKER_CONFIG="$stage/config" \\
            DOCKER_HOST="$docker_endpoint" "$docker_bin" "$@"
    }'''
    assert source.count(target) == 1
    return source.replace(target, '    isolated_docker() { docker "$@"; }')


def test_help_does_not_require_docker_or_downloads(monkeypatch):
    if os.name != "nt":
        monkeypatch.setenv("PATH", "")
    result = run(["--help"])
    assert result.returncode == 0
    assert "--channel nightly|stable" in result.stdout
    assert "--foundation-file PATH" in result.stdout
    assert "--external-oidc-file PATH" in result.stdout
    assert "--external-postgres-file PATH" in result.stdout
    assert "--hosting-file PATH" in result.stdout
    assert "--settings-file PATH" in result.stdout
    assert "--feature-profile-file PATH" in result.stdout
    assert "--acme-staging-roots PATH" in result.stdout
    assert "--check-host" in result.stdout
    assert "--check-compatibility" in result.stdout
    assert "downloads and authenticates the selected operator" in result.stdout
    assert "--candidate-repository OWNER/REPO" in result.stdout
    assert "--export-platform-operator SHA256" in result.stdout


@pytest.mark.parametrize("args,reason", [
    (["--version"], "Missing value"),
    (["--channel", "preview"], "Channel must"),
    (["--channel", "stable", "--version", "v1.2.3"], "Choose one"),
    (["--version", "../../attacker"], "Invalid version"),
    (["--version", "v1.2.3?x=y"], "Invalid version"),
    (["--candidate-test", "v1.2.3"], "Candidate testing requires an exact nightly tag"),
    (["--candidate-repository", "ElevenID/application"], "Candidate repository requires --candidate-test"),
    (["--platform-release", "v0.1.1", "--candidate-repository", "ElevenID/application"],
     "Candidate repository requires --candidate-test"),
    (["--candidate-test", "v1.2.3-nightly.20261103.42", "--candidate-repository", "other/application"],
     "Unsupported candidate repository"),
    (["--candidate-repository", "ElevenID/application", "--candidate-repository", "ElevenID/marty-ui"],
     "Repeated candidate repository"),
    (["--candidate-test", "v1.2.3-nightly.20261027.42", "--version", "v1.2.3"], "Choose one"),
    (["--platform-release", "v1.2.3", "--version", "v1.2.3"], "Choose one"),
    (["--export-platform-operator", "a" * 64], "requires --platform-release"),
    (["--platform-release", "v1.2.3", "--export-platform-operator", "B" * 64], "exact lowercase SHA-256"),
    (["--platform-release", "v1.2.3", "--export-platform-operator", "a" * 63], "exact lowercase SHA-256"),
    (["--platform-release", "v1.2.3", "--export-platform-operator", "a" * 64, "--check-host"],
     "cannot be combined"),
    (["--platform-release", "v1.2.3", "--export-platform-operator", "a" * 64, "--check-compatibility"],
     "cannot be combined"),
    (["--platform-release", "v1.2.3", "--export-platform-operator", "a" * 64, "--install-dir", "/private"],
     "cannot be combined"),
    (["--platform-release", "v1.2.3\nother"], "exact stable release tag"),
    (["--platform-release", "v01.2.3"], "exact stable release tag"),
    (["--platform-release", "v1.2.3", "--settings-file", "/private/input"], "managed rootless defaults"),
    (["--platform-release", "v1.2.3", "--install-dir", "relative"], "must be absolute"),
    (["--install-dir", "/one", "--install-dir", "/two"], "Repeated"),
    (["--foundation-file"], "Missing value"),
    (["--foundation-file", "--yes"], "Missing value"),
    (["--foundation-file", "/one", "--foundation-file", "/two"], "Repeated foundation"),
    (["--external-oidc-file"], "Missing value"),
    (["--external-oidc-file", ""], "Missing value"),
    (["--external-oidc-file", "--yes"], "Missing value"),
    (["--external-oidc-file", "/one", "--external-oidc-file", "/two"], "Repeated external OIDC"),
    (["--external-oidc-file", "relative.json"], "must be absolute"),
    (["--external-oidc-file", "/private/oidc.json", "--foundation-file", "/private/aws.json"], "cannot be combined"),
    (["--foundation-file", "/private/aws.json", "--external-oidc-file", "/private/oidc.json"], "cannot be combined"),
    (["--check-host", "--external-oidc-file", "/private/oidc.json"], "cannot be combined"),
    (["--external-postgres-file"], "Missing value"),
    (["--external-postgres-file", "--yes"], "Missing value"),
    (["--external-postgres-file", "/one", "--external-postgres-file", "/two"], "Repeated external PostgreSQL"),
    (["--external-postgres-file", "relative.json"], "must be absolute"),
    (["--external-postgres-file", "/private/database.json"], "requires --external-oidc-file"),
    (["--external-oidc-file", "/private/oidc.json", "--external-postgres-file", "/private/database.json", "--foundation-file", "/private/aws.json"], "cannot be combined"),
    (["--check-compatibility", "--external-oidc-file", "/private/oidc.json", "--external-postgres-file", "/private/database.json"], "cannot be combined"),
    (["--hosting-file"], "Missing value"),
    (["--hosting-file", "--yes"], "Missing value"),
    (["--hosting-file", "/one", "--hosting-file", "/two"], "Repeated hosting"),
    (["--settings-file"], "Missing value"),
    (["--settings-file", "--yes"], "Missing value"),
    (["--settings-file", "/one", "--settings-file", "/two"], "Repeated application settings"),
    (["--feature-profile-file"], "Missing value"),
    (["--feature-profile-file", ""], "Missing value"),
    (["--feature-profile-file", "--yes"], "Missing value"),
    (["--feature-profile-file", "/one", "--feature-profile-file", "/two"], "Repeated feature profile"),
    (["--feature-profile-file", "relative.json"], "must be absolute"),
    (["--feature-profile-file", "/private/features.json", "--foundation-file", "/private/aws.json"], "requires fresh managed local PostgreSQL"),
    (["--foundation-file", "/private/aws.json", "--feature-profile-file", "/private/features.json"], "requires fresh managed local PostgreSQL"),
    (["--external-oidc-file", "/private/oidc.json", "--external-postgres-file", "/private/db.json", "--feature-profile-file", "/private/features.json"], "requires fresh managed local PostgreSQL"),
    (["--feature-profile-file", "/private/features.json", "--external-oidc-file", "/private/oidc.json", "--external-postgres-file", "/private/db.json"], "requires fresh managed local PostgreSQL"),
    (["--check-host", "--feature-profile-file", "/private/features.json"], "cannot be combined"),
    (["--acme-staging-roots"], "Missing value"),
    (["--acme-staging-roots", ""], "Missing value"),
    (["--acme-staging-roots", "--yes"], "Missing value"),
    (["--acme-staging-roots", "/one", "--acme-staging-roots", "/two"], "Repeated ACME staging roots"),
    (["--skip-verification"], "Unknown option"),
    (["--check-compatibility", "--check-compatibility"], "Repeated compatibility check"),
    (["--check-compatibility", "--check-host"], "cannot be combined"),
    (["--check-compatibility", "--yes"], "cannot be combined"),
    *[(["--check-compatibility", option, "/private/input"], "cannot be combined")
      for option in ("--install-dir", "--foundation-file", "--external-oidc-file", "--hosting-file",
                     "--settings-file", "--feature-profile-file", "--acme-staging-roots")],
])
def test_invalid_arguments_refused_before_host_mutation(args, reason):
    # Keep argument-policy checks independent of the test runner's actual OS.
    host = 'uname() { case "$1" in -s) echo Linux;; -m) echo x86_64;; esac; }\n'
    result = run(args, source=simulated_process(host + SCRIPT.read_text()))
    assert result.returncode != 0
    assert reason in result.stderr


@pytest.mark.parametrize("system,machine", [
    ("Darwin", "arm64"), ("Darwin", "x86_64"), ("Linux", "aarch64"),
    ("Linux", "unknown"), ("MINGW64_NT", "x86_64"), ("FreeBSD", "amd64"),
])
def test_unsupported_platform_stops_before_dependencies_or_download(system, machine):
    setup = f'''uname() {{ case "$1" in -s) echo {shlex.quote(system)};; -m) echo {shlex.quote(machine)};; esac; }}
id() {{ echo UNEXPECTED_ID >&2; return 91; }}
grep() {{ echo UNEXPECTED_DEPENDENCY >&2; return 91; }}
docker() {{ echo UNEXPECTED_DOCKER >&2; return 91; }}
mktemp() {{ echo UNEXPECTED_STAGING >&2; return 91; }}
curl() {{ echo UNEXPECTED_DOWNLOAD >&2; return 91; }}
'''
    result = run(["--version", "v1.2.3"], source=simulated_process(setup + SCRIPT.read_text()))
    assert result.returncode != 0
    assert f"Unsupported platform: {system}/{machine}" in result.stderr
    assert "UNEXPECTED" not in result.stdout + result.stderr


@pytest.mark.parametrize("failed_option,reason", [
    ("-s", "Cannot detect host operating system"),
    ("-m", "Cannot detect host architecture"),
])
def test_failed_platform_detection_stops_before_host_actions(failed_option, reason):
    setup = f'''uname() {{
    [ "$1" != {shlex.quote(failed_option)} ] || return 1
    case "$1" in -s) echo Linux;; -m) echo x86_64;; esac
}}
id() {{ echo UNEXPECTED_ID >&2; return 91; }}
curl() {{ echo UNEXPECTED_DOWNLOAD >&2; return 91; }}
'''
    result = run(source=simulated_process(setup + SCRIPT.read_text()))
    assert result.returncode != 0 and reason in result.stderr
    assert "UNEXPECTED" not in result.stdout + result.stderr


@pytest.mark.parametrize("machine", ["x86_64", "amd64"])
def test_linux_adapter_selects_coherent_pinned_tools_and_payload(machine, monkeypatch):
    for key in ("platform", "operator_asset", "jq_url", "jq_sha", "gh_member"):
        monkeypatch.setenv(key, "untrusted-environment-value")
    setup = f'''uname() {{ case "$1" in -s) echo Linux;; -m) echo {machine};; esac; }}
id() {{
    printf 'PROFILE:%s\\n' "$platform" "$operator_asset" "$preflight" "$digest_adapter" \\
        "$jq_url" "$jq_sha" "$jq_size" "$cosign_url" "$cosign_sha" "$cosign_size" \\
        "$gh_url" "$gh_sha" "$gh_size" "$gh_member" >&2
    echo 0
}}
docker() {{ echo UNEXPECTED_DOCKER >&2; return 91; }}
select_docker_binary() {{ docker_bin=/usr/bin/docker; }}
curl() {{ echo UNEXPECTED_DOWNLOAD >&2; return 91; }}
'''
    result = run(source=simulated_process(setup + SCRIPT.read_text()))
    # Stop at the actual regular-user check after observing the selected adapter.
    assert result.returncode != 0 and "Rootless installer UID invalid" in result.stderr
    selected = [line.removeprefix("PROFILE:") for line in result.stderr.splitlines()
                if line.startswith("PROFILE:")]
    assert selected == [
        "linux/amd64", "marty-deploy-linux-amd64", "linux_rootless_preflight", "linux_digest",
        "https://github.com/jqlang/jq/releases/download/jq-1.8.1/jq-linux-amd64",
        "020468de7539ce70ef1bceaf7cde2e8c4f2ca6c3afb84642aabc5c97d9fc2a0d", "2255816",
        "https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-linux-amd64",
        "424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa", "145688404",
        "https://github.com/cli/cli/releases/download/v2.103.2/gh_2.103.2_linux_amd64.tar.gz",
        "62ccf747115ddc61237efffdde66a3c8f70ba249433dc64f70801089b59c59c8", "15031001",
        "gh_2.103.2_linux_amd64/bin/gh",
    ]
    assert "UNEXPECTED" not in result.stdout + result.stderr


def test_help_does_not_probe_platform():
    setup = 'uname() { echo UNEXPECTED_HOST_PROBE >&2; return 91; }\n'
    result = run(["--help"], source=setup + SCRIPT.read_text())
    assert result.returncode == 0
    assert "UNEXPECTED" not in result.stdout + result.stderr


@pytest.mark.skipif(os.name != "posix", reason="controlled POSIX tool search")
@pytest.mark.parametrize("missing", ["mktemp", "mkdir", "rm", "gzip"])
def test_missing_staging_dependency_is_reported_before_any_staging(tmp_path, monkeypatch, missing):
    tools = tmp_path / "bin"
    tools.mkdir()
    for tool in ("curl", "sha256sum", "mktemp", "tar", "gzip", "chmod", "rm", "wc", "cut",
                 "grep", "docker", "mkdir", "env", "id"):
        if tool != missing:
            executable = tools / tool
            executable.write_text("#!/bin/sh\necho UNEXPECTED_TOOL_EXECUTION >&2\nexit 91\n")
            executable.chmod(0o700)
    monkeypatch.setenv("PATH", str(tools))
    host = 'uname() { case "$1" in -s) printf "Linux\\n";; -m) printf "x86_64\\n";; esac; }\n'
    result = run(["--check-host"], source=simulated_process(host + SCRIPT.read_text()))
    assert result.returncode != 0
    assert f"Required tool is missing: {missing}" in result.stderr
    assert "UNEXPECTED_TOOL_EXECUTION" not in result.stderr


@pytest.mark.parametrize("args", [
    ["--check-host"],
    ["--candidate-test", "v1.2.3-nightly.20261103.42", "--check-host"],
])
def test_host_check_finishes_without_release_downloads_or_operator_dispatch(args):
    setup = '''unset DOCKER_HOST DOCKER_CONTEXT
uname() { case "$1" in -s) printf 'Linux\\n';; -m) printf 'x86_64\\n';; esac; }
id() { printf '1000\\n'; }
docker() {
    case "$1:${2:-}" in
        info:--format)
            printf 'STAGING:%s\\n' "$DOCKER_CONFIG" >&2
            case "$3" in
                *SecurityOptions*) printf 'name=rootless\\n';;
                *ID*) printf 'synthetic-engine\\n';;
                *) return 91;;
            esac;;
        info:) return 0;;
        *) printf 'UNEXPECTED_DOCKER_OPERATION\\n' >&2; return 91;;
    esac
}
curl() { printf 'UNEXPECTED_DOWNLOAD\\n' >&2; return 91; }
'''
    result = run(args, source=simulated_process(setup + SCRIPT.read_text()))
    assert result.returncode == 0, result.stderr
    assert "bootstrap host checks passed" in result.stdout
    assert "release availability, and installation readiness were not checked" in result.stdout
    assert "--check-compatibility" in result.stdout
    assert "UNEXPECTED" not in result.stdout + result.stderr
    staging = [line.removeprefix("STAGING:") for line in result.stderr.splitlines()
               if line.startswith("STAGING:")]
    assert staging and all(not Path(path).exists() for path in staging)


@pytest.mark.parametrize("url,status,reason", [
    ("https://api.github.com/repositories/1140864197/contents/nightly.json?ref=installer-channel",
     "404", "No public installer channel is available"),
    ("https://github.com/ElevenID/application/releases/download/installer-admission-v1.2.3/installer-admission.json",
     "404", "No public signed installer admission is available"),
    ("https://github.com/ElevenID/marty-ui/releases/download/installer-admission-v1.2.3/installer-admission.json",
     "404", "No public signed installer admission is available"),
    ("https://github.com/ElevenID/marty-ui/releases/download/v1.2.3-nightly.20261103.42/installer-inventory.json",
     "404", "Required public release asset is unavailable"),
    ("https://github.com/example/public-asset", "401", "access was denied or rate-limited"),
    ("https://github.com/example/public-asset", "403", "access was denied or rate-limited"),
    ("https://github.com/example/public-asset", "429", "access was denied or rate-limited"),
    ("https://github.com/example/public-asset", "000", "Download failed; check HTTPS connectivity"),
    ("https://github.com/example/public-asset", "UNTRUSTED_REMOTE_TEXT", "Download failed; check HTTPS connectivity"),
])
def test_public_download_failure_is_actionable_without_echoing_response(url, status, reason):
    source = SCRIPT.read_text()
    fetch = source[source.index("    fetch() {"):source.index("    digest() {")]
    setup = f'''fail() {{ printf '%s\\n' "$*" >&2; exit 1; }}
curl() {{ printf '%s' {shlex.quote(status)}; return 22; }}
'''
    result = run(source=setup + fetch + f'\nfetch {shlex.quote(url)} /unused 65536\n')
    assert result.returncode != 0
    assert reason in result.stderr
    assert "UNTRUSTED_REMOTE_TEXT" not in result.stderr


@pytest.mark.skipif(os.name != "posix", reason="local shell download-routing fixture")
@pytest.mark.parametrize("args,reason", [
    ([], "No public installer channel is available"),
    (["--version", "v1.2.3"], "No public signed installer admission is available"),
    (["--candidate-test", "v1.2.3-nightly.20261103.42"], "Required public release asset is unavailable"),
    (["--candidate-test", "v1.2.3-nightly.20261103.42", "--candidate-repository", "ElevenID/application"],
     "Required public release asset is unavailable"),
    (["--candidate-test", "v1.2.3-nightly.20261103.42", "--check-compatibility"], "Required public release asset is unavailable"),
    (["--platform-release", "v1.2.3", "--export-platform-operator", "a" * 64],
     "Required public release asset is unavailable"),
])
def test_missing_metadata_does_not_download_large_verifiers_or_dispatch(args, reason):
    # Synthetic transport/digest observations exercise actual shell routing;
    # this is not a cryptographic verification or installation proof.
    setup = '''unset DOCKER_HOST DOCKER_CONTEXT
uname() { case "$1" in -s) printf 'Linux\\n';; -m) printf 'x86_64\\n';; esac; }
id() { printf '1000\\n'; }
docker() {
    printf 'DOCKER_PROBE\\n' >&2
    case "${3:-}" in
        *SecurityOptions*) printf 'name=rootless\\n';;
        *ID*) printf 'synthetic-engine\\n';;
        *) return 0;;
    esac
}
sha256sum() { printf '020468de7539ce70ef1bceaf7cde2e8c4f2ca6c3afb84642aabc5c97d9fc2a0d  -\\n'; }
curl() {
    for value do url=$value; done
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --output) output=$2; shift 2;;
            --header) accept=$2; shift 2;;
            *) shift;;
        esac
    done
    case "$url" in
        https://api.github.com/repositories/1140864197/contents/*)
            [ "$accept" = "Accept: application/vnd.github.raw+json" ] || exit 92;;
        *) [ "$accept" = "Accept: */*" ] || exit 92;;
    esac
    printf 'FETCH:%s\\n' "$url" >&2
    case "$url" in
        https://github.com/jqlang/jq/releases/download/jq-1.8.1/jq-linux-amd64)
            printf '#!/bin/sh\\nif [ "$1" != --version ]; then printf "ElevenID/application\\\\n"; fi\\n' > "$output"
            printf 200;;
        https://api.github.com/repositories/1140864197)
            printf '{}' > "$output"
            printf 200;;
        https://api.github.com/repositories/1140864197/contents/*.json\\?ref=installer-channel|https://github.com/ElevenID/marty-ui/releases/download/*|https://github.com/ElevenID/application/releases/download/*|https://github.com/ElevenID/platform/releases/download/*)
            printf 404; return 22;;
        *) printf 'UNEXPECTED_VERIFIER_DOWNLOAD\\n' >&2; return 91;;
    esac
}
'''
    result = run(args, source=simulated_process(setup + SCRIPT.read_text()))
    assert result.returncode != 0
    assert reason in result.stderr
    requests = [line for line in result.stderr.splitlines() if line.startswith("FETCH:")]
    assert len(requests) == (2 if not args or "--platform-release" in args else 3)
    if args and "--platform-release" not in args:
        assert requests[1] == "FETCH:https://api.github.com/repositories/1140864197"
    if "--candidate-repository" in args:
        assert requests[2] == ("FETCH:https://github.com/ElevenID/application/releases/download/"
                               "v1.2.3-nightly.20261103.42/installer-inventory.json")
    if "--export-platform-operator" in args:
        assert requests[1] == ("FETCH:https://github.com/ElevenID/platform/releases/download/"
                               "installer-admission-v1.2.3/platform-installer-admission.json")
        assert "DOCKER_PROBE" not in result.stderr
        assert result.stdout == ""
    assert "UNEXPECTED_VERIFIER_DOWNLOAD" not in result.stderr
    assert "/sigstore/cosign/" not in result.stderr
    assert "/cli/cli/" not in result.stderr


@pytest.mark.skipif(shutil.which("jq") is None, reason="actual bootstrap admission JSON policy")
@pytest.mark.parametrize("platform", ["darwin/arm64", "linux/arm64", "windows/amd64"])
def test_admission_must_match_selected_platform(platform):
    source = SCRIPT.read_text()
    match = re.search(r'--arg tag "\$version" --arg platform "\$platform" --arg repository "\$repo" \'([^\']*)\' "\$stage/admission.json"', source, re.S)
    assert match
    record = dict(schema="elevenid.installer-admission/v1", repository="ElevenID/marty-ui",
                  release_tag="v1.2.3", platform="linux/amd64", status="accepted",
                  operator_sha256="a" * 64, inventory_sha256="b" * 64)
    command = ["jq", "-e", "--arg", "tag", "v1.2.3", "--arg", "platform", "linux/amd64",
               "--arg", "repository", "ElevenID/marty-ui", match[1]]
    def check():
        return subprocess.run(command, input=json.dumps(record), text=True,
                              capture_output=True, timeout=10).returncode
    assert check() == 0
    record["platform"] = platform
    assert check() != 0


def test_truncated_script_cannot_enter_main():
    source = SCRIPT.read_text()
    definition, invocation = source.rsplit('\nmain "$@" --bootstrap-complete', 1)
    assert invocation.strip() == ""
    # A complete function definition alone is inert. An incomplete final command
    # that still parses (bare main, main with forwarded arguments) must refuse.
    for suffix in ("", "\nmain", '\nmain "$@"', '\nmain "$@" --bootstrap-comp'):
        result = run(source=definition + suffix)
        if suffix:
            assert result.returncode != 0
            assert "Incomplete bootstrap" in result.stderr or "Unknown option" in result.stderr
        else:
            assert result.returncode == 0 and not result.stdout and not result.stderr


def test_no_ambient_verifier_or_unsigned_download_execution():
    source = SCRIPT.read_text()
    assert source.index('"$(digest "$2")" = "$3"') < source.index('chmod 700 "$stage/jq"')
    legacy = source.split('    if [ "$candidate_test" = true ]; then\n        printf', 1)[1]
    assert legacy.index('verify "$stage/marty-deploy"') < legacy.index('"$stage/marty-deploy" --build-identity')
    assert "--skip-verification" not in source


def test_candidate_test_authenticates_inventory_and_operator_before_dispatch():
    source = SCRIPT.read_text()
    first = source.index('signed_download "$candidate_base/$version/installer-inventory.json"')
    inventory = source.index('verify "$stage/installer-inventory.json" nightly-release.yml')
    operator = source.index('verify "$stage/marty-deploy" nightly-release.yml')
    dispatch = source.index('set -- candidate-test --version')
    assert first < inventory < operator < dispatch
    assert source[inventory:source.index("\n", inventory)].endswith('"$candidate_repo"')
    assert source[operator:source.index("\n", operator)].endswith('"$candidate_repo"')
    assert source.index('chmod 700 -- "$stage/marty-deploy"') < dispatch


@pytest.mark.parametrize("verb", ["install", "candidate-test"])
def test_native_handoff_preserves_hosting_path_as_one_opaque_argument(tmp_path, verb):
    source = SCRIPT.read_text()
    start = source.index(f"set -- {verb} --version")
    end = source.index('"$stage/marty-deploy" "$@"', start)
    handoff = source[start:end]
    hosting = "/private/hosting file $(literal).json"
    setup = dict(version="v1.2.3-nightly.20261027.42", stage=str(tmp_path), gh="/private/gh",
                 docker_endpoint="unix:///run/user/1000/docker.sock", docker_engine_id="engine-1234",
                 docker_bin="/usr/bin/docker", destination="", foundation_file="", external_oidc_file="", external_postgres_file="", hosting_file=hosting, settings_file="",
                 feature_profile_file="", acme_staging_roots="", yes="false", check_compatibility="false", channel="nightly")
    script = "\n".join(f"{key}={shlex.quote(value)}" for key, value in setup.items())
    result = run(source=script + "\n" + handoff + "\nprintf '%s\\0' \"$@\"\n")
    assert result.returncode == 0, result.stderr
    arguments = result.stdout.rstrip("\0").split("\0")
    assert arguments[0] == verb
    assert arguments.count("--hosting-file") == 1
    assert arguments[arguments.index("--hosting-file") + 1] == hosting


@pytest.mark.parametrize("verb", ["install", "candidate-test"])
@pytest.mark.parametrize("check_only", [False, True])
def test_compatibility_check_handoff_preserves_explicit_mode(tmp_path, monkeypatch, verb, check_only):
    source = SCRIPT.read_text()
    parser_start = source.index("    channel=nightly\n")
    parser_end = source.index("    require_rootless_process\n", parser_start)
    handoff_start = source.index(f"set -- {verb} --version")
    handoff_end = source.index('"$stage/marty-deploy" "$@"', handoff_start)
    setup = dict(stage=str(tmp_path), gh="/private/gh",
                 docker_endpoint="unix:///run/user/1000/docker.sock",
                 docker_engine_id="engine-1234", docker_bin="/usr/bin/docker")
    script = "fail() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
    script += "\n".join(f"{key}={shlex.quote(value)}" for key, value in setup.items()) + "\n"
    script += source[parser_start:parser_end] + source[handoff_start:handoff_end]
    script += "\nprintf '%s\\0' \"$@\"\n"
    args = ["--candidate-test" if verb == "candidate-test" else "--version",
            "v1.2.3-nightly.20261027.42"]
    if check_only:
        args.append("--check-compatibility")
    monkeypatch.setenv("check_compatibility", "true")
    result = run(args + ["--bootstrap-complete"], source=script)
    assert result.returncode == 0, result.stderr
    arguments = result.stdout.rstrip("\0").split("\0")
    assert arguments[0] == verb
    assert arguments.count("--check-compatibility") == int(check_only)
    assert "--yes" not in arguments
    assert "--install-dir" not in arguments


@pytest.mark.parametrize("verb", ["install", "candidate-test"])
@pytest.mark.parametrize("option,variable", [
    ("--settings-file", "settings_file"),
    ("--external-oidc-file", "external_oidc_file"),
    ("--external-postgres-file", "external_postgres_file"),
    ("--feature-profile-file", "feature_profile_file"),
])
@pytest.mark.parametrize("settings", [None, "/private/settings $(literal); &.json"])
def test_private_input_parse_and_handoff_is_one_explicit_argument(tmp_path, monkeypatch, verb, option, variable, settings):
    source = SCRIPT.read_text()
    parser_start = source.index("    channel=nightly\n")
    parser_end = source.index("    require_rootless_process\n", parser_start)
    handoff_start = source.index(f"set -- {verb} --version")
    handoff_end = source.index('"$stage/marty-deploy" "$@"', handoff_start)
    setup = dict(stage=str(tmp_path), gh="/private/gh", docker_endpoint="unix:///run/user/1000/docker.sock",
                 docker_engine_id="engine-1234", docker_bin="/usr/bin/docker")
    script = "fail() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
    script += "\n".join(f"{key}={shlex.quote(value)}" for key, value in setup.items()) + "\n"
    script += source[parser_start:parser_end] + source[handoff_start:handoff_end]
    script += "\nprintf '%s\\0' \"$@\"\n"
    args = ["--candidate-test" if verb == "candidate-test" else "--version", "v1.2.3-nightly.20261027.42"]
    if settings is not None:
        args += [option, settings]
        if option == "--external-postgres-file":
            args += ["--external-oidc-file", "/private/oidc.json"]
    monkeypatch.setenv(variable, "/untrusted/inherited-settings.json")
    result = run(args + ["--bootstrap-complete"], source=script)
    assert result.returncode == 0, result.stderr
    arguments = result.stdout.rstrip("\0").split("\0")
    assert "/untrusted/inherited-settings.json" not in arguments
    if settings is None:
        assert option not in arguments
    else:
        assert arguments.count(option) == 1
        assert arguments[arguments.index(option) + 1] == settings


@pytest.mark.parametrize("verb", ["install", "candidate-test"])
@pytest.mark.parametrize("roots", [None, "/private/staging roots $(literal); &.pem"])
def test_staging_roots_parse_and_handoff_preserves_explicit_selection(tmp_path, monkeypatch, verb, roots):
    source = SCRIPT.read_text()
    parser_start = source.index("    channel=nightly\n")
    parser_end = source.index("    require_rootless_process\n", parser_start)
    handoff_start = source.index(f"set -- {verb} --version")
    handoff_end = source.index('"$stage/marty-deploy" "$@"', handoff_start)
    setup = dict(stage=str(tmp_path), gh="/private/gh",
                 docker_endpoint="unix:///run/user/1000/docker.sock", docker_engine_id="engine-1234",
                 docker_bin="/usr/bin/docker")
    script = "fail() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
    script += "\n".join(f"{key}={shlex.quote(value)}" for key, value in setup.items()) + "\n"
    script += source[parser_start:parser_end] + source[handoff_start:handoff_end]
    script += "\nprintf '%s\\0' \"$@\"\n"
    args = ["--candidate-test" if verb == "candidate-test" else "--version",
            "v1.2.3-nightly.20261027.42", "--hosting-file", "/private/hosting.json"]
    if roots is not None:
        args += ["--acme-staging-roots", roots]
    args += ["--yes", "--bootstrap-complete"]
    monkeypatch.setenv("acme_staging_roots", "/untrusted/inherited-roots.pem")
    result = run(args, source=script)
    assert result.returncode == 0, result.stderr
    arguments = result.stdout.rstrip("\0").split("\0")
    assert arguments[0] == verb
    assert arguments.count("--hosting-file") == 1
    assert arguments[arguments.index("--hosting-file") + 1] == "/private/hosting.json"
    assert arguments.count("--yes") == 1
    assert "/untrusted/inherited-roots.pem" not in arguments
    if roots is None:
        assert "--acme-staging-roots" not in arguments
    else:
        assert arguments.count("--acme-staging-roots") == 1
        assert arguments[arguments.index("--acme-staging-roots") + 1] == roots


@pytest.mark.parametrize("endpoint,security,reason", [
    ("ssh://example.invalid", "name=rootless", "Docker endpoint differs"),
    ("tcp://127.0.0.1:2375", "name=rootless", "Docker endpoint differs"),
    ("unix:///var/run/docker.sock", "name=rootless", "Docker endpoint differs"),
    ("", "name=seccomp", "Exact rootless Docker mode required"),
    ("", "name=rootless,detail=true", "Exact rootless Docker mode required"),
    ("", "name=userns", "Exact rootless Docker mode required"),
    ("", "name=rootless\nname=userns", "Ambiguous Docker user namespace mode"),
])
def test_wrong_docker_target_refused_before_download(endpoint, security, reason):
    source = SCRIPT.read_text()
    # Override host observations only; execute the actual argument/preflight code.
    setup = f'''
unset DOCKER_CONTEXT DOCKER_HOST
{('DOCKER_HOST=' + shlex.quote(endpoint)) if endpoint else ':'}
uname() {{ case "$1" in -s) echo Linux;; -m) echo x86_64;; esac; }}
id() {{ echo 1000; }}
docker() {{
    case "$1:${{2:-}}" in
        context:inspect) echo UNEXPECTED_CONTEXT >&2; return 91;;
        info:--format) printf '%s\n' {shlex.quote(security)};;
        *) return 0;;
    esac
}}
select_docker_binary() {{ docker_bin=/usr/bin/docker; }}
curl() {{ echo UNEXPECTED_DOWNLOAD >&2; return 1; }}
'''
    source = simulated_process(source.replace('\nmain "$@" --bootstrap-complete',
                                              setup + '\nmain "$@" --bootstrap-complete'))
    result = run(source=source)
    assert result.returncode != 0 and reason in result.stderr
    assert "UNEXPECTED_DOWNLOAD" not in result.stderr
    assert "UNEXPECTED_CONTEXT" not in result.stderr


@pytest.mark.skipif(shutil.which("jq") is None, reason="requires jq for actual bootstrap JSON policy")
@pytest.mark.parametrize("field,value", [
    ("runInvocationURI", "https://github.com/ElevenID/marty-ui/actions/runs/43/attempts/1"),
    ("runInvocationURI", "https://github.com/ElevenID/marty-ui/actions/runs/42/attempts/2"),
    ("sourceRepositoryIdentifier", "999"), ("runnerEnvironment", "self-hosted"),
    ("sourceRepositoryRef", "refs/heads/feature"), ("sourceRepositoryDigest", "b" * 40),
    ("buildSignerURI", "https://github.com/attacker/repo/workflow"),
])
@pytest.mark.parametrize("repository", ["ElevenID/marty-ui", "ElevenID/application"])
def test_actual_bootstrap_certificate_policy_rejects_mismatch(field, value, repository):
    source = SCRIPT.read_text()
    match = re.search(r'--arg invocation "[^"\n]+" \'(.*?)\' "\$1.verified.json"', source, re.S)
    assert match, "bootstrap verification policy must remain exercised"
    repository_uri = f"https://github.com/{repository}"
    signer = f"{repository_uri}/.github/workflows/nightly-release.yml@refs/heads/main"
    invocation = f"{repository_uri}/actions/runs/42/attempts/1"
    certificate = dict(issuer="https://token.actions.githubusercontent.com",
                       runnerEnvironment="github-hosted", sourceRepositoryIdentifier="1140864197",
                       sourceRepositoryURI=repository_uri,
                       sourceRepositoryDigest="a" * 40, sourceRepositoryRef="refs/heads/main",
                       buildSignerURI=signer, runInvocationURI=invocation)
    command = ["jq", "-e", "--arg", "source", "a" * 40, "--arg", "signer", signer,
               "--arg", "repository", repository_uri,
               "--arg", "repository_id", "1140864197",
               "--arg", "invocation", invocation, match[1]]
    def check():
        evidence = [{"verificationResult": {"signature": {"certificate": certificate}}}]
        return subprocess.run(command, input=json.dumps(evidence), text=True,
                              capture_output=True, timeout=10).returncode
    assert check() == 0
    certificate[field] = value
    assert check() != 0


@pytest.mark.skipif(os.name == "nt" or not shutil.which("jq"),
                    reason="requires Linux bootstrap tools and permissions")
@pytest.mark.parametrize("repo,version,change,refusal", [
    ("marty-ui", 1, None, None),
    ("application", 1, None, None),
    ("application", 1, "platform-operator-inventory.json", "Platform inventory differs"),
    ("application", 1, "operator-product-inputs.json", "Application input receipt differs"),
    ("application", 1, "installer-admission.json", "Application admission differs"),
    ("application", 1, "installer-inventory.json", "Application inventory differs"),
    ("application", 1, "marty-deploy-linux-amd64", "Platform operator differs"),
    ("application", 1, "unknown-receipt-schema", "Unsupported authenticated application product receipt"),
    ("application", 1, "wrong-admission-schema", "Application admission does not match"),
    ("application", 1, "wrong-platform-digest", "Application admission does not match"),
    ("application", 1, "missing-platform-digest", "Application admission does not match"),
    ("application", 1, "wrong-report-attempt", "does not match the application installed report"),
    ("application", 1, "missing-report-reference", "does not match the application installed report"),
    ("marty-ui", 2, None, None),
    ("marty-ui", 2, "renamed-route", None),
    ("application", 2, None, None),
    ("application", 2, "historical-route", "Retained application release route differs"),
    ("application", 2, "wrong-route-id", "Retained application release route differs"),
    ("application", 2, "wrong-route-node", "Retained application release route differs"),
    ("application", 2, "foreign-route", "Retained application release route differs"),
    ("application", 2, "marty-deploy-linux-arm64", "Platform arm64 operator differs"),
    ("application", 2, "mixed-schema", "Invalid selected platform operator inventory"),
    ("application", 2, "wrong-platform-digest", "Application admission does not match"),
    ("application", 2, "missing-platform-digest", "Application admission does not match"),
    ("application", 2, "wrong-report-attempt", "does not match the application installed report"),
    ("application", 2, "missing-report-reference", "does not match the application installed report"),
])
@pytest.mark.parametrize("independent", [False, True])
def test_platform_release_executes_only_the_bound_operator(tmp_path, repo, version, change, refusal, independent):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    stage = tmp_path / "stage"
    stage.mkdir()
    origin = "https://github.com/ElevenID"
    route = {"renamed-route": "ElevenID/application", "historical-route": "ElevenID/marty-ui",
             "foreign-route": "Other/application"}.get(change, f"ElevenID/{repo}")
    product_base = f"{route.split('/')[-1]}/releases/download"
    platform_base = "platform/releases/download"
    product_tag = "v1.2.3"
    platform_tag = "v2.0.0"
    operator = "marty-deploy-linux-amd64"
    def asset(directory, name, data):
        path = fixtures / directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    route_metadata, _ = asset("api", "application-repository.json", {
        "id": 1140864198 if change == "wrong-route-id" else 1140864197,
        "node_id": "incorrect" if change == "wrong-route-node" else "R_kgDORAA0xQ",
        "full_name": route,
    })
    product_source, platform_source = "a" * 40, "b" * 40
    product_signer = f"ElevenID/{repo}"
    inventory_name = "operator-product-inventory.json" if independent else "installer-inventory.json"
    admission_stem = "operator-product-admission" if independent else "installer-admission"
    admission_name = admission_stem + ".json"
    admission_schema = f"elevenid.{admission_stem}/v1"
    product_inventory, product_inventory_sha = asset(
        f"{product_base}/{product_tag}", inventory_name, {"source_sha": product_source}
    )
    receipt, receipt_sha = asset(
        f"{platform_base}/{platform_tag}", "operator-product-inputs.json",
        dict(schema="unknown" if change == "unknown-receipt-schema" else
             f"elevenid.operator-product-inputs/v{2 if independent else 1}", producer_repository=product_signer,
             release_tag=product_tag, source_sha=product_source, inventory_sha256=product_inventory_sha,
             build_run_id=21, build_run_attempt=2),
    )
    operator_bytes = (
        f'#!/bin/sh\n[ "$1" = --build-identity ] || exit 9\n'
        f'echo operator-ran >&2\necho {platform_source}:{platform_tag}\n'
    ).encode()
    operator_path, operator_sha = asset(f"{platform_base}/{platform_tag}", operator, operator_bytes)
    record = dict(schema=f"elevenid.platform-operator-inventory/v{version}", repository="ElevenID/platform",
                  source_sha=platform_source, release_tag=platform_tag, build_run_id=11,
                  build_run_attempt=1, product_inputs_sha256=receipt_sha)
    amd64 = dict(name=operator, size=len(operator_bytes), sha256=operator_sha)
    peer = "marty-deploy-linux-arm64"
    paths = [product_inventory, receipt, operator_path]
    if version == 1:
        record.update(platform="linux/amd64", operator=amd64)
    else:
        peer_bytes = b"#!/bin/sh\necho peer-must-not-run >&2\nexit 9\n"
        peer_path, peer_sha = asset(f"{platform_base}/{platform_tag}", peer, peer_bytes)
        paths.append(peer_path)
        record["operators"] = {"linux/amd64": amd64,
                               "linux/arm64": dict(name=peer, size=len(peer_bytes), sha256=peer_sha)}
        if change == "mixed-schema":
            record["operator"] = amd64
    inventory, inventory_sha = asset(
        f"{platform_base}/{platform_tag}", "platform-operator-inventory.json", record,
    )
    report_references = {"staged": dict(sha256="6" * 64, run_id=30, run_attempt=1),
                         "published": dict(sha256="7" * 64, run_id=31, run_attempt=2)}
    pairing = {"platform": "linux/amd64"}
    if independent:
        pairing = {"acceptance": report_references}
        if change != "missing-platform-digest":
            pairing["platform_operator_inventory_sha256"] = (
                "f" * 64 if change == "wrong-platform-digest" else inventory_sha
            )
    product_admission, product_admission_sha = asset(
        f"{product_base}/{admission_stem}-{product_tag}", admission_name,
        dict(schema="unknown" if change == "wrong-admission-schema" else admission_schema,
             repository=product_signer, release_tag=product_tag, source_sha=product_source,
             status="accepted", inventory_sha256=product_inventory_sha, **pairing,
             build_run_id=21, build_run_attempt=2, promotion_source_sha="c" * 40,
             promotion_run_id=22, promotion_run_attempt=1),
    )
    platform_reports = {phase: value.copy() for phase, value in report_references.items()}
    if change == "wrong-report-attempt":
        platform_reports["published"]["run_attempt"] = 3
    if change == "missing-report-reference":
        del platform_reports["published"]
    asset(f"{platform_base}/installer-admission-{platform_tag}", "platform-installer-admission.json",
          dict(schema="elevenid.platform-installer-admission/v1", repository="ElevenID/platform",
               platform="linux/amd64", status="accepted", operator_inventory_sha256=inventory_sha,
               product_admission_sha256=product_admission_sha, promotion_source_sha="d" * 40,
               promotion_run_id=12, promotion_run_attempt=3, acceptance=platform_reports))
    report_faults = ("wrong-report-attempt", "missing-report-reference")
    if change in ("wrong-platform-digest", "missing-platform-digest", *report_faults) and not independent:
        refusal = None
    if change and change not in ("unknown-receipt-schema", "wrong-admission-schema", "mixed-schema",
                                 "wrong-platform-digest", "missing-platform-digest",
                                 "renamed-route", "historical-route", "wrong-route-id", "wrong-route-node", "foreign-route",
                                 *report_faults):
        change = {"installer-inventory.json": inventory_name, "installer-admission.json": admission_name}.get(change, change)
        changed = {path.name: path for path in [*paths, product_admission, inventory]}[change]
        changed.write_bytes(changed.read_bytes() + b"\n")

    source = SCRIPT.read_text().split("    run_field() {", 1)[1]
    run_field = "    run_field() {" + source.split("    verify() {", 1)[0]
    selector = "    select_platform_release() {" + source.split("    select_platform_release() {", 1)[1].split(
        '    if [ -n "$platform_version" ]; then', 1
    )[0]
    setup = f"""set -eu
umask 077
stage={shlex.quote(str(stage))}
jq={shlex.quote(shutil.which("jq"))}
platform_version={platform_tag}
operator_asset={operator}
fail() {{ echo "$*" >&2; exit 1; }}
digest() {{ sha256sum "$1" | cut -d ' ' -f 1; }}
fetch() {{
    if [ "$1" = https://api.github.com/repositories/1140864197 ]; then
        [ "$3" = 65536 ] || exit 92
        cp {shlex.quote(str(route_metadata))} "$2"
    else
        relative=${{1#{origin}/}}
        cp {shlex.quote(str(fixtures))}/"$relative" "$2"
    fi
}}
signed_download() {{ fetch "$@"; }}
verify() {{ printf '%s %s %s %s %s\\n' "${{1##*/}}" "$2" "$3" "$4" "$5:$6"; }}
"""
    result = run(source=setup + run_field + selector + "select_platform_release\n")
    if refusal:
        assert result.returncode != 0 and refusal in result.stderr
        assert "operator-ran" not in result.stderr
        assert not (stage / "marty-deploy").exists()
        return
    assert result.returncode == 0, result.stderr
    assert "operator-ran" in result.stderr
    assert "peer-must-not-run" not in result.stderr
    expected = [
        f"platform-installer-admission.json installer-promote.yml {'d' * 40} 12 3:ElevenID/platform",
        f"platform-operator-inventory.json operator-release.yml {platform_source} 11 1:ElevenID/platform",
        f"{admission_name} installer-promote.yml {'c' * 40} 22 1:{product_signer}",
        f"{inventory_name} cd.yml {product_source} 21 2:{product_signer}",
        f"{operator} operator-release.yml {platform_source} 11 1:ElevenID/platform",
    ]
    if version == 2:
        expected.append(f"{peer} operator-release.yml {platform_source} 11 1:ElevenID/platform")
        assert (stage / peer).stat().st_mode & 0o777 == 0o600
    assert result.stdout.splitlines() == expected
    assert (stage / operator).stat().st_mode & 0o777 == 0o600
    assert (stage / "marty-deploy").stat().st_mode & 0o777 == 0o700

    if change is None:
        exporter = "    export_platform_operator() {" + source.split("    export_platform_operator() {", 1)[1].split(
            "    select_platform_release() {", 1
        )[0]
        select = setup + run_field + selector + exporter + "select_platform_release >&2\n"
        exported = run(source=select + f"export_operator_sha={operator_sha}\nexport_platform_operator\n")
        if independent:
            assert exported.returncode == 0, exported.stderr
            assert exported.stdout.encode() == operator_bytes
            mismatch = run(source=select + f"export_operator_sha={'f' * 64}\nexport_platform_operator\n")
            assert mismatch.returncode != 0
            assert "differs from the requested export digest" in mismatch.stderr
            assert mismatch.stdout == ""
        else:
            assert exported.returncode != 0
            assert "independently admitted" in exported.stderr
            assert exported.stdout == ""


@pytest.mark.parametrize("repository", ["ElevenID/marty-ui", "ElevenID/application"])
@pytest.mark.skipif(shutil.which("jq") is None, reason="requires jq for actual bootstrap JSON policy")
@pytest.mark.parametrize("field,value", [
    ("channel", "stable"), ("generation", 0), ("generation", True),
    ("repository", "attacker/marty-ui"), ("admission_sha256", "bad"),
    ("expires_at", 1), ("issued_at", 9999999999), ("expires_at", 9999999999),
])
def test_actual_bootstrap_channel_policy_rejects_stale_or_wrong_metadata(field, value, repository):
    source = SCRIPT.read_text()
    match = re.search(r'--arg channel "\$channel" --arg repository "\$repo" \'([^\']*)\' "\$stage/channel.json"', source, re.S)
    assert match
    record = dict(schema="elevenid.installer-channel/v1", repository=repository,
                  channel="nightly", generation=1, admission_sha256="a" * 64,
                  issued_at=int(time.time()) - 60, expires_at=int(time.time()) + 300)
    command = ["jq", "-e", "--arg", "channel", "nightly", "--arg", "repository", repository, match[1]]
    def check():
        return subprocess.run(command, input=json.dumps(record), text=True,
                              capture_output=True, timeout=10).returncode
    assert check() == 0
    record[field] = value
    assert check() != 0


@pytest.mark.parametrize("channel,version,accepted", [
    ("nightly", "v1.2.3-nightly.20261025.1", True),
    ("stable", "v1.2.3", True),
    ("nightly", "v1.2.3", False),
    ("stable", "v1.2.3-nightly.20261025.1", False),
])
def test_actual_bootstrap_tier_refusal(channel, version, accepted):
    checks = "\n".join(line for line in SCRIPT.read_text().splitlines()
                       if 'case "$channel:$version"' in line)
    assert checks.count("case ") == 2
    result = run(source=f'''fail() {{ exit 1; }}
channel='{channel}'
version='{version}'
{checks}
''')
    assert (result.returncode == 0) == accepted

@pytest.mark.skipif(os.name != "posix" or shutil.which("jq") is None, reason="actual Linux shell and jq routing")
@pytest.mark.parametrize("repository", ["ElevenID/marty-ui", "ElevenID/application"])
@pytest.mark.parametrize("change,accepted", [
    ("none", True), ("pointer-race", False), ("digest", False), ("generation", False),
    ("channel", False), ("extra", False), ("boolean-generation", False),
    ("unsafe-integer", False), ("url", False), ("repository", False),
])
def test_channel_pointer_resolves_immutable_metadata_and_refuses_races(tmp_path, change, accepted, repository):
    source=SCRIPT.read_text()
    route_helpers = source[source.index("    resolve_application_route() {"):source.index("    verify() {")]
    helpers = route_helpers + source[source.index("    select_channel() {"):source.index('    if [ -z "$version" ]; then')]
    (tmp_path / "route").write_text(json.dumps(dict(
        id=1140864197, node_id="R_kgDORAA0xQ", full_name="ElevenID/application")))
    channel=json.dumps(dict(generation=7)).encode()
    pointer=dict(schema="elevenid.installer-channel-pointer/v1", repository=repository,
                 channel="nightly", generation=7, record_sha256=hashlib.sha256(channel).hexdigest())
    if change=="digest": pointer["record_sha256"]="0"*64
    if change=="generation": pointer["generation"]=8
    if change=="channel": pointer["channel"]="stable"
    if change=="repository": pointer["repository"]="ElevenID/website"
    if change=="extra": pointer["extra"]=True
    if change=="boolean-generation": pointer["generation"]=True
    if change=="unsafe-integer": pointer["generation"]=9007199254740992
    if change=="url": pointer["generation"]="https://attacker.invalid"
    raw=json.dumps(pointer).encode()
    (tmp_path/"pointer").write_bytes(raw)
    (tmp_path/"pointer-again").write_bytes(raw+b" " if change=="pointer-race" else raw)
    (tmp_path/"record").write_bytes(channel)
    stage=tmp_path/"stage"; stage.mkdir()
    q=shlex.quote
    script=f'''set -eu
stage={q(str(stage))}
fixtures={q(str(tmp_path))}
jq={q(shutil.which("jq"))}
channel=nightly
repo=ElevenID/marty-ui
base=https://github.com/ElevenID/marty-ui/releases/download
count=0
fail() {{ echo "$*" >&2; exit 1; }}
digest() {{ sha256sum < "$1" | cut -d ' ' -f 1; }}
fetch() {{
  if [ "$1" = https://api.github.com/repositories/1140864197 ]; then
    cp "$fixtures/route" "$2"
    return
  fi
  [ "$1" = "https://api.github.com/repositories/1140864197/contents/nightly.json?ref=installer-channel" ] || exit 90
  [ "$4" = "application/vnd.github.raw+json" ] || exit 91
  count=$((count+1))
  if [ "$count" = 1 ]; then cp "$fixtures/pointer" "$2"; else cp "$fixtures/pointer-again" "$2"; fi
}}
signed_download() {{
  echo "$1"
  cp "$fixtures/record" "$2"
}}
{helpers}
select_channel
recheck_channel_pointer
'''
    result=run(source=script)
    assert (result.returncode==0)==accepted, result.stderr
    if accepted:
        assert result.stdout.strip() == ("https://github.com/ElevenID/application/releases/download/"
                                         "installer-channel-nightly-7/installer-channel.json")
    if change=="pointer-race": assert "Channel changed during download" in result.stderr


@pytest.mark.skipif(os.name != "posix" or shutil.which("jq") is None, reason="actual Linux shell and jq routing")
@pytest.mark.parametrize("repository", ["ElevenID/marty-ui", "ElevenID/application"])
@pytest.mark.parametrize("selection", ["channel", "version"])
@pytest.mark.parametrize("mixed_signer", [False, True])
def test_application_selection_binds_admission_and_operator_to_one_signer(tmp_path, repository, selection, mixed_signer):
    source = SCRIPT.read_text()
    flow = source.split("    recheck_channel_pointer() {", 1)[1].split('    chmod 700 "$stage/marty-deploy"', 1)[0]
    flow = flow.split("    if [ -z \"$version\" ]; then", 1)[1]
    flow = '    if [ -z "$version" ]; then' + flow
    signer_policy = source[source.index("    require_application_signer() {"):source.index("    verify() {")]
    operator = b"fixture operator"
    (tmp_path / "operator").write_bytes(operator)
    source_sha = "a" * 40
    admission_repository = repository
    if mixed_signer:
        admission_repository = ("ElevenID/website" if selection == "version" else
                                "ElevenID/application" if repository == "ElevenID/marty-ui" else "ElevenID/marty-ui")
    admission = json.dumps(dict(schema="elevenid.installer-admission/v1", repository=admission_repository,
        source_sha=source_sha, promotion_source_sha="b" * 40, release_tag="v1.2.3", platform="linux/amd64",
        status="accepted", operator_sha256=hashlib.sha256(operator).hexdigest(), inventory_sha256="c" * 64,
        promotion_run_id=11, promotion_run_attempt=1, build_run_id=22, build_run_attempt=1)).encode()
    (tmp_path / "admission").write_bytes(admission)
    stamp = int(time.time())
    (tmp_path / "channel").write_text(json.dumps(dict(schema="elevenid.installer-channel/v1", repository=repository,
        source_sha=source_sha, promotion_source_sha="d" * 40, release_tag="v1.2.3", channel="stable",
        generation=1, admission_sha256=hashlib.sha256(admission).hexdigest(), promotion_run_id=12,
        promotion_run_attempt=1, issued_at=stamp - 60, expires_at=stamp + 300)))
    stage = tmp_path / "stage"
    stage.mkdir()
    q = shlex.quote
    script = f"""set -eu
stage={q(str(stage))}
fixtures={q(str(tmp_path))}
jq={q(shutil.which("jq"))}
expected={q(repository)}
channel=stable
version={"v1.2.3" if selection == "version" else ""}
repo=
platform=linux/amd64
operator_asset=marty-deploy-linux-amd64
fail() {{ echo "$*" >&2; exit 1; }}
digest() {{ sha256sum < "$1" | cut -d ' ' -f 1; }}
resolve_application_route() {{
    application_route=ElevenID/application
    application_base=https://github.com/ElevenID/application/releases/download
}}
{signer_policy}
select_channel() {{
    repo=$expected
    resolve_application_route
    base=$application_base
    cp "$fixtures/channel" "$stage/channel.json"
}}
recheck_channel_pointer() {{ echo checked-pointer; }}
run_field() {{ "$jq" -er --arg key "$2" '.[$key]' "$1"; }}
signed_download() {{
    case "$1" in
        https://github.com/ElevenID/application/releases/download/installer-admission-v1.2.3/installer-admission.json) cp "$fixtures/admission" "$2" ;;
        https://github.com/ElevenID/application/releases/download/v1.2.3/marty-deploy-linux-amd64) cp "$fixtures/operator" "$2" ;;
        *) exit 91 ;;
    esac
}}
verify() {{
    [ "$6" = "$expected" ] || exit 92
    printf '%s:%s:%s\\n' "${{1##*/}}" "$2" "$6"
}}
{flow}
"""
    result = run(source=script)
    if mixed_signer:
        assert result.returncode != 0
        assert "marty-deploy:" not in result.stdout and "checked-pointer" not in result.stdout
    else:
        assert result.returncode == 0, result.stderr
        expected = [f"admission.json:installer-promote.yml:{repository}", f"marty-deploy:cd.yml:{repository}"]
        if selection == "channel":
            expected = [f"channel.json:installer-promote.yml:{repository}", *expected, "checked-pointer"]
        assert result.stdout.splitlines() == expected


def test_version_admission_uses_separate_metadata_release_without_changing_payload_location():
    source=SCRIPT.read_text()
    line=next(line for line in source.splitlines() if 'signed_download "$base/installer-admission-' in line)
    result=run(source='''base=https://github.com/ElevenID/marty-ui/releases/download
version=v1.2.3
stage=/private/stage
signed_download() { printf '%s\\n' "$1"; }
'''+line)
    assert result.returncode==0
    assert result.stdout.strip()=="https://github.com/ElevenID/marty-ui/releases/download/installer-admission-v1.2.3/installer-admission.json"
    payload_line=next(line for line in source.splitlines()
                      if 'signed_download "$base/$version/$operator_asset"' in line)
    result=run(source='''base=https://github.com/ElevenID/marty-ui/releases/download
version=v1.2.3
stage=/private/stage
operator_asset=marty-deploy-linux-amd64
signed_download() { printf '%s\\n' "$1"; }
'''+payload_line)
    assert result.returncode==0
    assert result.stdout.strip()=="https://github.com/ElevenID/marty-ui/releases/download/v1.2.3/marty-deploy-linux-amd64"
    legacy = source.split("    select_channel() {", 1)[1]
    assert legacy.index('        recheck_channel_pointer\n') < legacy.index('    chmod 700 "$stage/marty-deploy"')
