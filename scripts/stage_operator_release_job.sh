#!/usr/bin/env bash
# Prepare one native operator and its independently selected product receipt.
set -euo pipefail
umask 077

[[ $# == 0 && "$ROOT" == "$RUNNER_TEMP"/operator-release ]]
arch=amd64
target=x86_64-unknown-linux-musl
cosign_sha=424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa
cosign_size=145688404
gh_sha=62ccf747115ddc61237efffdde66a3c8f70ba249433dc64f70801089b59c59c8
gh_size=15031001
product_args=()
case "${PRODUCT_INVENTORY_MODE:-}" in
  installer)
    inventory=installer-inventory.json
    installer_subjects=(install.sh marty-deploy-linux-amd64)
    ;;
  product)
    inventory=operator-product-inventory.json
    installer_subjects=()
    product_args=(--product-inventory)
    ;;
  *) echo "Unsupported product inventory selection" >&2; exit 1 ;;
esac
[[ "$PRODUCT_REPOSITORY" == ElevenID/marty-ui || "$PRODUCT_REPOSITORY" == ElevenID/application ]]
version='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
[[ "$PLATFORM_TAG" =~ $version && "$PRODUCT_TAG" =~ $version ]]
[[ "$PRODUCT_SHA" =~ ^[a-f0-9]{40}$ && "$PRODUCT_INPUTS_SHA256" =~ ^[a-f0-9]{64}$ ]]
[[ "$PRODUCT_RUN" =~ ^[1-9][0-9]*$ && "$PRODUCT_ATTEMPT" =~ ^[1-9][0-9]*$ ]]

rustup toolchain install 1.95.0 --profile minimal --target "$target"
for retry_delay in 0 20 60 90; do
  sleep "$retry_delay"
  if sudo apt-get update -qq; then
    break
  fi
  if [[ "$retry_delay" == 90 ]]; then
    echo "Ubuntu package indexes did not converge" >&2
    exit 1
  fi
done
sudo apt-get install -y --no-install-recommends musl-tools cmake binutils
mkdir "$ROOT" "$ROOT/assets"
curl --fail --silent --show-error --location --retry 2 --proto '=https' --proto-redir '=https' \
  --max-time 180 --max-filesize "$cosign_size" --output "$ROOT/cosign" \
  "https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-linux-$arch"
test "$(stat -c %s "$ROOT/cosign")" = "$cosign_size"
printf '%s  %s\n' "$cosign_sha" "$ROOT/cosign" | sha256sum -c -
chmod 700 "$ROOT/cosign"
gh_member="gh_2.103.2_linux_$arch/bin/gh"
curl --fail --silent --show-error --location --retry 2 --proto '=https' --proto-redir '=https' \
  --max-time 120 --max-filesize "$gh_size" --output "$ROOT/gh.tar.gz" \
  "https://github.com/cli/cli/releases/download/v2.103.2/gh_2.103.2_linux_$arch.tar.gz"
test "$(stat -c %s "$ROOT/gh.tar.gz")" = "$gh_size"
printf '%s  %s\n' "$gh_sha" "$ROOT/gh.tar.gz" | sha256sum -c -
tar -xzf "$ROOT/gh.tar.gz" -C "$ROOT" "$gh_member"
mv "$ROOT/$gh_member" "$ROOT/gh"
chmod 700 "$ROOT/gh"
download_repository="$("$ROOT/gh" api repositories/1140864197 |
  python3 scripts/product_package_identity.py --producer-repository "$PRODUCT_REPOSITORY")"
test "$("$ROOT/gh" release view "$PRODUCT_TAG" --repo "$download_repository" --json isImmutable --jq .isImmutable)" = true
patterns=()
for subject in "$inventory" prepared-selfhost-bundle.zip prepared-selfhost-images.json "${installer_subjects[@]}"; do
  patterns+=(--pattern "$subject" --pattern "$subject.sigstore.json" --pattern "$subject.provenance.jsonl")
done
"$ROOT/gh" release download "$PRODUCT_TAG" --repo "$download_repository" --dir "$ROOT/assets" "${patterns[@]}"
python3 scripts/qualify_native_operator.py --directory "$ROOT/assets" --target-dir "$ROOT/target" \
  --cosign "$ROOT/cosign" --gh "$ROOT/gh" --producer-repository "$PRODUCT_REPOSITORY" \
  --tag "$PRODUCT_TAG" --source-sha "$PRODUCT_SHA" --run-id "$PRODUCT_RUN" --run-attempt "$PRODUCT_ATTEMPT" \
  --release-dir "$ROOT/subjects" --platform-source-sha "$GITHUB_SHA" --platform-tag "$PLATFORM_TAG" \
  --platform-run-id "$GITHUB_RUN_ID" --platform-run-attempt "$GITHUB_RUN_ATTEMPT" "${product_args[@]}"
printf '%s  %s\n' "$PRODUCT_INPUTS_SHA256" "$ROOT/subjects/operator-product-inputs.json" | sha256sum -c -
printf 'PRODUCT_INVENTORY_NAME=%s\n' "$inventory" >> "$GITHUB_ENV"
