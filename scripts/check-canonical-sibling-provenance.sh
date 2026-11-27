#!/usr/bin/env bash
set -euo pipefail

# Checks provenance of the canonical catbird-mls core dependency.
# Verifies the exact locked Cargo.lock hash, toolchain, resolved features,
# and either the immutable sibling repository or immutable Git dependency.
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
manifest="$repo_root/scripts/canonical-sibling-provenance.env"

if [[ $# -ne 0 ]]; then
  printf 'usage: %s\n' "$0" >&2
  exit 2
fi
for required in Cargo.toml Cargo.lock scripts/canonical-sibling-provenance.env; do
  [[ -f "$repo_root/$required" ]] || { printf 'missing provenance input: %s\n' "$required" >&2; exit 1; }
done
manifest_value() {
  local key=$1 value
  value=$(awk -F= -v key="$key" '$1 == key { print substr($0, index($0, "=") + 1); exit }' "$manifest")
  [[ -n "$value" ]] || { printf 'missing provenance value: %s\n' "$key" >&2; exit 1; }
  printf '%s' "$value"
}
manifest_value_optional() {
  local key=$1 fallback=$2 value
  value=$(awk -F= -v key="$key" '$1 == key { print substr($0, index($0, "=") + 1); exit }' "$manifest")
  if [[ -n "$value" ]]; then printf '%s' "$value"; else printf '%s' "$fallback"; fi
}
expected_features=$(manifest_value CATBIRD_MLS_FEATURES_JSON)
expected_lock=$(manifest_value BIR_DAEMON_LOCK_SHA256)
expected_toolchain=$(manifest_value RUST_TOOLCHAIN)
# cargo may be selected by rustup while PATH selects an unrelated rustc shim.
export RUSTC RUSTDOC
RUSTC=$(rustup which --toolchain "$expected_toolchain" rustc)
RUSTDOC=$(rustup which --toolchain "$expected_toolchain" rustdoc)
compiler_version=$("$RUSTC" --version | awk '{print $2}')
[[ "$compiler_version" == "$expected_toolchain" ]] || { echo "Unexpected rustc $compiler_version" >&2; exit 1; }
actual_lock=$(shasum -a 256 "$repo_root/Cargo.lock" | awk '{print $1}')
if [[ "$actual_lock" != "$expected_lock" ]]; then
  printf 'Cargo.lock provenance mismatch: expected %s, got %s\n' "$expected_lock" "$actual_lock" >&2
  exit 1
fi
# Retain diagnostic inputs in a private temporary directory; do not remove user
# files or mutate any repository while verifying provenance.
receipt_dir=$(mktemp -d "${TMPDIR:-/tmp}/bird-provenance.XXXXXX")
trap 'rm -rf "$receipt_dir"' EXIT
metadata="$receipt_dir/metadata.json"
if ! CMAKE_POLICY_VERSION_MINIMUM=3.5 rustup run "$expected_toolchain" cargo metadata \
  --manifest-path "$repo_root/Cargo.toml" --format-version 1 --locked > "$metadata" 2>"$receipt_dir/metadata.stderr"; then
  printf 'locked Cargo metadata failed; refusing unverified dependency provenance (%s)\n' "$receipt_dir" >&2
  cat "$receipt_dir/metadata.stderr" >&2
  exit 1
fi

jq -e --argjson expected_features "$expected_features" '
  [.packages[] | select(.name == "catbird_mls")] as $packages |
  if ($packages | length) != 1 then error("expected exactly one catbird_mls package") else
    $packages[0] as $package |
    [.resolve.nodes[] | select(.id == $package.id)] as $nodes |
    if ($nodes | length) != 1 then error("missing resolved catbird_mls feature node") else
      if ($nodes[0].features | sort) != ($expected_features | sort) then
        error("catbird_mls resolved feature set changed")
      else true end
    end
  end
' "$metadata" >/dev/null

# Check the packages Cargo actually selected, including subcrates with a
# separate manifest under the same pinned sibling repository.
verify_package() {
  local name=$1 prefix=$2 sibling_dir=$3 manifest_path=$4
  local commit repository root source resolved_manifest actual tree expected_tree edits ancestor gitdir
  commit=$(manifest_value "${prefix}_COMMIT")
  repository=$(manifest_value "${prefix}_REPOSITORY")
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "Invalid immutable revision for $name" >&2; return 1; }
  resolved_manifest=$(jq -er --arg name "$name" '
    [.packages[] | select(.name == $name)] |
    if length == 1 then .[0].manifest_path else error("ambiguous or missing " + $name) end
  ' "$metadata")
  source=$(jq -er --arg name "$name" '.packages[] | select(.name == $name) | .source // "path"' "$metadata")
  if [[ "$source" != "path" ]]; then
    [[ "$source" == "git+$repository?rev=$commit#$commit" ]] || {
      echo "Unexpected locked source for $name: $source" >&2
      return 1
    }
  else
    root=$(cd "$repo_root/$sibling_dir" && pwd -P)
    [[ "$(cd "$(dirname "$resolved_manifest")" && pwd -P)/$(basename "$resolved_manifest")" == "$root/$manifest_path" ]] || {
      echo "Unexpected resolved manifest for $name: $resolved_manifest" >&2
      return 1
    }
    if [[ -d "$root/.jj" ]]; then
      # Snapshot before inspecting a jj working copy. Empty working commits are
      # workspace-specific. Verify the sealed ancestor and the current tree.
      gitdir=$(cd "$root" && jj git root)
      actual=$(cd "$root" && jj log --no-graph -r '@' -T commit_id)
      ancestor=$(cd "$root" && jj log --no-graph -r "$commit & ::@" -T commit_id)
      [[ "$ancestor" == "$commit" ]] || { echo "Missing sealed revision for $name" >&2; return 1; }
      edits=$(cd "$root" && jj diff --summary -r '@')
      if [[ -n "$edits" ]]; then
        echo "Modified sources for $name at $root" >&2
        return 1
      fi
    else
      gitdir=$(git -C "$root" rev-parse --absolute-git-dir)
      actual=$(git -C "$root" rev-parse HEAD)
      [[ "$actual" == "$commit" ]] || { echo "$name resolved $actual, expected $commit" >&2; return 1; }
      edits=$(git -C "$root" status --porcelain --untracked-files=all)
      if [[ -n "$edits" ]]; then
        echo "Modified sources for $name at $root" >&2
        return 1
      fi
    fi
    tree=$(git --git-dir="$gitdir" rev-parse "$actual^{tree}")
    expected_tree=$(manifest_value "${prefix}_TREE")
    [[ "$tree" == "$expected_tree" ]] || { echo "Unexpected source tree for $name at $actual" >&2; return 1; }
  fi
  printf 'Verified %s %s (%s)\n' "$name" "$commit" "$resolved_manifest"
}
verify_package catbird_mls CATBIRD_MLS "$(manifest_value_optional CATBIRD_MLS_SIBLING_DIR ../catbird-mls)" Cargo.toml
verify_package petrel PETREL ../Petrel rust/petrel/Cargo.toml
verify_package petrel-core PETREL ../Petrel rust/petrel-core/Cargo.toml
verify_package petrel-api PETREL ../Petrel rust/petrel-api/Cargo.toml
verify_package petrel-spaces PETREL ../Petrel rust/petrel-spaces/Cargo.toml
verify_package petrel-catbird PETREL_CATBIRD ../PetrelCatbird rust/petrel-catbird/Cargo.toml
verify_package atproto-spaces CATBIRD_ATPROTO ../catbird-atproto atproto-spaces/Cargo.toml
verify_package labyrinth LABYRINTH ../labyrinth Cargo.toml
verify_package labyrinth-protocol LABYRINTH ../labyrinth labyrinth-protocol/Cargo.toml
printf 'Verified lock %s, features %s and toolchain %s\n' "$actual_lock" "$expected_features" "$expected_toolchain"
