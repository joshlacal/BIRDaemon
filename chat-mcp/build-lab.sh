#!/bin/sh
# Builds chat-lab and the mls-ds server it runs. Needs mls-ds and BIRDaemon's
# other sibling repositories beside BIRDaemon/.
set -eu
here=$(cd "$(dirname "$0")" && pwd -P)
mls_ds=$(cd "$here/../../mls-ds" && pwd -P)
export CMAKE_POLICY_VERSION_MINIMUM=3.5
# Unoptimized crypto makes one message take seconds on a busy machine.
export CARGO_PROFILE_DEV_OPT_LEVEL=1
cargo build --manifest-path "$mls_ds/server/Cargo.toml" --features test-support \
  --bin clean_slate_federation_fixture
# mls-ds's shared test support looks for the server beside the crate that uses it.
mkdir -p "$here/target/debug"
ln -sf "$mls_ds/target/debug/clean_slate_federation_fixture" \
  "$here/target/debug/clean_slate_federation_fixture"
cargo build --manifest-path "$here/lab/Cargo.toml" --locked
echo "Built $here/lab/target/debug/chat-lab"
