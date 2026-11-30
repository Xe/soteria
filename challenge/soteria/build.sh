#!/usr/bin/env bash
# Build both typed guests with one opcode seed, then generate their host bindings.
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"
out="$root/target/wasm32-unknown-unknown/release"
gravity_rev=1b99ad6d18170b0cd4fe02088939ffccb7fbc22d
wasm_tools_version=1.263.0
tools="$root/target/tools/bin"

if [[ ! -x "$tools/gravity" ]] || [[ "$("$tools/gravity" --version)" != *"$gravity_rev"* ]]; then
  cargo install --git https://github.com/arcjet/gravity.git --rev "$gravity_rev" --locked --root "$root/target/tools" arcjet-gravity
fi
if [[ ! -x "$tools/wasm-tools" ]]; then
  if command -v wasm-tools >/dev/null && [[ "$(wasm-tools --version)" == "wasm-tools $wasm_tools_version" ]]; then
    wasm_tools="$(command -v wasm-tools)"
  else
    cargo install --locked --version "$wasm_tools_version" --root "$root/target/tools" wasm-tools
    wasm_tools="$tools/wasm-tools"
  fi
else
  wasm_tools="$tools/wasm-tools"
fi
[[ "$("$wasm_tools" --version)" == "wasm-tools $wasm_tools_version" ]]
# npm ci also verifies that the lockfile and pinned tooling agree.
npm ci --ignore-scripts --no-audit --no-fund
cargo build --locked --release -p soteria-client -p soteria-server --target wasm32-unknown-unknown
stage="$(mktemp -d "$root/target/soteria-assets.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/client" "$stage/server" "$stage/browser" "$stage/public"
for side in client server; do
  "$tools/gravity" "$out/soteria_$side.wasm" --world "soteria-$side" --package "$side" --gofmt --output "$stage/$side/bindings.go"
  "$wasm_tools" component new "$out/soteria_$side.wasm" -o "$stage/soteria_$side.component.wasm"
  "$wasm_tools" validate "$stage/soteria_$side.component.wasm"
done
node_modules/.bin/jco transpile "$stage/soteria_client.component.wasm" --name soteria --instantiation async --no-nodejs-compat --no-wasi-shim --base64-cutoff 0 -o "$stage/browser"
# Retain generated declarations and bindings for tests and browser bundling.
mkdir -p target/components
cp -R "$stage/browser/." target/components/
cp "$stage/"*.component.wasm target/components/
node_modules/.bin/jco transpile "$stage/soteria_server.component.wasm" --name server --instantiation async --no-nodejs-compat --no-wasi-shim --base64-cutoff 0 -o target/components/server
node_modules/.bin/esbuild challenge/soteria/js/main.js --bundle --minify --target=es2020 --format=esm --outfile="$stage/public/main.js" --log-level=warning
# jco retains an unreachable Node loader in its embedded runtime even with
# --no-nodejs-compat. Our explicit browser loader never calls that branch.
node_modules/.bin/esbuild challenge/soteria/js/worker.js --external:node:fs/promises --bundle --minify --target=es2020 --format=esm --outfile="$stage/public/worker.js" --log-level=warning
cp "$stage/browser/"*.wasm "$stage/public/"
for side in client server; do
  mkdir -p "challenge/soteria/internal/$side"
  cp "$stage/$side/"* "challenge/soteria/internal/$side/"
done
mkdir -p challenge/soteria/static/public
# Remove obsolete public artifacts only after generation has succeeded.
rm -f challenge/soteria/static/public/*
cp "$stage/public/"* challenge/soteria/static/public/
rm -f challenge/soteria/static/soteria_client.wasm challenge/soteria/static/soteria_server.wasm challenge/soteria/static/main.js challenge/soteria/static/worker.js

# The mobile classifier is an independent pinned dependency.
classifier_url="https://pkgs.techaro.lol/wasm/mobile_request_classifier.wasm"
classifier_sha256="30ca236715c6dda90efcd4d01a20e00d57ed364c422b0a8ff4fa0bfd685ac75b"
classifier="challenge/soteria/static/mobile_request_classifier.wasm"
sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
if [[ ! -f "$classifier" ]] || [[ "$(sha256 "$classifier")" != "$classifier_sha256" ]]; then
  curl -sSfL -o "$stage/classifier.wasm" "$classifier_url"
  [[ "$(sha256 "$stage/classifier.wasm")" == "$classifier_sha256" ]]
  cp "$stage/classifier.wasm" "$classifier"
fi
