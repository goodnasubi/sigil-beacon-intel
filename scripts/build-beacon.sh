#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
if [[ $# != 1 ]]; then
  echo "usage: scripts/build-beacon.sh OUTPUT" >&2
  exit 2
fi
output=$(realpath -m -- "$1")
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

sigil_pin=$(<"$root/SIGIL_COMMIT")
herald_pin=$(<"$root/HERALD_COMMIT")
[[ $sigil_pin =~ ^[0-9a-f]{40}$ && $herald_pin =~ ^[0-9a-f]{40}$ ]]

if [[ -n ${SIGIL_BIN:-} ]]; then
  sigil=$(realpath "$SIGIL_BIN")
else
  sigil_src=$(realpath "${SIGIL_SRC:-$root/../sigil}")
  if [[ $(git -C "$sigil_src" rev-parse HEAD) != "$sigil_pin" ||
        -n $(git -C "$sigil_src" status --porcelain --untracked-files=no) ]]; then
    echo "SIGIL_SRC must be a clean checkout of SIGIL_COMMIT" >&2
    exit 1
  fi
  cargo build --locked --manifest-path "$sigil_src/Cargo.toml" --target-dir "$sigil_src/target" --bin sigil
  sigil="$sigil_src/target/debug/sigil"
fi

if [[ -n ${HERALD_SRC:-} ]]; then
  herald=$(realpath "$HERALD_SRC")
else
  herald="$scratch/herald"
  git init -q "$herald"
  git -C "$herald" fetch -q --depth 1 https://github.com/goodnasubi/sigil-herald-queue.git "$herald_pin"
fi

project="$scratch/project"
mkdir "$project"
cp -R "$root/sigil/beacon" "$project/"
git -C "$herald" archive "$herald_pin" herald_client.sigil herald_wire.sigil |
  tar -xf - -C "$project"
cd "$project"
"$sigil" fmt --check beacon/*.sigil
"$sigil" check --root . beacon/cli.sigil
"$sigil" build --root . --raw-argv beacon/cli.sigil main -o "$output"
