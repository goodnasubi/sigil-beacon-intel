#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
root=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pin=$(<SIGIL_COMMIT)
if [[ ! $pin =~ ^[a-f0-9]{40}$ ]]; then
  echo "SIGIL_COMMIT の形式が不正です" >&2
  exit 1
fi

if [[ -n ${SIGIL_BIN:-} ]]; then
  sigil=$(realpath "$SIGIL_BIN")
else
  src=$(realpath "${SIGIL_SRC:-../sigil}")
  if [[ $(git -C "$src" rev-parse HEAD) != "$pin" ||
        -n $(git -C "$src" status --porcelain --untracked-files=no) ]]; then
    echo "SIGIL_SRC に SIGIL_COMMIT と一致する未変更のチェックアウトが必要です" >&2
    exit 1
  fi
  cargo build --locked --manifest-path "$src/Cargo.toml" --target-dir "$src/target" --bin sigil
  sigil="$src/target/debug/sigil"
fi

cd "$root/sigil"
files=(beacon/{core,jsonutil,network,utc}.sigil beacontest/*.sigil)
"$sigil" fmt --check "${files[@]}"
"$sigil" check --root . "${files[@]}"

expect_zero() {
  local name=$1 output
  shift
  if ! output=$(timeout 300 "$@") || [[ $output != 0 ]]; then
    echo "$name が失敗しました。試験結果: $output" >&2
    exit 1
  fi
  echo "$name: 成功"
}

if [[ $# == 0 ]]; then
  set -- coretest verifiertest stage5test
fi
for name in "$@"; do
  test_module="beacontest/$name.sigil"
  expect_zero "$name 評価器" "$sigil" run --root . "$test_module" run
  "$sigil" build --root . "$test_module" run -o "$tmp/$name"
  expect_zero "$name ネイティブ" "$tmp/$name"
done
