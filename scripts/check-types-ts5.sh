#!/usr/bin/env bash
# Compiles test-types/ against the packed package on TypeScript 5.2, the oldest supported, and 5.9: under nodenext,
# under bundler, and test-types/commonjs/ as a node10 CommonJS project without esModuleInterop and skipLibCheck, which
# resolves the package through `types` and `typesVersions`. Needs `pnpm build` first.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# the oldest supported TypeScript
ts52="${TS52_VERSION:-5.2}"
# the newest 5.9, the last 5.x line
ts59="${TS59_VERSION:-5.9.3}"
# the newest @types/node 22 that passes its own checks on TypeScript 5.2. skipLibCheck stays off so the package's own
# .d.ts files are checked, and that checks @types/node too.
types_node="${TYPES_NODE_VERSION:-22.20.7}"
# only the Node.js example imports the decoder; check it against the release the socket tests use
decoder=$(node -p "require(process.argv[1]).devDependencies['@kldzj/proxy-protocol']" "$root/package.json")

scratch="${RUNNER_TEMP:-$HOME/.cache/client-ip}"
mkdir -p "$scratch"
work="$(mktemp -d "$scratch/client-ip-ts5.XXXXXX")"
trap 'rm -rf "$work"' EXIT

tarball="$(cd "$root" && npm pack --ignore-scripts --silent --pack-destination "$work")"

installed() { node -p "require('./node_modules/$1/package.json').version"; }

checked=()
for typescript in "$ts52" "$ts59"; do
  mkdir "$work/ts-$typescript"
  cd "$work/ts-$typescript"
  npm init -y > /dev/null
  npm install --ignore-scripts --no-audit --no-fund --no-package-lock --loglevel=error \
    "$work/$tarball" "typescript@$typescript" "@types/node@$types_node" "@kldzj/proxy-protocol@$decoder"
  version="$(installed typescript)"
  echo "TypeScript $version, @types/node $(installed @types/node)"

  mkdir -p src/commonjs src/bundler
  cp "$root"/test-types/*.ts "$root"/test-types/*.cts "$root"/test-types/*.mts src/
  cp "$root"/test-types/commonjs/*.ts src/commonjs/
  cp "$root"/test-types/bundler/*.ts src/bundler/
  common=(--noEmit --strict --target es2022 --types node)
  echo "-- moduleResolution nodenext with exactOptionalPropertyTypes"
  npx --no-install tsc "${common[@]}" --module nodenext --moduleResolution nodenext --exactOptionalPropertyTypes src/*.ts src/*.cts src/*.mts
  echo "-- moduleResolution bundler"
  # module preserve came in 5.4, so esnext, which bundler accepts on 5.2 too
  npx --no-install tsc "${common[@]}" --module esnext --moduleResolution bundler src/esm.mts src/bundler/*.ts
  echo "-- module commonjs, without esModuleInterop and skipLibCheck"
  npx --no-install tsc "${common[@]}" --module commonjs --moduleResolution node10 \
    --esModuleInterop false --skipLibCheck false src/commonjs/*.ts
  checked+=("$version")
done
echo "ok: the package compiles on TypeScript ${checked[*]}"
