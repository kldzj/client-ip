#!/usr/bin/env bash
# Installs the packed package into an empty project, as an app gets it from npm, and runs the smoke checks in smoke/ on
# one runtime. Without a tarball it packs the built package, so run `pnpm build` first.
set -euo pipefail

runtime="${1:?usage: scripts/smoke.sh <node|bun|deno|workerd> [tarball]}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scratch="${RUNNER_TEMP:-$HOME/.cache/client-ip}"
mkdir -p "$scratch"
dir="$(mktemp -d "$scratch/client-ip-smoke.XXXXXX")"
trap 'rm -rf "$dir"' EXIT

if [ -n "${2:-}" ]; then
  parent="$(cd "$(dirname "$2")" && pwd)"
  # pwd is / for a tarball at the root, and npm reads //x.tgz as a URL
  tarball="${parent%/}/$(basename "$2")"
else
  tarball="$dir/$(cd "$root" && npm pack --ignore-scripts --silent --pack-destination "$dir")"
fi

mkdir "$dir/app"
cd "$dir/app"
npm init -y > /dev/null
npm install --ignore-scripts --no-audit --no-fund --no-package-lock --loglevel=error "$tarball"
cp "$root/smoke/checks.mjs" "$root/smoke/script.mjs" "$root/smoke/script.cjs" .
export KLDZJ_CLIENT_IP_SMOKE=yes

case "$runtime" in
  node)
    node script.mjs yes
    node script.cjs yes
    ;;
  bun)
    bun script.mjs yes
    bun script.cjs yes
    ;;
  deno)
    # without --allow-env, or with --ignore-env, the library must read nothing and not throw; with it, it reads the variables
    deno run --no-prompt --no-lock --allow-net=127.0.0.1 script.mjs unset
    deno run --no-prompt --no-lock --allow-net=127.0.0.1 --ignore-env script.mjs unset
    deno run --no-prompt --no-lock --allow-net=127.0.0.1 --allow-env=KLDZJ_CLIENT_IP_SMOKE,KLDZJ_CLIENT_IP_SMOKE_UNSET,KLDZJ_CLIENT_IP_SMOKE_RANGES script.mjs yes
    ;;
  workerd)
    if [ ! -d "$root/smoke/workerd/node_modules" ]; then
      echo "Install the workerd harness first: pnpm install --frozen-lockfile --dir smoke/workerd" >&2
      exit 1
    fi
    node "$root/smoke/workerd/run.mjs" "$dir/app"
    ;;
  *)
    echo "unknown runtime $runtime: use node, bun, deno or workerd" >&2
    exit 1
    ;;
esac
