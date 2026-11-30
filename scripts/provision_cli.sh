#!/usr/bin/env bash
# Install the pinned agent CLIs of configs/harness.lock.json from their
# official release artifacts (review S1-011, D-019).
#
#   scripts/provision_cli.sh               install any CLI that does not verify, then verify
#   scripts/provision_cli.sh --verify-only verify the installed files; write nothing anywhere
#
# Each CLI's `source` names one official artifact, its SHA-256, and the path of
# every pinned file inside it. The artifact is checked before use and every
# installed file against its pin. Idempotent: a CLI whose installed files
# already verify is left alone. The binaries are never run. No model calls.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$REPO/scripts/env.sh"
LOCK="$REPO/configs/harness.lock.json"
DOWNLOADS="$LWT_DATA_ROOT/cache/downloads"

VERIFY_ONLY=0
[ "${1:-}" = "--verify-only" ] && VERIFY_ONLY=1

sha_ok() { [ -f "$1" ] && [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]; }
die() { echo "provision_cli: $*" >&2; exit 1; }

lock() {  # lock: CLI names | lock CLI KEY...: one value | lock CLI files: "NAME SHA256 MEMBER" lines
  /usr/bin/python3 -I - "$LOCK" "$@" <<'PY'
import json, sys
clis = json.load(open(sys.argv[1]))["clis"]
args = sys.argv[2:]
if not args:
    print("\n".join(clis))
elif args[1:] == ["files"]:
    cli = clis[args[0]]
    for name, sha in cli["files"].items():
        print(name, sha, cli["source"]["members"][name])
else:
    value = clis[args[0]]
    for key in args[1:]:
        value = value[key]
    print(value)
PY
}

verify() {  # verify CLI: every pinned file is installed and matches its hash
  local dir files name sha
  # Runs inside `if`, where errexit is off: fail closed on any lookup error.
  dir="$LWT_DATA_ROOT/$(lock "$1" dir)" && files="$(lock "$1" files)" && [ -n "$files" ] || return 1
  while read -r name sha _; do
    sha_ok "$dir/$name" "$sha" || return 1
  done <<< "$files"
}

install() {  # install CLI: fetch and check the artifact, then install every pinned file from it
  local cli=$1 url sha format dir art files name fsha member
  files="$(lock "$cli" files)"
  url="$(lock "$cli" source url)"
  sha="$(lock "$cli" source sha256)"
  format="$(lock "$cli" source format)"
  dir="$LWT_DATA_ROOT/$(lock "$cli" dir)"
  art="$DOWNLOADS/$cli-$(lock "$cli" version)-$(basename "$url")"
  mkdir -p "$DOWNLOADS"
  if ! sha_ok "$art" "$sha"; then
    curl -fsSL --retry 3 -o "$art.part" "$url"
    sha_ok "$art.part" "$sha" || { rm -f "$art.part"; die "$cli: artifact hash mismatch for $url"; }
    mv "$art.part" "$art"
  fi
  rm -rf "$dir.part" && mkdir -p "$dir.part"
  while read -r name fsha member; do
    case "$format" in
      binary) cp "$art" "$dir.part/$name" ;;
      tar.gz) tar -xzf "$art" -O "$member" > "$dir.part/$name" ;;
      *) die "$cli: unknown artifact format $format" ;;
    esac
    sha_ok "$dir.part/$name" "$fsha" || die "$cli: $name from the artifact differs from its pin"
    chmod 555 "$dir.part/$name"
  done <<< "$files"
  rm -rf "$dir" && mv "$dir.part" "$dir"
}

CLIS="$(lock)"
[ -n "$CLIS" ] || die "no CLIs in $LOCK"
for cli in $CLIS; do
  if verify "$cli"; then
    echo "$cli $(lock "$cli" version): OK"
    continue
  fi
  [ "$VERIFY_ONLY" = 1 ] && die "$cli: installed files differ from the lock (run without --verify-only to install)"
  install "$cli"
  verify "$cli" || die "$cli: the installation does not verify"
  echo "$cli $(lock "$cli" version): installed from $(lock "$cli" source url)"
done
