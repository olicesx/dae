#!/usr/bin/env bash
# Apply the standard-library patches kept under scripts/go-patches/<go family>/
# to the dae build without forking the toolchain.
#
# Each directory names the toolchain family it targets ("go1.27") and holds
# unified diffs against the Go source tree (paths start with src/). This script
# copies the touched GOROOT source directories into build/.go-overlay/, applies
# the patches with patch(1) and writes build/.go-overlay/overlay.json, a
# `go build -overlay` file that maps only the changed files onto GOROOT.
#
# Failure modes are loud on purpose: a hunk that no longer applies fails the
# build instead of shipping a binary nobody can reproduce. A toolchain outside
# every family builds without an overlay and says so on stderr, so the day Go
# ships a change upstream the matching directory is simply deleted.
#
# Usage:
#   scripts/go-stdlib-overlay.sh           rebuild the overlay, print nothing
#   scripts/go-stdlib-overlay.sh --flag    print "-overlay=<path>" or nothing
#   scripts/go-stdlib-overlay.sh --check   rebuild, then vet and test the patched
#                                          packages (their own test suite, minus
#                                          TestBogoSuite), test the outbound
#                                          consumers under the same overlay, and
#                                          run the gopatches tests
set -euo pipefail

mode="${1:-}"
case "$mode" in ""|--flag|--check) ;; *)
  echo "usage: $0 [--flag|--check]" >&2
  exit 2
  ;;
esac

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
patch_root="$repo_root/scripts/go-patches"
# A dot directory: `go list ./...` (and so make fmt and the linters) must not
# see a copy of a standard-library package inside the module.
out_root="$repo_root/build/.go-overlay"

for tool in go patch python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "::error::go-stdlib-overlay: '$tool' is required to apply scripts/go-patches" >&2
    exit 1
  }
done

goversion="$(go env GOVERSION)"
# go1.27.4 -> go1.27; a development toolchain matches no family.
family="${goversion%.*}"
series_dir="$patch_root/$family"

rm -rf "$out_root"
if [ ! -d "$series_dir" ]; then
  if compgen -G "$patch_root/go*/*.patch" >/dev/null; then
    have="$(cd "$patch_root" && ls -d go* | paste -sd, -)"
    echo "go-stdlib-overlay: no standard-library patches for $goversion (patched families: $have); building without an overlay" >&2
  fi
  exit 0
fi
mkdir -p "$out_root/src" "$out_root/rejects"

goroot="$(go env GOROOT)"
# The copy mirrors GOROOT (…/src/<dir>) so the patches apply with -p1 as is.
root="$out_root/goroot"
# Directories the patches touch: "+++ b/src/<dir>/<file>".
dirs="$(grep -hE '^\+\+\+ b/src/' "$series_dir"/*.patch \
  | sed -E 's#^\+\+\+ b/src/(.*)/[^/]+.*$#\1#' | sort -u)"
[ -n "$dirs" ] || { echo "::error::go-stdlib-overlay: no src/ paths under $series_dir" >&2; exit 1; }

for dir in $dirs; do
  [ -d "$goroot/src/$dir" ] || { echo "::error::go-stdlib-overlay: $goroot/src/$dir does not exist in $goversion" >&2; exit 1; }
  mkdir -p "$(dirname "$root/src/$dir")"
  cp -r "$goroot/src/$dir" "$root/src/$dir"
done

for p in "$series_dir"/*.patch; do
  name="$(basename "$p" .patch)"
  rej="$out_root/rejects/$name.rej"
  if ! patch -d "$root" -p1 -N -s --no-backup-if-mismatch -r "$rej" < "$p"; then
    echo "::error::go-stdlib-overlay: $name does not apply to $goversion ($goroot). Refresh the patch against the new toolchain, or delete scripts/go-patches/$family once upstream carries the change." >&2
    [ -s "$rej" ] && sed 's/^/    /' "$rej" >&2
    exit 1
  fi
done

python3 - "$goroot" "$root" "$out_root/overlay.json" <<'PY'
import json
import os
import sys

# Only the --flag mode writes to stdout, and only the flag; the summary
# goes to stderr.
goroot, root, out = sys.argv[1:4]
replace = {}
for root_dir, _, files in os.walk(os.path.join(root, "src")):
    for name in files:
        patched = os.path.join(root_dir, name)
        rel = os.path.relpath(patched, root)
        original = os.path.join(goroot, rel)
        if os.path.exists(original) and not os.path.samefile(patched, original):
            with open(patched, "rb") as f_new, open(original, "rb") as f_old:
                if f_new.read() != f_old.read():
                    replace[original] = patched
with open(out, "w") as f:
    json.dump({"Replace": replace}, f, indent=1)
    f.write("\n")
print(
    "go-stdlib-overlay: applied "
    + str(len(replace))
    + " patched file(s): "
    + ", ".join(sorted(os.path.relpath(p, root) for p in replace.values())),
    file=sys.stderr,
)
PY

if [ "$mode" = "--flag" ]; then
  printf -- '-overlay=%s\n' "$out_root/overlay.json"
elif [ "$mode" = "--check" ]; then
  overlay="$out_root/overlay.json"
  pkgs="$(echo "$dirs")"
  echo "go-stdlib-overlay: checking $goversion patched packages: $pkgs"
  go vet -overlay "$overlay" $pkgs
  # TestBogoSuite downloads BoringSSL and runs its runner, and two tests dial
  # www.google.com: neither tells anything about this tree, and both make the
  # check depend on the network.
  go test -overlay "$overlay" -count=1 -timeout 20m \
    -skip '^TestBogoSuite$|^TestVerifyHostname$|^TestRealResumption$' $pkgs
  go test -overlay "$overlay" -count=1 -tags gopatches ./scripts/go-patches
  # The release binary ships the patched crypto/tls. Consumers that reach into
  # the package by reflection see the patched layout, not the toolchain's one,
  # while the fork regression job tests them unpatched: rawInput becoming a
  # *bytes.Buffer broke XTLS Vision under this overlay with every unpatched
  # test still green. Test them the way the binary is built.
  consumers="github.com/daeuniverse/outbound/..."
  echo "go-stdlib-overlay: checking patched-package consumers: $consumers"
  go test -overlay "$overlay" -mod=readonly -count=1 -short -timeout 20m $consumers
fi
