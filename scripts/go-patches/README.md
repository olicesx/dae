# Standard-library patches

Patches for the Go standard library that dae needs before the toolchain ships
them. They are applied to the dae binary at build time through
`go build -overlay`; the toolchain itself is untouched, so CI, Docker and
local builds all stay on the official Go.

## Layout

- `go<family>/*.patch` — unified diffs against the Go source tree (paths start
  with `src/`). The directory names the toolchain family they apply to
  (`go1.27`). Keep upstream patches verbatim, header included, and name them
  `NNNN-<subject>.patch`.
- `scripts/go-stdlib-overlay.sh` — copies the touched `GOROOT/src` directories
  into `build/.go-overlay/` (a dot directory, so `go list ./...` never sees a
  copy of a standard-library package), applies the patches and writes the
  overlay file.
  The Makefile passes it to `go build` for the `dae` target only.

## Rules

- A patch that does not apply fails the build. Refresh it against the new
  toolchain or drop it; never let the build continue without it.
- A toolchain outside every patched family builds without an overlay and says
  so on stderr. When Go ships a change upstream, delete the directory.
- `make check-go-patches` vets the patched packages, runs their own tests
  against the patched source (minus the tests that need the network:
  `TestBogoSuite` downloads BoringSSL, two others dial www.google.com), and
  runs the `gopatches` tests here, which pin the
  behavior dae needs from each patch. CI runs it in the unit-test job.
- `patch` and `python3` are build requirements, like clang and llvm-strip.

## Current patches

### go1.27

- `0001-crypto-tls-don-t-pin-record-sized-buffers-while-blocked-in-Read.patch`
  — golang/go commit 0d1836382fd04a3cdfb967cc2ee3bba0cc7661ab (Fixes #47672,
  updates #81348). A `tls.Conn` that has received a full-size record keeps a
  record-sized `rawInput` buffer for the life of the connection. Every idle
  proxied TLS connection in dae paid about 40 KiB for a buffer holding no
  data; with the patch the buffer is pooled before the read blocks. Shipped in
  Go 1.28; remove this directory once the toolchain moves to 1.28.
