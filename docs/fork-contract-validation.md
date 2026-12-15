# Fork contract validation

The consumer and transport changes form one release unit. Runtime source changes
are in dae, outbound, the quic-go fork's integration branch, and the
`olicesx/utls` fork; qpack does not need a version change for these repairs.

## Contracts

- TUIC serializes dial attempts, but callers can cancel while waiting for the
  client ring. A cancelled attempt must not create a UDP association or continue
  failover.
- Local destination validation errors do not retire a shared TUIC client. A
  genuine client retirement publishes `TransportDone` immediately and prevents
  further association writes. The existing physical-close grace period remains.
- `OwnedEarlyConn` closes its caller-owned packet connection on both explicit
  close and natural QUIC shutdown. These paths share one `sync.Once`; a request's
  cancellation is not a shared session shutdown.
- `TransportLifecycle` describes logical lifetime, not deadline behavior.
  `netproxy.WriteDeadlineBehavior` separately declares association-closing write
  deadlines. An adapter delegating `SetWriteDeadline` must preserve that behavior
  declaration; an adapter providing its own deadline semantics declares its own
  behavior.
- A polling `ReadFrom` whose buffer cannot hold the datagram returns a typed
  drop whose cause is `io.ErrShortBuffer`, never a truncated copy. dae
  classifies it as a datagram drop and keeps the session; its UDP fallback
  read loop reads with a max-size buffer from then on. Receive loops that
  multiplex other traffic (hysteria2 obfs, udphop) read on after that drop
  instead of surfacing it to quic-go.
- `netproxy.ReadBufferer` is how dae decides that inner reads may be batched.
  The count is layer-local: an implementation reports only bytes its own next
  `Read` can return without waiting. A framing layer (AEAD chunks,
  length-prefixed records, protocol frames) must not add bytes merely buffered
  by a lower conn, because they can be a partial next frame; a transparent
  wrapper may delegate to the lower conn only after the handshake or header it
  owns has drained and while no `Read` holds its state. A positive count from
  the outer `ReadBufferer` therefore means its next `Read` returns without
  waiting.
- A QUIC connection that never receives a DATAGRAM frame never allocates the
  DATAGRAM receive ring. The first `HandleDatagramFrame` allocates it, under
  the receive mutex and before the length admission check. FIFO delivery, the
  drop-when-full limit of 512 queued datagrams, and the blocking and timeout
  behavior of `Add` are unchanged.
- The anytls coalescer keeps at most 4 KiB between write bursts. A buffer grown
  for a larger burst returns to a `sync.Pool` once its flush completes, on
  every flush path including the self-flush past the hard limit and a flush
  refused by an expired deadline. Flush points and error reporting are
  unchanged.
- A TLS connection blocked in `Read` does not pin a record-sized `rawInput`
  buffer or its handshake buffer. `crypto/tls` does so through the overlay in
  `scripts/go-patches/`, uTLS through the `olicesx/utls` fork: `rawInput` is a
  `*bytes.Buffer`, nil while nothing is buffered, and is pooled before the
  connection blocks.
- XTLS Vision locates `rawInput` on its TLS connection in either layout, the
  `bytes.Buffer` value of Go 1.27 and upstream uTLS included, and resolves the
  buffer each time it drains it: the pooled layout re-points the field on every
  record read, so the buffer captured at `NewConn` is empty by the
  `commandPaddingDirect` handoff while the raw bytes that followed the direct
  frame sit in the connection's current one. A `*bytes.Buffer` is loaded as an
  `unsafe.Pointer` so the garbage collector still sees it, and nil means there
  is no raw input to drain. The E2E test
  `TestE2EVlessVisionDirectHandoffDrainsPooledRawInput` coalesces the direct
  frame and the first raw record with `TCP_CORK`; this gate runs it for both
  layouts.

## Test the working copies together

The local module graph selects the synchronized quic-go and outbound revisions.
Those revisions are local-only until their commits are published, so a clean
remote checkout cannot fetch these pseudo-versions yet. Testing outbound alone,
or testing dae against a previous remote pin, does not validate the changed pair.
Use a temporary modfile from the dae directory when exercising the working copies:

```bash
validation_dir="$(mktemp -d)"
cp go.mod "$validation_dir/go.mod"
cp go.sum "$validation_dir/go.sum"
go mod edit -modfile="$validation_dir/go.mod" \
  -replace="github.com/daeuniverse/outbound=$(realpath ../outbound)" \
  -replace="github.com/olicesx/quic-go=$(realpath ../quic-go)"
export GOFLAGS="-modfile=$validation_dir/go.mod"
export GOWORK=off

go list -m -json github.com/daeuniverse/outbound github.com/olicesx/quic-go

go test -mod=readonly -short -tags dae_stub_ebpf ./...
go test -mod=readonly -race -short -tags dae_stub_ebpf \
  ./control/... ./component/... ./cmd/...
go test -mod=readonly -race -short \
  github.com/daeuniverse/outbound/... \
  github.com/olicesx/quic-go \
  github.com/olicesx/quic-go/http3 \
  github.com/olicesx/qpack

go vet ./...
```

Real-datapath vet requires existing generated eBPF objects, or generation with
the repository toolchain. Run both fork's own tests and race suites from their
working directories as well, without the dae-specific `GOFLAGS` override:

```bash
(
  cd "$(realpath ../outbound)"
  env -u GOFLAGS -u GOWORK go test -mod=readonly -race ./...
)
(
  cd "$(realpath ../quic-go)"
  env -u GOFLAGS -u GOWORK go test -mod=readonly -race ./...
)
```

Once finished, unset `GOFLAGS` and `GOWORK` and remove the temporary validation
directory.

Run `golangci-lint run --timeout=10m --build-tags=dae_stub_ebpf` against the final
remote pin, using a linter built with Go 1.27 or later: the Go 1.27 standard library
contains generic methods, which a linter built with an older toolchain cannot
type-check. For lint before publication,
use an isolated copy with the local replacement in its main go.mod: linter
package loaders do not necessarily propagate an external `-modfile` correctly.

## Local synchronization and release ordering

1. Advance the local quic-go pin to the reviewed quic-go revision.
2. Advance outbound's require/replace and checksums to that quic-go revision.
3. Advance dae's direct requires, replacements, and checksums to the synchronized
   outbound and quic-go revisions.
4. Validate both forks with the modified consumer together.
5. Publish the reviewed outbound and quic-go revisions through the normal release
   process, then confirm the same pseudo-versions are fetchable from the remote
   module proxy before release.
6. Rerun both the consumer-graph and standalone-fork CI gates at the final pins.

The new consumer references `netproxy.WriteDeadlineClosesSession`, so it must not
be released with an older outbound pin lacking that helper. Local pseudo-pins are
for this synchronized workspace only; a release must not rely on local paths,
local module caches, or unpublished commits.

## CI coverage

`Fork Regression` runs dependency package tests from dae's module graph as well
as the existing exact-revision standalone fork tests. The two gates answer
different questions: compatibility of the deployed combination and correctness
of each fork under its own declared dependencies.

QPACK interoperability tests require a Git submodule corpus unavailable in its
module zip. Keep those in the standalone gate, which initializes the submodule;
select the QPACK root package in the consumer gate.

`Go Unit Test` runs `make check-go-patches` whenever `go.mod`, `go.sum`, Go
sources, the overlay script, or the patches change. It vets and tests the
patched `crypto/tls` packages, then the whole outbound module under the same
overlay, and fails if a patch no longer applies to the toolchain. Unit tests
run unpatched and cannot see a layout change inside `crypto/tls`: when
`rawInput` became a `*bytes.Buffer`, XTLS Vision dialed nothing in the overlay
build while every unpatched test stayed green. Code that reflects into the
package is validated by this gate, not by the unpatched suites.
