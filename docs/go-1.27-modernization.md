# Go 1.27 modernization

Reference for the Go 1.27 toolchain pass on this tree. It records the toolchain
change, what the new module floor changes, the measured effect, the modernizer
pass that followed, and the decisions taken along the way. It supersedes the
toolchain statements in
[go-1.26-modernization.md](go-1.26-modernization.md).

Toolchain: `go1.27.4`, module directive `go 1.27.4`. The floor was raised from
`go 1.26.10`; `go1.27.3` carries the same `crypto/x509` release
(CVE-2026-111943) that set the previous floor.

Status: the toolchain change and the modernizer rewrites are both applied, in
separate commits. The toolchain commit only moves pins; the rewrite commits
carry the code changes described below.

## Toolchain pins

| Location | Pin |
| --- | --- |
| `go.mod` | `go 1.27.4` |
| `release.yml`, `prerelease.yml`, `seed-build.yml`, `kernel-test.yml`, `bpf-test.yml`, `ebpf-audit.yml`, `go-test.yml` | `setup-go` `1.27` |
| `lint.yml` | `setup-go` `"1.27.4"` |
| `fork-cross-repo.yml` | `setup-go` `"1.27.x"` |
| `Dockerfile` | `golang:1.27-bookworm` |
| Build guide | `golang >= 1.27.4` |

Go cache keys in the workflows moved from `1.26` to `1.27`. At the time of
writing `golang:1.27-bookworm` and `golang:1.27.4-bookworm` publish the same
manifest digest, so the floating tag satisfies the module floor without a
toolchain download.

### Developer environments

- `go` and `make fmt` follow the module. With the default `GOTOOLCHAIN=auto`,
  an older Go on `PATH` downloads and switches to `go1.27.4`, and `make fmt`
  is `go fmt ./...`, so it runs the gofmt of the selected toolchain.
- The pre-commit hooks do not. The `golangci-lint` hook is built from source
  with the Go on `PATH`, and the `gofmt` hook runs the `gofmt` on `PATH`.
  A linter built with Go 1.26 cannot type-check the Go 1.27 standard library and
  fails on `math/rand/v2` with `method must have no type parameters`. Keep Go
  1.27 or later on `PATH`, or use the official golangci-lint v2.14.0 binary,
  which is built with Go 1.27 and reports zero issues on this tree.
- `go fix` is the modernizer driver. The analyzer suite moved to
  `golang.org/x/tools/go/analysis/suite/fix`, so `modernize@latest` under
  `gopls` no longer exists; gopls v0.23.0 is the last release that still builds
  the standalone command. It agreed with `go fix` on all 243 fixable locations
  of this tree.

## What the new module floor changes

- `go mod tidy` merges duplicate `require` blocks for modules at Go 1.27 or
  later. `go.mod` now has a direct and an indirect block; `go.sum`, the module
  graph and both `replace` pins are unchanged.
- The default `GODEBUG` set now comes from Go 1.27 instead of being pinned by
  the `go 1.26` directive: `tracebacklabels` and `x509sslcertoverrideplatform`
  turn on. dae sets no pprof goroutine labels, parses no tracebacks, and is
  Linux-only, where the `x509` flag has no effect.
- `GOEXPERIMENT` is unchanged. The `go1.27.4` baseline experiments are
  `RegabiWrappers`, `RegabiArgs`, `Dwarf5`, `RandomizedHeapBase64`,
  `GreenTeaGC`, `JSONv2` and `SizeSpecializedMalloc`; the Makefile still
  lists only deviations (`newinliner`, `simd`, `heapminimum512kib`) plus the
  explicit `randomizedheapbase64`. JSON v2 and the size-specialized malloc are
  baseline, so they stay unlisted.
- `gofmt` from Go 1.27.4 changes 0 of 694 tracked Go files, and `go vet`
  reports nothing on the real, `dae_stub_ebpf` and `trace` builds, including
  the new `printf` check for `%w` applied to a pointer.
- The Go 1.27 compiler names function literals independently of inlining. The
  runtime names of the pool janitors are now the plain
  `(*PacketSnifferPool).startJanitor.func1.1` forms, so three goleak ignore
  entries that matched the old constructor-prefixed spelling are gone.
- ELFv2 is now the only ABI for `linux/ppc64`, which needs Linux 3.13 or later
  on big-endian PowerPC.
- `netip.ParseAddr` accepts an IPv6 zone, on Go 1.26 as well as 1.27. The two
  places in `control/dns_listener.go` that drop a zone keep doing so; their
  comments no longer claim the parser rejects one.

## Measured effect

A/B on commit `485e30eb` before the floor moved: Go 1.26.11 against Go 1.27.4,
same dependencies, PGO profile and experiments. Micro-benchmarks took ten
interleaved samples per toolchain; DoH took 50,200 serial loopback samples.

| Path | Go 1.26.11 | Go 1.27.4 |
| --- | --- | --- |
| DoH reply, small HTTP 503, p99 | 5.65 ms, 0.07% connections reused | 0.36 ms, 100% reused |
| DoH reply, small wrong content type, p99 | 6.53 ms, 0.07% reused | 0.37 ms, 99.97% reused |
| Native API settings decode | 14.27 µs, 146 allocs | 10.13 µs, 98 allocs, 42% fewer bytes |
| UDP dial, DNS cache hit, TLS and QUIC sniffing, TCP relay | no significant difference | no significant difference |
| `/debug/pprof/goroutineleak` | HTTP 404 | HTTP 200 |
| amd64 binary | 37,503,138 B | 37,691,552 B (+0.50%) |

HTTP/1.1 `Response.Body.Close` now drains a bounded amount of an unread body so
the connection can be reused, which removes the TLS handshake from rejected DoH
replies. The JSON gain comes from the v2 backend: with `GOEXPERIMENT=nojsonv2`
the settings decode returns to 13.3 µs and 146 allocations. dae never drains a
response body by hand and every `io.LimitReader` on a body is a size cap, so no
code needed to change for the new `Close` behavior.

## Modernizer pass

`go fix` with Go 1.27.4 ran once per build-tag set that compiles different
files: the real datapath, `dae_stub_ebpf`, `trace`, and `dae_bpf_tests` after
`make ebpf-test` generated its bindings. It rewrote 115 files.

| Analyzer | Prod | Test | Rewrite |
| --- | ---: | ---: | --- |
| `embedlit` | 11 | 86 | a nested literal for an embedded field, `Embed: Embed{F: v}`, becomes the promoted keys `F: v`; an empty literal followed by field assignments becomes one keyed literal |
| `newexpr` | 13 | 41 | pointer-to-local helper becomes `new(expr)` |
| `rangeint` | 2 | 33 | `for i := 0; i < n; i++` becomes `for i := range n` |
| `stringsseq` | 7 | 4 | `range strings.Split(x)` with an unused index becomes `strings.SplitSeq` |
| `errorsastype` | 8 | 2 | `errors.As(err, &t)` becomes `t, ok := errors.AsType[T](err)` |
| `slicesbackward` | 9 | 0 | backward index loop becomes `range slices.Backward(s)` |
| `minmax` | 6 | 0 | clamp becomes `min` or `max` |
| `stringscut` | 2 | 4 | `strings.Index` plus slicing becomes `strings.Cut` |
| `mapsloop` | 1 | 3 | key-value copy loop becomes `maps.Copy` |
| `waitgroupgo` | 0 | 4 | `wg.Add(1)` plus `go` becomes `wg.Go` |
| `slicescontains` | 3 | 0 | search loop becomes `slices.Contains` |
| `reflecttypefor` | 1 | 1 | `reflect.TypeOf(x{})` becomes `reflect.TypeFor[T]()` |
| `stringscutprefix` | 1 | 0 | prefix or suffix test plus trim becomes `strings.CutPrefix` or `strings.CutSuffix` |
| `forvar` | 0 | 1 | a copy of the loop variable taken to defeat capture is removed |

Three things were handled by hand around the tool's output:

- `new(expr)` left eight pointer helpers unused; they are deleted.
- The constructor in `control/control_plane.go` keeps the routing generation
  state as one nested literal, with a comment naming the reason. `embedlit`
  skips a nested literal that carries a comment, so `go fix` stays clean, and
  the constructor still shows which fields one generation swaps together, like
  the named runtime groups around it.
- `pkg/geodata/common.pb.go` is generated and is left to its generator, as in
  the Go 1.26 pass. `go fix -diff` reports that one site and nothing else.

## Standard library forms beyond the modernizers

Applied in the commits after `go fix`:

1. `sort` to `slices`: every `sort.Strings` became `slices.Sort`, and 16 of
   the 17 `sort.Slice` or `sort.SliceStable` calls became `slices.SortFunc` or
   `slices.SortStableFunc` with `cmp.Compare`, keeping each call's stability
   class and key order. The four `sort.Search` calls are predicate searches
   and stay. The one call kept on `sort.SliceStable` is the latency print
   order in `component/outbound/dialer/alive_dialer_set.go`: it reuses
   `aliveEntryLess`, the takeover rule, and a three-way copy of it could
   drift.
2. `trace/kallsyms.go` imports the standard `slices` package instead of
   `golang.org/x/exp/slices`, and its binary-search comparator uses
   `cmp.Compare` instead of a subtraction that could overflow. The two
   remaining `x/exp` imports use `constraints.Unsigned`, which has no standard
   equivalent.
3. `strings.CutLast` (new in Go 1.27) replaced `strings.LastIndex` at four
   production sites with identical behavior, and the node cursor decoder in
   `cmd/nativeapi_nodes.go` no longer slices the decoded string three times.
4. `for b.Loop()` replaced the 17 remaining `for i := 0; i < b.N; i++`
   benchmark loops and the 11 `b.ResetTimer()` calls it makes redundant.
5. Three hand-rolled helpers have standard replacements: `sortedKeys` in
   `cmd/dae-ebpf-audit/main.go` by `slices.Sorted(maps.Keys(m))`, `dedupeSorted`
   in `component/routing/sniff_punt.go` by `slices.Compact`, and the field copy
   in `component/nativeapi/logging.go` by `maps.Copy`.
6. The DoH request in `component/dnstransport/wire.go` no longer round-trips
   through `url.Values`: `RawQuery` is `"dns="` plus the base64 URL encoding,
   which query escaping never changes. A regression test pins the request
   bytes against `url.Values.Encode`, and the round trip with a canned
   transport went from 29 to 25 allocations and from about 3240 to 2815 bytes.
7. Three constructor-prefixed goleak ignore entries in `control/main_test.go`
   are gone; see the module floor section.

## Deliberately left as is

- `sync.OnceFunc` for the two per-flow closures in
  `control/control_plane_drain.go` and `control/tcp_relay_core.go`: measured on
  Go 1.27.4, the manual form costs 4 allocations per call and the `OnceFunc`
  form 5, so the conversion would be a regression for style only.
- The acquire-before-spawn semaphore loops on the routing build path: an
  `errgroup.SetLimit` would start every goroutine before blocking, and
  `WaitGroup.Go` cannot be used where the permit is taken before `Add`.
- `len(x) == 0`, the mixed `%w … %v` error formats, `sort.Search`, the seeded
  `math/rand` differential test, and the three-clause loop over `pkg/trie`'s
  growing queue: the modern forms are either not equivalent or no clearer.
- The `encoding/json` v1 API: response encoding depends on its key order,
  HTML escaping and `null` for nil slices, and the v2 backend already serves
  the decode path. No code or test depends on v1 error text.

## Decisions taken

1. Three struct-decode paths accept case-insensitive and duplicate keys, the
   Go JSON default: `component/nativeapi/handlers_config.go`,
   `cmd/nativeapi_settings.go` and `component/nativeapi/handlers_groups.go`.
   They are otherwise strict (unknown fields and trailing data are rejected),
   and the leniency is kept because tightening it is visible to API clients and
   does not belong in a toolchain pass. To tighten later, decode only these
   sites with `encoding/json/v2`: it matches names case-sensitively and
   rejects duplicate names by default, `RejectUnknownMembers` keeps the
   unknown-field check, and it already refuses anything after the first JSON
   value.
2. `serveLoopErr` in `control/control_plane.go` is a hand-rolled first-cause
   channel. `context.WithCancelCause` would remove it, but the `cancel` field
   changes type and the lifecycle test seams with it; not worth the risk for
   style.
3. `FlowByteCounters` in `control/session_flows.go` could return
   `iter.Seq[FlowByteCounter]` so callers can break early. It is on the
   observability path, not the forwarding path, so the API change buys little.
4. `shareLinkScheme` in `cmd/config_nodes.go` validates with Unicode tables,
   which Go 1.27 widened from Unicode 15 to 17. Accepted names only grow; an
   ASCII check would make the rule explicit but reject configurations that are
   accepted today.
5. An extra golangci-lint sweep with ten modernization linters reports 550
   issues, 429 of them in production code. `perfsprint` accounts for 356, 324
   of them `fmt.Errorf` with a constant string, which could be `errors.New` with
   no runtime effect. The rest are `errorlint` (52 in production, deferred for
   the reasons recorded in the Go 1.26 pass), `intrange` (31 in production, 52
   in tests) and a few `unparam`, `wastedassign` and `makezero` findings. None
   of these linters is in the project's `.golangci.yml`, and one `intrange`
   auto-fix is wrong (`cmd/internal/su.go:58`), so the sweep is not applied
   here; it is an opt-in follow-up, linter by linter.

## Available but not yet used

| Capability | Since | Status in dae |
| --- | --- | --- |
| Generic methods | 1.27 | Three generic types and 18 package-level generic functions; no interface forces a workaround. One cosmetic conversion: `compileMatcher[T]` in `component/daedns/router.go` could be a method on `*Router`. |
| Generalized function type inference | 1.27 | No explicit instantiation in a non-call position; nothing to simplify. |
| `strings.CutLast`, `bytes.CutLast` | 1.27 | Adopted at the four fitting production sites. |
| `encoding/json/v2` | 1.27 | Default backend of `encoding/json`; dae keeps the v1 API and jsoniter for configuration. |
| Goroutine leak profile | 1.27 | Served by the existing `pprof_port`; documented in the troubleshooting guide. It complements goleak because it cannot see goroutines that are still reachable. |
| `testing/synctest` | 1.25 | Unused; 54 real `time.Sleep` calls in tests. `httptest` now works inside a bubble, so `cmd/run_network_wait_test.go` is a reasonable pilot. |
| `sync.WaitGroup.Go` | 1.25 | Adopted at the three sites that spawn and then defer `Done`. The routing build path takes a semaphore permit before spawning and keeps `Add`. |
| `uuid`, `hash/maphash.Hasher`, `math/big.Int.Divide` | 1.27 | No fitting use. |

## Keeping it clean

`go fix -diff` exits non-zero while a rewrite is pending. After this pass it
reports exactly one site, `pkg/geodata/common.pb.go`, which is left to its
generator. It only loads files whose build constraints are satisfied, so run it
once per tag set that compiles different files:

```bash
go fix -diff ./...
go fix -diff -tags dae_stub_ebpf ./...
go fix -diff -tags trace ./...
make ebpf-test   # generates the bindings the next line loads
go fix -diff -tags dae_bpf_tests ./control/kern/tests/... ./control/
```

`make ebpf-test` must run in a private network namespace on hosts that cannot
bind foreign addresses; one kernel test listens on 1.1.1.1. The changed-file
license gate covers every `.go` file a commit touches:

```bash
./hack/maintenance/append_license_signature.sh --check <changed .go files>
```

Pass file names to that script. Without arguments it prepends the header to
every `.go` file that lacks it, the generated bpf2go bindings included.
