/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"encoding/binary"
	stderrors "errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/dae/config"
	"github.com/sirupsen/logrus"
)

// SNI learning: after a successful TLS ClientHello sniff, project the
// "destination IP -> domain-rule bitmap" knowledge into sni_routing_map so
// that later connections to the same IP can be routed by domain rules in the
// kernel. The kern side consults that map only where the DNS projection
// (domain_routing_map) misses, so DNS knowledge stays strictly authoritative.
// See SNI-CACHE-DESIGN-R13.md for the full contract; the load-bearing
// invariants are:
//
//   - Only real sniff successes learn (never negative cache hits, failures,
//     or skips), and only TLS; the first connection to an unknown IP always
//     pays the real sniff.
//   - The userspace tracker below is authoritative: it keeps domain strings
//     and per-owner TTLs, while the map holds merged bitmaps and is a cache.
//   - Terminal-outbound gate (D11a): unless the user opted in via
//     sni_learning_direct, bits whose owning rule resolves to direct/block
//     are never projected, because those verdicts are terminal in the kernel
//     and a mis-learned shared-IP domain could not self-heal.
//   - Writers take the same projection mutex family as the DNS projection
//     and re-verify epoch/slot inside the lock, mirroring the
//     ROUTING-EPOCH-2 discipline in control/routing_epoch.go.

// sniLearningTtlFloor/Ceiling bound the configurable owner TTL.
const (
	sniLearningTtlFloor   = 30 * time.Second
	sniLearningTtlCeiling = 3600 * time.Second
	// sniLearningQueueSize bounds the asynchronous learn channel. Learning is
	// opportunistic: a dropped task only costs one extra sniff on the next
	// connection to that IP, so the queue is lossy by design (D10).
	sniLearningQueueSize = 1024
	// sniConsultVerifyInterval bounds how long a consult adoption may ride on
	// the owner's last true sniff (P2 sampling). One connection per owner per
	// interval pays the real sniff again: that refreshes the TTL, learns
	// sibling domains sharing the IP (which turns consult off through the
	// ambiguity guard), and re-projects the kernel map. It is deliberately
	// not configurable: it balances freshness against sniff savings and is
	// not a user-facing semantic.
	sniConsultVerifyInterval = 30 * time.Second
)

// sniRoutingMapWriter abstracts sni_routing_map writes so unit tests can
// intercept projection without a kernel datapath.
type sniRoutingMapWriter interface {
	put(key bpfRoutingEpochIp, value bpfDomainRouting) error
	del(key bpfRoutingEpochIp) error
}

// ebpfSniRoutingMapWriter adapts the production map; a nil map is a no-op
// (stub builds have no live objects).
type ebpfSniRoutingMapWriter struct {
	m *ebpf.Map
}

func (w ebpfSniRoutingMapWriter) put(key bpfRoutingEpochIp, value bpfDomainRouting) error {
	if w.m == nil {
		return nil
	}
	return w.m.Update(key, value, ebpf.UpdateAny)
}

func (w ebpfSniRoutingMapWriter) del(key bpfRoutingEpochIp) error {
	if w.m == nil {
		return nil
	}
	if err := w.m.Delete(key); err != nil && !stderrors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// sniLearnTask is one asynchronous learning event. epoch is the plane's
// policy epoch (same source as the DNS projection tasks).
type sniLearnTask struct {
	addr   [4]uint32
	domain string
	epoch  uint64
}

// sniOwner is one learned domain: every IP it was sniffed on, plus its TTL.
// The bitmap is cached because it only depends on the plane's immutable
// routing matcher; re-sniffing the same domain refreshes the TTL.
type sniOwner struct {
	bitmap bpfDomainRouting
	ips    map[[4]uint32]struct{}
	// learnedAt/expiresAt follow the P1 rule: refreshed only by real sniff
	// successes, never by consult hits. verifiedAt drives P2's sampling:
	// one connection per owner per sniConsultVerifyInterval pays the real
	// sniff again, which refreshes the TTL, learns sibling domains on the
	// same IP (turning consult off via the ambiguity guard), and
	// re-projects the kernel map.
	learnedAt  time.Time
	expiresAt  time.Time
	verifiedAt time.Time
}

// SniLearningStats is a point-in-time snapshot of the subsystem counters.
type SniLearningStats struct {
	Enqueued      uint64
	Dropped       uint64
	MapWritten    uint64
	MapDeleted    uint64
	ExpiredOwners uint64
	StaleDropped  uint64
	ConsultHit    uint64
	ConsultAmbig  uint64
	ConsultStale  uint64
	ConsultGate   uint64
}

type sniLearning struct {
	enabled       bool
	allowTerminal bool
	ttl           time.Duration
	queue         chan sniLearnTask
	log           *logrus.Logger
	core          *controlPlaneCore
	matcher       *RoutingMatcher
	policyEpoch   uint64
	// writerOverride lets unit tests intercept map projection without a
	// kernel datapath; nil in production.
	writerOverride sniRoutingMapWriter

	// trackerMu guards the authoritative owner/IP bookkeeping. It is
	// deliberately not the projection mutex: map writes serialize on the
	// routing-epoch projection mutex family, while the tracker only needs
	// internal consistency.
	trackerMu sync.Mutex
	owners    map[string]*sniOwner
	ips       map[[4]uint32]map[string]struct{}
	// released is set by release. Once set, a task the worker already
	// dequeued must not repopulate the maps release just emptied, and no new
	// task is accepted: the generation is gone and the plane only serves its
	// established flows. It is atomic so enqueue, which runs on every sniff
	// success, can test it without contending for trackerMu against the
	// worker; processTask re-checks it under the lock, where it must hold to
	// stay mutually exclusive with the map reset.
	released atomic.Bool

	enqueued      atomic.Uint64
	dropped       atomic.Uint64
	mapWritten    atomic.Uint64
	mapDeleted    atomic.Uint64
	expiredOwners atomic.Uint64
	staleDropped  atomic.Uint64
	consultHit    atomic.Uint64
	consultAmbig  atomic.Uint64
	consultStale  atomic.Uint64
	consultGate   atomic.Uint64
}

// newSniLearning builds the per-plane learning subsystem. It returns nil when
// disabled so every caller can be nil-safe: the configuration switch, the
// sniffing preconditions (sniffing_timeout > 0 and dial_mode != ip), and the
// existence of at least one domain match_set (without one, every bitmap is
// zero and there is nothing to project).
func newSniLearning(
	core *controlPlaneCore,
	matcher *RoutingMatcher,
	log *logrus.Logger,
	global *config.Global,
	sniffingTimeout time.Duration,
	dialMode consts.DialMode,
	policyEpoch uint64,
) *sniLearning {
	if global == nil || !global.SniLearning {
		return nil
	}
	if matcher == nil || matcher.domainMatcher == nil || !matcher.needs.domainBitmap {
		return nil
	}
	if sniffingTimeout <= 0 || dialMode == consts.DialMode_Ip {
		return nil
	}
	return &sniLearning{
		enabled:       true,
		allowTerminal: global.SniLearningDirect,
		ttl:           global.SniLearningTtl,
		queue:         make(chan sniLearnTask, sniLearningQueueSize),
		log:           log,
		core:          core,
		matcher:       matcher,
		policyEpoch:   policyEpoch,
		owners:        make(map[string]*sniOwner),
		ips:           make(map[[4]uint32]map[string]struct{}),
	}
}

func sniRoutingKey(addr netip.Addr) [4]uint32 {
	b := addr.As16()
	return common.Ipv6ByteSliceToUint32Array(b[:])
}

// sniRoutingKeyAddr renders a routing key back into an address for logs.
func sniRoutingKeyAddr(key [4]uint32) netip.Addr {
	var b [16]byte
	for i, w := range key {
		binary.BigEndian.PutUint32(b[i*4:], w)
	}
	return netip.AddrFrom16(b)
}

// enqueue hands one sniff success to the worker. Non-blocking by design.
func (s *sniLearning) enqueue(addr netip.Addr, domain string) {
	if s == nil || !s.enabled || domain == "" {
		return
	}
	if s.released.Load() {
		return
	}
	task := sniLearnTask{
		addr:   sniRoutingKey(addr),
		domain: domain,
		epoch:  s.policyEpoch,
	}
	select {
	case s.queue <- task:
		s.enqueued.Add(1)
	default:
		n := s.dropped.Add(1)
		if n&(1<<10-1) == 1 {
			s.log.Warnf("SNI learning queue full; %d learn tasks dropped so far", n)
		}
	}
}

// serve drains the learn queue until the plane context is cancelled.
func (s *sniLearning) serve(ctx context.Context) {
	if s == nil || !s.enabled {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case task := <-s.queue:
			s.processTask(task)
		}
	}
}

func (s *sniLearning) processTask(task sniLearnTask) {
	raw := s.rawOwnerBitmap(task.domain)
	s.trackerMu.Lock()
	if s.released.Load() {
		// release ran between the dequeue and here. Learning for this
		// generation is over; the projection below would be dropped as stale
		// anyway, and writing here would undo the release.
		s.trackerMu.Unlock()
		return
	}
	now := time.Now()
	owner := s.owners[task.domain]
	if owner == nil {
		owner = &sniOwner{
			bitmap: raw,
			ips:    make(map[[4]uint32]struct{}),
		}
		s.owners[task.domain] = owner
	}
	// Re-sniffing the same domain refreshes its TTL only: the bitmap is
	// matcher-derived and cannot change within one plane, and old IPs stay
	// until their owner expires (domains move; stale IPs age out with it).
	owner.ips[task.addr] = struct{}{}
	owner.learnedAt = now
	owner.expiresAt = now.Add(s.ttl)
	owner.verifiedAt = now
	domains := s.ips[task.addr]
	if domains == nil {
		domains = make(map[string]struct{})
		s.ips[task.addr] = domains
	}
	domains[task.domain] = struct{}{}
	s.trackerMu.Unlock()

	if s.log.IsLevelEnabled(logrus.DebugLevel) {
		s.log.WithFields(logrus.Fields{
			"addr":   sniRoutingKeyAddr(task.addr).String(),
			"domain": task.domain,
			"ttl":    s.ttl.String(),
		}).Debug("SNI learned")
	}
	s.reconcileAddr(task.addr, task.epoch, false)
}

// rawOwnerBitmap computes the un-gated domain bitmap for one domain.
func (s *sniLearning) rawOwnerBitmap(domain string) bpfDomainRouting {
	var raw bpfDomainRouting
	words := s.matcher.domainMatcher.MatchDomainBitmap(domain)
	if len(words) != len(raw.Bitmap) {
		// Out of sync with the kern program; refuse to project a bitmap of
		// the wrong width rather than write a partial one.
		return raw
	}
	copy(raw.Bitmap[:], words)
	return raw
}

// mergedBitmapLocked returns the OR of all live owners' raw bitmaps for one
// IP. Caller holds trackerMu.
func (s *sniLearning) mergedBitmapLocked(addr [4]uint32) bpfDomainRouting {
	var merged bpfDomainRouting
	for domain := range s.ips[addr] {
		if owner := s.owners[domain]; owner != nil {
			orDomainRoutingBitmap(&merged, owner.bitmap)
		}
	}
	return merged
}

func (s *sniLearning) writer() sniRoutingMapWriter {
	if s.writerOverride != nil {
		return s.writerOverride
	}
	bpf := s.core.PeekBpf()
	if bpf == nil || bpf.SniRoutingMap == nil {
		s.log.Warnf("SNI learning: sni_routing_map unavailable in the loaded datapath")
		return ebpfSniRoutingMapWriter{}
	}
	return ebpfSniRoutingMapWriter{m: bpf.SniRoutingMap}
}

// verifySlotLocked re-validates, under the projection mutex, that this plane's
// policy epoch still owns the given slot. Mirrors the DNS projection writer
// discipline (control/routing_epoch.go, ROUTING-EPOCH-2 contract).
func (s *sniLearning) verifySlotLocked(slot uint32, epoch uint64) bool {
	if epoch != s.core.routingEpochPolicyEpoch.Load() {
		return false
	}
	current := s.core.routingEpochSlot.Load()
	if current != slot || !validRoutingEpochSlot(current) {
		return false
	}
	active, err := s.core.readActiveRoutingEpochSlotFresh()
	if err != nil || active != current {
		return false
	}
	return true
}

// desiredBitmapLocked returns the bitmap this IP should have in the map.
// Caller holds trackerMu.
func (s *sniLearning) desiredBitmapLocked(addr [4]uint32) bpfDomainRouting {
	merged := s.mergedBitmapLocked(addr)
	if !s.allowTerminal {
		s.matcher.gateTerminalDomainBits(&merged)
	}
	return merged
}

// reconcileAddr makes the active slot's entry for addr reflect the
// authoritative tracker and optionally removes the entry from the other slot.
// The desired bitmap is recomputed under the slot projection mutex and
// trackerMu, so a stale caller cannot overwrite a newer merge with an older
// snapshot. It is the single write path for both learning tasks and sweeps.
func (s *sniLearning) reconcileAddr(addr [4]uint32, epoch uint64, cleanInactive bool) {
	active := s.core.routingEpochSlot.Load()
	for slot := range uint32(routingEpochSlotCount) {
		if !cleanInactive && slot != active {
			continue
		}
		mu := &s.core.domainRoutingProjectionMu[slot]
		mu.Lock()
		if !s.verifySlotLocked(active, epoch) {
			mu.Unlock()
			s.staleDropped.Add(1)
			// Expected during reload windows: the task simply re-learns on the
			// next connection. Debug, not a warning.
			s.log.Debugf("SNI learning: dropped stale task (epoch/slot mismatch) for addr %v", sniRoutingKeyAddr(addr))
			return
		}
		if s.released.Load() {
			mu.Unlock()
			return
		}
		if slot == active {
			s.trackerMu.Lock()
			if s.released.Load() {
				s.trackerMu.Unlock()
				mu.Unlock()
				return
			}
			merged := s.desiredBitmapLocked(addr)
			s.trackerMu.Unlock()
			writer := s.writer()
			if writer == nil {
				s.log.Warnf("SNI learning: no map writer available")
				mu.Unlock()
				continue
			}
			if isZeroDomainRoutingBitmap(merged) {
				// Zero gated bitmap: identical to a map miss for the kernel, so
				// skip the entry and keep the capacity.
				if err := writer.del(bpfRoutingEpochIp{Slot: slot, Addr: addr}); err != nil {
					s.log.Warnf("SNI learning: delete sni_routing_map entry: %v", err)
				}
				s.mapDeleted.Add(1)
				mu.Unlock()
				continue
			}
			if err := writer.put(bpfRoutingEpochIp{Slot: slot, Addr: addr}, merged); err != nil {
				s.log.Warnf("SNI learning: update sni_routing_map: %v", err)
				mu.Unlock()
				continue
			}
			s.mapWritten.Add(1)
			if s.log.IsLevelEnabled(logrus.DebugLevel) {
				s.log.Debugf("SNI projected slot=%d addr=%v", slot, sniRoutingKeyAddr(addr))
			}
			mu.Unlock()
			continue
		}
		if err := s.writer().del(bpfRoutingEpochIp{Slot: slot, Addr: addr}); err != nil {
			s.log.Warnf("SNI learning: delete sni_routing_map entry: %v", err)
		} else {
			s.mapDeleted.Add(1)
		}
		mu.Unlock()
	}
}

// sweep is the janitor: expire owners whose TTL elapsed, then refresh or drop
// their IPs' map entries. Mounted on the same periodic cleanup as the DNS and
// sniff-negative caches. Deletions run on both slots; updates only ever
// target the current active slot, because writing into a retired slot could
// resurrect an entry the epoch finalize path already cleared.
// Both stop once the kernel routes through the other slot (verifySlotLocked):
// a retired plane's deletions would hit the successor's live entries.
func (s *sniLearning) sweep(now time.Time) {
	s.sweepWithAfterSnapshot(now, nil)
}

// sweepWithAfterSnapshot is sweep with a test seam after the tracker snapshot
// and before projection; production passes nil. Learning tasks and sweeps
// serialize on the projection mutex and always recompute the merged bitmap at
// the write point, so this seam exposes the level-triggered property without
// changing production behavior.
func (s *sniLearning) sweepWithAfterSnapshot(now time.Time, afterSnapshot func()) {
	if s == nil || !s.enabled {
		return
	}
	s.trackerMu.Lock()
	var affected map[[4]uint32]struct{}
	for domain, owner := range s.owners {
		if now.Before(owner.expiresAt) {
			continue
		}
		delete(s.owners, domain)
		s.expiredOwners.Add(1)
		for addr := range owner.ips {
			if domains := s.ips[addr]; domains != nil {
				delete(domains, domain)
				if len(domains) == 0 {
					delete(s.ips, addr)
				}
			}
			if affected == nil {
				affected = make(map[[4]uint32]struct{})
			}
			affected[addr] = struct{}{}
		}
	}
	addresses := make([][4]uint32, 0, len(affected))
	for addr := range affected {
		addresses = append(addresses, addr)
	}
	s.trackerMu.Unlock()
	if len(addresses) == 0 {
		return
	}
	if afterSnapshot != nil {
		afterSnapshot()
	}
	for _, addr := range addresses {
		s.reconcileAddr(addr, s.policyEpoch, true)
	}
}

// reprojectActiveSlot rebuilds this plane's active slot after a datapath
// rollback cleared it. Live owners remain authoritative; any entry whose gated
// bitmap is now zero is removed by the same reconciliation. Owners whose TTL
// elapsed while the rollback was in progress are expired first, so the rebuild
// cannot resurrect knowledge the janitor would have retired.
func (s *sniLearning) reprojectActiveSlot() {
	if s == nil || !s.enabled {
		return
	}
	s.sweep(time.Now())
	s.trackerMu.Lock()
	addresses := make([][4]uint32, 0, len(s.ips))
	for addr := range s.ips {
		addresses = append(addresses, addr)
	}
	s.trackerMu.Unlock()
	for _, addr := range addresses {
		s.reconcileAddr(addr, s.policyEpoch, false)
	}
}

// release drops the authoritative owner/IP maps when the generation retires.
// Established-flow goroutines keep the plane reachable, but these maps serve
// only new connections on THIS plane. A late dial therefore degrades to a real
// sniff (or IP routing), while the memory is released instead of accumulating
// once per reload.
func (s *sniLearning) release() {
	if s == nil {
		return
	}
	// Publish under the lock so a processTask that already passed its check
	// cannot be interleaved with the map reset below.
	s.trackerMu.Lock()
	s.released.Store(true)
	s.owners = nil
	s.ips = nil
	s.trackerMu.Unlock()
}

// Stats returns the subsystem counters (nil-safe).
func (s *sniLearning) Stats() SniLearningStats {
	if s == nil {
		return SniLearningStats{}
	}
	return SniLearningStats{
		Enqueued:      s.enqueued.Load(),
		Dropped:       s.dropped.Load(),
		MapWritten:    s.mapWritten.Load(),
		MapDeleted:    s.mapDeleted.Load(),
		ExpiredOwners: s.expiredOwners.Load(),
		StaleDropped:  s.staleDropped.Load(),
		ConsultHit:    s.consultHit.Load(),
		ConsultAmbig:  s.consultAmbig.Load(),
		ConsultStale:  s.consultStale.Load(),
		ConsultGate:   s.consultGate.Load(),
	}
}

// consultDialDomain returns the cached dial domain for a destination IP
// when it is safe to skip sniffing (P2). Safe means: exactly one live owner
// (ambiguity guard — with several owners any choice can mis-dial), and its
// last true sniff is fresh within sniConsultVerifyInterval (sampling — the
// stale case returns miss so THIS connection pays the real sniff and
// refreshes the knowledge).
func (s *sniLearning) consultDialDomain(dst netip.Addr, now time.Time) (domain string, ok bool) {
	if s == nil || !s.enabled {
		return "", false
	}
	key := sniRoutingKey(dst)
	s.trackerMu.Lock()
	var candidate string
	var verifiedAt time.Time
	live := 0
	for d := range s.ips[key] {
		owner := s.owners[d]
		if owner == nil || !now.Before(owner.expiresAt) {
			continue
		}
		live++
		if live > 1 {
			break
		}
		candidate = d
		verifiedAt = owner.verifiedAt
	}
	s.trackerMu.Unlock()
	switch {
	case live == 0:
		return "", false
	case live > 1:
		s.consultAmbig.Add(1)
		return "", false
	case now.Sub(verifiedAt) >= sniConsultVerifyInterval:
		s.consultStale.Add(1)
		return "", false
	}
	return candidate, true
}

// LearnSniffed is the hook the TCP relay path calls on every sniff success.
// Kept as a method so tests can drive the subsystem without a connection.
func (s *sniLearning) LearnSniffed(addr netip.Addr, domain string, proto sniffing.SniffProtocol) {
	if proto != sniffing.SniffProtocolTLS {
		return
	}
	s.enqueue(addr, domain)
}

// SniConsultDomain is the P2 consult entry the TCP path calls before the
// sniff decision: it returns the cached dial domain for dst when sniffing
// may be skipped entirely. Beyond the tracker guards (single live owner,
// fresh sample) it runs the D11b preview: the cached domain is not this
// connection's measured fact, and under a rerouting dial mode it would
// reach the userspace matcher via chooseProxyDialer; a preview verdict of
// direct or block refuses the adoption so the connection falls back to a
// real sniff whose own domain decides. The preview shares
// resolveDomainDialMode and the same routingResult facts with the real
// call, so the two verdicts cannot drift apart.
func (c *ControlPlane) SniConsultDomain(routingResult *bpfRoutingResult, src, dst netip.AddrPort, now time.Time) (string, bool) {
	if c == nil || c.sniLearning == nil {
		return "", false
	}
	domain, ok := c.sniLearning.consultDialDomain(dst.Addr(), now)
	if !ok {
		return "", false
	}
	// Mirror chooseProxyDialer exactly: the userspace matcher is consulted
	// when the original outbound is the punt outbound (unconditionally,
	// dial.go re-routes every punted flow) or when the dial mode re-routes
	// this domain. Preview that call with the same facts and refuse the
	// adoption on a terminal verdict.
	outbound := consts.OutboundIndex(routingResult.Outbound)
	wouldConsultMatcher := outbound == consts.OutboundControlPlaneRouting
	if !wouldConsultMatcher {
		_, wouldConsultMatcher = c.resolveDomainDialMode(outbound, dst, domain, false)
	}
	if wouldConsultMatcher {
		facts := &bpfRoutingResult{
			Mark:     routingResult.Mark,
			Mac:      routingResult.Mac,
			Outbound: routingResult.Outbound,
			Pname:    routingResult.Pname,
			Dscp:     routingResult.Dscp,
		}
		if verdict, _, _, err := c.Route(src, dst, domain, consts.L4ProtoType_TCP, facts); err == nil &&
			(verdict == consts.OutboundDirect || verdict == consts.OutboundBlock) {
			c.sniLearning.consultGate.Add(1)
			return "", false
		}
	}
	c.sniLearning.consultHit.Add(1)
	if c.log.IsLevelEnabled(logrus.TraceLevel) {
		c.log.WithFields(logrus.Fields{
			"src":    src.String(),
			"dst":    dst.String(),
			"domain": domain,
		}).Trace("TCP sniff skipped by SNI consult")
	}
	return domain, true
}

// ValidateSniLearningTtl checks the configured owner TTL bounds.
func ValidateSniLearningTtl(ttl time.Duration) error {
	if ttl < sniLearningTtlFloor || ttl > sniLearningTtlCeiling {
		return fmt.Errorf("sni_learning_ttl must be within [%v, %v], got %v",
			sniLearningTtlFloor, sniLearningTtlCeiling, ttl)
	}
	return nil
}
