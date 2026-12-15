/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	commonerrors "github.com/daeuniverse/dae/common/errors"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

type dialArgument struct {
	l4proto      consts.L4ProtoStr
	ipversion    consts.IpVersionStr
	bestDialer   *dialer.Dialer
	bestOutbound *outbound.DialerGroup
	bestTarget   netip.AddrPort
	mark         uint32
	mptcp        bool
}

type dnsForwarderKey struct {
	upstream     string
	l4proto      consts.L4ProtoStr
	ipversion    consts.IpVersionStr
	dialerName   string
	outboundName string
	bestTarget   netip.AddrPort
	mark         uint32
	mptcp        bool
	generation   *byte
}

type cachedDnsForwarder struct {
	forwarder    DnsForwarder
	lastUsedNano atomic.Int64
	inFlight     atomic.Int32
	retired      atomic.Bool
	closeOnce    sync.Once
	// consecutiveErrors counts back-to-back failures.  A single success
	// resets the counter.  When it reaches maxConsecutiveForwardErrors the
	// forwarder is retired even for stream-based upstream schemes.
	consecutiveErrors atomic.Int32
}

const maxConsecutiveForwardErrors = 3

func newCachedDnsForwarder(forwarder DnsForwarder, now time.Time) *cachedDnsForwarder {
	entry := &cachedDnsForwarder{forwarder: forwarder}
	entry.touch(now)
	return entry
}

func (c *cachedDnsForwarder) touch(now time.Time) {
	c.lastUsedNano.Store(now.UnixNano())
}

func (c *cachedDnsForwarder) beginUse() bool {
	if c == nil || c.retired.Load() {
		return false
	}
	c.inFlight.Add(1)
	c.touch(time.Now())
	if !c.retired.Load() {
		return true
	}
	if c.inFlight.Add(-1) == 0 {
		_ = c.closeNow()
	}
	return false
}

func (c *cachedDnsForwarder) endUse() {
	if c == nil {
		return
	}
	c.touch(time.Now())
	if c.inFlight.Add(-1) == 0 && c.retired.Load() {
		_ = c.closeNow()
	}
}

func (c *cachedDnsForwarder) closeNow() error {
	if c == nil {
		return nil
	}
	var err error
	c.closeOnce.Do(func() {
		if c.forwarder != nil {
			err = c.forwarder.Close()
		}
	})
	return err
}

func (c *cachedDnsForwarder) retire() error {
	if c == nil {
		return nil
	}
	c.retired.Store(true)
	if c.inFlight.Load() == 0 {
		return c.closeNow()
	}
	return nil
}

var dnsForwarderFactory = newDnsForwarder

func (c *DnsController) evictIdleDnsForwarders(now time.Time) {
	if c.dnsForwarderIdleTTL <= 0 {
		return
	}

	nowNano := now.UnixNano()
	idleNano := c.dnsForwarderIdleTTL.Nanoseconds()

	c.dnsForwarderCache.Range(func(key, value any) bool {
		k, ok := key.(dnsForwarderKey)
		if !ok {
			c.dnsForwarderCache.Delete(key)
			return true
		}

		entry, ok := value.(*cachedDnsForwarder)
		if !ok {
			// Every writer stores a *cachedDnsForwarder; any other value is
			// corrupt cache state, so drop it.
			c.dnsForwarderCache.Delete(key)
			return true
		}

		if entry.inFlight.Load() > 0 {
			return true
		}
		lastUsedNano := entry.lastUsedNano.Load()
		if lastUsedNano == 0 || nowNano-lastUsedNano <= idleNano {
			return true
		}

		// retire() marks the entry retired and defers Close until in-flight
		// work finishes, closing the TOCTOU where a query grabbed the entry
		// between the scan and this Close.
		if c.dnsForwarderCache.CompareAndDelete(k, entry) {
			if err := entry.retire(); err != nil && c.log != nil {
				c.log.WithError(err).Debugln("failed to retire idle dns forwarder")
			}
		}
		return true
	})
}

// classifyDnsForwardError extends the shared classifier with the one
// control-local error family: ErrDNSUDPConnPoolExhausted is local admission
// backpressure that never touched the network.
func classifyDnsForwardError(err error) commonerrors.ErrorClass {
	if errors.Is(err, ErrDNSUDPConnPoolExhausted) {
		return commonerrors.ClassTransportCongested
	}
	return commonerrors.ClassifyForwardError(err)
}

// dnsForwardFailurePolicy is the decision table for one classified DNS
// forward failure: what it counts toward, whether it is logged as a
// per-datagram drop, and whether it reports dialer unavailability. Whether a
// counted failure retires the cached forwarder is decided separately after
// counting, because the threshold rule reads the incremented counter.
type dnsForwardFailurePolicy struct {
	countFailure bool
	// countDropped marks a per-datagram drop: it feeds the drop counters that
	// the janitor's interval summary publishes, and nothing else. It is kept
	// separate from countFailure so a drop can never start counting toward
	// retirement or dialer-unavailable reporting.
	countDropped bool
	silent       bool
	logDropped   bool
	// reportUnavailable is the only field that touches dialer health.
	reportUnavailable bool
}

// dnsForwardFailurePolicyFor is the single decision table for classified
// forward failures. Soft classes never touch dialer health: a dropped
// datagram says nothing about the node, and caller cancellation or local
// backpressure never reached the network. Hard failures (and the soft-auth
// family, which for a DNS upstream means a misconfigured node) count, log at
// Warn, and report unavailability.
func dnsForwardFailurePolicyFor(class commonerrors.ErrorClass) dnsForwardFailurePolicy {
	switch class {
	case commonerrors.ClassSuccess, commonerrors.ClassCallerAbort:
		return dnsForwardFailurePolicy{silent: true}
	case commonerrors.ClassTransportCongested:
		// Local admission control (e.g. the UDP conn pool is exhausted): the
		// same do-nothing policy as a caller abort. Kept as its own class —
		// not folded into ClassCallerAbort — so future logging can tell local
		// backpressure from client cancellation; today no consumer
		// distinguishes them.
		return dnsForwardFailurePolicy{silent: true}
	case commonerrors.ClassDatagramDropped:
		// The transport drained one oversized or unattributable datagram
		// and the session stays usable. Keep the cached forwarder and the
		// dialer health untouched; a Debug line records the drop and the
		// drop counters feed the janitor's interval summary, so a transport
		// that drops systematically stays visible without a per-event warn.
		return dnsForwardFailurePolicy{logDropped: true, countDropped: true}
	default: // ClassSoftAuth, ClassHardFailure
		return dnsForwardFailurePolicy{
			countFailure:      true,
			reportUnavailable: true,
		}
	}
}

// handleDnsForwardFailure applies the decision table to one ForwardDNS
// error: classify once, then count, retire, log, and report according to the
// policy. This replaces the three per-helper filter copies that used to
// drift apart (the short-buffer misclassification that retired forwarders
// and reported dialers unavailable was exactly that drift).
func (c *DnsController) handleDnsForwardFailure(upstream *dns.Upstream, dialArg *dialArgument, key dnsForwarderKey, entry *cachedDnsForwarder, err error) {
	if err == nil {
		return
	}
	pol := dnsForwardFailurePolicyFor(classifyDnsForwardError(err))
	if pol.countDropped {
		c.dnsDroppedDatagrams.Add(1)
	}
	retireForwarder := false
	if pol.countFailure && entry != nil {
		entry.consecutiveErrors.Add(1)
		retireForwarder = c.shouldRetireCachedDnsForwarder(upstream, dialArg, entry, err)
	}
	if retireForwarder {
		c.retireCachedDnsForwarder(key, entry)
	}
	if !pol.silent {
		c.logDnsForwardFailure(upstream, dialArg, err, pol.logDropped)
	}
	if pol.reportUnavailable {
		c.reportDnsForwardFailure(dialArg, err)
	}
}

// dnsEvidenceNetworkType returns the DNS health-domain network type that
// carries a dialer's DNS transactional evidence. The domain is deliberately
// leg-agnostic: a DNS upstream failing over TCP and the same upstream failing
// over UDP are the same service failing on the same path, so both legs'
// outcomes are recorded against the DNS-UDP collections of the query's IP
// version — the collections the DNS chooser consults. A TCP-leg dial argument
// used to report through the traffic-failure path instead (threshold 50,
// evidence-blind), which is exactly how an interleaved degradation held a
// class for a whole production log.
func dnsEvidenceNetworkType(dialArg *dialArgument) *dialer.NetworkType {
	return &dialer.NetworkType{
		L4Proto:         consts.L4ProtoStr_UDP,
		IpVersion:       dialArg.ipversion,
		IsDns:           true,
		UdpHealthDomain: dialer.UdpHealthDomainDns,
	}
}

func (c *DnsController) reportDnsForwardFailure(dialArg *dialArgument, err error) {
	if dialArg == nil || err == nil || dialArg.bestDialer == nil {
		return
	}
	// Classification happened in handleDnsForwardFailure; only hard failures
	// and the soft-auth family reach here.
	dialArg.bestDialer.ReportUnavailableTransactional(dnsEvidenceNetworkType(dialArg), err)
	if rt := c.runtime(); rt != nil && rt.timeoutExceedCallback != nil {
		rt.timeoutExceedCallback(dialArg, err)
	}
	notifyProxyDialerHealthCheck(dialArg.bestDialer, dialArg.l4proto, err)
}

// reportDnsForwardSuccess feeds the serving dialer's DNS health domain with
// the successful outcome of one forward, on either leg. Failures already
// carried transactional evidence; without this success leg the evidence ring
// would only ever hear from bad days, and a healthy node under a
// sporadic-failure burst could be evicted with no way for its own traffic to
// vouch for it.
func (c *DnsController) reportDnsForwardSuccess(dialArg *dialArgument) {
	if dialArg == nil || dialArg.bestDialer == nil {
		return
	}
	dialArg.bestDialer.ReportAvailableTransactional(dnsEvidenceNetworkType(dialArg))
}

// logDnsForwardFailure logs one classified forward failure. A dropped
// datagram logs at Debug — a per-datagram event the next query recovers from
// by itself — everything else at Warn.
func (c *DnsController) logDnsForwardFailure(upstream *dns.Upstream, dialArg *dialArgument, err error, dropped bool) {
	if c == nil || c.log == nil || err == nil {
		return
	}
	if dropped && !c.log.IsLevelEnabled(logrus.DebugLevel) {
		return
	}
	fields := logrus.Fields{}
	if upstream != nil {
		fields["upstream"] = upstream.String()
	}
	if dialArg != nil {
		fields["network"] = string(dialArg.l4proto) + "+" + string(dialArg.ipversion)
		if dialArg.bestTarget.IsValid() {
			fields["target"] = dialArg.bestTarget.String()
		}
		if dialArg.bestOutbound != nil {
			fields["outbound"] = dialArg.bestOutbound.Name
			fields["policy"] = dialArg.bestOutbound.GetSelectionPolicy()
		}
		if dialArg.bestDialer != nil && dialArg.bestDialer.Property() != nil {
			fields["dialer"] = dialArg.bestDialer.Property().Name
		}
	}
	if dropped {
		// Per-datagram event: the transport drained one datagram and the
		// session stays usable. Warn here would be alert noise for a
		// condition the next query recovers from by itself.
		c.log.WithError(err).WithFields(fields).Debug("DNS forward dropped a datagram; session kept")
		return
	}
	c.log.WithError(err).WithFields(fields).Warn("DNS forward to upstream failed")
}

func (c *DnsController) shouldRetireCachedDnsForwarder(upstream *dns.Upstream, dialArg *dialArgument, entry *cachedDnsForwarder, err error) bool {
	if dialArg == nil || err == nil {
		return false
	}
	// Callers reach here only for hard failures and the soft-auth family;
	// caller aborts, local backpressure, and dropped datagrams are filtered
	// upstream by dnsForwardFailurePolicyFor.
	// UDP forwarders keep pooled sockets whose state can be poisoned by a single
	// timeout or stale-response burst. Flush the whole cached forwarder so the
	// next query starts from a clean socket pool.
	if dialArg.l4proto == consts.L4ProtoStr_UDP {
		return true
	}
	if upstream == nil || !isProxyBackedDialer(dialArg.bestDialer) {
		return false
	}
	// Retire any forwarder that has failed too many times in a row, even
	// stream-style ones, to prevent a permanently broken instance from
	// accumulating retries without relief.
	if entry != nil && entry.consecutiveErrors.Load() >= maxConsecutiveForwardErrors {
		return true
	}
	switch upstream.Scheme {
	case dns.UpstreamScheme_TCP,
		dns.UpstreamScheme_TCP_UDP,
		dns.UpstreamScheme_TLS,
		dns.UpstreamScheme_HTTPS,
		dns.UpstreamScheme_H3,
		dns.UpstreamScheme_QUIC:
		// Stream-style forwarders already rebuild their own transport state on
		// request failures. Retiring the whole cached forwarder for an ordinary
		// timeout only forces extra cold starts and can amplify control-plane
		// DNS failures into repeated proxy-host re-resolution loops.
		return false
	default:
		return false
	}
}

func (c *DnsController) retireCachedDnsForwarder(key dnsForwarderKey, entry *cachedDnsForwarder) {
	if entry == nil {
		return
	}
	if !c.dnsForwarderCache.CompareAndDelete(key, entry) {
		return
	}
	if err := entry.retire(); err != nil && c.log != nil {
		c.log.WithError(err).Debugln("failed to close retired dns forwarder")
	}
}

func newDnsForwarderKey(upstream *dns.Upstream, dialArg *dialArgument) dnsForwarderKey {
	key := dnsForwarderKey{}
	if upstream != nil {
		key.upstream = upstream.String()
	}
	if dialArg == nil {
		return key
	}
	key.l4proto = dialArg.l4proto
	key.ipversion = dialArg.ipversion
	if dialArg.bestDialer != nil && dialArg.bestDialer.Property() != nil {
		key.dialerName = dialArg.bestDialer.Property().Name
	}
	if dialArg.bestOutbound != nil {
		key.outboundName = dialArg.bestOutbound.Name
	}
	key.bestTarget = dialArg.bestTarget
	key.mark = dialArg.mark
	key.mptcp = dialArg.mptcp
	return key
}

func (c *DnsController) getOrCreateDnsForwarder(key dnsForwarderKey, upstream *dns.Upstream, dialArg *dialArgument) (*cachedDnsForwarder, error) {
	if c.dnsForwardersClosed.Load() {
		return nil, ErrDnsForwardersClosed
	}
	if !c.dnsForwarderGenerationCurrent(key) {
		return nil, context.Canceled
	}
	now := time.Now()

	for range 3 {
		if cached, ok := c.dnsForwarderCache.Load(key); ok {
			entry, ok := cached.(*cachedDnsForwarder)
			if !ok {
				// Corrupt entry: every writer stores a *cachedDnsForwarder.
				c.dnsForwarderCache.CompareAndDelete(key, cached)
				continue
			}
			entry.touch(now)
			return entry, nil
		}
		break
	}

	createdForwarder, createErr := dnsForwarderFactory(upstream, *dialArg, c.log)
	if createErr != nil {
		return nil, createErr
	}
	created := newCachedDnsForwarder(createdForwarder, now)

	actual, loaded := c.dnsForwarderCache.LoadOrStore(key, created)
	if loaded {
		// Another goroutine won the race; close the redundant instance.
		_ = createdForwarder.Close()
		entry, ok := actual.(*cachedDnsForwarder)
		if !ok {
			// Corrupt entry: every writer stores a *cachedDnsForwarder; drop
			// it so the next query builds a fresh forwarder.
			c.dnsForwarderCache.CompareAndDelete(key, actual)
			return nil, fmt.Errorf("corrupt cached dns forwarder entry: %T", actual)
		}
		entry.touch(now)
		return entry, nil
	}
	if c.dnsForwardersClosed.Load() {
		// The controller was closed between the entry check and this store.
		// Stores that landed before the sweep's Range reaches the key get
		// swept anyway; stores that land after the sweep passed would never
		// be closed by anyone, so undo this one and fail the in-flight
		// query instead. closeNow routes through the cached wrapper's
		// closeOnce, keeping the double-close with a concurrent sweep
		// idempotent.
		c.dnsForwarderCache.CompareAndDelete(key, created)
		_ = created.closeNow()
		return nil, ErrDnsForwardersClosed
	}
	// Reload can sweep the cache while the factory is running. Remove an
	// obsolete forwarder that was published after the sweep.
	if !c.dnsForwarderGenerationCurrent(key) {
		c.retireCachedDnsForwarder(key, created)
		return nil, context.Canceled
	}
	return created, nil
}

func (c *DnsController) dnsForwarderGenerationCurrent(key dnsForwarderKey) bool {
	rt := c.runtime()
	return key.generation == nil || (rt != nil && rt.upstreamHealth.generation == key.generation)
}

var (
	errDnsQuestionEcho = errors.New("reply does not echo the request question (possible spoofing or upstream cross-talk); dropped")
	errDnsNotResponse  = errors.New("upstream sent a DNS message with the response bit clear")
)

func (c *DnsController) forwardWithDialArg(parent context.Context, timeout time.Duration, health *dnsUpstreamHealthRegistry, upstream *dns.Upstream, dialArg *dialArgument, data []byte, question dnsmessage.Question) (*dnsmessage.Msg, *dnsUpstreamSource, error) {
	c.requireStore()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	key := newDnsForwarderKey(upstream, dialArg)
	attempt, err := health.admit(dnsUpstreamHealthKey(upstream, key), time.Now())
	if err != nil {
		if !errors.Is(err, errDnsUpstreamHealthFull) {
			return nil, nil, err
		}
		// Capacity is held entirely by in-flight exchanges. Health tracking is
		// best-effort bookkeeping; the query still forwards without it rather
		// than failing because a diagnostic table is saturated.
		attempt = dnsUpstreamAttempt{}
	}
	outcome := dnsUpstreamUnobserved
	defer func() { health.finish(attempt, outcome, time.Now(), c.log) }()
	if health != nil {
		key.generation = health.generation
	}
	for range 2 {
		entry, err := c.getOrCreateDnsForwarder(key, upstream, dialArg)
		if err != nil {
			return nil, nil, err
		}
		if !entry.beginUse() {
			continue
		}

		response, err := entry.forwarder.ForwardDNS(ctx, data)
		entry.endUse()
		if err != nil && !errors.Is(err, ErrDNSTruncated) {
			healthErr := err
			// The UDP watchdog can close a blocked socket at the deadline.
			if ctx.Err() == context.DeadlineExceeded && commonerrors.IsClosedConnection(err) {
				healthErr = context.DeadlineExceeded
			}
			// A shortened caller deadline is not the path's exchange budget:
			// the expiry is local bookkeeping that says nothing about the
			// upstream. It must not feed failure evidence, retire the cached
			// forwarder, log a forward failure, or report the dialer
			// unavailable. Only a full exchange budget (or a non-timeout
			// failure) is attributable to the path.
			var timeoutError interface{ Timeout() bool }
			if timeout < consts.DefaultDialTimeout && errors.As(healthErr, &timeoutError) && timeoutError.Timeout() {
				return nil, nil, err
			}
			if parent.Err() == nil && dnsForwardFailurePolicyFor(classifyDnsForwardError(healthErr)).countFailure {
				outcome = dnsUpstreamFailed
			}
			c.handleDnsForwardFailure(upstream, dialArg, key, entry, err)
			return nil, nil, err
		}
		// A truncated (TC=1) reply is the transport's retry signal, not a
		// final answer: it may omit the echoed question, so the response and
		// echo validation below would reject it before the TCP upgrade runs.
		// Handle the truncation signal first, but keep a reply that carries a
		// question for another name a clearly unrelated response.
		if errors.Is(err, ErrDNSTruncated) {
			if response != nil && question.Name != "" && len(response.Question) > 0 && !questionEchoMatches(question, response) {
				if parent.Err() == nil {
					outcome = dnsUpstreamFailed
				}
				return nil, nil, fmt.Errorf("upstream %v %w", upstream, errDnsQuestionEcho)
			}
			if response == nil || response.Response {
				if parent.Err() == nil && response != nil {
					outcome = dnsUpstreamAnswered
				}
				// A TC=1 reply is evidence of reachability even though it is
				// not a usable answer; the TCP retry still validates the
				// final response on its own leg.
				c.reportDnsForwardSuccess(dialArg)
			}
			return nil, nil, err
		}
		if response != nil && !response.Response {
			if parent.Err() == nil {
				outcome = dnsUpstreamFailed
			}
			return nil, nil, errDnsNotResponse
		}
		// A valid terminal error reply may omit the request question.
		if question.Name != "" && response != nil {
			if questionlessTerminalReply(response) {
				response.Question = []dnsmessage.Question{question}
			}
			if !questionEchoMatches(question, response) {
				if parent.Err() == nil {
					outcome = dnsUpstreamFailed
				}
				return nil, nil, fmt.Errorf("upstream %v %w", upstream, errDnsQuestionEcho)
			}
		}
		if response == nil && err == nil {
			if parent.Err() == nil {
				outcome = dnsUpstreamFailed
			}
			return nil, nil, errors.New("DNS forwarder returned no response")
		}
		if parent.Err() == nil && response != nil {
			outcome = dnsUpstreamAnswered
		}
		c.reportDnsForwardSuccess(dialArg)
		entry.consecutiveErrors.Store(0)
		if attempt.state == nil {
			return response, nil, nil
		}
		return response, &attempt.state.source, nil
	}
	return nil, nil, fmt.Errorf("dns forwarder retired before request could start")
}

func (c *DnsController) closeAllDnsForwarders() []error {
	if c == nil {
		return nil
	}
	// Set the closed flag before sweeping: combined with the post-store
	// recheck in getOrCreateDnsForwarder, this makes it impossible for an
	// in-flight query to leave a freshly created forwarder in the cache
	// after this sweep returns (see the ordering argument there).
	c.dnsForwardersClosed.Store(true)
	var errs []error
	c.dnsForwarderCache.Range(func(key, value any) bool {
		k := key.(dnsForwarderKey)
		c.dnsForwarderCache.Delete(k)
		entry, ok := value.(*cachedDnsForwarder)
		if !ok {
			// Corrupt entry: nothing to close.
			return true
		}
		if err := entry.closeNow(); err != nil {
			errs = append(errs, fmt.Errorf("close dns forwarder %q: %w", k.upstream, err))
		}
		return true
	})
	return errs
}

func (c *DnsController) retireAllDnsForwarders() []error {
	if c == nil {
		return nil
	}
	var errs []error
	c.dnsForwarderCache.Range(func(key, value any) bool {
		k := key.(dnsForwarderKey)
		entry, ok := value.(*cachedDnsForwarder)
		if !ok {
			// Corrupt entry: nothing to retire, just drop it.
			c.dnsForwarderCache.CompareAndDelete(k, value)
			return true
		}
		if !c.dnsForwarderCache.CompareAndDelete(k, entry) {
			return true
		}
		if err := entry.retire(); err != nil {
			errs = append(errs, fmt.Errorf("retire dns forwarder %q: %w", k.upstream, err))
		}
		return true
	})
	return errs
}

func (c *DnsController) ResetDnsForwarders() error {
	if c == nil || c.dnsControllerStore == nil {
		return nil
	}
	// Retire cached forwarders so new requests redial using the replacement
	// generation's runtime, while in-flight upstream exchanges finish cleanly.
	return errors.Join(c.retireAllDnsForwarders()...)
}

func (c *DnsController) dialSend(
	ctx context.Context,
	req *udpRequest,
	data []byte,
	id uint16,
	upstream *dns.Upstream,
	responseWriter dnsmessage.ResponseWriter,
	responseCacheKey string,
) (err error) {
	// Keep a reference to the original request bytes: data is later
	// overwritten with the packed response, but the client's EDNS0 size
	// must be read from the request when truncating oversized replies.
	dnsRequestData := data
	// Capture the invalidation epoch before the exchange so an answer that
	// arrives after a delete/flush cannot repopulate the removed entry.
	resolutionEpoch := c.cacheEpochSnapshot()
	resolution, err := c.resolveDNSUpstream(ctx, 0, req, data, upstream)
	if err != nil {
		return err
	}
	respMsg := resolution.response

	// RFC 8305 resolution delay: this is the delivery side, so a non-preferred
	// A/AAAA answer waits here for a preferred one without holding any shared
	// resolution state.
	respMsg = c.applyPreferenceWait(respMsg)

	if resolution.upstreamIndex.IsReserved() && c.log.IsLevelEnabled(logrus.DebugLevel) {
		var (
			qname string
			qtype string
		)
		if len(respMsg.Question) > 0 {
			q := respMsg.Question[0]
			qname = strings.ToLower(q.Name)
			qtype = QtypeToString(q.Qtype)
		}
		fields := logrus.Fields{
			"network":  resolution.networkType.String(),
			"outbound": resolution.dialArgument.bestOutbound.Name,
			"policy":   resolution.dialArgument.bestOutbound.GetSelectionPolicy(),
			"dialer":   resolution.dialArgument.bestDialer.Property().Name,
			"_qname":   qname,
			"qtype":    qtype,
			"pid":      req.routingResult.Pid,
			"dscp":     req.routingResult.Dscp,
			"pname":    ProcessName2String(req.routingResult.Pname[:]),
			"mac":      Mac2String(req.routingResult.Mac[:]),
		}
		switch resolution.upstreamIndex {
		case consts.DnsResponseOutboundIndex_Accept:
			c.log.WithFields(fields).Debugf("%v <-> %v", RefineSourceToShow(req.realSrc, req.realDst.Addr()), RefineAddrPortToShow(resolution.dialArgument.bestTarget))
		case consts.DnsResponseOutboundIndex_Reject:
			c.log.WithFields(fields).Debugf("%v -> reject", RefineSourceToShow(req.realSrc, req.realDst.Addr()))
		default:
			return fmt.Errorf("unknown upstream: %v", resolution.upstreamIndex.String())
		}
	}

	// Optimization: Send response first, then cache asynchronously.
	// This reduces client-perceived latency.
	//
	// Cache operations and BPF updates are fast, but doing them async is still beneficial:
	// - Reduces tail latency under load
	// - Follows "respond first, process later" best practice
	//
	// Trade-off: If caching fails, the response is still valid but won't be cached.
	// This is acceptable because:
	// - Cache failures are rare
	// - The response is already sent to the client
	// - Next request for same domain will just hit upstream again
	// Keep the id the same with request.
	respMsg.Id = id
	respMsg.Compress = true
	// If responseWriter is provided, use it to write the response.
	if responseWriter != nil {
		// For responseWriter path, cache synchronously because
		// responseWriter may need the message after we return.
		if err = c.storeResolvedResponse(respMsg, responseCacheKey, resolutionEpoch, resolution.source); err != nil {
			c.noteDnsCacheStoreFailure("response writer", err)
		}
		return responseWriter.WriteMsg(respMsg)
	}
	// Pack into a pooled DNS response buffer; data is consumed synchronously by the send.
	bufPtr := dnsResponseBufPool.Get().(*[]byte)
	defer dnsResponseBufPool.Put(bufPtr)
	data, err = respMsg.PackBuffer((*bufPtr)[:cap(*bufPtr)])
	if err != nil {
		return err
	}

	// Truncate only the outgoing wire message, including oversized OPT options.
	// Keep respMsg intact for asynchronous caching and later TCP retries.
	limit := dnsDefaultUDPSize
	if len(data) > limit {
		var reqMsg dnsmessage.Msg
		if err = reqMsg.Unpack(dnsRequestData); err == nil {
			limit = dnsUDPResponseSizeLimit(&reqMsg)
		}
		if len(data) > limit {
			// The datagram leaves with TC=1 set: count it in the same
			// truncation summary the listener and TCP paths feed, so
			// truncated_to_client stays a complete count.
			c.noteDnsTruncatedReplyToClient()
		}
		data = truncateDNSResponse(data, limit)
	}

	if err = sendRuntimeTrackedPkt(c.log, data, req.realDst, req.realSrc, req.replySoMark(), req.downloadRecorder()); err != nil {
		return err
	}

	// Cache asynchronously after sending response (UDP path only).
	// respMsg is owned by this function and won't be accessed after return,
	// so it's safe to use in goroutine without copying.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				c.log.Errorf("panic in async DNS cache: %v", r)
			}
		}()
		if err := c.storeResolvedResponse(respMsg, responseCacheKey, resolutionEpoch, resolution.source); err != nil {
			c.noteDnsCacheStoreFailure("async after send", err)
		}
	}()

	return nil
}
