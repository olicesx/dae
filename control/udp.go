/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/errors"
	ob "github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/outbound/pool"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

func shouldTryRawUDPFallback(err error, from, realTo netip.AddrPort) bool {
	if err == nil {
		return false
	}
	fromAddr := from.Addr()
	toAddr := realTo.Addr()
	if (fromAddr.Is4() || fromAddr.Is4In6()) != (toAddr.Is4() || toAddr.Is4In6()) {
		return false
	}
	// Keep fallback scope narrow: only DNS responses (source port 53).
	if from.Port() != 53 {
		return false
	}
	if stderrors.Is(err, ErrAnyfromBindFailed) {
		return true
	}
	if stderrors.Is(err, unix.EADDRINUSE) || stderrors.Is(err, unix.EADDRNOTAVAIL) {
		return true
	}
	// EINVAL is what the kernel returns when the bind address cannot be used as
	// a source for this destination, e.g. a loopback bind address writing to a
	// non-loopback client. That is exactly the case this fallback exists for.
	if stderrors.Is(err, unix.EINVAL) {
		return true
	}
	// Some net stack paths wrap errno and lose Is(err, errno) matching.
	// Match common bind/send failures conservatively.
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "address already in use") ||
		strings.Contains(errStr, "cannot assign requested address") ||
		strings.Contains(errStr, "sendto: invalid argument")
}

func tryRawUDPFallback(log *logrus.Logger, data []byte, from, realTo netip.AddrPort, soMark uint32, debugEnabled, errorEnabled bool, reason string, err error) bool {
	if !shouldTryRawUDPFallback(err, from, realTo) {
		return false
	}
	var fallbackErr error
	if from.Addr().Is4() || from.Addr().Is4In6() {
		fallbackErr = sendUDPv4RawInDaeNetns(data, from, realTo, soMark)
	} else {
		fallbackErr = sendUDPv6RawInDaeNetns(data, from, realTo, soMark)
	}
	if fallbackErr == nil {
		if debugEnabled {
			log.WithFields(logrus.Fields{
				"from":   from.String(),
				"to":     realTo.String(),
				"reason": reason,
			}).Debug("sendPkt: used raw UDP fallback")
		}
		return true
	}
	if errorEnabled {
		log.WithFields(logrus.Fields{
			"from":     from.String(),
			"to":       realTo.String(),
			"reason":   reason,
			"trigger":  err.Error(),
			"fallback": fallbackErr.Error(),
		}).Error("sendPkt: raw UDP fallback failed")
	}
	return false
}

var (
	// DefaultNatTimeout is the default NAT timeout for UDP connections.
	// Most DNS queries complete within seconds, and long-lived connections
	// (like QUIC) can use longer timeouts via QuicNatTimeout.
	DefaultNatTimeout = 30 * time.Second
	// QuicNatTimeout bounds long-lived UDP sessions (QUIC, proxy-backed game
	// flows). 5 minutes absorbs loading screens and menu phases that exceed
	// the 2-minute value; sessions still idle longer are reaped by the pool
	// janitor, and the eBPF conn-state backstop (UDP_CONN_STATE_TIMEOUT_NS)
	// must stay aligned with this constant.
	QuicNatTimeout = 5 * time.Minute
)

const (
	DnsNatTimeout  = 17 * time.Second // RFC 5452
	AnyfromTimeout = 5 * time.Second  // Do not cache too long.
	MaxRetry       = 2

	connectionErrorLogInterval = 5 * time.Second
)

func udpEndpointNetworkType(ue *UdpEndpoint) dialer.NetworkType {
	if ue != nil && ue.endpointNetworkType.L4Proto != "" {
		networkType := ue.endpointNetworkType
		if networkType.IpVersion == "" && ue.lAddr.IsValid() {
			networkType.IpVersion = consts.IpVersionFromAddr(ue.lAddr.Addr())
		}
		if networkType.L4Proto == consts.L4ProtoStr_UDP {
			networkType.IsDns = false
			if networkType.UdpHealthDomain == dialer.UdpHealthDomainUnset {
				networkType.UdpHealthDomain = dialer.UdpHealthDomainData
			}
		}
		return networkType
	}
	return dialer.NetworkType{
		L4Proto:         consts.L4ProtoStr_UDP,
		IpVersion:       consts.IpVersionFromAddr(ue.lAddr.Addr()),
		IsDns:           false,
		UdpHealthDomain: dialer.UdpHealthDomainData,
	}
}

func shouldRejectNewUdpDialSelection(res *proxyDialResult) bool {
	if res == nil || res.Dialer == nil {
		return false
	}
	networkType := res.SelectionNetworkTypeObj
	if res.AdmissionNetworkTypeObj != nil {
		networkType = res.AdmissionNetworkTypeObj
	}
	if networkType == nil || networkType.L4Proto != consts.L4ProtoStr_UDP {
		return false
	}
	if res.Outbound != nil && (res.Outbound.GetSelectionPolicy().IgnoresDialerHealth() ||
		res.Outbound.PinsSelection(ob.SelectionNetworkUDP)) {
		return false
	}
	return !res.Dialer.MustGetAlive(networkType)
}

func (c *ControlPlane) checkUdpEndpointHealth(ue *UdpEndpoint, isFastPath bool) bool {
	if ue == nil || ue.Dialer == nil || ue.IsDead() {
		return false
	}
	if ue.Outbound != nil && (ue.Outbound.GetSelectionPolicy().IgnoresDialerHealth() ||
		ue.Outbound.PinsSelection(ob.SelectionNetworkUDP)) {
		return true
	}
	if ue.survivesDialerHealthInvalidation() {
		// Once an endpoint has forwarded real traffic, treat it as a live session.
		// Control-plane health should gate only new dial selection; existing UDP
		// sessions must be retired by actual data-plane failures or timeout, not
		// by probe jitter.
		return true
	}
	networkType := udpEndpointNetworkType(ue)

	// Only endpoints that have never forwarded a packet are safe to cull based
	// on health probes alone.
	if !ue.Dialer.MustGetAlive(&networkType) {
		if !ue.retireIfUnforwardedForDialerHealth() {
			return !ue.IsDead()
		}
		if c.log.IsLevelEnabled(logrus.DebugLevel) {
			path := "UDP"
			if isFastPath {
				path = "fast-path UDP"
			}
			c.log.WithFields(logrus.Fields{
				"dialer": ue.Dialer.Property().Name,
				"alive":  ue.Dialer.MustGetAlive(&networkType),
			}).Debugf("Re-selecting outbound for existing %s endpoint due to dialer health.", path)
		}
		return false
	}
	return true
}

func (c *ControlPlane) allowConnectionErrorLog(now time.Time) bool {
	_, emit := c.connectionErrorLogAlert.observe(now, connectionErrorLogInterval)
	return emit
}

type DialOption struct {
	Target        string
	Dialer        *dialer.Dialer
	Outbound      *ob.DialerGroup
	Network       string
	NetworkType   *dialer.NetworkType
	SniffedDomain string
	IsDialIp      bool
	Excluded      *dialer.Dialer
	Binding       UdpFlowBinding
	// NowNano is an optional pre-calculated timestamp to avoid calling time.Now()
	// in the hot path. If 0, time.Now() will be used.
	NowNano int64
}

// dnsFastPathPermitted reports whether port-53 traffic may be absorbed into
// the DNS controller. A must_rules verdict (Must > 0) reserves the flow for
// the routing result's outbound: the kernel already decided, and userspace
// must forward the flow as plain traffic, matching the pre-fast-path
// semantics where Must forces isDns=false.
func dnsFastPathPermitted(routingResult *bpfRoutingResult) bool {
	return routingResult == nil || routingResult.Must == 0
}

func ChooseNatTimeout(data []byte, sniffDns bool) (dmsg *dnsmessage.Msg, timeout time.Duration) {
	if sniffDns {
		var dnsmsg dnsmessage.Msg
		if err := dnsmsg.Unpack(data); err == nil && !dnsmsg.Response && dnsmsg.Rcode == dnsmessage.RcodeSuccess {
			return &dnsmsg, DnsNatTimeout
		}
	}
	return nil, DefaultNatTimeout
}

func normalizeSendPktAddrFamily(from, realTo netip.AddrPort) (bindAddr, writeAddr netip.AddrPort) {
	bindAddr = from
	writeAddr = realTo

	// Pre-compute address types once for performance (avoid repeated method calls).
	// This ensures idempotency - multiple calls with same inputs produce same output.
	fromAddr := from.Addr()
	toAddr := realTo.Addr()

	fromIs4 := fromAddr.Is4()
	fromIs4In6 := fromAddr.Is4In6()
	toIs4 := toAddr.Is4()
	toIs4In6 := toAddr.Is4In6()
	fromIs6 := fromAddr.Is6() && !fromIs4In6
	toIs6 := toAddr.Is6() && !toIs4In6

	// Optimization 1: When both addresses are IPv4-compatible (pure or mapped),
	// unmap to pure IPv4 for better performance. AF_INET sockets are faster
	// than AF_INET6 and have lower overhead.
	if (fromIs4 || fromIs4In6) && (toIs4 || toIs4In6) {
		if fromIs4In6 {
			bindAddr = netip.AddrPortFrom(fromAddr.Unmap(), from.Port())
		}
		if toIs4In6 {
			writeAddr = netip.AddrPortFrom(toAddr.Unmap(), realTo.Port())
		}
		// Both addresses are now pure IPv4 - no further conversion needed.
		return bindAddr, writeAddr
	}

	// Case 2: IPv4 bind with IPv6 target → IPv6 wildcard.
	// Using IPv6 wildcard [::] instead of IPv4-mapped ensures:
	// - AnyfromPool creates a proper dual-stack socket
	// - Multiple IPv4 servers can share the same pool entry
	// - Better compatibility with multi-server scenarios
	if (fromIs4 || fromIs4In6) && toIs6 {
		bindAddr = netip.AddrPortFrom(netip.IPv6Unspecified(), from.Port())
		return bindAddr, writeAddr
	}

	// Case 3: IPv6 bind with IPv4 target → IPv4-mapped writeAddr.
	// This allows the AF_INET6 socket to send to IPv4 destinations.
	if fromIs6 && (toIs4 || toIs4In6) {
		writeAddr = netip.AddrPortFrom(netip.AddrFrom16(toAddr.As16()), realTo.Port())
		return bindAddr, writeAddr
	}

	// Fast path: same-family or already optimal.
	// No conversion needed - return as-is.
	return bindAddr, writeAddr
}

type udpEndpointReplySender func(log *logrus.Logger, data []byte, from netip.AddrPort, realTo netip.AddrPort, slot udpEndpointResponseConnSlot) error

func swapPinnedAnyfrom(slot **Anyfrom, next *Anyfrom) {
	if slot == nil {
		return
	}
	current := *slot
	if current == next {
		return
	}
	if next != nil {
		next.Pin()
	}
	*slot = next
	if current != nil {
		current.Unpin()
	}
}

// tryCachedResponseConn sends data through a cached response socket and
// reports whether the cached socket delivered the packet. get fetches the
// cached connection and clear evicts it once its mark no longer matches the
// reply's mark or the write fails; the two caches (the per-session slot and
// the per-bind-address cache) differ only in those accessors and in the
// cache_kind log tag.
func tryCachedResponseConn(
	log *logrus.Logger,
	data []byte,
	realTo, bindAddr, writeAddr netip.AddrPort,
	soMark uint32,
	traceEnabled, debugEnabled bool,
	cacheKind string,
	get func() *Anyfrom,
	clear func(cached *Anyfrom),
) bool {
	cached := get()
	if cached == nil {
		return false
	}
	if cached.soMark != soMark || (cached.lAddr.IsValid() && cached.lAddr != bindAddr) {
		cachedMark, cachedBind := cached.soMark, cached.lAddr
		clear(cached)
		if debugEnabled {
			log.WithFields(logrus.Fields{
				"cache_kind":  cacheKind,
				"cached_mark": cachedMark,
				"reply_mark":  soMark,
				"cached_bind": cachedBind.String(),
				"reply_bind":  bindAddr.String(),
			}).Debug("sendPkt: discarded cached socket with mismatched mark or bind address")
		}
		return false
	}
	_, err := cached.WriteToUDPAddrPort(data, writeAddr)
	if err == nil {
		if traceEnabled {
			log.WithFields(logrus.Fields{
				"to":         realTo.String(),
				"write_addr": writeAddr.String(),
				"cached":     true,
				"cache_kind": cacheKind,
			}).Trace("sendPkt: sent via cached socket")
		}
		return true
	}
	// Cached socket is stale or broken; clear the cache entry immediately so
	// the next call doesn't waste time retrying a dead socket.
	clear(cached)
	if debugEnabled {
		log.WithFields(logrus.Fields{
			"cache_kind": cacheKind,
			"error":      err.Error(),
		}).Debug("sendPkt: cached socket failed, getting new socket from pool")
	}
	return false
}

func sendPktWithResponseConnSlot(log *logrus.Logger, data []byte, from netip.AddrPort, realTo netip.AddrPort, soMark uint32, slot udpEndpointResponseConnSlot, cache udpEndpointResponseConnCache) (err error) {
	// Proxy chain support: Use original 'from' address as bindAddr to ensure
	// each server response gets its own UDP socket. This prevents response mixing
	// when multiple IPv6 servers would otherwise share [::]:port (wildcard binding).
	//
	// Cross-family handling ensures socket type matches write address family:
	// - IPv6->IPv4: Convert writeAddr to IPv4-mapped IPv6 for dual-stack socket
	// - IPv4->IPv6: Convert bindAddr to IPv4-mapped IPv6 to create IPv6 socket
	bindAddr, writeAddr := normalizeSendPktAddrFamily(from, realTo)
	traceEnabled := log != nil && log.IsLevelEnabled(logrus.TraceLevel)
	debugEnabled := log != nil && log.IsLevelEnabled(logrus.DebugLevel)
	errorEnabled := log != nil && log.IsLevelEnabled(logrus.ErrorLevel)

	if traceEnabled {
		log.WithFields(logrus.Fields{
			"from":       from.String(),
			"to":         realTo.String(),
			"bind_addr":  bindAddr.String(),
			"write_addr": writeAddr.String(),
			"data_size":  len(data),
		}).Trace("sendPkt: preparing to send UDP packet")
	}

	// Try cached socket first (for Symmetric NAT sessions)
	if slot != nil && tryCachedResponseConn(log, data, realTo, bindAddr, writeAddr, soMark, traceEnabled, debugEnabled, "slot",
		func() *Anyfrom { return slot.Load() },
		func(cached *Anyfrom) { slot.CompareAndSwap(cached, nil) }) {
		return nil
	}

	if cache != nil && tryCachedResponseConn(log, data, realTo, bindAddr, writeAddr, soMark, traceEnabled, debugEnabled, "bind_addr",
		func() *Anyfrom { return cache.CachedResponseConn(bindAddr) },
		func(cached *Anyfrom) { cache.ClearCachedResponseConn(bindAddr, cached) }) {
		return nil
	}

	uConn, isNew, err := DefaultAnyfromPool.getOrCreateWithMark(bindAddr, soMark)
	if err != nil {
		if tryRawUDPFallback(log, data, from, realTo, soMark, debugEnabled, errorEnabled, "get-or-create", err) {
			return nil
		}
		if stderrors.Is(err, ErrAnyfromBindFailed) {
			// Return the error instead of silently dropping. The caller decides
			// whether the packet loss is acceptable (reply path) or must be retried.
			return err
		}
		if errorEnabled {
			log.WithFields(logrus.Fields{
				"bind_addr": bindAddr.String(),
				"error":     err.Error(),
			}).Error("sendPkt: failed to get or create socket from pool")
		}
		return err
	}
	if traceEnabled {
		log.WithFields(logrus.Fields{
			"bind_addr":  bindAddr.String(),
			"new_socket": isNew,
		}).Trace("sendPkt: got socket from pool")
	}

	_, err = uConn.WriteToUDPAddrPort(data, writeAddr)
	if err != nil {
		if tryRawUDPFallback(log, data, from, realTo, soMark, debugEnabled, errorEnabled, "write-to-udp", err) {
			return nil
		}
		if errorEnabled {
			log.WithFields(logrus.Fields{
				"bind_addr":  bindAddr.String(),
				"write_addr": writeAddr.String(),
				"data_size":  len(data),
				"error":      err.Error(),
			}).Error("sendPkt: WriteToUDPAddrPort failed")
		}
		return err
	}

	if traceEnabled {
		log.WithFields(logrus.Fields{
			"to":         realTo.String(),
			"write_addr": writeAddr.String(),
			"data_size":  len(data),
		}).Trace("sendPkt: successfully sent packet")
	}

	// Update caller's cached socket so future calls skip the pool lookup
	if slot != nil && err == nil {
		slot.Swap(uConn)
	}
	if cache != nil && err == nil {
		cache.StoreCachedResponseConn(bindAddr, uConn)
	}
	return err
}

// sendPkt sends a UDP packet to the destination.
// Parameters:
//   - log: logger to use
//   - data: packet data to send
//   - from: source address of the packet (for logging/metadata only)
//   - realTo: destination address where the packet should be sent
//   - afp: optional cached Anyfrom socket for Symmetric NAT sessions
//
// udpReplyReinjectionDrops counts reply packets dropped by local reinjection
// failures. Dropping is deliberate (the endpoint stays alive to avoid rebuild
// storms), and noteUdpReplyReinjectionDrop surfaces the running count through
// a power-of-two paced Debug line so a sustained drop rate stays visible to
// operators.
var udpReplyReinjectionDrops atomic.Uint64

// noteUdpReplyReinjectionDrop counts one dropped reply and reports it at a
// power-of-two pace (first and 2^n-th occurrence), carrying the running drop
// count: a per-drop Debug line cannot show a drop rate, and silence cannot
// show that the condition never cleared.
func noteUdpReplyReinjectionDrop(log *logrus.Logger, err error, from, clientAddr netip.AddrPort, dataLen int) {
	count := udpReplyReinjectionDrops.Add(1)
	if log != nil && log.IsLevelEnabled(logrus.DebugLevel) && count&(count-1) == 0 {
		log.WithError(err).WithFields(logrus.Fields{
			"from":      from.String(),
			"to":        clientAddr.String(),
			"data_size": dataLen,
			"drops":     count,
		}).Debug("forwardUdpEndpointReplyToClient: reply to client failed (packet dropped)")
	}
}

// recordUdpEndpointDownload meters reply bytes into this plane's store and
// against the endpoint's current outbound. The counters are resolved per call
// (one atomic pointer load) rather than cached on UdpEndpoint: a retained
// session can be handed another outbound after its creation, and UdpEndpoint
// is the UDP hot path's largest per-session object, so it carries no API-only
// state.
func (c *ControlPlane) recordUdpEndpointDownload(ue *UdpEndpoint, n int64) {
	if ue == nil {
		return
	}
	c.recordDownloadTrafficFor(ue.Outbound.Counters(), n)
}

func forwardUdpEndpointReplyToClient(log *logrus.Logger, ue *UdpEndpoint, data []byte, from netip.AddrPort, clientAddr netip.AddrPort, send udpEndpointReplySender, recordDownload func(int64)) error {
	recordDownload = normalizeTrafficRecord(recordDownload)
	var cacheSlot udpEndpointResponseConnSlot
	var cacheProvider udpEndpointResponseConnCache
	replySoMark := ue.replySoMark()
	if ue != nil {
		cacheSlot = ue.responseConnSlot()
		cacheProvider = ue
	}
	// Local reply reinjection failures do not mean the upstream proxy session is
	// broken. Keeping the endpoint alive avoids recreating a fresh UDP session
	// for every subsequent client packet after a transient local send failure.
	if send == nil {
		if err := sendPktWithResponseConnSlot(log, data, from, clientAddr, replySoMark, cacheSlot, cacheProvider); err != nil {
			noteUdpReplyReinjectionDrop(log, err, from, clientAddr, len(data))
			return nil
		}
		recordDownload(int64(len(data)))
		return nil
	}
	if err := send(log, data, from, clientAddr, cacheSlot); err != nil {
		noteUdpReplyReinjectionDrop(log, err, from, clientAddr, len(data))
		return nil
	}
	recordDownload(int64(len(data)))
	return nil
}

// handleRetainedUDPEndpoint writes one datagram through a session that a
// previous routing epoch established. It reports whether the datagram was
// consumed. On a reply-drought rebuild the session's conn-state pin is handed
// back instead of being dropped: the caller dials the replacement on the
// current epoch and must keep the pin until that replacement tracks the flow
// (daeuniverse/dae#1137), exactly as the current-epoch paths do.
func (c *ControlPlane) handleRetainedUDPEndpoint(data []byte, src, realDst netip.AddrPort, routingResult *bpfRoutingResult, flowDecision UdpFlowDecision) (consumed bool, rebuildPin func()) {
	manager, _ := c.controlPlaneSessionManager()
	if manager == nil {
		return false, nil
	}
	ue, ok := manager.retainedUDPEndpoint(src, realDst, routingResult, c.PolicyEpoch())
	if !ok {
		return false, nil
	}
	if !c.checkUdpEndpointHealth(ue, true) {
		ue.retire()
		// Same treatment as the write-failure retirement below: retire, then
		// decline the shortcut so the triggering datagram is delivered on a
		// fresh session instead of dying with the drained one.
		return false, nil
	}
	if ue.peerNeedsDedicatedSession(realDst, time.Now()) {
		// A peer whose mapping the far end has forgotten gets the same treatment
		// on a retained session as on a current-epoch one: decline the shortcut
		// so the normal path dials it its own session instead of writing into a
		// hole. The retained session keeps serving its other peers until its
		// epoch drains.
		return false, nil
	}
	if flowDecision.HasConfirmedQuicState() || ue.SniffedDomain != "" {
		ue.UpdateNatTimeout(QuicNatTimeout)
	}
	ue.TrackUdpConnStateTuplePair(src, realDst)
	_, err := ue.WriteTo(data, ue.dialTargetForWrite(realDst))
	if err != nil {
		if isUdpEndpointWriteTolerated(err) {
			// Transient write failure: drop the datagram, keep the session.
			return true, nil
		}
		if lifecycle, lifecycleOK := newUdpSessionLifecycleContext(ue, ""); lifecycleOK && c.shouldPenalizeUdpEndpointWriteError(err) {
			lifecycle.reportUnavailable(fmt.Errorf("retained UDP endpoint write failed: %w", err))
		}
		ue.retire()
		if c.log != nil && c.log.IsLevelEnabled(logrus.DebugLevel) {
			c.log.WithFields(logrus.Fields{
				"from": src.String(),
				"to":   realDst.String(),
			}).WithError(err).Debug("Retired process-owned UDP endpoint after write failure; redialing on the current path")
		}
		// Decline the shortcut instead of consuming the datagram: the
		// current-epoch path treats the same failure (a reply-drought rebuild
		// classifies as a normal close) as remove-and-redial and delivers the
		// triggering datagram on the fresh session. A draining old epoch
		// should not lose one datagram per drought event.
		//
		// The pin travels with the decline: releasing it here would delete the
		// conn-state entry before the replacement below re-tracks the flow,
		// reopening the gap the pin exists to close.
		return false, takeUdpEndpointRebuildPin(err)
	}
	// The retained endpoint still belongs to this plane's connection, so
	// meter it through the plane-bound recorder like every other egress
	// write: the global recorder would attribute bytes of a retiring
	// generation to whichever store is published mid-reload. A batched
	// endpoint is the exception: its flush reports via the aggregator's
	// SentReporter, so inline metering would double-count (same guard as
	// batchOwnsAccounting in handlePkt).
	if ue.sentReporter == nil {
		c.recordUploadTrafficFor(ue.Outbound.Counters(), int64(len(data)))
		if lifecycle, lifecycleOK := newUdpSessionLifecycleContext(ue, ""); lifecycleOK {
			lifecycle.reportTrafficSuccess()
		}
	}
	return true, nil
}

func currentPolicyUDPRoutingResult(stale *bpfRoutingResult) *bpfRoutingResult {
	result := &bpfRoutingResult{
		Outbound:         uint8(consts.OutboundControlPlaneRouting),
		RoutingEpochSlot: bpfRoutingEpochSlotUnknown,
	}
	if stale == nil {
		return result
	}
	result.Mac = stale.Mac
	result.Pname = stale.Pname
	result.Pid = stale.Pid
	result.Dscp = stale.Dscp
	return result
}

func (c *ControlPlane) prepareUnownedUDPCurrentPolicyFallback(src, dst netip.AddrPort, stale *bpfRoutingResult) (*bpfRoutingResult, bool, error) {
	// Any generation that still admits work may re-route stale-attribution
	// packets. During a staged reload the retiring listener's in-flight
	// packets would otherwise be dropped once the cut-over moves the active
	// epoch away, even though this generation's outbound runtime is still
	// alive until Close. Closed generations keep the conservative drop path.
	if c == nil || !c.acceptsRoutingEpochExecution() {
		return nil, false, nil
	}
	manager, _ := c.controlPlaneSessionManager()
	retired, err := manager.retireUnpinnedUDPConnState(src, dst)
	if !retired {
		return nil, false, err
	}
	return currentPolicyUDPRoutingResult(stale), true, err
}

func (c *ControlPlane) handlePktWithPrefetch(data []byte, src, realDst netip.AddrPort, routingResult *bpfRoutingResult, flowDecision UdpFlowDecision, prefetched *UdpEndpoint, prefetchKey UdpEndpointKey, prefetchOK bool) (err error) {
	consumed, rebuildPin := c.handleRetainedUDPEndpoint(data, src, realDst, routingResult, flowDecision)
	if consumed {
		return nil
	}
	owner, release, ownerErr := c.acquireRoutingEpochExecutionOwner(routingResult)
	if ownerErr != nil {
		// A replacement for this epoch cannot use the cached routing result.
		// Drop our temporary pin before checking whether the tuple can be
		// retired. Pins owned by other live endpoints still block fallback.
		if rebuildPin != nil {
			rebuildPin()
		}
		if stderrors.Is(ownerErr, errRoutingEpochOwnerUnavailable) {
			if fallbackResult, fallback, retireErr := c.prepareUnownedUDPCurrentPolicyFallback(src, realDst, routingResult); fallback {
				if retireErr != nil && c.log != nil && c.log.IsLevelEnabled(logrus.DebugLevel) {
					c.log.WithError(retireErr).Debug("Failed to remove unowned stale UDP conn-state before current-policy fallback")
				}
				return c.handlePktOwned(data, src, realDst, fallbackResult, flowDecision, nil, UdpEndpointKey{}, false, nil)
			}
		}
		return fmt.Errorf("select UDP routing epoch owner: %w", ownerErr)
	}
	if release != nil {
		defer release()
	}
	if owner != c {
		return owner.handlePktOwned(data, src, realDst, routingResult, flowDecision, prefetched, prefetchKey, prefetchOK, rebuildPin)
	}
	return c.handlePktOwned(data, src, realDst, routingResult, flowDecision, prefetched, prefetchKey, prefetchOK, rebuildPin)
}

// handlePktOwned delivers one datagram on the plane that owns the routing
// epoch. rebuildPin is an optional conn-state pin inherited from a retained
// session that rebuilt while writing this datagram; like a pin taken on the
// paths below, it is released once the replacement tracks the flow, or at
// return when the datagram is not delivered through a replacement.
func (c *ControlPlane) handlePktOwned(data []byte, src, realDst netip.AddrPort, routingResult *bpfRoutingResult, flowDecision UdpFlowDecision, prefetched *UdpEndpoint, prefetchKey UdpEndpointKey, prefetchOK bool, rebuildPin func()) (err error) {
	var realSrc netip.AddrPort
	var domain string
	var ueKey UdpEndpointKey
	var excludedDialer *dialer.Dialer
	// Held from a reply-drought rebuild until the replacement tracks the
	// flow (daeuniverse/dae#1137).
	defer func() {
		if rebuildPin != nil {
			rebuildPin()
		}
	}()
	now := time.Now()
	nowNano := now.UnixNano()
	realSrc = src
	routeScope := udpEndpointRouteScope{}
	forceSymmetricKey := false
	if c.udpRouteScopeSensitive {
		routeScope = newUdpEndpointRouteScope(routingResult)
		forceSymmetricKey = udpRouteScopeNeedsDestinationAffinity(routingResult)
	}

	// Valid DNS to port 53 is answered by the ingress fast path before it
	// reaches here, unless the routing verdict carries must (see
	// dnsFastPathPermitted). Those flows are ordinary UDP: the kernel already
	// chose the outbound, and userspace must not absorb them into the DNS
	// controller. Port-53 packets that are not valid DNS also take this path.

	var ue *UdpEndpoint
	var ueExists bool
	var replayPackets []pool.PB
	defer func() {
		for _, pkt := range replayPackets {
			pkt.Put()
		}
	}()

	// Determine the correct endpoint key for initial lookup based on flow classification.
	// This avoids double sync.Map lookups by pre-selecting the appropriate key:
	// - Symmetric NAT (Src+Dst) for confirmed QUIC/sniffing sessions on sniff-eligible UDP
	// - Full-Cone NAT (Src-only) for other UDP traffic
	isQuicInitial := flowDecision.IsQuicInitial
	var quicSnifferKey PacketSnifferKey
	failedQuicDcidKnown := false
	if isQuicInitial {
		quicSnifferKey = flowDecision.PacketSnifferKey()
		failedQuicDcidKnown = IsQuicDcidFailedAt(quicSnifferKey, now)
	}
	ueKey = flowDecision.EndpointKeyForInitialLookupWithScope(routeScope, forceSymmetricKey)
	if prefetchOK && prefetched != nil && prefetchKey == ueKey {
		// Same-packet reuse of the routing-cache Get. Lifetime is this
		// packet only; a binding miss never sets prefetchOK, so NAT
		// cross-probe still runs when the live key may differ.
		ue, ueExists = prefetched, true
	} else {
		ue, ueExists = DefaultUdpEndpointPool.Get(ueKey)
	}
	if !ueExists && !forceSymmetricKey {
		if ueKey.Dst.Port() != 0 {
			// Sniff-eligible UDP can re-enter here with a symmetric lookup even
			// though the live session is already tracked under the cheaper
			// src-only key. Reuse that exact src-only endpoint when it targets
			// the same remote, otherwise we fork a second UdpEndpoint for the
			// same 4-tuple and start another read loop.
			srcOnlyKey := flowDecision.FullConeNatEndpointKeyWithScope(routeScope)
			if srcOnlyKey != ueKey {
				if candidate, ok := DefaultUdpEndpointPool.Get(srcOnlyKey); ok &&
					candidate.DialTarget == realDst.String() {
					ueKey = srcOnlyKey
					ue = candidate
					ueExists = true
				}
			}
		} else {
			// The reverse race also exists: a sniff-eligible packet may have
			// already created a symmetric endpoint before a sibling ordinary
			// packet reaches here. Probe that exact symmetric key before
			// creating a new src-only endpoint so the visible UDP flow stays
			// single-instanced.
			symmetricKey := flowDecision.SymmetricNatEndpointKeyWithScope(routeScope)
			if symmetricKey != ueKey {
				if candidate, ok := DefaultUdpEndpointPool.Get(symmetricKey); ok &&
					candidate.DialTarget == realDst.String() {
					ueKey = symmetricKey
					ue = candidate
					ueExists = true
				}
			}
		}
	}
	if !ueExists {
		if fallbackKey, ok := flowDecision.InitialLookupFallbackKeyWithScope(routeScope, forceSymmetricKey); ok {
			ueKey = fallbackKey
			ue, ueExists = DefaultUdpEndpointPool.Get(ueKey)
		}
	}
	// A full-cone session can outlive the usefulness of one of its peers: the
	// far end reaps that peer's forwarding mapping, its datagrams are dropped,
	// and the session stays healthy for every other peer. The endpoint-level
	// drought gate cannot fire there, because a live peer keeps the reply clock
	// fresh, so the reaped peer would stay dead for the life of the session.
	// Escalate that peer to its own symmetric session — the same evidence-based
	// escalation already used for sniffed domains and confirmed QUIC flows —
	// which hands it a fresh forwarding source port without touching the peers
	// that are still working. This is deliberately the only place dae accepts
	// two endpoints for one source address, and only after per-peer evidence.
	// The retained-endpoint path above consults the same gate and declines its
	// shortcut for a reaped peer, so a draining epoch recovers here too.
	if ueExists && !forceSymmetricKey && ue != nil && !ueKey.Dst.IsValid() &&
		ue.peerNeedsDedicatedSession(realDst, now) {
		forceSymmetricKey = true
		ueKey = flowDecision.SymmetricNatEndpointKeyWithScope(routeScope)
		// A miss is expected right after the promotion: the dial path below
		// creates the dedicated session under this key.
		ue, ueExists = DefaultUdpEndpointPool.Get(ueKey)
	}
	if ueExists {
		switch {
		case ue.SniffedDomain == "" && isQuicInitial:
			snifferObserved := false
			snifferChanged := false
			// Same-flow QUIC packets are serialized by ordered ingress, so a quick
			// flow-family presence check safely avoids the expensive global scan
			// when no active sniffing state exists for this 4-tuple family.
			if DefaultPacketSnifferSessionMgr.HasFlowFamilySession(quicSnifferKey) {
				snifferObserved, snifferChanged = DefaultPacketSnifferSessionMgr.ObserveFlowFamilyQuicInitial(quicSnifferKey, data)
			}

			// With sniffing restricted to explicit QUIC ports, the only remaining
			// reset guard we need is "same QUIC Initial must not retrigger reset".
			// Keep reuse when the active sniffer family still matches the same
			// connection ID, and only tear down the probing endpoint when the
			// current Initial conflicts with an already-observed QUIC session.
			shouldResetForQuicInitial := quicSnifferKey.HasCacheableDcid() && snifferChanged
			if shouldResetForQuicInitial {
				removedSniffers := DefaultPacketSnifferSessionMgr.RemoveFlowFamilySessions(quicSnifferKey)
				if c.log.IsLevelEnabled(logrus.DebugLevel) {
					c.log.WithFields(logrus.Fields{
						"src":              realSrc,
						"dst":              realDst,
						"failed_dcid":      failedQuicDcidKnown,
						"sniffer_observed": snifferObserved,
						"sniffers_removed": removedSniffers,
					}).Debug("Removed trapped domain-less UdpEndpoint for new QUIC Initial packet after flow-family mismatch")
				}
				_ = DefaultUdpEndpointPool.Remove(ueKey, ue)
				ue = nil
				ueExists = false
				break
			}
			if !c.checkUdpEndpointHealth(ue, false) {
				ue = nil
				ueExists = false
			}
		case ue.SniffedDomain != "":
			// It is quic ...
			// Fast path.
			domain = ue.SniffedDomain
			dialTarget := ue.dialTargetForWrite(realDst)

			if !c.checkUdpEndpointHealth(ue, true) {
				ue = nil
				ueExists = false
			} else {
				// Update NAT timeout for QUIC connections to ensure proper timeout
				// based on the actual forwarding state (QUIC needs longer timeout)
				ue.UpdateNatTimeout(QuicNatTimeout)

				if c.log.IsLevelEnabled(logrus.TraceLevel) {
					fields := logrus.Fields{
						"network":  "udp(fp)",
						"outbound": ue.Outbound.Name,
						"policy":   ue.Outbound.GetSelectionPolicy(),
						"dialer":   ue.Dialer.Property().Name,
						"sniffed":  domain,
						"ip":       RefineAddrPortToShow(realDst),
						"pid":      routingResult.Pid,
						"dscp":     routingResult.Dscp,
						"pname":    ProcessName2String(routingResult.Pname[:]),
						"mac":      Mac2String(routingResult.Mac[:]),
					}
					c.log.WithFields(fields).Tracef("%v <-> %v", RefineSourceToShow(realSrc, realDst.Addr()), dialTarget)
				}

				ue.TrackUdpConnStateTuplePair(realSrc, realDst)
				_, err = ue.WriteTo(data, dialTarget)
				if err == nil {
					// A batched endpoint only queues the datagram in WriteTo;
					// the flush reports the real bytes and health signal via the
					// aggregator's SentReporter. Inline accounting here would
					// double-count both (same guard as batchOwnsAccounting in
					// handlePkt).
					if ue.sentReporter == nil {
						c.recordUploadTrafficFor(ue.Outbound.Counters(), int64(len(data)))
						if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
							lifecycle.reportTrafficSuccess()
						}
					}
					return nil
				}
				if isUdpEndpointWriteTolerated(err) {
					// Transient write failure: drop the datagram, keep the session.
					return nil
				}
				rebuildPin = chainUdpConnStatePins(rebuildPin, takeUdpEndpointRebuildPin(err))
				if c.log.IsLevelEnabled(logrus.DebugLevel) {
					c.log.WithFields(logrus.Fields{
						"to":      realDst.String(),
						"domain":  domain,
						"pid":     routingResult.Pid,
						"dscp":    routingResult.Dscp,
						"pname":   ProcessName2String(routingResult.Pname[:]),
						"mac":     Mac2String(routingResult.Mac[:]),
						"from":    realSrc.String(),
						"network": "udp(fp)",
						"err":     err.Error(),
					}).Debugln("Failed to write UDP fast-path packet. Remove stale endpoint and rebuild.")
				}
				if c.shouldPenalizeUdpEndpointWriteError(err) {
					if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
						lifecycle.reportUnavailable(fmt.Errorf("udp endpoint write failed: %w", err))
					}
					excludedDialer = ue.Dialer
				}
				_ = DefaultUdpEndpointPool.Remove(ueKey, ue)
				ue = nil
				ueExists = false
			}
		default:
			// Non-fast-path existing endpoint. Check health.
			if !c.checkUdpEndpointHealth(ue, false) {
				ue = nil
				ueExists = false
			}
		}
	}

	// To keep consistency with kernel program, we only sniff DNS request sent to 53.
	var natTimeout time.Duration
	if domain == "" && !ueExists {
		// Fast path: only sniff-eligible QUIC Initial packets should enter sniffing.
		// All other UDP traffic should be forwarded immediately without blocking.
		if !isQuicInitial {
			// Not a QUIC Initial packet - skip sniffing entirely.
			// Even if there's an existing sniffer session, non-QUIC packets
			// should not be delayed by the sniffing process.
			goto afterSniffing
		}

		// Create sniffer key with DCID for QUIC connections.
		// Each DCID is like a different bus - passengers (packets) wait
		// for their specific bus to depart (complete sniffing).
		// Check if this DCID has failed sniffing before.
		// Failed DCIDs bypass sniffing entirely and use IP routing directly.
		// This prevents blocking when a previous sniffing attempt timed out.
		key := quicSnifferKey
		if failedQuicDcidKnown {
			goto afterSniffing
		}

		// Get or create sniffer for this DCID.
		_sniffer, _ := DefaultPacketSnifferSessionMgr.GetOrCreate(key, nil)
		_sniffer.Mu.Lock()
		sniffer := DefaultPacketSnifferSessionMgr.Get(key)
		if _sniffer == sniffer {

			// Check if we've hit the bypass threshold for this DCID.
			// After consecutive failures, fall back to IP routing to avoid
			// indefinitely blocking QUIC connections waiting for sniffing completion.
			if sniffer.ShouldBypassSniff(now) {
				// Mark this DCID as failed - subsequent packets will bypass sniffing.
				MarkQuicDcidFailed(key, quicDcidFailureReasonSoftBypass)
				sniffer.Mu.Unlock()
				goto afterSniffing
			}

			// Safe sniffing: wrap in a function to allow recover() from potential
			// sniffer panics (e.g., malformed packets or internal logic errors).
			func() {
				defer func() {
					if r := recover(); r != nil {
						if c.log.IsLevelEnabled(logrus.ErrorLevel) {
							c.log.WithFields(logrus.Fields{
								"src":   realSrc,
								"dst":   realDst,
								"panic": r,
							}).Error("UDP sniffing panicked; bypassing sniffing for this DCID")
						}
						MarkQuicDcidFailed(key, quicDcidFailureReasonPanic)
						sniffer.Mu.Unlock()
					}
				}()

				_, _ = sniffer.ObserveQuicInitial(data)
				sniffer.AppendData(data)
				domain, err = sniffer.SniffUdp()
				if err != nil {
					// Check for decrypt failures (malformed packets).
					// If decryption repeatedly fails, the packets are not valid QUIC
					// and retrying is pointless. Give up quickly.
					if stderrors.Is(err, sniffing.ErrNotApplicable) {
						sniffer.consecutiveDecryptFailures++
						if sniffer.consecutiveDecryptFailures >= consecutiveDecryptFailuresThreshold {
							// Too many decrypt failures - mark DCID as failed.
							if c.log.IsLevelEnabled(logrus.DebugLevel) {
								c.log.WithFields(logrus.Fields{
									"src":      realSrc.String(),
									"dst":      realDst.String(),
									"failures": sniffer.consecutiveDecryptFailures,
								}).Debug("QUIC decrypt failed repeatedly, marking DCID as failed")
							}
							MarkQuicDcidFailed(key, quicDcidFailureReasonDecryptFailure)
							sniffer.Mu.Unlock()
							return
						}
					} else {
						// Reset decrypt failure counter on non-decrypt errors.
						sniffer.consecutiveDecryptFailures = 0
					}

					// Log unexpected errors for debugging but don't drop packet.
					if !sniffing.IsSniffingError(err) {
						if logrus.IsLevelEnabled(logrus.DebugLevel) {
							logrus.WithError(err).
								WithField("from", realSrc).
								WithField("to", realDst).
								Debug("UDP sniffing encountered unexpected error but continue processing")
						}
					}
				}

				if sniffer.NeedMore() {
					// We don't record No SNI streak for NeedMore because handshakes naturally span multiple packets.
					sniffer.Mu.Unlock()
					return
				}

				if (err != nil && !stderrors.Is(err, sniffing.ErrNeedMore)) || domain == "" {
					sniffer.RecordSniffNoSni(now)
				} else if domain != "" {
					sniffer.RecordSniffSuccess()
				}

				if err != nil {
					if logrus.IsLevelEnabled(logrus.TraceLevel) {
						logrus.WithError(err).
							WithField("from", realSrc).
							WithField("to", realDst).
							Trace("sniffUdp")
					}
				}

				// Flush previously buffered packets on the same endpoint path before the
				// current packet so QUIC sniff completion preserves original ingress order.
				toReplay := sniffer.Data()[1 : len(sniffer.Data())-1] // Skip the first empty and the last (self).
				if len(toReplay) > 0 {
					replayPackets = make([]pool.PB, 0, len(toReplay))
					for _, d := range toReplay {
						dCopy := pool.Get(len(d))
						copy(dCopy, d)
						replayPackets = append(replayPackets, dCopy)
					}
				}
				sniffer.CompactPacketState()
				sniffer.Mu.Unlock()
			}()
			if sniffer.NeedMore() {
				return nil
			}

		} else {
			_sniffer.Mu.Unlock()
			// sniffer may be nil.
		}
	}

afterSniffing:
	if routingResult.Mark == 0 {
		routingResult.Mark = c.soMarkFromDae
	}
	// Dial and send.
	// Rewritten domains already avoid full-cone endpoints (see
	// UdpFlowDecision.EndpointKeyForDial). Still open: a mapping of
	// Dialer + Target Domain => remotely resolved IP so flows whose target is
	// only known by domain could reuse one endpoint even without QUIC.

	// Get udp endpoint.
	// foundUeKey captures the endpoint key that the initial Get succeeded with.
	// When the target key at dial time equals foundUeKey, we can reuse ue directly
	// and skip the redundant GetOrCreate sync.Map lookup (common path: non-QUIC
	// existing endpoint, zero domain upgrade).
	foundUeKey := ueKey
	// The steady state (no sniff-replay packets) is a single payload: keep
	// it on the stack and only build a heap slice when replays exist.
	var payloadsHeap [][]byte
	var inline [1][]byte
	payloads := inline[:0]
	if len(replayPackets) > 0 {
		payloadsHeap = make([][]byte, 0, len(replayPackets)+1)
		for _, pkt := range replayPackets {
			payloadsHeap = append(payloadsHeap, pkt)
		}
		payloads = payloadsHeap
	}
	payloads = append(payloads, data)
	packetIndex := 0
	retry := 0
	var isNew bool
	networkType := &dialer.NetworkType{
		L4Proto:         consts.L4ProtoStr_UDP,
		IpVersion:       consts.IpVersionFromAddr(realDst.Addr()),
		IsDns:           false,
		UdpHealthDomain: dialer.UdpHealthDomainData,
	}
	// Keep UDP target pinned to original destination IP to avoid QUIC session issues.
	dialTarget := ue.dialTargetForWrite(realDst)
getNew:
	if retry > MaxRetry {
		c.log.WithFields(logrus.Fields{
			"src":     RefineSourceToShow(realSrc, realDst.Addr()),
			"network": networkType.String(),
			"dialer":  ue.Dialer.Property().Name,
			"retry":   retry,
		}).Warnln("Touch max retry limit.")
		return fmt.Errorf("touch max retry limit")
	}

	// Determine NAT timeout based on connection type
	natTimeout = flowDecision.NatTimeoutForDial(domain)

	// Allocate symmetric endpoints only for confirmed QUIC state. If the initial
	// lookup found an existing symmetric endpoint via the sniff-eligible UDP
	// path, keep using that existing entry instead of silently forking a new
	// src-only one.
	ueKey = flowDecision.EndpointKeyForDialWithScope(domain, routeScope, forceSymmetricKey)
	if ueExists && foundUeKey.Dst.Port() != 0 && ueKey.Dst.Port() == 0 {
		ueKey = foundUeKey
		natTimeout = ue.natTimeout()
	}
	if ueExists &&
		foundUeKey.Dst.Port() == 0 &&
		ueKey.Dst.Port() != 0 &&
		domain == "" &&
		ue.SniffedDomain == "" &&
		ue.DialTarget == dialTarget {
		ueKey = foundUeKey
		natTimeout = ue.natTimeout()
	}

	// Fast path: reuse the endpoint already loaded by the initial Get when the
	// target key is unchanged (non-QUIC existing flow, no domain upgrade).
	// On any retry the endpoint was removed, so we always call GetOrCreate.
	if retry == 0 && ueExists && ueKey == foundUeKey {
		// Update NAT timeout based on current forwarding state.
		// Keep the proxy-backed floor: without it every fast-path packet
		// would shrink a hy2 endpoint to DefaultNatTimeout (30s), expiring
		// long-lived game sessions during brief quiet phases.
		ue.UpdateNatTimeout(effectiveUdpEndpointNatTimeout(ue.Dialer, natTimeout))
		isNew = false
	} else {
		connStateOwner := udpConnStateOwner(c.core)
		endpointDrainTracker := c.drainTracker
		sessionManager, _ := c.controlPlaneSessionManager()
		if sessionManager != nil {
			connStateOwner = sessionManager
			endpointDrainTracker = nil
		}
		replyLog := c.log
		// Copies for GetDialOption below. A closure captures its variables by
		// reference, and a variable captured by an escaping closure is moved to
		// the heap for the whole function: capturing the flow-scope names
		// directly made every datagram allocate both, including the
		// cached-endpoint path above that never reaches this block. The copies
		// exist only on this dial path. GetDialOption runs synchronously inside
		// GetOrCreate, before either name is assigned again below.
		domainForDial, excludedDialerForDial := domain, excludedDialer
		ue, isNew, err = DefaultUdpEndpointPool.GetOrCreate(ueKey, &UdpEndpointOptions{
			Ctx: c.ctx,
			// Handler handles response packets and send it to the client.
			Handler: func(ue *UdpEndpoint, data []byte, from netip.AddrPort) (err error) {
				// The recorder closes over the endpoint instead of living on it, so
				// it follows the endpoint's current outbound (see
				// recordUdpEndpointDownload). It does not escape the callee's frame,
				// so the reply path still allocates nothing.
				return forwardUdpEndpointReplyToClient(replyLog, ue, data, from, realSrc, nil, func(n int64) {
					c.recordUdpEndpointDownload(ue, n)
				})
			},
			NatTimeout:     natTimeout,
			ConnStateOwner: connStateOwner,
			DrainTracker:   endpointDrainTracker,
			admissionGate:  &c.udpEndpointAdmission,
			Log:            c.log,
			NowNano:        nowNano,
			sessionManager: sessionManager,
			egressRuntime:  c.egressRuntime,
			// The batch aggregator is the only component that knows how many
			// datagrams really left the socket, so it owns the upload meter
			// and the health report for batched endpoints. The plain
			// (non-batched) path keeps the inline accounting below.
			SentReporter: func(sent *UdpEndpoint, datagrams, bytes int) {
				if bytes > 0 {
					c.recordUploadTrafficFor(sent.Outbound.Counters(), int64(bytes))
				}
				if datagrams <= 0 {
					return
				}
				if lifecycle, ok := newUdpSessionLifecycleContext(sent, ""); ok {
					lifecycle.reportTrafficSuccess()
				}
			},
			GetDialOption: func(ctx context.Context) (option *DialOption, err error) {
				dialParam := &proxyDialParam{
					Outbound:    consts.OutboundIndex(routingResult.Outbound),
					Must:        routingResult.Must != 0,
					Domain:      domainForDial,
					Mac:         routingResult.Mac,
					Dscp:        routingResult.Dscp,
					ProcessName: routingResult.Pname,
					Src:         realSrc,
					Dest:        realDst,
					Mark:        routingResult.Mark,
					Network:     "udp",
					Excluded:    excludedDialerForDial,
				}

				res, err := c.chooseProxyDialer(dialParam)
				if err != nil {
					if res != nil {
						c.noteOutboundDialError(res)
					} else if dialParam.Outbound != consts.OutboundBlock {
						c.outboundCountersForIndex(dialParam.Outbound).AddError()
					}
					if res != nil && res.Outbound != nil && stderrors.Is(err, ob.ErrNoAliveDialer) {
						res.Outbound.HandleNoAliveDialer(
							res.OrigNetworkType,
							res.SelectionNetworkTypeObj,
							realSrc,
							realDst,
							domainForDial,
							res.IsDialIp,
						)
						return nil, err
					}
					return nil, err
				}
				if shouldRejectNewUdpDialSelection(res) {
					if res.Outbound != nil {
						res.Outbound.HandleNoAliveDialer(
							res.OrigNetworkType,
							res.SelectionNetworkTypeObj,
							realSrc,
							realDst,
							domainForDial,
							res.IsDialIp,
						)
					}
					return nil, ob.ErrNoAliveDialer
				}

				option = &DialOption{
					// Keep fixed-IP target even if chooseProxyDialer selected a domain target.
					Target:        dialTarget,
					Dialer:        res.Dialer,
					Outbound:      res.Outbound,
					Network:       res.Network,
					NetworkType:   res.SelectionNetworkTypeObj,
					SniffedDomain: res.SniffedDomain,
					IsDialIp:      res.IsDialIp,
					Excluded:      excludedDialerForDial,
					NowNano:       nowNano,
				}
				option.Binding = newUdpFlowBinding(c.PolicyEpoch(), res.OutboundIndex, res.Mark, res.Must, option)
				return option, nil
			},
		})
		if err != nil {
			if stderrors.Is(err, ob.ErrNoAliveDialer) || stderrors.Is(err, ErrEndpointFailed) ||
				stderrors.Is(err, errUdpEndpointAdmissionClosed) {
				// Already emitted a rate-limited diagnostic log above, or hit negative cache.
				return nil
			}
			if c.allowConnectionErrorLog(now) {
				return fmt.Errorf("failed to GetOrCreate: %w", err)
			}
			return nil
		}
	}

	// If GetOrCreate reused an existing endpoint on the slow path, re-check the
	// exact endpoint network type before writing. This keeps the slow path aligned
	// with the fast-path health checks and exact per-family invalidation.
	if !isNew && !c.checkUdpEndpointHealth(ue, false) {
		// Exclude the dead dialer to force selection of a different one on retry.
		excludedDialer = ue.Dialer
		retry++
		goto getNew
	}
	if domain == "" {
		// It is used for showing.
		domain = ue.SniffedDomain
	}
	ue.TrackUdpConnStateTuplePair(realSrc, realDst)
	if rebuildPin != nil {
		rebuildPin()
		rebuildPin = nil
	}

	// A batched endpoint only queues the datagram inside WriteTo; the flush
	// reports the real bytes and the health signal from the aggregator's
	// reportFlushed. Counting here would meter datagrams that a later failed or
	// never-run flush dropped, and mark the dialer healthy for them.
	batchOwnsAccounting := ue.sentReporter != nil

	for packetIndex < len(payloads) {
		_, err = ue.WriteTo(payloads[packetIndex], dialTarget)
		if err != nil {
			if isUdpEndpointWriteTolerated(err) {
				// Transient write failure: drop this datagram, keep the session.
				packetIndex++
				continue
			}
			rebuildPin = chainUdpConnStatePins(rebuildPin, takeUdpEndpointRebuildPin(err))
			if c.log.IsLevelEnabled(logrus.DebugLevel) {
				c.log.WithFields(logrus.Fields{
					"to":      realDst.String(),
					"domain":  domain,
					"pid":     routingResult.Pid,
					"dscp":    routingResult.Dscp,
					"pname":   ProcessName2String(routingResult.Pname[:]),
					"mac":     Mac2String(routingResult.Mac[:]),
					"from":    realSrc.String(),
					"network": networkType.StringWithoutDns(),
					"err":     err.Error(),
					"retry":   retry,
					"packet":  packetIndex,
				}).Debugln("Failed to write UDP packet request. Try to remove old UDP endpoint and retry.")
			}
			if c.shouldPenalizeUdpEndpointWriteError(err) {
				if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
					lifecycle.reportUnavailable(fmt.Errorf("udp endpoint write failed: %w", err))
				}
			}
			// Ensure the failed dialer is excluded in the immediate retry if it was a real failure.
			// For normal closures, we still remove the endpoint but don't penalize the dialer.
			if c.shouldPenalizeUdpEndpointWriteError(err) {
				excludedDialer = ue.Dialer
			}
			_ = DefaultUdpEndpointPool.Remove(ueKey, ue)
			retry++
			goto getNew
		}
		if !batchOwnsAccounting {
			c.recordUploadTrafficFor(ue.Outbound.Counters(), int64(len(payloads[packetIndex])))
		}
		packetIndex++
	}
	if !batchOwnsAccounting {
		if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
			lifecycle.reportTrafficSuccess()
		}
	}

	// Per-flow routing traces are Debug, and only for new endpoints.
	// Reused endpoints (QUIC/BT) stay silent even at Debug to avoid
	// exploding logs. Raise log_level to debug to restore new-flow traces.
	if isNew && c.log.IsLevelEnabled(logrus.DebugLevel) {
		c.log.WithFields(logrus.Fields{
			"network":  networkType.StringWithoutDns(),
			"outbound": ue.Outbound.Name,
			"policy":   ue.Outbound.GetSelectionPolicy(),
			"dialer":   ue.Dialer.Property().Name,
			"sniffed":  domain,
			"ip":       RefineAddrPortToShow(realDst),
			"pid":      routingResult.Pid,
			"dscp":     routingResult.Dscp,
			"pname":    ProcessName2String(routingResult.Pname[:]),
			"mac":      Mac2String(routingResult.Mac[:]),
		}).Debugf("%v <-> %v", RefineSourceToShow(realSrc, realDst.Addr()), dialTarget)
	}

	return nil
}

func (c *ControlPlane) shouldPenalizeUdpEndpointWriteError(err error) bool {
	return err != nil && !errors.IsUDPEndpointNormalClose(err)
}
