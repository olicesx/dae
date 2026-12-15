/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	componentdns "github.com/daeuniverse/dae/component/dns"
	componentdialer "github.com/daeuniverse/dae/component/outbound/dialer"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// TestShortBudgetExpiryRecordsNoFailureEvidence pins L1: a shortened local
// attempt budget expiring is not evidence that the upstream is unreachable. It
// must not retire the cached UDP forwarder, count a breaker failure, or feed
// the DNS evidence ring; a full-budget timeout still does all three.
func TestShortBudgetExpiryRecordsNoFailureEvidence(t *testing.T) {
	const (
		name    = "short-budget.example.com."
		address = "192.0.2.53:53"
	)
	var constructions atomic.Int32
	installCorpusDnsForwarderFactory(t, func(*componentdns.Upstream, dialArgument, *logrus.Logger) (DnsForwarder, error) {
		constructions.Add(1)
		return &stubDnsForwarder{forward: func(ctx context.Context, _ []byte) (*dnsmessage.Msg, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	logger := logrus.New()
	dialer := componentdialer.NewDialerContext(t.Context(),
		&scriptedDialer{},
		&componentdialer.GlobalOption{Log: logger, CheckInterval: time.Second},
		componentdialer.InstanceOption{DisableCheck: true},
		&componentdialer.Property{},
	)
	t.Cleanup(func() { _ = dialer.Close() })

	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_UDP, Hostname: "192.0.2.53", Port: 53}
	target := netip.MustParseAddrPort(address)
	arg := &dialArgument{
		l4proto:    consts.L4ProtoStr_UDP,
		ipversion:  consts.IpVersionStr_4,
		bestTarget: target,
		bestDialer: dialer,
	}
	query := corpusDnsQuery(1, name, dnsmessage.TypeA)
	wire, err := query.Pack()
	require.NoError(t, err)
	registry := ctrl.runtime().upstreamHealth
	key := newDnsForwarderKey(upstream, arg)
	key.generation = registry.generation

	for range 6 {
		_, _, err := ctrl.forwardWithDialArg(context.Background(), 20*time.Millisecond, registry, upstream, arg, wire, query.Question[0])
		require.ErrorIs(t, err, context.DeadlineExceeded)
	}

	require.EqualValues(t, 1, constructions.Load(), "a shortened budget expiry must not retire the cached forwarder")
	raw, cached := ctrl.dnsForwarderCache.Load(key)
	require.True(t, cached, "the cached forwarder must survive repeated short-budget expiries")
	entry, ok := raw.(*cachedDnsForwarder)
	require.True(t, ok)
	require.Zero(t, entry.consecutiveErrors.Load(), "a shortened budget expiry must not count forward errors")

	state := registry.paths[dnsUpstreamHealthKey(upstream, newDnsForwarderKey(upstream, arg))]
	require.NotNil(t, state)
	require.Zero(t, state.failures, "a shortened budget expiry must not count breaker failures")
	require.True(t, dialer.MustGetAlive(dnsV4EvidenceType()),
		"a shortened budget expiry must not append DNS failure evidence")
}

// TestFullBudgetTimeoutStillCountsFailure is the guard on the L1 fix: only the
// shortened local budget is exempt. A full exchange-budget deadline still
// counts against the breaker and retires the UDP forwarder.
func TestFullBudgetTimeoutStillCountsFailure(t *testing.T) {
	const name = "full-budget.example.com."
	var constructions atomic.Int32
	installCorpusDnsForwarderFactory(t, func(*componentdns.Upstream, dialArgument, *logrus.Logger) (DnsForwarder, error) {
		constructions.Add(1)
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			return nil, context.DeadlineExceeded
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_UDP, Hostname: "192.0.2.54", Port: 53}
	arg := &dialArgument{
		l4proto:    consts.L4ProtoStr_UDP,
		ipversion:  consts.IpVersionStr_4,
		bestTarget: netip.MustParseAddrPort("192.0.2.54:53"),
	}
	query := corpusDnsQuery(2, name, dnsmessage.TypeA)
	wire, err := query.Pack()
	require.NoError(t, err)
	registry := ctrl.runtime().upstreamHealth

	_, _, err = ctrl.forwardWithDialArg(context.Background(), consts.DefaultDialTimeout, registry, upstream, arg, wire, query.Question[0])
	require.ErrorIs(t, err, context.DeadlineExceeded)
	state := registry.paths[dnsUpstreamHealthKey(upstream, newDnsForwarderKey(upstream, arg))]
	require.NotNil(t, state)
	require.Equal(t, 1, state.failures, "a full-budget timeout must count as a path failure")
	_, cached := ctrl.dnsForwarderCache.Load(newDnsForwarderKey(upstream, arg))
	require.False(t, cached, "a full-budget UDP failure must still retire the forwarder")
	require.EqualValues(t, 1, constructions.Load())
}
