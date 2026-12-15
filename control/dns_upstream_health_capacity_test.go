/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	componentdns "github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func newDnsUpstreamHealthFillKey(i int) dnsForwarderKey {
	return dnsForwarderKey{
		upstream:   "udp://198.51.100.1:53",
		bestTarget: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), uint16(i)),
	}
}

// TestDnsUpstreamHealthCapacityEvictsIdleEntry pins L4: a full table must not
// silently drop tracking for a new path. When an idle entry exists, bounded
// eviction makes room and the new path gets a real tracked attempt.
func TestDnsUpstreamHealthCapacityEvictsIdleEntry(t *testing.T) {
	registry := newDnsUpstreamHealthRegistry()
	now := time.Now()
	for i := range maxDnsUpstreamHealthEntries {
		attempt, err := registry.admit(newDnsUpstreamHealthFillKey(i), now)
		require.NoError(t, err)
		require.NotNil(t, attempt.state)
		registry.finish(attempt, dnsUpstreamUnobserved, now, nil)
	}
	require.Len(t, registry.paths, maxDnsUpstreamHealthEntries)

	realKey := dnsForwarderKey{upstream: "udp://1.1.1.1:53", bestTarget: netip.MustParseAddrPort("1.1.1.1:53")}
	attempt, err := registry.admit(realKey, now)
	require.NoError(t, err, "an idle entry must be evicted to admit a new path")
	require.NotNil(t, attempt.state, "the new path must be tracked, not silently dropped")
	require.Len(t, registry.paths, maxDnsUpstreamHealthEntries)
	require.Same(t, attempt.state, registry.paths[realKey])
	registry.finish(attempt, dnsUpstreamAnswered, now, nil)
}

// TestDnsUpstreamHealthCapacityExplicitWhenBusy pins the other half of L4:
// when every retained slot is held by an in-flight exchange, capacity
// exhaustion is a distinguishable error instead of a valid zero attempt, and
// the forwarding path still serves the query without health tracking.
func TestDnsUpstreamHealthCapacityExplicitWhenBusy(t *testing.T) {
	const name = "capacity.example.com."
	installCorpusDnsForwarderFactory(t, func(*componentdns.Upstream, dialArgument, *logrus.Logger) (DnsForwarder, error) {
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			return dnsAResponseMsg(name, "198.51.100.46"), nil
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	registry := ctrl.runtime().upstreamHealth
	now := time.Now()
	for i := range maxDnsUpstreamHealthEntries {
		attempt, err := registry.admit(newDnsUpstreamHealthFillKey(i), now)
		require.NoError(t, err)
		require.NotNil(t, attempt.state)
	}

	realKey := dnsForwarderKey{upstream: "udp://1.1.1.1:53", bestTarget: netip.MustParseAddrPort("1.1.1.1:53")}
	attempt, err := registry.admit(realKey, now)
	require.ErrorIs(t, err, errDnsUpstreamHealthFull, "capacity exhaustion must be explicit")
	require.Nil(t, attempt.state)
	require.Len(t, registry.paths, maxDnsUpstreamHealthEntries)
	_, tracked := registry.paths[realKey]
	require.False(t, tracked)

	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_UDP, Hostname: "192.0.2.14", Port: 53}
	arg := &dialArgument{l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_4, bestTarget: netip.MustParseAddrPort("192.0.2.14:53")}
	query := corpusDnsQuery(3, name, dnsmessage.TypeA)
	wire, err := query.Pack()
	require.NoError(t, err)
	response, source, err := ctrl.forwardWithDialArg(context.Background(), consts.DefaultDialTimeout, registry, upstream, arg, wire, query.Question[0])
	require.NoError(t, err, "a saturated health table must not fail the query")
	require.NotNil(t, response)
	require.Equal(t, "198.51.100.46", dnsAnswerIPv4(t, response))
	require.Nil(t, source, "a query served while the table is full has no tracked source")
}

// TestDnsUpstreamCooldownClampsBelowThreshold keeps the cooldown helper safe
// for low failure counts: the shift amount must never be negative.
func TestDnsUpstreamCooldownClampsBelowThreshold(t *testing.T) {
	require.Equal(t, dnsUpstreamCooldownBase, dnsUpstreamCooldown(0))
	require.Equal(t, dnsUpstreamCooldownBase, dnsUpstreamCooldown(dnsUpstreamBreakerThreshold-1))
	require.Equal(t, dnsUpstreamCooldownBase, dnsUpstreamCooldown(dnsUpstreamBreakerThreshold))
	require.Equal(t, dnsUpstreamCooldownMax, dnsUpstreamCooldown(dnsUpstreamBreakerThreshold+100))
}
