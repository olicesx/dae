/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	componentdns "github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func tripDnsPath(t *testing.T, registry *dnsUpstreamHealthRegistry, key dnsForwarderKey, now time.Time) *dnsUpstreamHealth {
	t.Helper()
	var attempt dnsUpstreamAttempt
	for range dnsUpstreamBreakerThreshold {
		var err error
		attempt, err = registry.admit(key, now)
		require.NoError(t, err)
		registry.finish(attempt, dnsUpstreamFailed, now, nil)
	}
	return attempt.state
}

func TestDnsUpstreamRecoveryAdmission(t *testing.T) {
	registry := newDnsUpstreamHealthRegistry()
	key := dnsForwarderKey{upstream: "udp://192.0.2.53:53"}
	now := time.Now()
	old, err := registry.admit(key, now)
	require.NoError(t, err)
	state := tripDnsPath(t, registry, key, now)
	registry.finish(old, dnsUpstreamAnswered, now, nil)
	_, err = registry.admit(key, now)
	require.ErrorIs(t, err, ErrDnsUpstreamBreakerOpen)
	require.Equal(t, now.Add(dnsUpstreamCooldownBase), state.retryAt)

	const peers = 32
	now = state.retryAt
	admitted := make(chan dnsUpstreamAttempt, peers)
	denied := make(chan error, peers)
	var wg sync.WaitGroup
	for range peers {
		wg.Go(func() {
			attempt, err := registry.admit(key, now)
			if err != nil {
				denied <- err
				return
			}
			admitted <- attempt
		})
	}
	wg.Wait()
	close(denied)
	require.Len(t, admitted, 1)
	require.Len(t, denied, peers-1)
	for err := range denied {
		require.ErrorIs(t, err, ErrDnsUpstreamBreakerOpen)
	}
	registry.evictIdle(now.Add(time.Hour), time.Minute)
	require.Same(t, state, registry.paths[key], "in-flight probes must survive the janitor")
	registry.finish(<-admitted, dnsUpstreamUnobserved, now, nil)

	probe, err := registry.admit(key, now)
	require.NoError(t, err)
	require.True(t, probe.probe)
	registry.finish(probe, dnsUpstreamFailed, now, nil)
	require.Equal(t, now.Add(2*dnsUpstreamCooldownBase), state.retryAt)
	_, err = registry.admit(key, now)
	require.ErrorIs(t, err, ErrDnsUpstreamBreakerOpen)
	for _, cooldown := range []time.Duration{20 * time.Second, 40 * time.Second, time.Minute, time.Minute} {
		now = state.retryAt
		probe, err = registry.admit(key, now)
		require.NoError(t, err)
		registry.finish(probe, dnsUpstreamFailed, now, nil)
		require.Equal(t, now.Add(cooldown), state.retryAt)
	}
	probe, err = registry.admit(key, state.retryAt)
	require.NoError(t, err)
	registry.finish(probe, dnsUpstreamAnswered, state.retryAt, nil)
	require.False(t, registry.degraded(&state.source))
	require.Zero(t, state.failures)
	registry.evictIdle(now.Add(time.Hour), time.Minute)
	require.Empty(t, registry.paths)
}

func TestDnsUpstreamMixedTransportAndFamilies(t *testing.T) {
	const name = "mixed.example.com."
	const address = "192.0.2.53:53"
	var udpCalls, tcpCalls, v6Calls atomic.Int32
	installCorpusDnsForwarderFactory(t, func(upstream *componentdns.Upstream, arg dialArgument, log *logrus.Logger) (DnsForwarder, error) {
		if _, err := newDnsForwarder(upstream, arg, log); err != nil {
			return nil, err
		}
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			if arg.ipversion == consts.IpVersionStr_6 {
				v6Calls.Add(1)
				return dnsAResponseMsg(name, "203.0.113.7"), nil
			}
			if arg.l4proto == consts.L4ProtoStr_UDP {
				udpCalls.Add(1)
				return nil, io.ErrUnexpectedEOF
			}
			tcpCalls.Add(1)
			return dnsAResponseMsg(name, "203.0.113.7"), nil
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	target := netip.MustParseAddrPort(address)
	setScopedBestDialerChooser(ctrl, tcpAwareChooser(t, target, target))
	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_TCP_UDP, Hostname: "192.0.2.53", Port: 53}
	udp := &dialArgument{l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_4, bestTarget: target}
	tcp := &dialArgument{l4proto: consts.L4ProtoStr_TCP, ipversion: consts.IpVersionStr_4, bestTarget: target}
	udp6 := &dialArgument{l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_6, bestTarget: netip.MustParseAddrPort("[2001:db8::53]:53")}
	wire, err := corpusDnsQuery(1, name, dnsmessage.TypeA).Pack()
	require.NoError(t, err)
	query := func(primary *dialArgument) *dnsUpstreamSource {
		t.Helper()
		_, _, source, err := ctrl.forwardWithFallback(context.Background(), defaultUdpRequest(), upstream, primary, wire, false, ctrl.runtime())
		require.NoError(t, err)
		require.NotNil(t, source)
		return source
	}
	var fallback *dnsUpstreamSource
	for range dnsUpstreamBreakerThreshold + 1 {
		fallback = query(udp)
	}
	require.Same(t, fallback, query(tcp))
	require.Equal(t, consts.IpVersionStr_6, query(udp6).key.ipversion)
	require.EqualValues(t, dnsUpstreamBreakerThreshold, udpCalls.Load())
	require.EqualValues(t, dnsUpstreamBreakerThreshold+2, tcpCalls.Load())
	require.EqualValues(t, 1, v6Calls.Load())
}

func TestDnsUpstreamCountsOnlyValidatedReply(t *testing.T) {
	const name = "echo.example.com."
	var response *dnsmessage.Msg
	var forwardErr error
	var cancelDuringForward context.CancelFunc
	installCorpusDnsForwarderFactory(t, func(*componentdns.Upstream, dialArgument, *logrus.Logger) (DnsForwarder, error) {
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			if cancelDuringForward != nil {
				cancelDuringForward()
			}
			return response, forwardErr
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	registry := ctrl.runtime().upstreamHealth
	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_UDP, Hostname: "192.0.2.53", Port: 53}
	arg := &dialArgument{l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_4, bestTarget: netip.MustParseAddrPort("192.0.2.53:53")}
	key := newDnsForwarderKey(upstream, arg)
	query := corpusDnsQuery(1, name, dnsmessage.TypeA)
	wire, err := query.Pack()
	require.NoError(t, err)
	forward := func(ctx context.Context, timeout time.Duration) error {
		_, _, err := ctrl.forwardWithDialArg(ctx, timeout, registry, upstream, arg, wire, query.Question[0])
		return err
	}
	forwardErr = io.ErrUnexpectedEOF
	for range dnsUpstreamBreakerThreshold - 1 {
		require.ErrorIs(t, forward(context.Background(), consts.DefaultDialTimeout), forwardErr)
	}
	state := registry.paths[key]
	forwardErr = context.DeadlineExceeded
	require.ErrorIs(t, forward(context.Background(), time.Second), forwardErr)
	require.Equal(t, dnsUpstreamBreakerThreshold-1, state.failures)

	response, forwardErr = dnsAResponseMsg("other.example.com.", "203.0.113.7"), ErrDNSTruncated
	response.Truncated = true
	require.ErrorIs(t, forward(context.Background(), consts.DefaultDialTimeout), errDnsQuestionEcho)
	require.True(t, registry.degraded(&state.source))
	require.ErrorIs(t, forward(context.Background(), consts.DefaultDialTimeout), ErrDnsUpstreamBreakerOpen)

	state.retryAt = time.Now().Add(-time.Second)
	probeCtx, cancel := context.WithCancel(context.Background())
	cancelDuringForward = cancel
	response, forwardErr = nil, context.Canceled
	require.ErrorIs(t, forward(probeCtx, consts.DefaultDialTimeout), context.Canceled)
	require.Equal(t, dnsUpstreamBreakerThreshold, state.failures)
	require.False(t, state.probeInFlight)
	cancelDuringForward = nil

	response, forwardErr = query.Copy(), nil
	require.ErrorIs(t, forward(context.Background(), consts.DefaultDialTimeout), errDnsNotResponse)
	require.True(t, registry.degraded(&state.source))
	require.Equal(t, dnsUpstreamBreakerThreshold+1, state.failures)
	state.retryAt = time.Now().Add(-time.Second)

	response, forwardErr = &dnsmessage.Msg{MsgHdr: dnsmessage.MsgHdr{Response: true, Rcode: dnsmessage.RcodeServerFailure}}, nil
	require.NoError(t, forward(context.Background(), consts.DefaultDialTimeout))
	require.False(t, registry.degraded(&state.source))
	require.Equal(t, query.Question, response.Question)

	response, forwardErr = dnsAResponseMsg(name, "203.0.113.7"), ErrDNSTruncated
	response.Truncated = true
	require.ErrorIs(t, forward(context.Background(), consts.DefaultDialTimeout), ErrDNSTruncated)
	require.Zero(t, state.failures)
}

func TestDnsUpstreamWatchdogCloseCountsOnlyExchangeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		installCorpusDnsForwarderFactory(t, func(*componentdns.Upstream, dialArgument, *logrus.Logger) (DnsForwarder, error) {
			return &stubDnsForwarder{forward: func(ctx context.Context, _ []byte) (*dnsmessage.Msg, error) {
				<-ctx.Done()
				// UDP watchdog closes the socket to wake a blocked read.
				return nil, net.ErrClosed
			}}, nil
		})
		ctrl := newCorpusDnsController(t, truncatedTestConfig())
		registry := ctrl.runtime().upstreamHealth
		upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_UDP, Hostname: "192.0.2.53", Port: 53}
		arg := &dialArgument{l4proto: consts.L4ProtoStr_UDP, bestTarget: netip.MustParseAddrPort("192.0.2.53:53")}
		key := newDnsForwarderKey(upstream, arg)
		query := corpusDnsQuery(1, "watchdog.example.com.", dnsmessage.TypeA)
		wire, err := query.Pack()
		require.NoError(t, err)

		for _, scenario := range []struct {
			parent   context.Context
			timeout  time.Duration
			failures int
		}{
			{parent: context.Background(), timeout: time.Second},
			{parent: t.Context(), timeout: consts.DefaultDialTimeout, failures: 1},
		} {
			_, _, err := ctrl.forwardWithDialArg(scenario.parent, scenario.timeout, registry, upstream, arg, wire, query.Question[0])
			require.ErrorIs(t, err, net.ErrClosed)
			require.Equal(t, scenario.failures, registry.paths[key].failures)
		}
	})
}

func TestDnsUpstreamReloadDiscardsOldFallbackForwarder(t *testing.T) {
	const name = "reload.example.com."
	oldTCP := &lifecycleFakeForwarder{}
	started := make(chan struct{})
	release := make(chan struct{})
	var tcpConstructions atomic.Int32
	installCorpusDnsForwarderFactory(t, func(_ *componentdns.Upstream, arg dialArgument, _ *logrus.Logger) (DnsForwarder, error) {
		if arg.l4proto == consts.L4ProtoStr_UDP {
			return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
				return nil, io.ErrUnexpectedEOF
			}}, nil
		}
		if tcpConstructions.Add(1) == 1 {
			close(started)
			<-release
			return oldTCP, nil
		}
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			return dnsAResponseMsg(name, "203.0.113.8"), nil
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	target := netip.MustParseAddrPort("192.0.2.53:53")
	chooser := tcpAwareChooser(t, target, target)
	setScopedBestDialerChooser(ctrl, chooser)
	oldRuntime := ctrl.runtime()
	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_TCP_UDP, Hostname: "192.0.2.53", Port: 53}
	udp := &dialArgument{l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_4, bestTarget: target}
	tcp := &dialArgument{l4proto: consts.L4ProtoStr_TCP, ipversion: consts.IpVersionStr_4, bestTarget: target}
	wire, err := corpusDnsQuery(1, name, dnsmessage.TypeA).Pack()
	require.NoError(t, err)

	result := make(chan error, 1)
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _, _, err := ctrl.forwardWithFallback(context.Background(), defaultUdpRequest(), upstream, udp, wire, false, oldRuntime)
		result <- err
	})
	defer func() {
		unblock()
		wg.Wait()
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("request ended before TCP fallback: %v", err)
	case <-time.After(time.Second):
		t.Fatal("TCP fallback did not start")
	}
	_, err = ctrl.ReuseForReload(&DnsControllerOption{BestDialerChooser: chooser}, oldRuntime.routing)
	require.NoError(t, err)
	unblock()
	require.ErrorIs(t, <-result, context.Canceled)
	require.EqualValues(t, 1, oldTCP.closes.Load())

	response, _, source, err := ctrl.forwardWithFallback(context.Background(), defaultUdpRequest(), upstream, tcp, wire, false, ctrl.runtime())
	require.NoError(t, err)
	require.Equal(t, "203.0.113.8", dnsAnswerIPv4(t, response))
	require.Same(t, ctrl.runtime().upstreamHealth.generation, source.generation)
	require.EqualValues(t, 2, tcpConstructions.Load())
}

func TestDnsUpstreamStaleServingAndJanitorUseProducer(t *testing.T) {
	const name = "stale.example.com."
	for _, scenario := range []struct {
		name         string
		age          time.Duration
		tripProducer bool
		disableCache bool
		reload       bool
		wantStale    bool
	}{
		{name: "degraded producer", age: 2 * time.Minute, tripProducer: true, wantStale: true},
		{name: "request upstream alone is degraded", age: 2 * time.Minute},
		{name: "extension expired", age: dnsUpstreamStaleWindow + time.Second, tripProducer: true},
		{name: "optimistic cache disabled", age: 2 * time.Minute, tripProducer: true, disableCache: true},
		{name: "previous runtime", age: 2 * time.Minute, tripProducer: true, reload: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctrl := newCorpusDnsController(t, truncatedTestConfig())
			rt := *ctrl.runtime()
			rt.optimisticCacheEnabled = !scenario.disableCache
			rt.optimisticCacheTtl = 60
			rt.optimisticStaleReplyTtl = 25
			ctrl.runtimeState.Store(&rt)
			requested := dnsForwarderKey{upstream: "udp://192.0.2.53:53"}
			producer := dnsForwarderKey{upstream: "tcp://192.0.2.54:53"}
			tripDnsPath(t, rt.upstreamHealth, requested, time.Now())
			var source *dnsUpstreamSource
			if scenario.tripProducer {
				source = &tripDnsPath(t, rt.upstreamHealth, producer, time.Now()).source
			} else {
				attempt, err := rt.upstreamHealth.admit(producer, time.Now())
				require.NoError(t, err)
				rt.upstreamHealth.finish(attempt, dnsUpstreamAnswered, time.Now(), nil)
				source = &attempt.state.source
			}
			cacheKey := ctrl.cacheKey(name, dnsmessage.TypeA) + "|upstream@" + requested.upstream
			response := dnsAResponseMsg(name, "203.0.113.7")
			deadline := time.Now().Add(-scenario.age)
			deadlineFn := func(time.Time, string) (time.Time, time.Time) { return deadline, deadline }
			require.NoError(t, ctrl.updateDnsCacheDeadline(cacheKey, name, dnsmessage.TypeA, response.Answer, response.Ns, response.Extra, deadlineFn, source))
			if scenario.reload {
				updated := rt
				updated.upstreamHealth = newDnsUpstreamHealthRegistry()
				tripDnsPath(t, updated.upstreamHealth, producer, time.Now())
				ctrl.runtimeState.Store(&updated)
			}
			ctrl.evictExpiredDnsCache(time.Now())
			wire, refresh := ctrl.LookupDnsRespCache_(corpusDnsQuery(1, name, dnsmessage.TypeA), cacheKey, false)
			if scenario.wantStale {
				require.NotEmpty(t, wire)
				require.True(t, refresh)
				var answer dnsmessage.Msg
				require.NoError(t, answer.Unpack(wire))
				require.LessOrEqual(t, answer.Answer[0].Header().Ttl, uint32(25))
			} else {
				require.Empty(t, wire)
				require.False(t, refresh)
			}
		})
	}
}
