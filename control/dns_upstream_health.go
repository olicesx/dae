/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"sync"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/sirupsen/logrus"
)

const (
	dnsUpstreamBreakerThreshold = 3
	dnsUpstreamCooldownBase     = 5 * time.Second
	dnsUpstreamCooldownMax      = 60 * time.Second
	dnsUpstreamStaleWindow      = 30 * time.Minute
	// Transparent DNS can select arbitrarily many destinations. Bound retained
	// route state even before the first idle sweep.
	maxDnsUpstreamHealthEntries = 4096
)

// ErrDnsUpstreamBreakerOpen means the path is cooling down or already has a
// recovery query in flight. No exchange was attempted.
var ErrDnsUpstreamBreakerOpen = errors.New("dns upstream breaker open")

// errDnsUpstreamHealthFull means every retained slot is held by an in-flight
// exchange and no idle entry could be evicted to make room. The caller may
// still forward the query, but it must not mistake the zero attempt for a
// tracked one.
var errDnsUpstreamHealthFull = errors.New("dns upstream health registry full")

type dnsUpstreamSource struct {
	key        dnsForwarderKey
	generation *byte
}

// DNS health follows the actual route. Plain TCP selected directly from
// tcp+udp and plain TCP selected as a fallback share a single health entry.
func dnsUpstreamHealthKey(upstream *dns.Upstream, key dnsForwarderKey) dnsForwarderKey {
	if upstream != nil && upstream.Scheme == dns.UpstreamScheme_TCP_UDP {
		plain := *upstream
		switch key.l4proto {
		case consts.L4ProtoStr_TCP:
			plain.Scheme = dns.UpstreamScheme_TCP
		case consts.L4ProtoStr_UDP:
			plain.Scheme = dns.UpstreamScheme_UDP
		}
		key.upstream = plain.String()
	}
	return key
}

// The registry lives in a runtime snapshot. Each transition, including
// admission and eviction, is serialized under its mutex. No I/O holds it.
type dnsUpstreamHealthRegistry struct {
	mu         sync.Mutex
	generation *byte
	paths      map[dnsForwarderKey]*dnsUpstreamHealth
}

func newDnsUpstreamHealthRegistry() *dnsUpstreamHealthRegistry {
	return &dnsUpstreamHealthRegistry{generation: new(byte), paths: make(map[dnsForwarderKey]*dnsUpstreamHealth)}
}

type dnsUpstreamHealth struct {
	source        dnsUpstreamSource
	failures      int
	retryAt       time.Time
	lastActivity  time.Time
	probeInFlight bool
	inFlight      int
	epoch         uint64
}

type dnsUpstreamAttempt struct {
	state *dnsUpstreamHealth
	epoch uint64
	probe bool
}

type dnsUpstreamOutcome uint8

const (
	dnsUpstreamUnobserved dnsUpstreamOutcome = iota
	dnsUpstreamAnswered
	dnsUpstreamFailed
)

func dnsUpstreamCooldown(failures int) time.Duration {
	// Clamp below the threshold: a negative shift would panic, and callers
	// outside finish's threshold branch must observe the base cooldown.
	backoff := max(failures-dnsUpstreamBreakerThreshold, 0)
	return min(dnsUpstreamCooldownBase<<min(backoff, 4), dnsUpstreamCooldownMax)
}

func (r *dnsUpstreamHealthRegistry) admit(key dnsForwarderKey, now time.Time) (dnsUpstreamAttempt, error) {
	if r == nil || key.upstream == "" {
		return dnsUpstreamAttempt{}, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.paths[key]
	if state == nil {
		if len(r.paths) >= maxDnsUpstreamHealthEntries && !r.evictOneIdleLocked(now) {
			return dnsUpstreamAttempt{}, errDnsUpstreamHealthFull
		}
		state = &dnsUpstreamHealth{source: dnsUpstreamSource{key: key, generation: r.generation}}
		r.paths[key] = state
	}
	if now.Before(state.retryAt) || state.probeInFlight {
		return dnsUpstreamAttempt{}, ErrDnsUpstreamBreakerOpen
	}
	probe := !state.retryAt.IsZero()
	state.probeInFlight = probe
	state.inFlight++
	state.lastActivity = now
	return dnsUpstreamAttempt{state: state, epoch: state.epoch, probe: probe}, nil
}

// evictOneIdleLocked bounds the retained path table at capacity by dropping
// one entry that has no exchange in flight. Prefer an entry whose breaker
// cooldown has already elapsed, then the least recently active: both are the
// stalest state to lose and neither is gating a retry. In-flight exchanges
// keep their entries so their outcomes still land on the state they admitted.
func (r *dnsUpstreamHealthRegistry) evictOneIdleLocked(now time.Time) bool {
	var (
		victimKey  dnsForwarderKey
		victim     *dnsUpstreamHealth
		victimCold bool
	)
	for key, state := range r.paths {
		if state.inFlight != 0 {
			continue
		}
		cold := !now.Before(state.retryAt)
		if victim == nil ||
			(cold && !victimCold) ||
			(cold == victimCold && state.lastActivity.Before(victim.lastActivity)) {
			victimKey, victim, victimCold = key, state, cold
		}
	}
	if victim == nil {
		return false
	}
	delete(r.paths, victimKey)
	return true
}

func (r *dnsUpstreamHealthRegistry) finish(attempt dnsUpstreamAttempt, outcome dnsUpstreamOutcome, now time.Time, log *logrus.Logger) {
	state := attempt.state
	if state == nil {
		return
	}
	r.mu.Lock()
	state.inFlight--
	state.lastActivity = now
	if attempt.probe {
		state.probeInFlight = false
	}
	// Requests started before a trip cannot reopen or close that breaker.
	if state.epoch != attempt.epoch || outcome == dnsUpstreamUnobserved {
		r.mu.Unlock()
		return
	}
	opened, recovered := false, false
	var cooldown time.Duration
	if outcome == dnsUpstreamAnswered {
		recovered = !state.retryAt.IsZero()
		state.failures = 0
		state.retryAt = time.Time{}
	} else {
		state.failures++
		if state.failures >= dnsUpstreamBreakerThreshold {
			cooldown = dnsUpstreamCooldown(state.failures)
			state.retryAt = now.Add(cooldown)
			state.epoch++
			opened = true
		}
	}
	r.mu.Unlock()

	if log != nil && (opened || recovered) {
		key := state.source.key
		entry := log.WithFields(logrus.Fields{
			"upstream": key.upstream, "outbound": key.outboundName, "dialer": key.dialerName, "target": key.bestTarget,
		})
		if opened {
			entry.WithField("cooldown", cooldown).Warn("DNS upstream path breaker opened")
		} else {
			entry.Info("DNS upstream path answered again; breaker closed")
		}
	}
}

func (r *dnsUpstreamHealthRegistry) degraded(source *dnsUpstreamSource) bool {
	if r == nil || source == nil || source.generation != r.generation {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.paths[source.key]
	// Keep stale answers eligible across the cooldown boundary so they can
	// serve while the recovery probe runs. A valid reply closes the breaker.
	return state != nil && !state.retryAt.IsZero()
}

func (r *dnsUpstreamHealthRegistry) evictIdle(now time.Time, ttl time.Duration) {
	if r == nil || ttl <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, state := range r.paths {
		if state.inFlight == 0 && now.Sub(state.lastActivity) >= ttl && !now.Before(state.retryAt) {
			delete(r.paths, key)
		}
	}
}
