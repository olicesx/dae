/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"sync/atomic"
	"testing"
)

// A periodic health-check success of one dialer must not clear the global
// failed-QUIC-DCID cache: other dialers' paths have not recovered, and their
// backoff entries expire on their own.
func TestNotifyHealthCheckResultKeepsDcidBackoffOnPeriodicSuccess(t *testing.T) {
	var clears atomic.Int32
	previous := notifyQuicDcidCacheClearImpl.Load().(func())
	SetQuicDcidCacheClearFunc(func() { clears.Add(1) })
	defer SetQuicDcidCacheClearFunc(previous)

	d := &Dialer{property: &Property{}}
	d.NotifyHealthCheckResult(nil, true, false)
	if got := clears.Load(); got != 0 {
		t.Fatalf("periodic success cleared the global failed-DCID cache %d times, want 0", got)
	}
}
