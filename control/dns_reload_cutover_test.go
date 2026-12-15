/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// TestCommitPreparedDatapathMovesDNSBeforeCacheRefresh pins the cutover
// ordering: the DNS upstream warmup finishes first, then the controller handoff
// moves cache mutations to the replacement runtime, and only then does the
// datapath refresh project the shared cache into the new slot. If the refresh
// ran first, a query answered in between would land in the retiring runtime's
// slot and be missed by the new epoch.
func TestCommitPreparedDatapathMovesDNSBeforeCacheRefresh(t *testing.T) {
	c := &ControlPlane{
		log:                    nil,
		ctx:                    context.Background(),
		core:                   &controlPlaneCore{},
		preparedDatapathCommit: true,
		sharedBpfReload:        true,
	}
	c.controlPlaneDNSRuntime = newControlPlaneDNSRuntime(true)
	available := c.dnsUpstreamAvailable
	go func() {
		time.Sleep(10 * time.Millisecond)
		close(available)
	}()

	var controllerMoved atomic.Bool
	c.SetPreparedDNSControllerHook(func() error {
		select {
		case <-available:
		default:
			return fmt.Errorf("controller handoff ran before DNS upstream availability")
		}
		controllerMoved.Store(true)
		return nil
	})
	c.SetReloadDnsCacheStreamSource(func(func(string, *DnsCache) error) error {
		if !controllerMoved.Load() {
			return fmt.Errorf("cache refresh ran before controller handoff")
		}
		return nil
	}, [32]byte{1})

	if err := c.CommitPreparedDatapath(); err != nil {
		t.Fatalf("CommitPreparedDatapath() error = %v", err)
	}
	if !controllerMoved.Load() {
		t.Fatal("controller handoff was not called")
	}
}
