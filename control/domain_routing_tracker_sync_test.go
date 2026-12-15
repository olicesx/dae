/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	stderrors "errors"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
)

// recordedDomainRoutingKernel stands in for the kernel half of a slot: the
// sync seams write here instead of a BPF map, so a failed sync can be compared
// with the tracker. deleteErr, when set, fails every delete after its first
// key. updateErr fails the next update, or every update while failEveryUpdate
// is set.
type recordedDomainRoutingKernel struct {
	entries         map[bpfRoutingEpochIp]bpfDomainRouting
	deleteErr       error
	updateErr       error
	failEveryUpdate bool
}

func (k *recordedDomainRoutingKernel) install(t *testing.T) {
	origDelete, origUpdate := domainRoutingBatchDelete, domainRoutingBatchUpdate
	t.Cleanup(func() { domainRoutingBatchDelete, domainRoutingBatchUpdate = origDelete, origUpdate })
	domainRoutingBatchDelete = func(_ *ebpf.Map, keys any) (int, error) {
		list := keys.([]bpfRoutingEpochIp)
		for i, key := range list {
			if i == 1 && k.deleteErr != nil {
				return 1, k.deleteErr
			}
			delete(k.entries, key)
		}
		return len(list), nil
	}
	domainRoutingBatchUpdate = func(_ *ebpf.Map, keys, values any, _ *ebpf.BatchOptions) (int, error) {
		if k.updateErr != nil {
			err := k.updateErr
			if !k.failEveryUpdate {
				k.updateErr = nil
			}
			return 0, err
		}
		keyList, valueList := keys.([]bpfRoutingEpochIp), values.([]bpfDomainRouting)
		for i, key := range keyList {
			k.entries[key] = valueList[i]
		}
		return len(keyList), nil
	}
}

func routingSnapshot(bitmap bpfDomainRouting, addrs ...[4]uint32) domainRoutingOwnerSnapshot {
	snapshot := domainRoutingOwnerSnapshot{bitmap: bitmap, ips: make(map[[4]uint32]struct{}, len(addrs))}
	for _, addr := range addrs {
		snapshot.ips[addr] = struct{}{}
	}
	return snapshot
}

// seededRoutingTracker routes X and Y for owner through tracker and kernel
// alike, which is the state every failed-sync case below starts from.
func seededRoutingTracker(t *testing.T, kernel *recordedDomainRoutingKernel, owner string, bitmap bpfDomainRouting, addrs ...[4]uint32) *domainRoutingTracker {
	t.Helper()
	tracker := newDomainRoutingTracker()
	if err := tracker.syncOwnerForSlot(&ebpf.Map{}, 0, owner, routingSnapshot(bitmap, addrs...)); err != nil {
		t.Fatalf("seed the owner's routes: %v", err)
	}
	return tracker
}

func requireRouted(t *testing.T, kernel *recordedDomainRoutingKernel, bitmap bpfDomainRouting, addrs ...[4]uint32) {
	t.Helper()
	for _, addr := range addrs {
		if got, ok := kernel.entries[bpfRoutingEpochIp{Addr: addr}]; !ok || got != bitmap {
			t.Errorf("kernel routes %v as (%v, %#x), want routed with bitmap %#x", addr, ok, got.Bitmap[0], bitmap.Bitmap[0])
		}
	}
}

var (
	routingIPX = [4]uint32{0, 0, 0, 1}
	routingIPY = [4]uint32{0, 0, 0, 2}
	routingIPZ = [4]uint32{0, 0, 0, 3}
)

// TestDomainRoutingTrackerFailedUpdateRestoresRetiredEntry covers the sync
// that retires one IP and gains another while the kernel rejects the write.
// The tracker keeps the retired IP, so only the kernel still holding it makes
// a later sync for that IP write nothing and still be right.
func TestDomainRoutingTrackerFailedUpdateRestoresRetiredEntry(t *testing.T) {
	kernel := &recordedDomainRoutingKernel{entries: map[bpfRoutingEpochIp]bpfDomainRouting{}}
	kernel.install(t)
	const owner = "owner"
	var bitmap bpfDomainRouting
	bitmap.Bitmap[0] = 1
	tracker := seededRoutingTracker(t, kernel, owner, bitmap, routingIPX, routingIPY)

	kernel.updateErr = syscall.E2BIG
	err := tracker.syncOwnerForSlot(&ebpf.Map{}, 0, owner, routingSnapshot(bitmap, routingIPY, routingIPZ))
	if !stderrors.Is(err, ErrBpfMapFull) {
		t.Fatalf("a rejected write must report a full map, got %v", err)
	}
	requireRouted(t, kernel, bitmap, routingIPX, routingIPY)

	// The owner wants X back, for example because its answer is still cached.
	// X matches the tracker, so this sync writes nothing for it.
	if err := tracker.syncOwnerForSlot(&ebpf.Map{}, 0, owner, routingSnapshot(bitmap, routingIPX, routingIPY)); err != nil {
		t.Fatalf("sync the owner's routes again: %v", err)
	}
	requireRouted(t, kernel, bitmap, routingIPX, routingIPY)
	if _, ok := kernel.entries[bpfRoutingEpochIp{Addr: routingIPZ}]; ok {
		t.Errorf("the kernel must not keep Z, which no owner routes")
	}
}

// TestDomainRoutingTrackerFailedDeleteRestoresEntries covers a delete the
// kernel abandons after its first key.
func TestDomainRoutingTrackerFailedDeleteRestoresEntries(t *testing.T) {
	kernel := &recordedDomainRoutingKernel{entries: map[bpfRoutingEpochIp]bpfDomainRouting{}}
	kernel.install(t)
	const owner = "owner"
	var bitmap bpfDomainRouting
	bitmap.Bitmap[0] = 1
	tracker := seededRoutingTracker(t, kernel, owner, bitmap, routingIPX, routingIPY)

	kernel.deleteErr = syscall.EINTR
	err := tracker.syncOwnerForSlot(&ebpf.Map{}, 0, owner, routingSnapshot(bitmap))
	if !stderrors.Is(err, syscall.EINTR) {
		t.Fatalf("an abandoned delete must surface its error, got %v", err)
	}
	requireRouted(t, kernel, bitmap, routingIPX, routingIPY)
}

// TestDomainRoutingTrackerReportsFailedRestore covers a kernel that rejects
// the restore as well: the error must say that the kernel now lacks routes the
// tracker keeps, and must not classify as a benign map-full update because the
// caller would swallow that and mark the cache route as projected.
func TestDomainRoutingTrackerReportsFailedRestore(t *testing.T) {
	kernel := &recordedDomainRoutingKernel{entries: map[bpfRoutingEpochIp]bpfDomainRouting{}, failEveryUpdate: true}
	kernel.install(t)
	const owner = "owner"
	var bitmap bpfDomainRouting
	bitmap.Bitmap[0] = 1
	tracker := seededRoutingTracker(t, kernel, owner, bitmap, routingIPX, routingIPY)

	kernel.updateErr = syscall.ENOSPC
	err := tracker.syncOwnerForSlot(&ebpf.Map{}, 0, owner, routingSnapshot(bitmap, routingIPY, routingIPZ))
	if err == nil {
		t.Fatal("a failed restore must surface an error")
	}
	if stderrors.Is(err, ErrBpfMapFull) {
		t.Fatalf("a failed restore must not remain classifiable as a map-full degradation, got %v", err)
	}
	if !stderrors.Is(err, errDomainRoutingRestoreFailed) {
		t.Fatalf("a failed restore must be distinguishable, got %v", err)
	}
	if !strings.Contains(err.Error(), "restoring the retired entries failed") {
		t.Errorf("the error must report the lost restore, got %v", err)
	}
}
