//go:build !linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

// relayReadiness is nil off Linux: only Linux can observe a socket's pending
// bytes, so every copy loop parks on the full-size copy buffer exactly as it
// always did.
var relayReadinessFor = func(any) *relayReadiness { return nil }
