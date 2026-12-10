//go:build trace

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package trace

import "testing"

// TestNearestSymbolOnEmptyTable covers a table that never got a symbol: the
// lookup must answer with the zero Symbol instead of indexing before the
// first element.
func TestNearestSymbolOnEmptyTable(t *testing.T) {
	orig := kallsyms
	kallsyms = nil
	t.Cleanup(func() { kallsyms = orig })
	if got := NearestSymbol(0x400000); got != (Symbol{}) {
		t.Fatalf("NearestSymbol on an empty table = %+v, want the zero Symbol", got)
	}
}
