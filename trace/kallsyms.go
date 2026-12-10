//go:build trace

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package trace

import (
	"bufio"
	"cmp"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
)

type Symbol struct {
	Type string
	Name string
	Addr uint64
}

var kallsyms []Symbol

func ReadKallsyms() {
	file, err := os.Open("/proc/kallsyms")
	if err != nil {
		logrus.Fatalf("failed to open /proc/kallsyms: %v", err)
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		addr, err := strconv.ParseUint(parts[0], 16, 64)
		if err != nil {
			continue
		}
		typ, name := parts[1], parts[2]
		kallsyms = append(kallsyms, Symbol{typ, name, addr})
	}
	if err := scanner.Err(); err != nil {
		logrus.Fatalf("failed to read /proc/kallsyms: %v", err)
	}
	slices.SortFunc(kallsyms, func(a, b Symbol) int { return cmp.Compare(a.Addr, b.Addr) })
}

func NearestSymbol(addr uint64) Symbol {
	if len(kallsyms) == 0 {
		// Without a table there is no nearest symbol. Callers render the
		// zero Symbol; the lookups below would panic instead.
		return Symbol{}
	}
	idx, _ := slices.BinarySearchFunc(kallsyms, addr, func(x Symbol, addr uint64) int { return cmp.Compare(x.Addr, addr) })
	if idx == len(kallsyms) {
		return kallsyms[idx-1]
	}
	if kallsyms[idx].Addr == addr {
		return kallsyms[idx]
	}
	if idx == 0 {
		return kallsyms[0]
	}
	return kallsyms[idx-1]
}
