/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/stretchr/testify/require"
)

func TestSnapshotConfiguredSelectorsFollowWrittenOutbound(t *testing.T) {
	sections, err := config_parser.Parse(`global {}
routing {
  dport(1) -> must_direct
  dport(2) -> proxy(mark: 100, must)
  dport(3) -> must_rules
  dport(4) -> proxy
  fallback: must_direct
}`)
	require.NoError(t, err)
	conf, err := config.New(sections)
	require.NoError(t, err)
	rules, fallback := snapshotConfiguredRules(conf.Routing.Rules, conf.Routing.Fallback)
	require.Len(t, rules, 4)
	// The prefix spelling and the parameter spelling are the same outbound.
	require.Equal(t, "direct", rules[0].OutboundName)
	require.True(t, rules[0].Must)
	require.Equal(t, "dport(1) -> must_direct", rules[0].Expression)
	// Parameters other than must stay out of the outbound name.
	require.Equal(t, "proxy", rules[1].OutboundName)
	require.True(t, rules[1].Must)
	require.Equal(t, "must_rules", rules[2].OutboundName)
	require.True(t, rules[2].MustRules)
	require.False(t, rules[3].Must)
	require.Equal(t, fallbackSelector{Outbound: `direct("must")`, Name: "direct", Must: true}, fallback)
	// The written fallback is retained as written, at its own line.
	require.Equal(t, "fallback: must_direct", conf.RuleOrigins().Routing.Fallback.Text)
	require.Equal(t, 7, conf.RuleOrigins().Routing.Fallback.Line)
}

func TestDnsRuleSnapshotNamesUpstreamWithoutQuotes(t *testing.T) {
	requery := &config_parser.RoutingRule{Outbound: config_parser.Function{
		Name:   "requery",
		Params: []*config_parser.Param{{Val: "alidns"}},
	}}
	rules := renderDnsRuleList([]*config_parser.RoutingRule{requery})
	require.Equal(t, "alidns", rules[0].Upstream)
	require.Equal(t, "alidns", renderDnsFunction(&requery.Outbound).Upstream)
}
