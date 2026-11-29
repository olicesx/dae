/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"strconv"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// RoutingRuleSnapshot is one rendered rule of a running routing generation.
type RoutingRuleSnapshot struct {
	Expression string
	// Outbound is the rendered outbound, as the routing trace compares it.
	Outbound string
	// OutboundName is the outbound without its parameters. Must carries the
	// standalone must flag instead of a parameter of the same name.
	OutboundName string
	Must         bool
	// MustRules records the special outbound that sets the must flag and then
	// keeps matching. Must alone cannot distinguish it from proxy(must), which
	// stops at its own rule.
	MustRules bool
}

// RoutingRulesSnapshot is the complete rule dictionary of one generation.
type RoutingRulesSnapshot struct {
	GenerationID string
	Rules        []RoutingRuleSnapshot
	// FallbackOutbound is the rendered fallback; FallbackName and FallbackMust
	// split it the way a rule's outbound is split.
	FallbackOutbound string
	FallbackName     string
	FallbackMust     bool
}

// snapshotConfiguredRules renders the rules exactly as the operator wrote them.
//
// It must be handed the parsed configuration, never the optimized program: the
// optimizers expand geosite/geoip data into hundreds of thousands of parameters
// and rewrite selector names, so exporting the evaluation order produced an
// 8.5 MB response describing rules nobody wrote. The configured form is both the
// truthful answer and orders of magnitude smaller.
func snapshotConfiguredRules(rules []*config_parser.RoutingRule, fallback config.FunctionOrString) ([]RoutingRuleSnapshot, fallbackSelector) {
	snapshots := make([]RoutingRuleSnapshot, 0, len(rules))
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		mustRules := rule.Outbound.Name == consts.OutboundMustRules.String()
		snapshots = append(snapshots, RoutingRuleSnapshot{
			Expression:   rule.DisplayString(),
			Outbound:     rule.Outbound.MarshalString(false, true, true),
			OutboundName: rule.Outbound.Name,
			Must:         mustRules || selectorMust(&rule.Outbound),
			MustRules:    mustRules,
		})
	}
	parsed, err := config.ParseFunctionOrString(fallback)
	if err != nil || parsed == nil {
		return snapshots, fallbackSelector{}
	}
	return snapshots, fallbackSelector{
		Outbound: parsed.MarshalString(false, true, true),
		Name:     parsed.Name,
		Must:     selectorMust(parsed),
	}
}

// fallbackSelector is the fallback of a rule dictionary.
type fallbackSelector struct {
	// Outbound is the rendered fallback, as the routing trace reads it.
	Outbound string
	Name     string
	Must     bool
}

// selectorMust reports whether an outbound carries the standalone must flag.
func selectorMust(outbound *config_parser.Function) bool {
	for _, param := range outbound.Params {
		if param.Key == "" && param.Val == "must" {
			return true
		}
	}
	return false
}

// SnapshotRoutingRules projects this generation's routing dictionary.
func (c *ControlPlane) SnapshotRoutingRules() RoutingRulesSnapshot {
	if c == nil {
		return RoutingRulesSnapshot{}
	}
	return RoutingRulesSnapshot{
		GenerationID:     c.routingGeneration,
		Rules:            append([]RoutingRuleSnapshot(nil), c.routingRules...),
		FallbackOutbound: c.routingFallback.Outbound,
		FallbackName:     c.routingFallback.Name,
		FallbackMust:     c.routingFallback.Must,
	}
}

// RoutingGenerationID names the routing dictionary of this generation. It is
// empty without a control plane.
func (c *ControlPlane) RoutingGenerationID() string {
	if c == nil {
		return ""
	}
	return c.routingGeneration
}

func routingGenerationID(epoch routing.PolicyEpoch) string {
	return strconv.FormatUint(uint64(epoch), 10)
}

// RoutingRuleExpressionByIndex returns the display expression for a rule index
// of this generation, for flow evidence.
func (c *ControlPlane) RoutingRuleExpressionByIndex(index int) (string, bool) {
	if c == nil || index < 0 || index >= len(c.routingRules) {
		return "", false
	}
	return c.routingRules[index].Expression, true
}
