/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import "github.com/daeuniverse/dae/pkg/config_parser"

// RuleListOrigins follows the decoded rule order. Fallback is zero for an implicit fallback.
type RuleListOrigins struct {
	Rules    []config_parser.SourceLocation
	Fallback config_parser.SourceLocation
}

// RuleOrigins holds the source locations of rules in the accepted configuration.
type RuleOrigins struct {
	Routing     RuleListOrigins
	DNSRequest  RuleListOrigins
	DNSResponse RuleListOrigins
}

// RuleOrigins returns the accepted source locations. The returned slices are read-only.
func (c *Config) RuleOrigins() RuleOrigins {
	if c == nil {
		return RuleOrigins{}
	}
	return c.ruleOrigins
}

func (c *Config) recordRuleOrigins(section *config_parser.Section) {
	switch section.Name {
	case "routing":
		c.ruleOrigins.Routing.appendSection(section)
	case "dns":
		for _, item := range section.Items {
			routing, ok := item.Value.(*config_parser.Section)
			if !ok || routing.Name != "routing" {
				continue
			}
			for _, item := range routing.Items {
				list, ok := item.Value.(*config_parser.Section)
				if !ok {
					continue
				}
				switch list.Name {
				case "request":
					c.ruleOrigins.DNSRequest.appendSection(list)
				case "response":
					c.ruleOrigins.DNSResponse.appendSection(list)
				}
			}
		}
	}
}

func (o *RuleListOrigins) appendSection(section *config_parser.Section) {
	for _, item := range section.Items {
		switch value := item.Value.(type) {
		case *config_parser.RoutingRule:
			o.Rules = append(o.Rules, item.Source)
		case *config_parser.Param:
			// Declarations use the last value, including across merged files.
			if value.Key == "fallback" {
				o.Fallback = item.Source
			}
		}
	}
}
