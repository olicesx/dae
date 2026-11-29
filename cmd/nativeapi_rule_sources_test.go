/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/daeuniverse/dae/component/nativeapi"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/mohae/deepcopy"
	"github.com/stretchr/testify/require"
)

// ruleDictionary stands in for the dictionary a control plane reports for conf.
func ruleDictionary(t *testing.T, conf *config.Config) control.RoutingRulesSnapshot {
	t.Helper()
	snapshot := control.RoutingRulesSnapshot{GenerationID: "1"}
	for _, rule := range conf.Routing.Rules {
		must := rule.Outbound.Name == "must_rules"
		for _, param := range rule.Outbound.Params {
			must = must || param.Val == "must"
		}
		snapshot.Rules = append(snapshot.Rules, control.RoutingRuleSnapshot{
			Expression:   rule.DisplayString(),
			OutboundName: rule.Outbound.Name,
			Must:         must,
			MustRules:    rule.Outbound.Name == "must_rules",
		})
	}
	fallback, err := config.ParseFunctionOrString(conf.Routing.Fallback)
	require.NoError(t, err)
	snapshot.FallbackName = fallback.Name
	for _, param := range fallback.Params {
		snapshot.FallbackMust = snapshot.FallbackMust || param.Val == "must"
	}
	return snapshot
}

func TestNativeAPIRuleSourcesUseAcceptedConfig(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "config.dae")
	files := map[string]string{
		"config.dae":  "include { routing.dae dns.dae api.dae }\nglobal {}\nrouting {\n  dport(123) -> direct\n  fallback: block\n}\n",
		"routing.dae": "# included after the main rules\nrouting {\n  pname(dnsmasq,\n    zerotier-one) -> direct(must)\n  fallback: must_direct\n}\n",
		"dns.dae":     "dns {\n  routing {\n    request {\n      qtype(aaaa) -> reject\n      fallback: asis\n    }\n  }\n}\n",
		"api.dae":     "routing {\n  dport(53) -> direct\n}\n",
	}
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
	}
	conf, _, err := readConfig(main)
	require.NoError(t, err)
	// Changing a file after parsing cannot change the active rule's coordinates.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "routing.dae"), []byte("\n"+files["routing.dae"]), 0o600))
	editor, err := newConfigEditor(main, conf.Api, nil, nil, nil, nil)
	require.NoError(t, err)
	provider := &nativeAPIProvider{config: editor}
	origins := conf.RuleOrigins()
	routing := provider.routingRuleList(ruleDictionary(t, conf), origins.Routing)
	location := func(file string, line uint64) *nativeapi.RuleSource {
		return &nativeapi.RuleSource{File: file, SourceID: sourceIDFor(file), Line: line}
	}
	require.Equal(t, "1", routing.GenerationID)
	require.Len(t, routing.Rules, 4)
	require.Equal(t, location("config.dae", 4), routing.Rules[0].Source)
	require.Equal(t, "dport(123) -> direct", routing.Rules[0].Expression)
	// A rule that continues on the next line is located by its first line and shown as written.
	require.Equal(t, location("routing.dae", 3), routing.Rules[1].Source)
	require.Equal(t, "pname(dnsmasq,\n    zerotier-one) -> direct(must)", routing.Rules[1].Expression)
	require.Equal(t, "direct", routing.Rules[1].Outbound)
	require.True(t, routing.Rules[1].Must)
	// A rule in the listener file is listed but not located.
	require.Nil(t, routing.Rules[2].Source)
	// The last written fallback wins, and carries its must flag apart from its outbound.
	fallback := routing.Rules[3]
	require.Equal(t, "fallback", fallback.Kind)
	require.Equal(t, "direct", fallback.Outbound)
	require.True(t, fallback.Must)
	require.Equal(t, "fallback: must_direct", fallback.Expression)
	require.Equal(t, location("routing.dae", 5), fallback.Source)
	require.Equal(t, "direct", routing.Fallback.Outbound)
	require.Equal(t, fallback.Source, routing.Fallback.Source)

	request := editor.nativeDnsRules("request",
		[]control.DnsRuleSnapshot{{Expression: "qtype(aaaa) -> reject", Action: "reject"}},
		control.DnsRuleSnapshot{Expression: "asis", Action: "asis"}, origins.DNSRequest)
	require.Equal(t, location("dns.dae", 4), request[0].Source)
	require.Equal(t, location("dns.dae", 5), request[1].Source)
	require.Equal(t, "fallback: asis", request[1].Expression)
	response := editor.nativeDnsRules("response", nil, control.DnsRuleSnapshot{Expression: "accept", Action: "accept"}, origins.DNSResponse)
	require.Nil(t, response[0].Source)
	require.Equal(t, "accept", response[0].Expression)
}

// A configuration copied field by field, as a test or a tool may do, keeps its
// rules but not their origins: the dictionary is then listed without locations.
func TestNativeAPIRuleSourcesDegradeWithoutOrigins(t *testing.T) {
	sections, err := config_parser.Parse("global {}\nrouting {\n  dport(1) -> direct\n  fallback: direct\n}\n")
	require.NoError(t, err)
	conf, err := config.New(sections)
	require.NoError(t, err)
	copied := deepcopy.Copy(conf).(*config.Config)
	require.NotZero(t, len(conf.RuleOrigins().Routing.Rules))
	require.Zero(t, len(copied.RuleOrigins().Routing.Rules))
	require.Equal(t, ruleDictionary(t, conf).Rules, ruleDictionary(t, copied).Rules)
	routing := (&nativeAPIProvider{}).routingRuleList(ruleDictionary(t, copied), copied.RuleOrigins().Routing)
	require.Len(t, routing.Rules, 2)
	for _, rule := range routing.Rules {
		require.Nil(t, rule.Source)
	}
	require.Equal(t, "direct", routing.Rules[1].Outbound)
	require.Equal(t, "fallback: direct", routing.Rules[1].Expression)
}
func TestInventoryScopeBindsWalkToInstance(t *testing.T) {
	provider := &nativeAPIProvider{status: newRuntimeStatus()}
	require.Equal(t, provider.status.snapshot().InstanceID+":4", provider.inventoryScope("4"))
	provider.status = nil
	require.Equal(t, "4", provider.inventoryScope("4"))
}

// Origins are resolved when the configuration is parsed, so an entry path given
// relative to the working directory does not tie rule sources to it.
func TestNativeAPIRuleSourcesResolveRelativeEntry(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.dae"), []byte("global {}\nrouting {\n  dport(123) -> direct\n}\n"), 0o600))
	t.Chdir(dir)
	conf, _, err := readConfig("config.dae")
	require.NoError(t, err)
	t.Chdir(t.TempDir())
	editor, err := newConfigEditor(filepath.Join(dir, "config.dae"), conf.Api, nil, nil, nil, nil)
	require.NoError(t, err)
	origins := conf.RuleOrigins()
	require.True(t, filepath.IsAbs(origins.Routing.Rules[0].File), "%q", origins.Routing.Rules[0].File)
	routing := (&nativeAPIProvider{config: editor}).routingRuleList(ruleDictionary(t, conf), origins.Routing)
	require.Equal(t, &nativeapi.RuleSource{File: "config.dae", SourceID: sourceIDFor("config.dae"), Line: 3}, routing.Rules[0].Source)
}
