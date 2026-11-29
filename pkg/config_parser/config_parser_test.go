/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config_parser

import "testing"

func TestParseRetainsStatementText(t *testing.T) {
	sections, err := Parse("routing {\n  dip(192.168.4.0/24, \"ff00::/8\") -> direct\n  fallback: direct\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	items := sections[0].Items
	// Display keeps the statement as written, quotes included, instead of the
	// rendering of the parsed rule.
	const written = `dip(192.168.4.0/24, "ff00::/8") -> direct`
	if got := items[0].Value.(*RoutingRule).DisplayString(); got != written {
		t.Fatalf("display expression = %q, want %q", got, written)
	}
	if items[0].Source.Line != 2 || items[1].Source.Line != 3 {
		t.Fatalf("rule and fallback source lines = %d, %d", items[0].Source.Line, items[1].Source.Line)
	}
	if got := items[1].Source.Text; got != "fallback: direct" {
		t.Fatalf("fallback statement = %q", got)
	}
}

func TestParse(t *testing.T) {
	sections, err := Parse(`
# gugu
include {
    another.conf
}

global {
    # tproxy port to listen.
    tproxy_port: 12345

    # Node connectivity check url.
    check_url: 'https://connectivitycheck.gstatic.com/generate_204'

    # Now only support UDP and IP:Port.
    # Please make sure DNS traffic will go through and be forwarded by dae.
    dns_upstream: '1.1.1.1:53'

    # Now only support one interface.
    ingress_interface: docker0
}

# subscription will be resolved as nodes and merged into node pool below.
subscription {
    https://LINK
}

node {
    'ss://LINK'
    'ssr://LINK'
    'vmess://LINK'
    'vless://LINK'
    'trojan://LINK'
    'trojan-go://LINK'
    'socks5://LINK#name'
    'http://LINK#name'
    'https://LINK#name'
}

group {
    my_group {
        # Pass node links as input of lua script filter.
        # gugu
        filter: link(lua:filename.lua)

        # Randomly select a node from the group for every connection.
        policy: random
    }

    disney {
        # Pass node names as input of keyword/regex filter.
        filter: name(regex:'^.*hk.*$', keyword:'sg') && name(keyword:'disney')

        # Select the node with min average of the last 10 latencies from the group for every connection.
        policy: min_avg10
    }

    netflix {
        # Pass node names as input of keyword filter.
        filter: name(keyword:netflix)

        # Select the first node from the group for every connection.
        policy: fixed(0)
    }
}

routing {
    sip(192.168.0.0/24) && !sip(192.168.0.252/30) -> direct

    domain(geosite:category-ads) -> block
    domain(geosite:disney) -> disney
    domain(geosite:netflix) -> netflix
    ip(geoip:cn) -> direct
    domain(geosite:cn) -> direct
    fallback: my_group
}
`)
	if err != nil {
		t.Fatalf("\n%v", err)
	}
	for _, section := range sections {
		t.Logf("\n%v", section.String(false, false))
	}
}
