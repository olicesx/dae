/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package dnstransport

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/component/dns"
)

// cannedDNSTransport answers every request with an empty DNS response and
// keeps the last request it saw.
type cannedDNSTransport struct {
	last *http.Request
}

func (c *cannedDNSTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.last = req
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
		Body:       io.NopCloser(bytes.NewReader([]byte{0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0})),
		Request:    req,
	}, nil
}

// httpDNSWire returns a query that carries a non-zero message ID and every
// byte value, so the base64 URL alphabet appears in the request, "-" and "_"
// included.
func httpDNSWire() []byte {
	wire := make([]byte, 256)
	for i := range wire {
		wire[i] = byte(i)
	}
	wire[0], wire[1] = 0x12, 0x34
	return wire
}

func TestSendHTTPDNSQueryIsTheZeroIDWireInOneDnsParameter(t *testing.T) {
	tr := &cannedDNSTransport{}
	upstream := &dns.Upstream{Hostname: "dns.example", Path: "/dns-query"}
	if _, err := SendHTTPDNS(t.Context(), &http.Client{Transport: tr}, "192.0.2.1:443", upstream, httpDNSWire()); err != nil {
		t.Fatalf("SendHTTPDNS: %v", err)
	}
	got := tr.last.URL
	if got.Path != upstream.Path || got.Host != "192.0.2.1:443" || tr.last.Host != upstream.Hostname {
		t.Fatalf("request went to %s with Host %q", got, tr.last.Host)
	}
	wire := httpDNSWire()
	wire[0], wire[1] = 0, 0
	encoded := base64.RawURLEncoding.EncodeToString(wire)
	if !strings.Contains(encoded, "-") || !strings.Contains(encoded, "_") {
		t.Fatal("the payload does not exercise the base64 URL alphabet")
	}
	// url.Values.Encode is what the request used to be built with.
	if want := (url.Values{"dns": []string{encoded}}).Encode(); got.RawQuery != want {
		t.Fatalf("RawQuery = %q, want %q", got.RawQuery, want)
	}
	if strings.ContainsAny(got.RawQuery, "%&") || strings.Count(got.RawQuery, "=") != 1 {
		t.Fatalf("RawQuery = %q, want one unescaped dns parameter", got.RawQuery)
	}
}

func BenchmarkSendHTTPDNS(b *testing.B) {
	client := &http.Client{Transport: &cannedDNSTransport{}}
	upstream := &dns.Upstream{Hostname: "dns.example", Path: "/dns-query"}
	wire := httpDNSWire()[:64]
	b.ReportAllocs()
	for b.Loop() {
		if _, err := SendHTTPDNS(b.Context(), client, "192.0.2.1:443", upstream, wire); err != nil {
			b.Fatal(err)
		}
	}
}
