/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	componentdns "github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// TestQuestionlessTruncatedUDPReplyUpgradesToTCP pins L2: a TC=1 UDP reply
// that omits the question echo is a truncation signal, not a final answer, so
// the controller must retry it over TCP and deliver the validated TCP answer.
func TestQuestionlessTruncatedUDPReplyUpgradesToTCP(t *testing.T) {
	const name = "tc-questionless.example.com."
	var tcpCalls atomic.Int32
	installCorpusDnsForwarderFactory(t, func(_ *componentdns.Upstream, arg dialArgument, _ *logrus.Logger) (DnsForwarder, error) {
		if arg.l4proto == consts.L4ProtoStr_TCP {
			return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
				tcpCalls.Add(1)
				return dnsAResponseMsg(name, "198.51.100.42"), nil
			}}, nil
		}
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			msg := new(dnsmessage.Msg)
			msg.Response = true
			msg.Truncated = true
			msg.Rcode = dnsmessage.RcodeSuccess
			return msg, ErrDNSTruncated
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	target := netip.MustParseAddrPort("192.0.2.11:53")
	setScopedBestDialerChooser(ctrl, tcpAwareChooser(t, target, target))
	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_UDP, Hostname: "192.0.2.11", Port: 53}
	primary := &dialArgument{l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_4, bestTarget: target}
	wire, err := corpusDnsQuery(0x5a13, name, dnsmessage.TypeA).Pack()
	require.NoError(t, err)

	response, used, source, err := ctrl.forwardWithFallback(context.Background(), defaultUdpRequest(), upstream, primary, wire, false, ctrl.runtime())
	require.NoError(t, err)
	require.NotNil(t, response)
	require.NotNil(t, source)
	require.Equal(t, consts.L4ProtoStr_TCP, used.l4proto)
	require.Equal(t, "198.51.100.42", dnsAnswerIPv4(t, response))
	require.EqualValues(t, 1, tcpCalls.Load(), "the TC=1 reply must trigger exactly one TCP retry")
	require.EqualValues(t, 1, ctrl.dnsUdpTruncatedUpgrades.Load())
}

// TestQuestionlessTruncatedUDPReplyRejectsMalformedTCPAnswer proves the L2
// fix does not accept a malformed final response: the TCP answer must still
// pass the question echo validation.
func TestQuestionlessTruncatedUDPReplyRejectsMalformedTCPAnswer(t *testing.T) {
	const name = "tc-questionless-bad-tcp.example.com."
	var tcpCalls atomic.Int32
	installCorpusDnsForwarderFactory(t, func(_ *componentdns.Upstream, arg dialArgument, _ *logrus.Logger) (DnsForwarder, error) {
		if arg.l4proto == consts.L4ProtoStr_TCP {
			return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
				tcpCalls.Add(1)
				return dnsAResponseMsg("other.example.com.", "198.51.100.43"), nil
			}}, nil
		}
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			msg := new(dnsmessage.Msg)
			msg.Response = true
			msg.Truncated = true
			msg.Rcode = dnsmessage.RcodeSuccess
			return msg, ErrDNSTruncated
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	target := netip.MustParseAddrPort("192.0.2.12:53")
	setScopedBestDialerChooser(ctrl, tcpAwareChooser(t, target, target))
	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_UDP, Hostname: "192.0.2.12", Port: 53}
	primary := &dialArgument{l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_4, bestTarget: target}
	wire, err := corpusDnsQuery(0x5a14, name, dnsmessage.TypeA).Pack()
	require.NoError(t, err)

	_, _, _, err = ctrl.forwardWithFallback(context.Background(), defaultUdpRequest(), upstream, primary, wire, false, ctrl.runtime())
	require.ErrorIs(t, err, errDnsQuestionEcho)
	require.EqualValues(t, 1, tcpCalls.Load())
}

// TestUnrelatedTruncatedUDPReplyStaysRejected proves the L2 fix preserves the
// distinction between a clearly unrelated response and a truncated one: a
// TC=1 reply that echoes a different question must not trigger a TCP retry.
func TestUnrelatedTruncatedUDPReplyStaysRejected(t *testing.T) {
	const name = "tc-unrelated.example.com."
	var tcpCalls atomic.Int32
	installCorpusDnsForwarderFactory(t, func(_ *componentdns.Upstream, arg dialArgument, _ *logrus.Logger) (DnsForwarder, error) {
		if arg.l4proto == consts.L4ProtoStr_TCP {
			return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
				tcpCalls.Add(1)
				return dnsAResponseMsg(name, "198.51.100.44"), nil
			}}, nil
		}
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			msg := dnsAResponseMsg("other.example.com.", "198.51.100.45")
			msg.Truncated = true
			return msg, ErrDNSTruncated
		}}, nil
	})
	ctrl := newCorpusDnsController(t, truncatedTestConfig())
	target := netip.MustParseAddrPort("192.0.2.13:53")
	setScopedBestDialerChooser(ctrl, tcpAwareChooser(t, target, target))
	upstream := &componentdns.Upstream{Scheme: componentdns.UpstreamScheme_UDP, Hostname: "192.0.2.13", Port: 53}
	primary := &dialArgument{l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_4, bestTarget: target}
	wire, err := corpusDnsQuery(0x5a15, name, dnsmessage.TypeA).Pack()
	require.NoError(t, err)

	_, _, _, err = ctrl.forwardWithFallback(context.Background(), defaultUdpRequest(), upstream, primary, wire, false, ctrl.runtime())
	require.ErrorIs(t, err, errDnsQuestionEcho)
	require.Zero(t, tcpCalls.Load(), "a clearly unrelated response must not be upgraded over TCP")
}
