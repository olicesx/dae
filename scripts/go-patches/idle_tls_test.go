//go:build gopatches

package gopatches

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

type tlsPair struct{ client, server *tls.Conn }

// newTransferredTLSPair returns a TLS 1.3 pair whose server has sent a
// bulk payload as full-size records and whose client has consumed it and is
// now blocked in Read waiting for more: the state an idle proxied connection
// rests in, with one relay direction parked on the TLS leg.
func newTransferredTLSPair(t *testing.T, serverConf *tls.Config, transfer int) tlsPair {
	t.Helper()
	// An ephemeral listen can lose the race for its port on a shared host.
	var ln net.Listener
	var err error
	for range 3 {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	rawClient, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rawServer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	p := tlsPair{
		client: tls.Client(rawClient, &tls.Config{InsecureSkipVerify: true}),
		server: tls.Server(rawServer, serverConf),
	}
	go func() {
		buf := make([]byte, 16<<10)
		for sent := 0; sent < transfer; {
			n := min(len(buf), transfer-sent)
			if _, err := p.server.Write(buf[:n]); err != nil {
				return
			}
			sent += n
		}
		drain := make([]byte, 4096)
		for {
			if _, err := p.server.Read(drain); err != nil {
				return
			}
		}
	}()
	if _, err := io.ReadFull(p.client, make([]byte, transfer)); err != nil {
		t.Fatal(err)
	}
	go func() {
		drain := make([]byte, 4096)
		for {
			if _, err := p.client.Read(drain); err != nil {
				return
			}
		}
	}()
	// Give the client's Read time to block on the idle connection.
	time.Sleep(20 * time.Millisecond)
	return p
}

func heapAlloc() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// TestCryptoTLSIdleConnReleasesRecordBuffer pins golang/go 0d18363: a
// tls.Conn blocked in Read must not keep a record-sized receive buffer.
// Before the patch a connection that had received full-size records retained
// roughly 40 KiB of rawInput per end for the life of the connection, which is
// what every idle proxied TLS connection in dae paid. The bound is loose on
// purpose (cipher state, the Conn structs and the sockets stay), but far
// below what a pinned record buffer costs on either side of the pair.
func TestCryptoTLSIdleConnReleasesRecordBuffer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "gopatches"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverConf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}

	const pairs = 64
	const transfer = 1 << 20
	const maxIdlePairHeap = 20 << 10

	base := heapAlloc()
	idle := make([]tlsPair, 0, pairs)
	for range pairs {
		idle = append(idle, newTransferredTLSPair(t, serverConf, transfer))
	}
	live := heapAlloc() - base
	perPair := live / pairs
	t.Logf("%d idle TLS pairs, each after %d MiB of full-size records: %d KiB heap per pair (both ends)", pairs, transfer>>20, perPair>>10)
	if perPair > maxIdlePairHeap {
		t.Fatalf("an idle TLS pair blocked in Read after full-size records retains %d KiB; the crypto/tls record-buffer patch (golang/go 0d18363) is not in effect (limit %d KiB)", perPair>>10, maxIdlePairHeap>>10)
	}
	for _, p := range idle {
		_ = p.server.Close()
		_ = p.client.Close()
	}
}
