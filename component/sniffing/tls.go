/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"encoding/binary"
	"errors"
	"strings"

	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
)

const (
	ContentType_HandShake                byte   = 22
	HandShakeType_Hello                  byte   = 1
	TlsExtension_ServerName              uint16 = 0
	TlsExtension_ServerNameType_HostName byte   = 0

	AssumedTlsClientHelloMaxLength = 4096
)

// tlsHandshakeMaxSize bounds the handshake bytes reassembled from consecutive
// TLS records. A single record carries at most 65535 bytes; a stream that
// needs more than this is treated as not sniffable instead of being buffered
// without bound.
const tlsHandshakeMaxSize = 64 << 10

// SniffTls only supports tls1.2, tls1.3
func (s *Sniffer) SniffTls() (d string, err error) {
	// The Transport Layer Security (TLS) Protocol Version 1.3
	// https://www.rfc-editor.org/rfc/rfc8446#page-27
	boundary := 5
	data := s.buf.Bytes()
	if len(data) < boundary {
		// A record header can arrive split across reads. While what arrived
		// still reads like one, only a stream can complete it.
		if s.stream && isTlsRecordHeaderPrefix(data) {
			return "", ErrNeedMore
		}
		return "", ErrNotApplicable
	}

	if data[0] != ContentType_HandShake || data[1] != 0x03 {
		return "", ErrNotApplicable
	}

	length := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data)-boundary < length {
		return "", ErrNeedMore
	}
	firstRecordPayload := data[boundary : boundary+length]

	d, err = extractSniFromTls(quicutils.BuiltinBytesLocator(firstRecordPayload))
	if err == nil || !errors.Is(err, ErrNotApplicable) || !tlsClientHelloNeedsMore(firstRecordPayload) {
		return d, err
	}
	// This record carried only the start of a ClientHello. Reassemble the
	// handshake bytes of the following handshake records and parse the
	// completed message once.
	return s.reassembleTlsClientHello(data, boundary+length, firstRecordPayload)
}

// isTlsRecordHeaderPrefix reports whether data is the start of a TLS record
// header: the handshake content type, followed by major version 3 once that
// byte has arrived.
func isTlsRecordHeaderPrefix(data []byte) bool {
	if len(data) == 0 || data[0] != ContentType_HandShake {
		return false
	}
	return len(data) < 2 || data[1] == 0x03
}

// tlsClientHelloNeedsMore reports whether the handshake bytes parsed so far
// are a strict prefix of a ClientHello that can still fit in the reassembly
// bound. A non-ClientHello type, an invalid legacy version, or an oversized
// declared length stops reassembly so the parser's ErrNotApplicable verdict
// stands instead of waiting for bytes that cannot help.
func tlsClientHelloNeedsMore(data []byte) bool {
	if len(data) == 0 || data[0] != HandShakeType_Hello {
		return false
	}
	if len(data) < 4 {
		return true
	}
	total := tlsHandshakeMessageLength(data)
	if total > tlsHandshakeMaxSize || total <= len(data) {
		return false
	}
	if len(data) >= 6 && !isTlsClientHelloVersion(data[4:6]) {
		return false
	}
	return true
}

// tlsHandshakeMessageLength returns the full length of the first handshake
// message in data: its 4-byte header plus the 3-byte declared body length.
func tlsHandshakeMessageLength(data []byte) int {
	return 4 + (int(data[1]) << 16) + (int(data[2]) << 8) + int(data[3])
}

// isTlsClientHelloVersion reports whether version is a supported ClientHello
// legacy_version (TLS 1.0 through TLS 1.2; TLS 1.3 uses 0x0303 on the wire).
func isTlsClientHelloVersion(version []byte) bool {
	return version[0] == 0x03 && version[1] >= 0x01 && version[1] <= 0x03
}

// reassembleTlsClientHello continues a ClientHello across consecutive
// handshake records. recordStart is the offset just past the first record and
// firstPayload is that record's handshake bytes. The assembled handshake is
// bounded by tlsHandshakeMaxSize. A stream returns ErrNeedMore for an
// incomplete record or ClientHello; a packet, which cannot grow, keeps the
// parser's verdict for the bytes it already has.
func (s *Sniffer) reassembleTlsClientHello(data []byte, recordStart int, firstPayload []byte) (string, error) {
	handshake := append([]byte(nil), firstPayload...)
	for {
		if len(handshake) >= 4 {
			total := tlsHandshakeMessageLength(handshake)
			if total > tlsHandshakeMaxSize {
				return "", ErrNotApplicable
			}
			if total <= len(handshake) {
				return extractSniFromTls(quicutils.BuiltinBytesLocator(handshake))
			}
			if len(handshake) >= 6 && !isTlsClientHelloVersion(handshake[4:6]) {
				return "", ErrNotApplicable
			}
		} else if len(handshake) > 0 && handshake[0] != HandShakeType_Hello {
			return "", ErrNotApplicable
		}

		if recordStart >= len(data) {
			if s.stream {
				return "", ErrNeedMore
			}
			return extractSniFromTls(quicutils.BuiltinBytesLocator(handshake))
		}

		record := data[recordStart:]
		if len(record) < 5 {
			if s.stream && isTlsRecordHeaderPrefix(record) {
				return "", ErrNeedMore
			}
			return extractSniFromTls(quicutils.BuiltinBytesLocator(handshake))
		}
		if record[0] != ContentType_HandShake || record[1] != 0x03 {
			return extractSniFromTls(quicutils.BuiltinBytesLocator(handshake))
		}
		length := int(binary.BigEndian.Uint16(record[3:5]))
		if len(record)-5 < length {
			return "", ErrNeedMore
		}
		payload := record[5 : 5+length]
		take := len(payload)
		if len(handshake) >= 4 {
			if remaining := tlsHandshakeMessageLength(handshake) - len(handshake); remaining < take {
				take = remaining
			}
		} else if room := tlsHandshakeMaxSize - len(handshake); room < take {
			take = room
		}
		if take > 0 {
			handshake = append(handshake, payload[:take]...)
		}
		recordStart += 5 + length
	}
}

func extractSniFromTls(search quicutils.Locator) (sni string, err error) {
	boundary := 39
	if search.Len() < boundary {
		return "", ErrNotApplicable
	}
	// Transport Layer Security (TLS) Extensions: Extension Definitions
	// https://www.rfc-editor.org/rfc/rfc6066#page-5
	b, err := search.Range(0, 6)
	if err != nil {
		return "", err
	}
	if b[0] != HandShakeType_Hello {
		return "", ErrNotApplicable
	}

	// Three bytes length.
	// length2 := (int(b[1]) << 16) + (int(b[2]) << 8) + int(b[3])

	if b[4] != 0x03 || b[5] < 0x01 || b[5] > 0x03 {
		return "", ErrNotApplicable
	}

	// Skip 32 bytes random.

	sessionIdLength, err := search.At(boundary - 1)
	if err != nil {
		return "", err
	}
	boundary += int(sessionIdLength) + 2 // +2 because the next field has 2B length
	if search.Len() < boundary {
		return "", ErrNotApplicable
	}

	b, err = search.Range(boundary-2, boundary)
	if err != nil {
		return "", err
	}
	cipherSuiteLength := int(binary.BigEndian.Uint16(b))
	boundary += cipherSuiteLength + 1 // +1 because the next field has 1B length
	if search.Len() < boundary {
		return "", ErrNotApplicable
	}

	compressMethodsLength, err := search.At(boundary - 1)
	if err != nil {
		return "", err
	}
	boundary += int(compressMethodsLength) + 2 // +2 because the next field has 2B length
	if search.Len() < boundary {
		return "", ErrNotApplicable
	}

	b, err = search.Range(boundary-2, boundary)
	if err != nil {
		return "", err
	}
	extensionsLength := int(binary.BigEndian.Uint16(b))
	boundary += extensionsLength + 0 // +0 because our search ends
	if search.Len() < boundary {
		return "", ErrNotApplicable
	}
	// Search SNI. Operate over the extensions region with absolute indices
	// instead of slicing the locator: slicing would box a new value into the
	// Locator interface on every call (BuiltinBytesLocator.Slice and
	// LinearLocator.Slice were a leading source of TLS/QUIC allocations).
	// base is the absolute offset where the extensions block starts and length
	// is its size; findSniExtension bounds iteration against length.
	base := boundary - extensionsLength
	return findSniExtension(search, base, extensionsLength)
}

func findSniExtension(search quicutils.Locator, base, length int) (d string, err error) {
	i := 0
	var b []byte
	for {
		if i+4 >= length {
			return "", ErrNotFound
		}
		b, err = search.Range(base+i, base+i+4)
		if err != nil {
			return "", err
		}
		typ := binary.BigEndian.Uint16(b)
		extLength := int(binary.BigEndian.Uint16(b[2:]))

		iNextField := i + 4 + extLength
		if iNextField > length {
			return "", ErrNotApplicable
		}
		if typ == TlsExtension_ServerName {
			if extLength < 2 {
				// A server_name extension shorter than its own SNI-list
				// length field cannot carry a name. Reject before reading
				// that field: when the extension sits at the end of the
				// buffer, the read would slice past it (BuiltinBytesLocator
				// does raw slicing, so this is a panic, not an error).
				return "", ErrNotApplicable
			}
			b, err = search.Range(base+i+4, base+i+6)
			if err != nil {
				return "", err
			}
			sniLen := int(binary.BigEndian.Uint16(b))
			if extLength < sniLen+2 {
				return "", ErrNotApplicable
			}
			// Search HostName type SNI.
			for j, indicatorLen := i+6, 0; j+3 <= iNextField; j += 3 + indicatorLen {
				b, err = search.Range(base+j, base+j+3)
				if err != nil {
					return "", err
				}
				indicatorLen = int(binary.BigEndian.Uint16(b[1:]))
				if b[0] != TlsExtension_ServerNameType_HostName {
					continue
				}
				if j+3+indicatorLen > iNextField {
					return "", ErrNotApplicable
				}
				b, err = search.Range(base+j+3, base+j+3+indicatorLen)
				if err != nil {
					return "", err
				}
				// An SNI value may not include a trailing dot.
				// https://tools.ietf.org/html/rfc6066#section-3
				// But we accept it here.
				return strings.TrimSuffix(string(b), "."), nil
			}
		}
		i = iNextField
	}
}
