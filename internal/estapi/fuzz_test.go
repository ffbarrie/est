package estapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"net"
	"net/url"
	"strings"
	"testing"
)

// FuzzDecodeCSRBytes: the body of /simpleenroll and /simplereenroll comes
// straight from a client (any machine holding a trusted certificate). It
// must decode cleanly or fail with an error — never panic — and whatever
// decodes must survive the identity and serial checks that run on it next.
func FuzzDecodeCSRBytes(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	u, _ := url.Parse("urn:egm:AG-000123")
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "AG-000123", SerialNumber: "AG-000123"},
		DNSNames:       []string{"egm.casino.test"},
		IPAddresses:    []net.IP{net.ParseIP("10.0.0.7")},
		EmailAddresses: []string{"ops@casino.test"},
		URIs:           []*url.URL{u},
	}, key)
	if err != nil {
		f.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(csr)
	f.Add([]byte(b64))
	var wrapped strings.Builder // 76-column CRLF wrapping, as clients send it
	for i := 0; i < len(b64); i += 76 {
		wrapped.WriteString(b64[i:min(i+76, len(b64))] + "\r\n")
	}
	f.Add([]byte(wrapped.String()))
	f.Add([]byte(base64.StdEncoding.EncodeToString(csr[:len(csr)/2]))) // truncated DER
	f.Add([]byte(""))
	f.Add([]byte("not base64 at all"))
	f.Add([]byte(base64.StdEncoding.EncodeToString([]byte{0x30, 0x80, 0x00, 0x00}))) // indefinite length

	peer := &x509.Certificate{Subject: pkix.Name{CommonName: "AG-000123", SerialNumber: "AG-000123"}, DNSNames: []string{"egm.casino.test"}}

	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := decodeCSRBytes(body)
		if err != nil {
			if got != nil {
				t.Fatal("non-nil CSR returned with an error")
			}
			return
		}
		// What the handlers do next must not panic either.
		_ = got.CheckSignature()
		_ = identitiesMatch(peer, got)
		// A decoded CSR is exactly the DER it came from.
		again, err := x509.ParseCertificateRequest(got.Raw)
		if err != nil || !bytes.Equal(again.Raw, got.Raw) {
			t.Fatalf("decoded CSR does not re-parse to itself: %v", err)
		}
	})
}
