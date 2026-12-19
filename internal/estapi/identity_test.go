package estapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"slices"
	"testing"
)

func TestIdentitiesMatch(t *testing.T) {
	mustURL := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatalf("parse URL %q: %v", s, err)
		}
		return u
	}

	base := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "client01.example.test"},
		DNSNames:    []string{"a.example.test", "b.example.test"},
		IPAddresses: []net.IP{net.ParseIP("192.0.2.1")},
	}

	cases := []struct {
		name string
		peer *x509.Certificate
		csr  *x509.CertificateRequest
		want bool
	}{
		{
			name: "identical CN and SAN",
			peer: base,
			csr: &x509.CertificateRequest{
				Subject:     pkix.Name{CommonName: "client01.example.test"},
				DNSNames:    []string{"a.example.test", "b.example.test"},
				IPAddresses: []net.IP{net.ParseIP("192.0.2.1")},
			},
			want: true,
		},
		{
			name: "SAN order doesn't matter",
			peer: base,
			csr: &x509.CertificateRequest{
				Subject:     pkix.Name{CommonName: "client01.example.test"},
				DNSNames:    []string{"b.example.test", "a.example.test"},
				IPAddresses: []net.IP{net.ParseIP("192.0.2.1")},
			},
			want: true,
		},
		{
			name: "different CN, identical SAN",
			peer: base,
			csr: &x509.CertificateRequest{
				Subject:     pkix.Name{CommonName: "someone-else.example.test"},
				DNSNames:    []string{"a.example.test", "b.example.test"},
				IPAddresses: []net.IP{net.ParseIP("192.0.2.1")},
			},
			want: false,
		},
		{
			name: "same CN, extra DNS name in CSR",
			peer: base,
			csr: &x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "client01.example.test"},
				DNSNames: []string{"a.example.test", "b.example.test", "c.example.test"},
			},
			want: false,
		},
		{
			name: "same CN, missing IP in CSR",
			peer: base,
			csr: &x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "client01.example.test"},
				DNSNames: []string{"a.example.test", "b.example.test"},
			},
			want: false,
		},
		{
			name: "same CN, both empty SAN",
			peer: &x509.Certificate{Subject: pkix.Name{CommonName: "client02.example.test"}},
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: "client02.example.test"}},
			want: true,
		},
		{
			name: "same CN and SAN, URIs also match",
			peer: &x509.Certificate{
				Subject: pkix.Name{CommonName: "client03.example.test"},
				URIs:    []*url.URL{mustURL("spiffe://example.test/client03")},
			},
			csr: &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "client03.example.test"},
				URIs:    []*url.URL{mustURL("spiffe://example.test/client03")},
			},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := identitiesMatch(tc.peer, tc.csr); got != tc.want {
				t.Errorf("identitiesMatch() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSanSet_OrderAndDuplicateSensitivity(t *testing.T) {
	a := sanSet([]string{"a.example.test", "b.example.test"}, nil, nil, nil)
	b := sanSet([]string{"b.example.test", "a.example.test"}, nil, nil, nil)
	if !slices.Equal(a, b) {
		t.Errorf("sanSet not order-insensitive:\n a=%q\n b=%q", a, b)
	}

	// sanSet is a sorted-multiset comparison, not true set semantics: a
	// duplicated entry is not deduplicated, so it changes the result. This
	// test locks in that (documented) behavior rather than silently
	// treating duplicates as equivalent to a single occurrence.
	single := sanSet([]string{"a.example.test"}, nil, nil, nil)
	duplicated := sanSet([]string{"a.example.test", "a.example.test"}, nil, nil, nil)
	if slices.Equal(single, duplicated) {
		t.Error("sanSet treated a duplicated entry as equivalent to a single occurrence")
	}
}

func TestIdentitiesMatch_SubjectSerialNumber(t *testing.T) {
	peer := &x509.Certificate{Subject: pkix.Name{CommonName: "egm", SerialNumber: "AG-000123"}}
	cases := []struct {
		name   string
		serial string
		want   bool
	}{
		{"same serial", "AG-000123", true},
		{"different serial", "AG-000999", false},
		{"serial dropped", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			csr := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "egm", SerialNumber: tc.serial}}
			if got := identitiesMatch(peer, csr); got != tc.want {
				t.Errorf("identitiesMatch = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestIdentitiesMatch_SANEntriesNotConfusable guards the SAN comparison
// against entries that embed the comparison's own separator. crypto/x509
// accepts a dNSName containing a newline (IA5String allows control
// characters), so a CSR asking for the single name "a.example.test\ndns:b.example.test"
// must not match a certificate holding the two names a.example.test and
// b.example.test — nor the reverse. It also checks duplicates count.
func TestIdentitiesMatch_SANEntriesNotConfusable(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: "client01.example.test"}
	glued := "a.example.test\ndns:b.example.test"

	// Prove the crafted name survives a real CSR round trip, so the case
	// below is reachable from the wire and not just a hand-built struct.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, DNSNames: []string{glued}}, key)
	if err != nil {
		t.Skipf("crypto/x509 refuses to encode the crafted name (%v); nothing to guard", err)
	}
	gluedCSR, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Skipf("crypto/x509 refuses to parse the crafted name (%v); nothing to guard", err)
	}

	two := []string{"a.example.test", "b.example.test"}
	if identitiesMatch(&x509.Certificate{Subject: subject, DNSNames: two}, gluedCSR) {
		t.Error("one glued SAN matched two separate SANs")
	}
	if identitiesMatch(&x509.Certificate{Subject: subject, DNSNames: gluedCSR.DNSNames},
		&x509.CertificateRequest{Subject: subject, DNSNames: two}) {
		t.Error("two separate SANs matched one glued SAN")
	}
	if identitiesMatch(&x509.Certificate{Subject: subject, DNSNames: []string{"a.example.test"}},
		&x509.CertificateRequest{Subject: subject, DNSNames: []string{"a.example.test", "a.example.test"}}) {
		t.Error("duplicated SAN matched a single SAN")
	}
}
