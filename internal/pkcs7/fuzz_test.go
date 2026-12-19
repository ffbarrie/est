package pkcs7

import (
	"crypto/x509"
	"testing"
)

// FuzzDecodeCertsOnly: estd's certs-only PKCS#7 decoder. It isn't fed
// network input today, but it must be safe if it ever is (issue #6): no
// panics, and whatever decodes re-encodes and decodes to the same
// certificates.
func FuzzDecodeCertsOnly(f *testing.F) {
	a, b := genCert(f, "a", 1), genCert(f, "b", 2)
	one, err := EncodeCertsOnly([]*x509.Certificate{a})
	if err != nil {
		f.Fatal(err)
	}
	two, err := EncodeCertsOnly([]*x509.Certificate{a, b})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(one)
	f.Add(two)
	f.Add(one[:len(one)/2])
	// The hand-written cases from TestDecodeCertsOnly_Malformed.
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Add([]byte("not asn.1 at all"))

	f.Fuzz(func(t *testing.T, der []byte) {
		certs, err := DecodeCertsOnly(der)
		if err != nil {
			return
		}
		re, err := EncodeCertsOnly(certs)
		if err != nil {
			t.Fatalf("re-encode decoded certificates: %v", err)
		}
		again, err := DecodeCertsOnly(re)
		if err != nil || len(again) != len(certs) {
			t.Fatalf("round trip: %v (%d vs %d certs)", err, len(again), len(certs))
		}
		for i := range certs {
			if !again[i].Equal(certs[i]) {
				t.Fatalf("round trip changed certificate %d", i)
			}
		}
	})
}
