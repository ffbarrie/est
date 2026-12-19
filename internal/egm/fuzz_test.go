package egm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

// issueFor has ca issue a client-auth certificate for pub with the given
// subject serialNumber.
func issueFor(f *testing.F, ca testCA, pub any, serial string, isCA bool) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: serial, SerialNumber: serial},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if isCA {
		tmpl.BasicConstraintsValid, tmpl.IsCA = true, true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		f.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		f.Fatal(err)
	}
	return c
}

// fuzzCerts builds an operator CA, a certificate it issues for opKey with
// the machine's serial, and an unrelated self-signed CA.
func fuzzCerts(f *testing.F) (op testCA, issued *x509.Certificate, opKey *ecdsa.PrivateKey, other testCA) {
	op, other = newCA(f, nil), newCA(f, nil)
	opKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	return op, issueFor(f, op, opKey.Public(), "AG-1", false), opKey, other
}

// selfSigned makes a self-signed certificate with or without the CA bit.
func selfSigned(f *testing.F, isCA bool) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "Impostor Root"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		f.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// FuzzDecodeCertsOnly: the machine's own PKCS#7 decoder. Whatever decodes
// must re-encode and decode to the same certificates.
func FuzzDecodeCertsOnly(f *testing.F) {
	op, issued, _, other := fuzzCerts(f)
	f.Add(certsOnly(op.cert))
	f.Add(certsOnly(issued, op.cert, other.cert))
	f.Add(certsOnly())
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, der []byte) {
		certs, err := decodeCertsOnly(der)
		if err != nil {
			return
		}
		if len(certs) == 0 {
			t.Fatal("success with no certificates")
		}
		again, err := decodeCertsOnly(certsOnly(certs...))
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

// FuzzParseCACertsBody: during commissioning the /cacerts body comes from a
// server nobody has authenticated yet — a man in the middle controls every
// byte. Anything accepted must offer a genuine self-signed CA as the anchor.
func FuzzParseCACertsBody(f *testing.F) {
	op, issued, _, other := fuzzCerts(f)
	f.Add(b64(certsOnly(op.cert)))
	f.Add([]byte(base64.StdEncoding.EncodeToString(certsOnly(issued, op.cert))))
	f.Add(b64(certsOnly(op.cert, other.cert))) // two roots: refused
	f.Add(b64(certsOnly(issued)))              // no root: refused
	// The fuzzer can't forge signatures, so it can't turn a real root into
	// a self-signed non-CA certificate by mutating bytes: seed one.
	selfSignedLeaf := selfSigned(f, false)
	f.Add(b64(certsOnly(selfSignedLeaf)))
	f.Add(b64(certsOnly(selfSignedLeaf, op.cert)))
	sub := newCA(f, &op) // an intermediate CA is not an anchor
	f.Add(b64(certsOnly(sub.cert)))
	f.Add(b64(certsOnly(sub.cert, op.cert)))
	f.Add([]byte("@@@"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, body []byte) {
		certs, anchor, err := parseCACertsBody(body)
		if err != nil {
			return
		}
		if anchor == nil || !anchor.IsCA || !isSelfSigned(anchor) {
			t.Fatal("accepted an anchor that is not a self-signed CA")
		}
		found := false
		for _, c := range certs {
			found = found || c.Equal(anchor)
		}
		if !found {
			t.Fatal("anchor is not among the served certificates")
		}
		_ = Fingerprint(anchor)
	})
}

// FuzzAcceptEnrollResponse: an enrollment response, parsed and then judged
// by the checks that decide whether the machine stores it. Nothing may be
// accepted unless it is for the machine's key and serial and verifies to
// the operator anchor.
func FuzzAcceptEnrollResponse(f *testing.F) {
	op, issued, opKey, other := fuzzCerts(f)
	f.Add(b64(certsOnly(issued)))
	f.Add(b64(certsOnly(issued, op.cert)))
	f.Add(b64(certsOnly(op.cert)))
	f.Add(b64(certsOnly(other.cert)))
	// Forgeries a man in the middle can actually build (the fuzzer can't
	// forge signatures): the machine's key from another CA, the right CA
	// with another serial, and a CA certificate for the machine's key.
	f.Add(b64(certsOnly(issueFor(f, other, opKey.Public(), "AG-1", false), other.cert)))
	f.Add(b64(certsOnly(issueFor(f, op, opKey.Public(), "AG-2", false))))
	f.Add(b64(certsOnly(issueFor(f, op, opKey.Public(), "AG-1", true))))
	f.Add([]byte("x"))
	m := Open(filepath.Join(f.TempDir(), "AG-1")) // no operator/cacerts.pem: anchor only

	f.Fuzz(func(t *testing.T, body []byte) {
		certs, err := parseCertsOnlyBody(body)
		if err != nil {
			return
		}
		got, chain, err := m.acceptOperatorCert(certs, opKey.Public(), "AG-1", op.cert)
		if err != nil {
			return
		}
		if !got.PublicKey.(*ecdsa.PublicKey).Equal(opKey.Public()) || got.Subject.SerialNumber != "AG-1" || got.IsCA {
			t.Fatalf("accepted a certificate that isn't the machine's: %s", got.Subject)
		}
		roots := x509.NewCertPool()
		roots.AddCert(op.cert)
		if _, err := got.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Fatalf("accepted a certificate that doesn't verify to the anchor: %v", err)
		}
		if len(chain) == 0 || !chain[0].Equal(got) {
			t.Fatal("stored chain doesn't start with the accepted certificate")
		}
	})
}
