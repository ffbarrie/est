package estclient

import (
	"bytes"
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
	return issueForRole(f, ca, pub, serial, RoleOU, isCA)
}

// issueForRole: CN = "TST_<serial>" (the machine's EGM ID), OU = role.
func issueForRole(f *testing.F, ca testCA, pub any, serial, role string, isCA bool) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "TST_" + serial, OrganizationalUnit: []string{role}, SerialNumber: serial},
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
	f.Add(b64(certsOnly(op.cert, other.cert))) // two roots: a rollover shape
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
		certs, candidates, err := parseCACertsBody(body)
		if err != nil {
			return
		}
		if len(candidates) == 0 || len(candidates) > 2 {
			t.Fatalf("%d candidate anchors", len(candidates))
		}
		for _, a := range candidates {
			if !a.IsCA || !isSelfSigned(a) {
				t.Fatal("offered a candidate anchor that is not a self-signed CA")
			}
			found := false
			for _, c := range certs {
				found = found || c.Equal(a)
			}
			if !found {
				t.Fatal("candidate is not among the served certificates")
			}
			_ = Fingerprint(a)
		}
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
	// The right CA, key and serial, but another role: a G2S host's
	// certificate for this machine's key must not be accepted (GSA §2.6.4.4).
	f.Add(b64(certsOnly(issueForRole(f, op, opKey.Public(), "AG-1", "G2S_host", false))))
	f.Add([]byte("x"))
	m := openTest(filepath.Join(f.TempDir(), "AG-1")) // no operator/cacerts.pem: anchor only

	f.Fuzz(func(t *testing.T, body []byte) {
		certs, err := parseCertsOnlyBody(body)
		if err != nil {
			return
		}
		got, chain, err := m.acceptOperatorCert(certs, opKey.Public(), "AG-1", "TST_AG-1", []string{RoleOU}, []*x509.Certificate{op.cert})
		if err != nil {
			return
		}
		if ou := got.Subject.OrganizationalUnit; len(ou) != 1 || ou[0] != RoleOU || got.Subject.CommonName != "TST_AG-1" {
			t.Fatalf("accepted a certificate for another role or EGM ID: %s", got.Subject)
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

// FuzzFindNewAnchors: a /cacerts response during a root rollover, judged
// by the rule that decides whether the machine trusts a new operator root.
// Whatever is adopted must be a self-signed CA it didn't already trust,
// vouched for by a link carrying its exact subject and key, signed by the
// current anchor.
func FuzzFindNewAnchors(f *testing.F) {
	old, next, attacker := newCA(f, nil), newCA(f, nil), newCA(f, nil)
	nwo, own := linkCert(f, next, old), linkCert(f, old, next)
	f.Add(b64(certsOnly(old.cert, next.cert, nwo, own)))
	f.Add(b64(certsOnly(next.cert, nwo)))
	f.Add(b64(certsOnly(next.cert, linkCert(f, next, attacker), attacker.cert)))
	f.Add(b64(certsOnly(next.cert, renamedLink(f, next, old, "Other"))))
	f.Add(b64(certsOnly(old.cert)))
	f.Add(b64(certsOnly(next.cert)))
	f.Add([]byte("~"))
	anchors := []*x509.Certificate{old.cert}

	f.Fuzz(func(t *testing.T, body []byte) {
		certs, err := parseCertsOnlyBody(body)
		if err != nil {
			return
		}
		now := time.Now()
		// Retirement: whatever /cacerts offers, the machine keeps at least
		// one root, drops only roots it had, and when it drops any, keeps
		// one that is offered and valid.
		mine := []*x509.Certificate{old.cert, next.cert}
		keep, drop := retiredAnchors(mine, certs, nil, nil, now)
		if len(keep) == 0 || len(keep)+len(drop) != len(mine) {
			t.Fatalf("kept %d, dropped %d of %d roots", len(keep), len(drop), len(mine))
		}
		if len(drop) > 0 {
			offeredValid := false
			for _, k := range keep {
				for _, c := range certs {
					offeredValid = offeredValid || (c.Equal(k) && validAt(k, now))
				}
			}
			if !offeredValid {
				t.Fatal("dropped roots without keeping one that /cacerts offers")
			}
		}
		for _, root := range findNewAnchors(certs, anchors, now) {
			if !root.IsCA || !isSelfSigned(root) || root.Equal(old.cert) {
				t.Fatalf("adopted %s: not a new self-signed CA", root.Subject)
			}
			vouched := false
			for _, l := range certs {
				if l != root && l.IsCA && bytes.Equal(l.RawSubject, root.RawSubject) &&
					sameKey(l.PublicKey, root.PublicKey) && l.CheckSignatureFrom(old.cert) == nil {
					vouched = true
				}
			}
			if !vouched {
				t.Fatalf("adopted %s without a link from the current anchor", root.Subject)
			}
		}
	})
}
