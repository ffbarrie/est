package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

// leafFrom issues an end-entity client certificate under issuer.
func leafFrom(t *testing.T, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "AG-1"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func verifies(leaf *x509.Certificate, roots, inter []*x509.Certificate) error {
	rp, ip := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range roots {
		rp.AddCert(c)
	}
	for _, c := range inter {
		ip.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: rp, Intermediates: ip, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

func TestNewRollover(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, oldKey := range map[string]crypto.Signer{"ecdsa-p384": ecKey, "rsa-2048": rsaKey} {
		t.Run(name, func(t *testing.T) {
			old := genSelfSignedCA(t, oldKey, "Casino Root CA")
			r, newKey, err := NewRollover(old, oldKey, "Casino Root CA G2", 10*365*24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckRollover(old, r); err != nil {
				t.Fatal(err)
			}
			if r.NewWithNew.Subject.CommonName != "Casino Root CA G2" {
				t.Errorf("new root CN %q", r.NewWithNew.Subject.CommonName)
			}
			if !sameKind(oldKey, newKey) {
				t.Errorf("new key %T is not the same kind as the old %T", newKey, oldKey)
			}
			if r.NewWithOld.NotAfter.After(old.NotAfter) {
				t.Error("NewWithOld outlives the old root that vouches for it")
			}

			// What rollover is for. A machine that trusts only the old
			// root accepts the new root's certificates via NewWithOld...
			fromNew := leafFrom(t, r.NewWithNew, newKey)
			if err := verifies(fromNew, []*x509.Certificate{old}, []*x509.Certificate{r.NewWithOld}); err != nil {
				t.Errorf("old-root trust + NewWithOld doesn't validate a new-key certificate: %v", err)
			}
			if verifies(fromNew, []*x509.Certificate{old}, nil) == nil {
				t.Error("new-key certificate validated by the old root alone")
			}
			// ...and one that trusts only the new root accepts certificates
			// still issued under the old key via OldWithNew.
			fromOld := leafFrom(t, old, oldKey)
			if err := verifies(fromOld, []*x509.Certificate{r.NewWithNew}, []*x509.Certificate{r.OldWithNew}); err != nil {
				t.Errorf("new-root trust + OldWithNew doesn't validate an old-key certificate: %v", err)
			}
		})
	}
}

func sameKind(a, b crypto.Signer) bool {
	switch ka := a.Public().(type) {
	case *ecdsa.PublicKey:
		kb, ok := b.Public().(*ecdsa.PublicKey)
		return ok && ka.Curve == kb.Curve
	case *rsa.PublicKey:
		kb, ok := b.Public().(*rsa.PublicKey)
		return ok && ka.N.BitLen() == kb.N.BitLen()
	}
	return false
}

func TestCheckRollover_Rejects(t *testing.T) {
	oldKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	old := genSelfSignedCA(t, oldKey, "Casino Root CA")
	good, _, err := NewRollover(old, oldKey, "Casino Root CA G2", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// An unrelated rollover: the same shape, from a different old root.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherOld := genSelfSignedCA(t, otherKey, "Casino Root CA")
	foreign, _, err := NewRollover(otherOld, otherKey, "Casino Root CA G2", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]struct {
		r    *Rollover
		want string
	}{
		"links swapped":                {&Rollover{NewWithNew: good.NewWithNew, NewWithOld: good.OldWithNew, OldWithNew: good.NewWithOld}, "NewWithOld"},
		"new root is a link":           {&Rollover{NewWithNew: good.NewWithOld, NewWithOld: good.NewWithOld, OldWithNew: good.OldWithNew}, "self-signed"},
		"new root is the old root":     {&Rollover{NewWithNew: old, NewWithOld: good.NewWithOld, OldWithNew: good.OldWithNew}, "same key"},
		"NewWithOld from another root": {&Rollover{NewWithNew: good.NewWithNew, NewWithOld: foreign.NewWithOld, OldWithNew: good.OldWithNew}, "NewWithOld"},
		"OldWithNew from another root": {&Rollover{NewWithNew: good.NewWithNew, NewWithOld: good.NewWithOld, OldWithNew: foreign.OldWithNew}, "OldWithNew"},
		"whole set for another root":   {foreign, "NewWithOld"},
		"missing certificate":          {&Rollover{NewWithNew: good.NewWithNew}, "required"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := CheckRollover(old, tc.r)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CheckRollover = %v, want an error mentioning %q", err, tc.want)
			}
		})
	}

	// Rollover replaces a root key: an issuing CA under a root is refused.
	sub := leafFromCA(t, old, oldKey)
	if err := CheckRollover(sub, good); err == nil || !strings.Contains(err.Error(), "self-signed root") {
		t.Fatalf("CheckRollover with an intermediate as current CA = %v", err)
	}
	if _, _, err := NewRollover(old, otherKey, "X", time.Hour); err == nil {
		t.Fatal("NewRollover accepted a key that isn't the CA's")
	}
}

// leafFromCA issues an intermediate CA certificate under issuer.
func leafFromCA(t *testing.T, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "Issuing CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// TestNewRollover_PreservesSubjectEncoding: OpenSSL encodes names as
// UTF8String where Go would choose PrintableString. OldWithNew must carry
// the old root's subject byte for byte, or it doesn't name that root.
func TestNewRollover_PreservesSubjectEncoding(t *testing.T) {
	raw, err := asn1.Marshal(pkix.RDNSequence{{{
		Type:  asn1.ObjectIdentifier{2, 5, 4, 3},
		Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte("estd Dev Root CA")},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), RawSubject: raw,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := x509.ParseCertificate(der)
	if reencoded, _ := asn1.Marshal(old.Subject.ToRDNSequence()); bytes.Equal(reencoded, old.RawSubject) {
		t.Fatal("test root's subject re-encodes identically; the test proves nothing")
	}

	r, _, err := NewRollover(old, key, "estd Dev Root CA G2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.OldWithNew.RawSubject, old.RawSubject) {
		t.Fatal("OldWithNew does not carry the old root's subject bytes")
	}
}

func TestCheckRolloverPhase(t *testing.T) {
	oldKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	old := genSelfSignedCA(t, oldKey, "Casino Root CA")
	r, newKey, err := NewRollover(old, oldKey, "Casino Root CA G2", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if p, err := CheckRolloverPhase(old, r); p != RolloverPrepare || err != nil {
		t.Fatalf("with the old root current: %v, %v", p, err)
	}
	if p, err := CheckRolloverPhase(r.NewWithNew, r); p != RolloverCutover || err != nil {
		t.Fatalf("with the new root current: %v, %v", p, err)
	}
	if got := r.Served(RolloverPrepare); len(got) != 3 || !got[0].Equal(r.NewWithNew) {
		t.Errorf("prepare serves %d certificates", len(got))
	}
	if got := r.Served(RolloverCutover); len(got) != 2 || !got[0].Equal(r.NewWithOld) || !got[1].Equal(r.OldWithNew) {
		t.Errorf("cutover serves %d certificates", len(got))
	}
	if !r.IsOldRoot(old) || !r.IsOldRoot(r.OldWithNew) || r.IsOldRoot(r.NewWithNew) {
		t.Error("IsOldRoot")
	}
	if !r.IsNewRoot(r.NewWithNew) || !r.IsNewRoot(r.NewWithOld) || r.IsNewRoot(old) {
		t.Error("IsNewRoot")
	}

	// After cutover: a new-key certificate validates for a machine that
	// trusts only the old root, via NewWithOld; an old-key certificate for
	// one that trusts only the new root, via OldWithNew.
	if err := verifies(leafFrom(t, r.NewWithNew, newKey), []*x509.Certificate{old}, r.Served(RolloverCutover)); err != nil {
		t.Errorf("old-root machine, new-key certificate: %v", err)
	}
	if err := verifies(leafFrom(t, old, oldKey), []*x509.Certificate{r.NewWithNew}, r.Served(RolloverCutover)); err != nil {
		t.Errorf("new-root machine, old-key certificate: %v", err)
	}

	// Another rollover's links, under the same names, are refused.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherOld := genSelfSignedCA(t, otherKey, "Casino Root CA")
	foreign, _, err := NewRollover(otherOld, otherKey, "Casino Root CA G2", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]*Rollover{
		"NewWithOld from another rollover": {NewWithNew: r.NewWithNew, NewWithOld: foreign.NewWithOld, OldWithNew: r.OldWithNew},
		"OldWithNew from another rollover": {NewWithNew: r.NewWithNew, NewWithOld: r.NewWithOld, OldWithNew: foreign.OldWithNew},
		"links swapped":                    {NewWithNew: r.NewWithNew, NewWithOld: r.OldWithNew, OldWithNew: r.NewWithOld},
	} {
		if err := CheckCutover(r.NewWithNew, bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckCutover(foreign.NewWithNew, r); err == nil {
		t.Error("cutover check passed for a current CA that isn't the rollover's new root")
	}
}

func TestCutover_WithOldRoot(t *testing.T) {
	oldKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	old := genSelfSignedCA(t, oldKey, "Casino Root CA")
	r, _, err := NewRollover(old, oldKey, "Casino Root CA G2", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r.OldWithOld = old
	if p, err := CheckRolloverPhase(r.NewWithNew, r); p != RolloverCutover || err != nil {
		t.Fatalf("%v %v", p, err)
	}
	if got := r.Served(RolloverCutover); len(got) != 3 || !got[0].Equal(old) {
		t.Fatalf("cutover with the old root serves %d certificates, old root first", len(got))
	}
	// An old root with the right name but another key is refused.
	other := genSelfSignedCA(t, mustKey(t), "Casino Root CA")
	r.OldWithOld = other
	if err := CheckCutover(r.NewWithNew, r); err == nil {
		t.Fatal("accepted an old root that OldWithNew doesn't describe")
	}
}

func mustKey(t *testing.T) crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
