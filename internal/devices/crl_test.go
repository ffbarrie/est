package devices

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// factoryPKI is a vendor root, an issuing CA and a factory certificate.
type factoryPKI struct {
	root, issuing, device *x509.Certificate
	rootKey, issuingKey   crypto.Signer
}

func newFactoryPKI(t *testing.T) factoryPKI {
	t.Helper()
	root, rootKey := newRoot(t)
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuing := mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Acme Factory Issuing CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}, root, ik.Public(), rootKey)
	dk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	device := mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Phoenix 27", SerialNumber: "AG-1"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, issuing, dk.Public(), ik)
	return factoryPKI{root: root, issuing: issuing, device: device, rootKey: rootKey, issuingKey: ik}
}

func (p factoryPKI) chain() []*x509.Certificate {
	return []*x509.Certificate{p.device, p.issuing, p.root}
}

// crl makes a CRL from issuer (signed by key) revoking serials.
func makeCRL(t *testing.T, issuer *x509.Certificate, key crypto.Signer, number int64, edit func(*x509.RevocationList), serials ...*big.Int) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(24 * time.Hour)}
	if number >= 0 {
		tmpl.Number = big.NewInt(number)
	}
	for _, s := range serials {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: s, RevocationTime: time.Now().Add(-time.Hour), ReasonCode: 1})
	}
	if edit != nil {
		edit(tmpl)
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func bundle(blocks ...[]byte) []byte {
	var out []byte
	for i := 0; i+1 < len(blocks); i += 2 {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: string(blocks[i]), Bytes: blocks[i+1]})...)
	}
	return out
}

// vendorBundle is the usual file: issuing CA cert, its CRL, the root's CRL.
func (p factoryPKI) vendorBundle(t *testing.T, number int64, revoked ...*big.Int) []byte {
	t.Helper()
	return bundle([]byte("CERTIFICATE"), p.issuing.Raw,
		[]byte("X509 CRL"), makeCRL(t, p.issuing, p.issuingKey, number, nil, revoked...),
		[]byte("X509 CRL"), makeCRL(t, p.root, p.rootKey, number, nil))
}

func TestParseFactoryCRLs_Check(t *testing.T) {
	p := newFactoryPKI(t)
	anchors := []*x509.Certificate{p.root}
	now := time.Now()

	crls, err := ParseFactoryCRLs(p.vendorBundle(t, 3), anchors, now)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(crls.CRLs()); n != 2 {
		t.Fatalf("%d CRLs, want 2", n)
	}
	if rev := crls.Check(p.chain(), now); rev != nil {
		t.Errorf("nothing revoked, got %v", rev)
	}

	// The factory certificate revoked by the issuing CA.
	crls, err = ParseFactoryCRLs(p.vendorBundle(t, 4, p.device.SerialNumber), anchors, now)
	if err != nil {
		t.Fatal(err)
	}
	rev := crls.Check(p.chain(), now)
	if rev == nil || !rev.Certificate.Equal(p.device) || !rev.Issuer.Equal(p.issuing) || rev.Reason != 1 || rev.Stale ||
		!errors.Is(rev, ErrFactoryRevoked) || !strings.Contains(rev.Error(), "factory certificate") {
		t.Errorf("revoked device: %+v", rev)
	}
	// Past nextUpdate: still revoked, flagged stale.
	if rev := crls.Check(p.chain(), now.Add(48*time.Hour)); rev == nil || !rev.Stale {
		t.Errorf("stale CRL: %+v", rev)
	}
	// The same serial from another issuer is not this certificate.
	other := newFactoryPKI(t)
	crls2, _ := ParseFactoryCRLs(other.vendorBundle(t, 1, p.device.SerialNumber), []*x509.Certificate{other.root}, now)
	if rev := crls2.Check(p.chain(), now); rev != nil {
		t.Errorf("another issuer's CRL revoked this certificate: %+v", rev)
	}

	// The issuing CA revoked by the root: every factory certificate under it.
	data := bundle([]byte("CERTIFICATE"), p.issuing.Raw,
		[]byte("X509 CRL"), makeCRL(t, p.root, p.rootKey, 5, nil, p.issuing.SerialNumber))
	crls, err = ParseFactoryCRLs(data, anchors, now)
	if err != nil {
		t.Fatal(err)
	}
	if rev := crls.Check(p.chain(), now); rev == nil || !rev.Certificate.Equal(p.issuing) || !strings.Contains(rev.Error(), "issuing CA") {
		t.Errorf("revoked issuing CA: %+v", rev)
	}

	// A nil set (no CRL file) revokes nothing.
	var none *FactoryCRLs
	if none.Check(p.chain(), now) != nil {
		t.Error("nil FactoryCRLs revoked something")
	}
}

func TestParseFactoryCRLs_Refusals(t *testing.T) {
	p := newFactoryPKI(t)
	other := newFactoryPKI(t)
	anchors := []*x509.Certificate{p.root}
	cert := []byte("CERTIFICATE")
	crlT := []byte("X509 CRL")
	good := makeCRL(t, p.issuing, p.issuingKey, 1, nil)

	// A CA under the root without cRLSign.
	nk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	noCRLSign := mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "No CRL Sign CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, p.root, nk.Public(), p.rootKey)
	// An expired issuing CA.
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	expired := mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Expired CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour)},
		p.root, ek.Public(), p.rootKey)
	ext := func(oid asn1.ObjectIdentifier) func(*x509.RevocationList) {
		return func(r *x509.RevocationList) { r.ExtraExtensions = []pkix.Extension{{Id: oid, Value: []byte{0x30, 0}}} }
	}
	huge := makeCRL(t, p.issuing, p.issuingKey, 1, func(r *x509.RevocationList) { r.Number = new(big.Int).Lsh(big.NewInt(1), 70) })

	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"empty":              {nil, "no CRL"},
		"only a certificate": {bundle(cert, p.issuing.Raw), "no CRL"},
		"other vendor's CRL": {bundle(cert, other.issuing.Raw, crlT, makeCRL(t, other.issuing, other.issuingKey, 1, nil)), "chain"},
		"issuer not bundled": {bundle(crlT, good), "isn't signed"},
		"CRL signed by another key under the same name": {bundle(cert, p.issuing.Raw, crlT,
			makeCRL(t, &x509.Certificate{Subject: p.issuing.Subject, RawSubject: p.issuing.RawSubject, IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}, nk, 1, nil)), "isn't signed"},
		"bundled leaf": {bundle(cert, p.device.Raw, cert, p.issuing.Raw, crlT, good), "not a CA"},
		"expired CA":   {bundle(cert, expired.Raw, crlT, makeCRL(t, expired, ek, 1, nil)), "chain"},
		"no cRLSign": {bundle(cert, noCRLSign.Raw, crlT, makeCRL(t, &x509.Certificate{Subject: noCRLSign.Subject, RawSubject: noCRLSign.RawSubject,
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: noCRLSign.SubjectKeyId}, nk, 1, nil)), "isn't signed"},
		"CRL number > 2^64": {bundle(cert, p.issuing.Raw, crlT, huge), "out of range"},
		"future":            {bundle(cert, p.issuing.Raw, crlT, makeCRL(t, p.issuing, p.issuingKey, 1, func(r *x509.RevocationList) { r.ThisUpdate = time.Now().Add(time.Hour) })), "future"},
		"delta CRL":         {bundle(cert, p.issuing.Raw, crlT, makeCRL(t, p.issuing, p.issuingKey, 1, ext(oidDeltaCRLIndicator))), "delta"},
		"partitioned CRL":   {bundle(cert, p.issuing.Raw, crlT, makeCRL(t, p.issuing, p.issuingKey, 1, ext(oidIssuingDistributionPoint))), "delta or partial"},
		"two from one CA":   {bundle(cert, p.issuing.Raw, crlT, good, crlT, makeCRL(t, p.issuing, p.issuingKey, 2, nil)), "two CRLs"},
		"other PEM block":   {bundle(cert, p.issuing.Raw, crlT, good, []byte("PRIVATE KEY"), []byte{1}), "unexpected PEM block"},
		"trailing junk":     {append(bundle(cert, p.issuing.Raw, crlT, good), []byte("junk")...), "after the last PEM block"},
		"bad CRL":           {bundle(crlT, []byte{0x30, 0x03, 1, 2, 3}), "factory CRLs"},
		"too large":         {make([]byte, maxCRLFileSize+1), "too large"},
		"too many blocks": {func() []byte {
			var b []byte
			for i := 0; i <= maxCRLBlocks; i++ {
				b = append(b, bundle(cert, p.issuing.Raw)...)
			}
			return b
		}(), "PEM blocks"},
	} {
		_, err := ParseFactoryCRLs(tc.data, anchors, time.Now())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if _, err := ParseFactoryCRLs(p.vendorBundle(t, 1), nil, time.Now()); err == nil || !strings.Contains(err.Error(), "no trust anchors") {
		t.Errorf("no anchors: %v", err)
	}
	// Bundled CAs are checked at the given time: once the issuing CA has
	// expired, its CRL can't be verified.
	if _, err := ParseFactoryCRLs(p.vendorBundle(t, 1), anchors, time.Now().Add(48*time.Hour)); err == nil || !strings.Contains(err.Error(), "chain") {
		t.Errorf("after the issuing CA expired: %v", err)
	}
}

// TestParseFactoryCRLs_IssuerByName: a CRL belongs to the CA named in it,
// even when another bundled CA certificate has the same key.
func TestParseFactoryCRLs_IssuerByName(t *testing.T) {
	p := newFactoryPKI(t)
	twin := mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Acme Twin CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}, p.root, p.issuingKey.Public(), p.rootKey)
	// The twin comes first in the bundle.
	data := bundle([]byte("CERTIFICATE"), twin.Raw, []byte("CERTIFICATE"), p.issuing.Raw,
		[]byte("X509 CRL"), makeCRL(t, p.issuing, p.issuingKey, 1, nil, p.device.SerialNumber))
	crls, err := ParseFactoryCRLs(data, []*x509.Certificate{p.root}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rev := crls.Check(p.chain(), time.Now()); rev == nil {
		t.Error("the issuing CA's CRL was attributed to another CA with the same key")
	}
}

func TestFileRegistry_FactoryCRLs(t *testing.T) {
	p := newFactoryPKI(t)
	dir := t.TempDir()
	meta, crlPath := filepath.Join(dir, "acme.json"), filepath.Join(dir, "acme-crl.pem")
	replace(t, meta, []byte(`{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_AG-1"}]}`), 0)
	seqs := newMemSequences()
	src := Source{Path: meta, Profile: ProfileGSAG2S, ManufacturerID: "ACM", Anchors: []*x509.Certificate{p.root}, Sequences: seqs, CRLPath: crlPath}
	ctx := context.Background()
	chains := [][]*x509.Certificate{p.chain()}

	// A configured CRL file must load at startup.
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err == nil {
		t.Error("missing CRL file: accepted")
	}
	replace(t, crlPath, []byte("junk"), 0)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err == nil {
		t.Error("bad CRL file at startup: accepted")
	}

	replace(t, crlPath, p.vendorBundle(t, 2), 1)
	r, err := NewFileRegistry(map[string]Source{"acme": src})
	if err != nil {
		t.Fatal(err)
	}
	if rev, err := r.CheckFactoryChains(ctx, "acme", chains); err != nil || rev != nil {
		t.Fatalf("nothing revoked: %v %v", rev, err)
	}
	if !r.HasFactoryCRL("acme") || r.HasFactoryCRL("nope") {
		t.Error("HasFactoryCRL with a CRL file")
	}
	if len(seqs.seq) != 2 {
		t.Errorf("recorded CRL numbers: %v, want one per issuer", seqs.seq)
	}

	// The vendor revokes AG-1's factory certificate: picked up on reload.
	revoking := p.vendorBundle(t, 3, p.device.SerialNumber)
	replace(t, crlPath, revoking, 2)
	if rev, err := r.CheckFactoryChains(ctx, "acme", chains); err != nil || rev == nil || !rev.Certificate.Equal(p.device) {
		t.Fatalf("after revocation: %v %v", rev, err)
	}
	// Every verified chain is checked, not just one.
	clean := newFactoryPKI(t)
	if rev, _ := r.CheckFactoryChains(ctx, "acme", [][]*x509.Certificate{p.chain(), clean.chain()}); rev == nil {
		t.Error("revoked chain first: missed")
	}
	if rev, _ := r.CheckFactoryChains(ctx, "acme", [][]*x509.Certificate{clean.chain(), p.chain()}); rev == nil {
		t.Error("revoked chain second: missed")
	}
	// Putting the older CRL back is refused; the revocation stands.
	replace(t, crlPath, p.vendorBundle(t, 2), 3)
	if rev, _ := r.CheckFactoryChains(ctx, "acme", chains); rev == nil {
		t.Error("rolled-back CRL un-revoked the device")
	}
	// Same number, other content: refused.
	replace(t, crlPath, p.vendorBundle(t, 3), 4)
	if rev, _ := r.CheckFactoryChains(ctx, "acme", chains); rev == nil {
		t.Error("same-number substitute un-revoked the device")
	}
	// A broken file keeps the previous CRLs.
	replace(t, crlPath, []byte("junk"), 5)
	if rev, _ := r.CheckFactoryChains(ctx, "acme", chains); rev == nil {
		t.Error("a broken CRL file un-revoked the device")
	}
	// After a restart, the recorded numbers still apply...
	replace(t, crlPath, p.vendorBundle(t, 2), 6)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); !errors.Is(err, ErrCRLRollback) {
		t.Errorf("rollback at startup: %v", err)
	}
	// ...and the file last accepted loads again.
	replace(t, crlPath, revoking, 7)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err != nil {
		t.Errorf("restart with the accepted CRL: %v", err)
	}
	// The same file is not re-recorded on restart (sequence unchanged).
	if err := os.Remove(crlPath); err != nil {
		t.Fatal(err)
	}
	// A CRL file that disappears while running keeps the previous CRLs.
	if rev, _ := r.CheckFactoryChains(ctx, "acme", chains); rev == nil {
		t.Error("a removed CRL file un-revoked the device")
	}

	// If a CRL number can't be recorded, the file isn't used.
	seqs.fail = errors.New("disk full")
	replace(t, crlPath, p.vendorBundle(t, 9), 8)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("unrecordable CRL number: %v", err)
	}
	seqs.fail = nil

	// No CRL file configured: nothing is revoked.
	src.CRLPath = ""
	r2, err := NewFileRegistry(map[string]Source{"acme": src})
	if err != nil {
		t.Fatal(err)
	}
	if rev, err := r2.CheckFactoryChains(ctx, "acme", chains); err != nil || rev != nil {
		t.Errorf("no CRL file: %v %v", rev, err)
	}
	if r2.HasFactoryCRL("acme") {
		t.Error("HasFactoryCRL without a CRL file")
	}
	if _, err := r2.CheckFactoryChains(ctx, "nope", chains); !errors.Is(err, ErrUnknownVendor) {
		t.Errorf("unknown vendor: %v", err)
	}
	// A CRL file needs anchors to check it against.
	if _, err := NewFileRegistry(map[string]Source{"acme": {Path: meta, CRLPath: crlPath}}); err == nil || !strings.Contains(err.Error(), "trust anchors") {
		t.Errorf("CRL file without anchors: %v", err)
	}
}

// fixturePEM reads a PEM file from testdata/crl.
func fixturePEM(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "crl", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixtureCert(t testing.TB, name string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(fixturePEM(t, name))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestParseFactoryCRLs_NoNumber: a CRL without a CRL number (made by
// openssl ca with no crlnumber file; Go can't make one) is refused.
func TestParseFactoryCRLs_NoNumber(t *testing.T) {
	data := append(fixturePEM(t, "issuing.pem"), fixturePEM(t, "crl-no-number.pem")...)
	_, err := ParseFactoryCRLs(data, []*x509.Certificate{fixtureCert(t, "root.pem")}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "no CRL number") {
		t.Errorf("CRL without a number: %v", err)
	}
}
