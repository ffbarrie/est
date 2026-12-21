package estclient

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCA is a minimal stand-in for the vendor's issuing CA (the real one
// lives in internal/vendorpki, which this package deliberately doesn't
// import).
type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newCA(t testing.TB, parent *testCA) testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	signerCert, signerKey := tmpl, crypto.Signer(key)
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{cert: c, key: key}
}

type leafOpts struct {
	serial string
	isCA   bool
	eku    []x509.ExtKeyUsage
}

// signCSR plays the factory CA: it signs the machine's CSR (PEM) and
// returns the chain PEM [leaf, issuer].
func (ca testCA) signCSR(t *testing.T, csrPEM []byte, o leafOpts) []byte {
	t.Helper()
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return ca.signKey(t, csr.PublicKey, o)
}

func (ca testCA) signKey(t *testing.T, pub crypto.PublicKey, o leafOpts) []byte {
	t.Helper()
	if o.eku == nil {
		o.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "EGM", SerialNumber: o.serial},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           o.eku,
		BasicConstraintsValid: true,
		IsCA:                  o.isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
}

func TestFactoryFlow(t *testing.T) {
	root := newCA(t, nil)
	issuing := newCA(t, &root)
	m := openTest(filepath.Join(t.TempDir(), "egm"))

	csrPEM, err := m.FactoryCSR("AG-000123", map[string]string{testIDFile: "TST_" + "AG-000123"})
	if err != nil {
		t.Fatalf("FactoryCSR: %v", err)
	}

	// The request carries only the serial, is signed by the secure
	// element's key, and is also on disk.
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Errorf("CSR signature: %v", err)
	}
	if csr.Subject.SerialNumber != "AG-000123" || csr.Subject.CommonName != "" || len(csr.Subject.Organization) != 0 {
		t.Errorf("CSR subject = %q, want serialNumber only", csr.Subject)
	}
	se, err := m.SecureElement()
	if err != nil {
		t.Fatalf("SecureElement: %v", err)
	}
	if !csr.PublicKey.(*ecdsa.PublicKey).Equal(se.Public()) {
		t.Error("CSR is not for the secure element's key")
	}
	if onDisk, _ := os.ReadFile(filepath.Join(m.Dir, FactoryDir, FactoryCSRFile)); string(onDisk) != string(csrPEM) {
		t.Error("factory/idevid.csr does not match the returned CSR")
	}
	if serial, _ := m.Serial(); serial != "AG-000123" {
		t.Errorf("Serial = %q", serial)
	}
	if info, err := os.Stat(filepath.Join(m.Dir, OperatorDir)); err != nil || !info.IsDir() {
		t.Error("operator/ storage not created")
	}
	if info, _ := os.Stat(m.FactoryKeyPath()); info.Mode().Perm() != 0o600 {
		t.Errorf("secure element file mode = %v, want 0600", info.Mode().Perm())
	}

	if c, err := m.FactoryCertificate(); c != nil || err != nil {
		t.Errorf("before install: FactoryCertificate = %v, %v; want nil, nil", c, err)
	}

	chain := issuing.signCSR(t, csrPEM, leafOpts{serial: "AG-000123"})
	if err := m.InstallFactoryCert(chain, root.cert); err != nil {
		t.Fatalf("InstallFactoryCert: %v", err)
	}
	c, err := m.FactoryCertificate()
	if err != nil || c == nil || c.Subject.SerialNumber != "AG-000123" {
		t.Fatalf("FactoryCertificate = %v, %v", c, err)
	}
	if onDisk, _ := os.ReadFile(m.FactoryChainPath()); string(onDisk) != string(chain) {
		t.Error("idevid-chain.pem does not match the installed chain")
	}

	// The factory identity is permanent.
	if _, err := m.FactoryCSR("AG-000123", map[string]string{testIDFile: "TST_" + "AG-000123"}); !errors.Is(err, ErrExists) {
		t.Errorf("second FactoryCSR err = %v, want ErrExists", err)
	}
	if err := m.InstallFactoryCert(chain, nil); !errors.Is(err, ErrExists) {
		t.Errorf("second InstallFactoryCert err = %v, want ErrExists", err)
	}
}

func TestInstallFactoryCert_Rejections(t *testing.T) {
	root := newCA(t, nil)
	issuing := newCA(t, &root)
	otherRoot := newCA(t, nil)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	cases := []struct {
		name    string
		chain   func(csrPEM []byte) []byte
		root    *x509.Certificate
		wantErr error
	}{
		{"another machine's key", func(_ []byte) []byte {
			return issuing.signKey(t, otherKey.Public(), leafOpts{serial: "AG-1"})
		}, nil, ErrWrongKey},
		{"wrong serial", func(c []byte) []byte { return issuing.signCSR(t, c, leafOpts{serial: "AG-2"}) }, nil, ErrWrongSerial},
		{"CA certificate", func(c []byte) []byte { return issuing.signCSR(t, c, leafOpts{serial: "AG-1", isCA: true}) }, nil, ErrBadChain},
		{"server-auth only", func(c []byte) []byte {
			return issuing.signCSR(t, c, leafOpts{serial: "AG-1", eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		}, nil, ErrBadChain},
		{"leaf only, no issuer", func(c []byte) []byte {
			full := issuing.signCSR(t, c, leafOpts{serial: "AG-1"})
			b, _ := pem.Decode(full)
			return pem.EncodeToMemory(b)
		}, nil, ErrBadChain},
		{"issuer swapped for a non-CA", func(c []byte) []byte {
			full := issuing.signCSR(t, c, leafOpts{serial: "AG-1"})
			b, _ := pem.Decode(full)
			leafPEM := pem.EncodeToMemory(b)
			return append(leafPEM, leafPEM...)
		}, nil, ErrBadChain},
		{"not signed by the presented issuer", func(c []byte) []byte {
			full := issuing.signCSR(t, c, leafOpts{serial: "AG-1"})
			b, _ := pem.Decode(full)
			return append(pem.EncodeToMemory(b), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherRoot.cert.Raw})...)
		}, nil, ErrBadChain},
		{"wrong vendor root", func(c []byte) []byte { return issuing.signCSR(t, c, leafOpts{serial: "AG-1"}) }, otherRoot.cert, ErrBadChain},
		{"garbage", func(_ []byte) []byte { return []byte("nonsense") }, nil, ErrBadChain},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := openTest(t.TempDir())
			csrPEM, err := m.FactoryCSR("AG-1", map[string]string{testIDFile: "TST_" + "AG-1"})
			if err != nil {
				t.Fatalf("FactoryCSR: %v", err)
			}
			if err := m.InstallFactoryCert(tc.chain(csrPEM), tc.root); !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if c, _ := m.FactoryCertificate(); c != nil {
				t.Error("a rejected certificate was installed")
			}
			// A rejection leaves the machine able to accept the right one.
			if err := m.InstallFactoryCert(issuing.signCSR(t, csrPEM, leafOpts{serial: "AG-1"}), root.cert); err != nil {
				t.Errorf("valid install after rejection: %v", err)
			}
		})
	}
}

func TestFactoryCSR_Errors(t *testing.T) {
	for _, serial := range []string{"", "../x", "a b", "-x"} {
		if _, err := openTest(t.TempDir()).FactoryCSR(serial, map[string]string{testIDFile: "TST_" + serial}); err == nil {
			t.Errorf("serial %q: expected error", serial)
		}
	}
	if err := openTest(t.TempDir()).InstallFactoryCert(nil, nil); err == nil {
		t.Error("InstallFactoryCert before FactoryCSR: expected error")
	}
}

func TestFileSecureElement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "se.key")
	se, err := GenerateFileSecureElement(path)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if _, err := GenerateFileSecureElement(path); err == nil {
		t.Error("second Generate over an existing key: expected error")
	}
	reopened, err := OpenFileSecureElement(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	digest := sha256.Sum256([]byte("handshake transcript"))
	sig, err := reopened.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(se.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Error("signature from reopened element doesn't verify with the original public key")
	}
	if _, err := OpenFileSecureElement(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("Open missing: expected error")
	}
}
