package vendorpki

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("no PEM in %s", path)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return c
}

func initPKI(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "acme-pki")
	if err := Init(dir, "Acme Gaming"); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return dir
}

func TestInit_TwoTierProfile(t *testing.T) {
	dir := initPKI(t)

	root := readCert(t, RootCertPath(dir))
	issuing := readCert(t, filepath.Join(dir, issuingCertFile))

	if !root.IsCA || root.Subject.String() != root.Issuer.String() {
		t.Errorf("root: IsCA=%v subject=%q issuer=%q, want self-signed CA", root.IsCA, root.Subject, root.Issuer)
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		t.Errorf("root self-signature: %v", err)
	}
	if !issuing.IsCA || issuing.MaxPathLen != 0 || !issuing.MaxPathLenZero {
		t.Errorf("issuing: IsCA=%v MaxPathLen=%d MaxPathLenZero=%v, want CA with pathlen 0", issuing.IsCA, issuing.MaxPathLen, issuing.MaxPathLenZero)
	}
	if err := issuing.CheckSignatureFrom(root); err != nil {
		t.Errorf("issuing not signed by root: %v", err)
	}
	if issuing.Subject.Organization[0] != "Acme Gaming" {
		t.Errorf("issuing O = %v", issuing.Subject.Organization)
	}
	if string(issuing.AuthorityKeyId) != string(root.SubjectKeyId) || len(root.SubjectKeyId) == 0 {
		t.Error("issuing AuthorityKeyId does not match root SubjectKeyId")
	}

	for _, key := range []string{rootKeyFile, issuingKeyFile} {
		info, err := os.Stat(filepath.Join(dir, key))
		if err != nil {
			t.Fatalf("stat %s: %v", key, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", key, info.Mode().Perm())
		}
	}
}

func TestInit_RefusesToOverwrite(t *testing.T) {
	dir := initPKI(t)
	before, _ := os.ReadFile(RootCertPath(dir))
	if err := Init(dir, "Acme Gaming"); !errors.Is(err, ErrExists) {
		t.Fatalf("second Init err = %v, want ErrExists", err)
	}
	after, _ := os.ReadFile(RootCertPath(dir))
	if string(before) != string(after) {
		t.Error("root certificate changed after refused Init")
	}
	if err := Init(t.TempDir(), ""); err == nil {
		t.Error("Init with empty vendor name: expected error")
	}
}

func TestIssue_FactoryCertificateProfile(t *testing.T) {
	pki := initPKI(t)
	out := filepath.Join(t.TempDir(), "devices")

	d, err := Issue(pki, out, IssueOptions{Serial: "AG-000123"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if d.Dir != filepath.Join(out, "AG-000123") {
		t.Errorf("device dir = %q", d.Dir)
	}

	c := readCert(t, d.CertPath)
	if c.Subject.SerialNumber != "AG-000123" || c.Subject.CommonName != "Acme Gaming EGM" || c.Subject.Organization[0] != "Acme Gaming" {
		t.Errorf("subject = %q", c.Subject)
	}
	if !c.NotAfter.Equal(FactoryCertNotAfter) {
		t.Errorf("NotAfter = %v, want %v", c.NotAfter, FactoryCertNotAfter)
	}
	if c.IsCA || !c.BasicConstraintsValid {
		t.Errorf("IsCA=%v BasicConstraintsValid=%v, want an end-entity certificate", c.IsCA, c.BasicConstraintsValid)
	}
	if c.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("KeyUsage = %v, want digitalSignature only", c.KeyUsage)
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("ExtKeyUsage = %v, want clientAuth only", c.ExtKeyUsage)
	}

	// The device's presented chain verifies to the root alone — which is
	// all an operator imports — for TLS client authentication.
	roots := x509.NewCertPool()
	roots.AddCert(readCert(t, RootCertPath(pki)))
	chainPEM, err := os.ReadFile(d.ChainPath)
	if err != nil {
		t.Fatalf("read chain: %v", err)
	}
	var chain []*x509.Certificate
	for rest := chainPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		cc, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatalf("parse chain: %v", err)
		}
		chain = append(chain, cc)
	}
	if len(chain) != 2 || !chain[0].Equal(c) {
		t.Fatalf("chain.pem has %d certs (first is device cert: %v), want device + issuing", len(chain), len(chain) > 0 && chain[0].Equal(c))
	}
	inter := x509.NewCertPool()
	inter.AddCert(chain[1])
	if _, err := c.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime:   time.Now(),
	}); err != nil {
		t.Errorf("factory certificate does not verify to root: %v", err)
	}

	// Key and certificate match, and load as a TLS client credential.
	if _, err := tls.LoadX509KeyPair(d.ChainPath, d.KeyPath); err != nil {
		t.Errorf("chain + key don't load as a TLS key pair: %v", err)
	}
	if info, _ := os.Stat(d.KeyPath); info.Mode().Perm() != 0o600 {
		t.Errorf("device key mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestIssue_CustomCommonName(t *testing.T) {
	pki := initPKI(t)
	d, err := Issue(pki, t.TempDir(), IssueOptions{Serial: "AG-1", CommonName: "Phoenix 27"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if d.Cert.Subject.CommonName != "Phoenix 27" {
		t.Errorf("CN = %q", d.Cert.Subject.CommonName)
	}
}

func TestIssue_RefusesToOverwriteDevice(t *testing.T) {
	pki := initPKI(t)
	out := t.TempDir()
	d, err := Issue(pki, out, IssueOptions{Serial: "AG-000123"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	before, _ := os.ReadFile(d.CertPath)
	if _, err := Issue(pki, out, IssueOptions{Serial: "AG-000123"}); !errors.Is(err, ErrExists) {
		t.Fatalf("second Issue err = %v, want ErrExists", err)
	}
	after, _ := os.ReadFile(d.CertPath)
	if string(before) != string(after) {
		t.Error("device certificate changed after refused Issue")
	}
}

func TestIssue_Errors(t *testing.T) {
	pki := initPKI(t)
	for _, serial := range []string{"", "../etc", "AG 1", "-AG", "a/b", string(make([]byte, 65))} {
		if _, err := Issue(pki, t.TempDir(), IssueOptions{Serial: serial}); err == nil {
			t.Errorf("serial %q: expected error", serial)
		}
	}
	if _, err := Issue(t.TempDir(), t.TempDir(), IssueOptions{Serial: "AG-1"}); err == nil {
		t.Error("Issue without init: expected error")
	}
}
