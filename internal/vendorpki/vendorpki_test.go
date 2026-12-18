package vendorpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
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

// deviceCSR builds a device's PKCS#10 request for serial with key.
func deviceCSR(t *testing.T, key crypto.Signer, subject pkix.Name) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return der
}

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSign_FactoryCertificateProfile(t *testing.T) {
	pki := initPKI(t)
	key := newP256(t)
	// The device asks for more than the profile allows; only its serial
	// and public key may be used.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{SerialNumber: "AG-000123", CommonName: "I am a CA", Organization: []string{"Not Acme"}},
		DNSNames: []string{"evil.example"},
		ExtraExtensions: []pkix.Extension{{
			Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}, // basicConstraints CA:TRUE
		}},
	}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}

	chain, err := Sign(pki, csr, SignOptions{Serial: "AG-000123"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(chain) != 2 {
		t.Fatalf("chain length = %d, want 2", len(chain))
	}
	c := chain[0]
	if c.Subject.SerialNumber != "AG-000123" || c.Subject.CommonName != "Acme Gaming EGM" || c.Subject.Organization[0] != "Acme Gaming" {
		t.Errorf("subject = %q, want the factory profile's", c.Subject)
	}
	if len(c.DNSNames) != 0 {
		t.Errorf("DNSNames = %v, want none (not taken from CSR)", c.DNSNames)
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
	if !c.PublicKey.(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Error("certificate is not for the CSR's key")
	}

	// The chain verifies to the root alone — all an operator imports —
	// for TLS client authentication.
	roots := x509.NewCertPool()
	roots.AddCert(readCert(t, RootCertPath(pki)))
	inter := x509.NewCertPool()
	inter.AddCert(chain[1])
	if _, err := c.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: time.Now(),
	}); err != nil {
		t.Errorf("factory certificate does not verify to root: %v", err)
	}

	// The issuance is recorded.
	if got := readCert(t, filepath.Join(pki, "issued", "AG-000123.crt")); !got.Equal(c) {
		t.Error("issued/AG-000123.crt is not the issued certificate")
	}

	// ChainPEM round-trips the chain.
	var parsed []*x509.Certificate
	for rest := ChainPEM(chain); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		pc, _ := x509.ParseCertificate(b.Bytes)
		parsed = append(parsed, pc)
	}
	if len(parsed) != 2 || !parsed[0].Equal(c) || !parsed[1].Equal(chain[1]) {
		t.Error("ChainPEM did not round-trip")
	}
}

func TestSign_CustomCommonName(t *testing.T) {
	pki := initPKI(t)
	chain, err := Sign(pki, deviceCSR(t, newP256(t), pkix.Name{SerialNumber: "AG-1"}), SignOptions{Serial: "AG-1", CommonName: "Phoenix 27"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if chain[0].Subject.CommonName != "Phoenix 27" {
		t.Errorf("CN = %q", chain[0].Subject.CommonName)
	}
}

func TestSign_StrictSerial(t *testing.T) {
	pki := initPKI(t)
	cases := map[string]pkix.Name{
		"different serial": {SerialNumber: "AG-000124"},
		"no serial":        {CommonName: "AG-000123"},
		"case differs":     {SerialNumber: "ag-000123"},
		"padded":           {SerialNumber: " AG-000123"},
	}
	for name, subj := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Sign(pki, deviceCSR(t, newP256(t), subj), SignOptions{Serial: "AG-000123"})
			if !errors.Is(err, ErrSerialMismatch) {
				t.Errorf("err = %v, want ErrSerialMismatch", err)
			}
		})
	}
	// None of the refused requests consumed the serial.
	if _, err := Sign(pki, deviceCSR(t, newP256(t), pkix.Name{SerialNumber: "AG-000123"}), SignOptions{Serial: "AG-000123"}); err != nil {
		t.Errorf("valid request after refusals: %v", err)
	}
}

func TestSign_SerialIssuedOnlyOnce(t *testing.T) {
	pki := initPKI(t)
	if _, err := Sign(pki, deviceCSR(t, newP256(t), pkix.Name{SerialNumber: "AG-1"}), SignOptions{Serial: "AG-1"}); err != nil {
		t.Fatalf("first Sign: %v", err)
	}
	before, _ := os.ReadFile(filepath.Join(pki, "issued", "AG-1.crt"))
	// A second device (different key) claiming the same serial: a clone.
	if _, err := Sign(pki, deviceCSR(t, newP256(t), pkix.Name{SerialNumber: "AG-1"}), SignOptions{Serial: "AG-1"}); !errors.Is(err, ErrExists) {
		t.Fatalf("second Sign err = %v, want ErrExists", err)
	}
	after, _ := os.ReadFile(filepath.Join(pki, "issued", "AG-1.crt"))
	if string(before) != string(after) {
		t.Error("issuance record changed after refused Sign")
	}
}

func TestSign_ProofOfPossession(t *testing.T) {
	pki := initPKI(t)
	der := deviceCSR(t, newP256(t), pkix.Name{SerialNumber: "AG-1"})
	der[len(der)-1] ^= 0xff // corrupt the signature
	if _, err := Sign(pki, der, SignOptions{Serial: "AG-1"}); !errors.Is(err, ErrBadCSRSignature) {
		t.Errorf("err = %v, want ErrBadCSRSignature", err)
	}
}

func TestSign_KeyPolicy(t *testing.T) {
	pki := initPKI(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)

	ok := map[string]crypto.Signer{"P-384": p384, "RSA-2048": rsa2048}
	bad := map[string]crypto.Signer{"P-224": p224, "RSA-1024": rsa1024, "Ed25519": ed}
	i := 0
	for name, k := range ok {
		i++
		serial := "OK-" + string(rune('0'+i))
		if _, err := Sign(pki, deviceCSR(t, k, pkix.Name{SerialNumber: serial}), SignOptions{Serial: serial}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, k := range bad {
		if _, err := Sign(pki, deviceCSR(t, k, pkix.Name{SerialNumber: "BAD-1"}), SignOptions{Serial: "BAD-1"}); !errors.Is(err, ErrUnsupportedKey) {
			t.Errorf("%s: err = %v, want ErrUnsupportedKey", name, err)
		}
	}
}

func TestSign_Errors(t *testing.T) {
	pki := initPKI(t)
	for _, serial := range []string{"", "../etc", "AG 1", "-AG", "a/b", string(make([]byte, 65))} {
		csr := deviceCSR(t, newP256(t), pkix.Name{SerialNumber: serial})
		if _, err := Sign(pki, csr, SignOptions{Serial: serial}); err == nil {
			t.Errorf("serial %q: expected error", serial)
		}
	}
	if _, err := Sign(pki, []byte("not a csr"), SignOptions{Serial: "AG-1"}); err == nil {
		t.Error("garbage CSR: expected error")
	}
	if _, err := Sign(t.TempDir(), deviceCSR(t, newP256(t), pkix.Name{SerialNumber: "AG-1"}), SignOptions{Serial: "AG-1"}); err == nil {
		t.Error("Sign without init: expected error")
	}
}
