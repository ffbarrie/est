package revocation

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// rsaResponder: a delegated OCSP responder with an RSA key, as GSA EGMs
// need (they're only required to verify RSA-signed responses).
func (ca testCA) rsaResponder(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(9998), Subject: pkix.Name{CommonName: "OCSP Responder (RSA)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
	}, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

// TestOCSPSignatureAlgorithm: responses are signed with the configured
// hash — SHA-256 by default, SHA-1 on request (RSA keys only) — and verify.
func TestOCSPSignatureAlgorithm(t *testing.T) {
	f := newFixture(t)
	rsaCert, rsaKey := f.ca.rsaResponder(t)
	ecCert, ecKey := f.ca.responder(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning})
	for _, tc := range []struct {
		name    string
		cert    *x509.Certificate
		key     crypto.Signer
		hash    crypto.Hash
		want    x509.SignatureAlgorithm
		wantErr bool
	}{
		{"RSA default", rsaCert, rsaKey, 0, x509.SHA256WithRSA, false},
		{"RSA SHA-256", rsaCert, rsaKey, crypto.SHA256, x509.SHA256WithRSA, false},
		{"RSA SHA-1", rsaCert, rsaKey, crypto.SHA1, x509.SHA1WithRSA, false},
		{"ECDSA default", ecCert, ecKey, 0, x509.ECDSAWithSHA256, false},
		{"ECDSA SHA-1", ecCert, ecKey, crypto.SHA1, 0, true},
		{"RSA SHA-512", rsaCert, rsaKey, crypto.SHA512, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := New(f.ca.cert, f.st, Options{CASigner: f.ca.key, ResponderCert: tc.cert, ResponderSigner: tc.key, OCSPHash: tc.hash})
			if tc.wantErr {
				if err == nil {
					t.Fatal("New accepted it")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if svc.OCSPSignatureAlgorithm() != tc.want {
				t.Errorf("OCSPSignatureAlgorithm %v, want %v", svc.OCSPSignatureAlgorithm(), tc.want)
			}
			req, _ := ocsp.CreateRequest(f.revoked, f.ca.cert, nil)
			der, err := svc.OCSPResponse(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := ocsp.ParseResponseForCert(der, f.revoked, f.ca.cert)
			if err != nil {
				t.Fatalf("parse/verify: %v", err)
			}
			if resp.SignatureAlgorithm != tc.want || resp.Status != ocsp.Revoked {
				t.Errorf("signed %v, status %d; want %v, revoked", resp.SignatureAlgorithm, resp.Status, tc.want)
			}
		})
	}
}

// TestOCSPSHA1_OpenSSLVerifies: an independent client, openssl, verifies
// an RSA/SHA-1 response against the CA (with the responder certificate the
// response carries).
func TestOCSPSHA1_OpenSSLVerifies(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	f := newFixture(t)
	rsaCert, rsaKey := f.ca.rsaResponder(t)
	svc, err := New(f.ca.cert, f.st, Options{CASigner: f.ca.key, ResponderCert: rsaCert, ResponderSigner: rsaKey, OCSPHash: crypto.SHA1})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := ocsp.CreateRequest(f.revoked, f.ca.cert, nil)
	der, err := svc.OCSPResponse(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	respPath, caPath := filepath.Join(dir, "resp.der"), filepath.Join(dir, "ca.pem")
	os.WriteFile(respPath, der, 0o600)
	os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.cert.Raw}), 0o600)
	out, err := exec.Command(bin, "ocsp", "-respin", respPath, "-CAfile", caPath, "-resp_text").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Response verify OK") || !strings.Contains(string(out), "sha1WithRSAEncryption") {
		t.Errorf("openssl ocsp (err %v):\n%s", err, out)
	}
}
