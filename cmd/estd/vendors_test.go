package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"github.com/ffbarrie/est/internal/revocation"
	"github.com/ffbarrie/est/internal/store"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/config"
)

// writeSelfSignedCA writes a throwaway self-signed CA certificate as PEM.
func writeSelfSignedCA(t *testing.T, path, cn string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadVendors(t *testing.T) {
	dir := t.TempDir()
	opCA := filepath.Join(dir, "op.pem")
	acmeCA := filepath.Join(dir, "acme.pem")
	metadata := filepath.Join(dir, "acme.json")
	writeSelfSignedCA(t, opCA, "Operator CA")
	writeSelfSignedCA(t, acmeCA, "Acme IDevID CA")
	if err := os.WriteFile(metadata, []byte(`{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_1"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		ClientCAFiles: []string{opCA},
		Vendors: []config.VendorConfig{
			{ID: "acme", IdentityProfile: "gsa-g2s", GSAManufacturerID: "ACM", TrustAnchorFiles: []string{acmeCA}, DeviceMetadataFile: metadata},
		},
	}
	va, reg, err := loadVendors(cfg, nil)
	if err != nil || va == nil || reg == nil {
		t.Fatalf("loadVendors: va=%v reg=%v err=%v", va, reg, err)
	}

	// crl_file reaches the registry: a bad CRL file is refused.
	withCRL := *cfg
	withCRL.Vendors = []config.VendorConfig{cfg.Vendors[0]}
	withCRL.Vendors[0].CRLFile = metadata // not a CRL file
	if _, _, err := loadVendors(&withCRL, nil); err == nil || !strings.Contains(err.Error(), "CRL") {
		t.Errorf("crl_file with a non-CRL: %v", err)
	}

	// require_signed_metadata reaches the registry: this plain file is refused.
	signed := *cfg
	signed.OperatorID = "dev-casino"
	signed.Vendors = []config.VendorConfig{cfg.Vendors[0]}
	signed.Vendors[0].RequireSignedMetadata = true
	if _, _, err := loadVendors(&signed, nil); err == nil || !strings.Contains(err.Error(), "must be signed") {
		t.Errorf("require_signed_metadata with a plain file: %v", err)
	}

	t.Run("vendor anchor reused as operational", func(t *testing.T) {
		bad := *cfg
		bad.ClientCAFiles = []string{opCA, acmeCA}
		if _, _, err := loadVendors(&bad, nil); err == nil {
			t.Error("expected error, got nil")
		}
	})
	t.Run("malformed metadata", func(t *testing.T) {
		badMeta := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(badMeta, []byte(`{`), 0o600); err != nil {
			t.Fatal(err)
		}
		bad := *cfg
		bad.Vendors = []config.VendorConfig{{ID: "acme", TrustAnchorFiles: []string{acmeCA}, DeviceMetadataFile: badMeta}}
		if _, _, err := loadVendors(&bad, nil); err == nil {
			t.Error("expected error, got nil")
		}
	})
	t.Run("anchor file with no certificates", func(t *testing.T) {
		bad := *cfg
		bad.Vendors = []config.VendorConfig{{ID: "acme", TrustAnchorFiles: []string{metadata}, DeviceMetadataFile: metadata}}
		if _, _, err := loadVendors(&bad, nil); err == nil {
			t.Error("expected error, got nil")
		}
	})
}

// TestCheckGSAServerRole: estd's certificate may not carry a GSA role, but
// only where GSA devices enroll; other deployments aren't held to GSA rules.
func TestCheckGSAServerRole(t *testing.T) {
	tlsWith := func(ou ...string) *tls.Config {
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "est.casino.test", OrganizationalUnit: ou}}
		return &tls.Config{Certificates: []tls.Certificate{{Leaf: leaf}}}
	}
	generic := &config.Config{Vendors: []config.VendorConfig{{ID: "kiosks"}}}
	gsa := &config.Config{Vendors: []config.VendorConfig{{ID: "kiosks"}, {ID: "acme", IdentityProfile: "gsa-g2s"}}}

	if err := checkGSAServerRole(generic, tlsWith("G2S_host")); err != nil {
		t.Errorf("no GSA vendor: %v", err)
	}
	if err := checkGSAServerRole(gsa, tlsWith("G2S_host")); err == nil {
		t.Error("GSA vendor, G2S_host server certificate accepted")
	}
	if err := checkGSAServerRole(gsa, tlsWith("Certificate Services")); err != nil {
		t.Errorf("GSA vendor, non-role OU: %v", err)
	}
}

// TestCheckGSAOCSP: where GSA devices enroll, OCSP must be RSA-signed (GSA
// §2.6.1.10); RSA/SHA-256 is allowed with a warning. Other deployments may
// sign OCSP with anything.
func TestCheckGSAOCSP(t *testing.T) {
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	newService := func(key crypto.Signer, h crypto.Hash) *revocation.Service {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Casino Root CA"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		svc, err := revocation.New(cert, st, revocation.Options{CASigner: key, OCSPHash: h})
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaSHA1, rsaSHA256, ec := newService(rsaKey, crypto.SHA1), newService(rsaKey, crypto.SHA256), newService(ecKey, 0)

	generic := &config.Config{Vendors: []config.VendorConfig{{ID: "kiosks"}}}
	gsa := &config.Config{Vendors: []config.VendorConfig{{ID: "acme", IdentityProfile: "gsa-g2s"}}}
	if err := checkGSAOCSP(generic, []*revocation.Service{ec}); err != nil {
		t.Errorf("no GSA vendor, ECDSA OCSP: %v", err)
	}
	if err := checkGSAOCSP(gsa, []*revocation.Service{rsaSHA1, rsaSHA256}); err != nil {
		t.Errorf("GSA, RSA OCSP: %v", err)
	}
	if err := checkGSAOCSP(gsa, []*revocation.Service{rsaSHA1, ec}); err == nil || !strings.Contains(err.Error(), "RSA") {
		t.Errorf("GSA, ECDSA OCSP on one root: %v", err)
	}
}
