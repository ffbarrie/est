package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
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
	if err := os.WriteFile(metadata, []byte(`{"devices": [{"serial_number": "AG-1"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		ClientCAFiles: []string{opCA},
		Vendors: []config.VendorConfig{
			{ID: "acme", TrustAnchorFiles: []string{acmeCA}, DeviceMetadataFile: metadata},
		},
	}
	va, reg, err := loadVendors(cfg)
	if err != nil || va == nil || reg == nil {
		t.Fatalf("loadVendors: va=%v reg=%v err=%v", va, reg, err)
	}

	t.Run("vendor anchor reused as operational", func(t *testing.T) {
		bad := *cfg
		bad.ClientCAFiles = []string{opCA, acmeCA}
		if _, _, err := loadVendors(&bad); err == nil {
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
		if _, _, err := loadVendors(&bad); err == nil {
			t.Error("expected error, got nil")
		}
	})
	t.Run("anchor file with no certificates", func(t *testing.T) {
		bad := *cfg
		bad.Vendors = []config.VendorConfig{{ID: "acme", TrustAnchorFiles: []string{metadata}, DeviceMetadataFile: metadata}}
		if _, _, err := loadVendors(&bad); err == nil {
			t.Error("expected error, got nil")
		}
	})
}
