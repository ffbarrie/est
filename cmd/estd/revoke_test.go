package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/store"
)

// revokeFixture writes an estd config (local backend, one vendor "acme"
// listing AG-000123) and a store holding:
//
//	0x100: a bench certificate (no device)
//	0x200, 0x201: AG-000123's bootstrap cert and renewal
//	0x300: AG-000777's cert (a machine no longer in acme's metadata)
func revokeFixture(t *testing.T) (configPath string, st *store.FileStore) {
	t.Helper()
	dir := t.TempDir()
	dummy := filepath.Join(dir, "dummy.pem")
	if err := os.WriteFile(dummy, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	opCA := filepath.Join(dir, "op.pem")
	acmeCA := filepath.Join(dir, "acme.pem")
	writeSelfSignedCA(t, opCA, "Operator CA")
	writeSelfSignedCA(t, acmeCA, "Acme Root")
	meta := filepath.Join(dir, "acme-devices.json")
	if err := os.WriteFile(meta, []byte(`{"devices": [{"serial_number": "AG-000123", "egm_id": "ACM_000123"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(dir, "data")
	cfg := map[string]any{
		"listen_addr": ":8443", "server_cert_file": dummy, "server_key_file": dummy,
		"client_ca_files": []string{opCA}, "ca_cert_file": dummy, "ca_key_file": dummy,
		"store_dir": storeDir, "cert_validity": "1h",
		"vendors": []map[string]any{{"id": "acme", "identity_profile": "gsa-g2s", "gsa_manufacturer_id": "ACM", "trust_anchor_files": []string{acmeCA}, "device_metadata_file": meta}},
	}
	data, _ := json.Marshal(cfg)
	configPath = filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var err error
	if st, err = store.NewFileStore(storeDir); err != nil {
		t.Fatal(err)
	}
	put := func(serial int64, cn, vendor, device string) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err := st.PutCertificate(context.Background(), big.NewInt(serial), der,
			store.Metadata{Vendor: vendor, DeviceSerial: device}); err != nil {
			t.Fatal(err)
		}
	}
	put(0x100, "bench", "", "")
	put(0x200, "AG-000123", "acme", "AG-000123")
	put(0x201, "AG-000123", "acme", "AG-000123")
	put(0x300, "AG-000777", "acme", "AG-000777")
	return configPath, st
}

func revoke(stdin string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := runRevoke(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func revoked(t *testing.T, st *store.FileStore, serial int64) *store.Revocation {
	t.Helper()
	rev, err := st.Revocation(context.Background(), big.NewInt(serial))
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

func TestRevoke_Serial(t *testing.T) {
	cfg, st := revokeFixture(t)

	// Declining changes nothing.
	if code, _, errOut := revoke("no\n", "-config", cfg, "-serial", "100"); code != 1 || !strings.Contains(errOut, "cancelled") {
		t.Errorf("declined: code=%d err=%q", code, errOut)
	}
	if revoked(t, st, 0x100) != nil {
		t.Fatal("revoked despite declining")
	}

	// Serial formats as openssl prints them are accepted.
	code, out, errOut := revoke("yes\n", "-config", cfg, "-serial", "01:00", "-reason", "keyCompromise", "-comment", "INC-42")
	if code != 0 || !strings.Contains(out, "Revoked 1") {
		t.Fatalf("revoke: code=%d out=%q err=%q", code, out, errOut)
	}
	rev := revoked(t, st, 0x100)
	if rev == nil || rev.ReasonCode != 1 || rev.Reason != "operator: keyCompromise: INC-42" {
		t.Errorf("record = %+v", rev)
	}

	if code, out, _ := revoke("", "-config", cfg, "-serial", "0x100", "-yes"); code != 0 || !strings.Contains(out, "Nothing to revoke") {
		t.Errorf("again: code=%d out=%q", code, out)
	}
	if code, _, errOut := revoke("", "-config", cfg, "-serial", "abcdef", "-yes"); code != 1 || !strings.Contains(errOut, "no certificate") {
		t.Errorf("unknown serial: code=%d err=%q", code, errOut)
	}
}

func TestRevoke_Device(t *testing.T) {
	cfg, st := revokeFixture(t)
	if err := st.Revoke(context.Background(), big.NewInt(0x200), store.Revocation{Reason: "superseded", ReasonCode: 4}); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := revoke("", "-config", cfg, "-device", "acme/AG-000123", "-reason", "cessationOfOperation", "-yes")
	if code != 0 {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "already revoked") || !strings.Contains(out, "Revoked 1") {
		t.Errorf("out = %q", out)
	}
	if r := revoked(t, st, 0x201); r == nil || r.ReasonCode != 5 {
		t.Errorf("0x201 = %+v, want cessationOfOperation", r)
	}
	if r := revoked(t, st, 0x200); r.ReasonCode != 4 {
		t.Errorf("earlier revocation overwritten: %+v", r)
	}
	if !strings.Contains(out, "WARNING") || !strings.Contains(out, "vendorca unship") {
		t.Errorf("no decommissioning warning for a machine still in vendor metadata: %q", out)
	}
	if revoked(t, st, 0x100) != nil || revoked(t, st, 0x300) != nil {
		t.Error("other certificates revoked")
	}

	// A machine no longer in the vendor's metadata: no warning.
	code, out, _ = revoke("", "-config", cfg, "-device", "acme/AG-000777", "-yes")
	if code != 0 || strings.Contains(out, "WARNING") {
		t.Errorf("unshipped machine: code=%d out=%q", code, out)
	}

	if code, _, errOut := revoke("", "-config", cfg, "-device", "acme/AG-999999", "-yes"); code != 1 || !strings.Contains(errOut, "no certificates") {
		t.Errorf("unknown device: code=%d err=%q", code, errOut)
	}
}

func TestRevoke_Usage(t *testing.T) {
	cfg, _ := revokeFixture(t)
	for name, args := range map[string][]string{
		"no config":         {"-serial", "100"},
		"neither target":    {"-config", cfg},
		"both targets":      {"-config", cfg, "-serial", "100", "-device", "acme/AG-1"},
		"bad reason":        {"-config", cfg, "-serial", "100", "-reason", "certificateHold"},
		"bad hex":           {"-config", cfg, "-serial", "xyz"},
		"bad device format": {"-config", cfg, "-device", "AG-000123"},
		"unknown flag":      {"-nope"},
	} {
		if code, _, _ := revoke("", args...); code != 2 {
			t.Errorf("%s: code=%d, want 2", name, code)
		}
	}
	if code, _, _ := revoke("", "-config", filepath.Join(t.TempDir(), "missing.json"), "-serial", "100"); code != 1 {
		t.Errorf("missing config: code=%d, want 1", code)
	}
}
