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

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/store"
)

// issueInto stores a certificate issued by the CA in certFile/keyFile, valid
// until notAfter, for device (vendor/serial, or "" for none).
func issueInto(t *testing.T, st store.Store, certFile, keyFile string, serial int64, notAfter time.Time, device string) *x509.Certificate {
	t.Helper()
	return issueIntoFrom(t, st, certFile, keyFile, serial, time.Now().Add(-48*time.Hour), notAfter, device)
}

func issueIntoFrom(t *testing.T, st store.Store, certFile, keyFile string, serial int64, notBefore, notAfter time.Time, device string) *x509.Certificate {
	t.Helper()
	caCert, caKey, err := ca.LoadCAKeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "machine", SerialNumber: device},
		NotBefore: notBefore, NotAfter: notAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, caCert, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	var meta store.Metadata
	if v, s, ok := strings.Cut(device, "/"); ok {
		meta.Vendor, meta.DeviceSerial = v, s
	}
	if err := st.PutCertificate(context.Background(), cert.SerialNumber, der, meta); err != nil {
		t.Fatal(err)
	}
	return cert
}

// serverCertFrom writes a TLS server certificate issued by the CA in
// caCertFile/caKeyFile, followed by the certificates in chainFile (if any),
// and its key; it returns both paths.
func serverCertFrom(t *testing.T, caCertFile, caKeyFile, chainFile, dir string) (string, string) {
	t.Helper()
	caCert, caKey, err := ca.LoadCAKeyPair(caCertFile, caKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "est.casino.test"},
		DNSNames: []string{"est.casino.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	pemData := pemBlock("CERTIFICATE", der)
	if chainFile != "" {
		extra, err := os.ReadFile(chainFile)
		if err != nil {
			t.Fatal(err)
		}
		pemData = append(pemData, extra...)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certPath, keyPath := filepath.Join(dir, "server-g2.crt"), filepath.Join(dir, "server-g2.key")
	os.WriteFile(certPath, pemData, 0o644)
	os.WriteFile(keyPath, pemBlock("PRIVATE KEY", keyDER), 0o600)
	return certPath, keyPath
}

func saveConfig(t *testing.T, cfg *config.Config, path string) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// retireFixture: a cutover config plus a store holding, from the old root,
// one live certificate (acme/AG-1), one expired and one revoked; one from
// the new root (acme/AG-2); and a machine (acme/AG-5) whose old-root
// certificate, still valid and unrevoked, was superseded by a renewal
// from the new root.
func retireFixture(t *testing.T) (cfg *config.Config, cfgPath string, st *store.FileStore, live *x509.Certificate) {
	t.Helper()
	cfg, out, dir := cutoverFixture(t)
	var err error
	if st, err = store.NewFileStore(cfg.StoreDir); err != nil {
		t.Fatal(err)
	}
	oldCert, oldKey := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	newCert, newKey := filepath.Join(out, "new-ca.crt"), filepath.Join(out, "new-ca.key")
	live = issueInto(t, st, oldCert, oldKey, 101, time.Now().Add(30*24*time.Hour), "acme/AG-1")
	issueInto(t, st, oldCert, oldKey, 102, time.Now().Add(-time.Hour), "acme/AG-3")
	revoked := issueInto(t, st, oldCert, oldKey, 103, time.Now().Add(60*24*time.Hour), "acme/AG-4")
	if err := st.Revoke(context.Background(), revoked.SerialNumber, store.Revocation{RevokedAt: time.Now(), ReasonCode: store.ReasonSuperseded}); err != nil {
		t.Fatal(err)
	}
	issueInto(t, st, newCert, newKey, 201, time.Now().Add(365*24*time.Hour), "acme/AG-2")
	issueInto(t, st, oldCert, oldKey, 104, time.Now().Add(90*24*time.Hour), "acme/AG-5")
	issueInto(t, st, newCert, newKey, 204, time.Now().Add(365*24*time.Hour), "acme/AG-5")
	// estd's TLS certificate, reissued from the new root at cutover, with
	// NewWithOld in its chain.
	cfg.ServerCertFile, cfg.ServerKeyFile = serverCertFrom(t, newCert, newKey, filepath.Join(out, "new-with-old.crt"), dir)
	cfgPath = filepath.Join(dir, "cutover.json")
	saveConfig(t, cfg, cfgPath)
	return cfg, cfgPath, st, live
}

// TestRolloverStatus: in cutover, status lists the old root's certificates
// still in use — unexpired and unrevoked — and says when retiring is safe.
func TestRolloverStatus(t *testing.T) {
	cfg, cfgPath, st, live := retireFixture(t)
	var out bytes.Buffer
	if err := rolloverStatus(context.Background(), cfgPath, time.Now(), &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"Cutover phase", "Not yet: 1 certificate(s)", "on 1 machine(s)", "acme/AG-1", strings.ToUpper(live.SerialNumber.Text(16))} {
		if !strings.Contains(got, want) {
			t.Errorf("status lacks %q:\n%s", want, got)
		}
	}
	for _, not := range []string{"AG-2", "AG-3", "AG-4", "AG-5", "Ready"} {
		if strings.Contains(got, not) {
			t.Errorf("status mentions %q:\n%s", not, got)
		}
	}

	// Once the last one is revoked (or renewed, or expired): ready.
	st.Revoke(context.Background(), live.SerialNumber, store.Revocation{RevokedAt: time.Now(), ReasonCode: store.ReasonSuperseded})
	out.Reset()
	if err := rolloverStatus(context.Background(), cfgPath, time.Now(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Ready to retire the old root") || !strings.Contains(out.String(), fingerprint(mustRead(t, cfg.CARollover.OldCACertFile))) {
		t.Errorf("after revoking it:\n%s", out.String())
	}
}

// TestRolloverStatus_ServerCertFromOldRoot: with no certificate left from
// the old root but estd's TLS certificate still from it, it's not ready:
// machines dropping the old root couldn't authenticate estd.
func TestRolloverStatus_ServerCertFromOldRoot(t *testing.T) {
	cfg, _, st, live := retireFixture(t)
	st.Revoke(context.Background(), live.SerialNumber, store.Revocation{RevokedAt: time.Now(), ReasonCode: store.ReasonSuperseded})
	cfg.ServerCertFile = cfg.CARollover.OldCACertFile // as in the fixture before cutover
	path := filepath.Join(t.TempDir(), "old-server.json")
	saveConfig(t, cfg, path)
	var out bytes.Buffer
	if err := rolloverStatus(context.Background(), path, time.Now(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "TLS certificate (server_cert_file) doesn't verify through the new root") || strings.Contains(out.String(), "Ready") {
		t.Errorf("status:\n%s", out.String())
	}
}

func TestRolloverStatus_LaterExpiry(t *testing.T) {
	_, cfgPath, _, live := retireFixture(t)
	var out bytes.Buffer
	// After the live certificate expires, nothing holds the old root.
	if err := rolloverStatus(context.Background(), cfgPath, live.NotAfter.Add(time.Second), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Ready to retire") {
		t.Errorf("after expiry:\n%s", out.String())
	}
}

func TestRolloverStatus_OtherPhases(t *testing.T) {
	cfgPath, _ := rolloverFixture(t, "Casino Root CA")
	var out bytes.Buffer
	if err := rolloverStatus(context.Background(), cfgPath, time.Now(), &out); err != nil || !strings.Contains(out.String(), "No rollover configured") {
		t.Errorf("no rollover: %v\n%s", err, out.String())
	}
	// Prepare: the old root is still the current CA.
	cfg, _, _ := cutoverFixture(t)
	cfg.CACertFile, cfg.CAKeyFile = cfg.CARollover.OldCACertFile, strings.TrimSuffix(cfg.CARollover.OldCACertFile, ".crt")+".key"
	cfg.CARollover.OldCACertFile = ""
	path := filepath.Join(t.TempDir(), "prepare.json")
	saveConfig(t, cfg, path)
	out.Reset()
	if err := rolloverStatus(context.Background(), path, time.Now(), &out); err != nil || !strings.Contains(out.String(), "Prepare phase") {
		t.Errorf("prepare: %v\n%s", err, out.String())
	}
}

// TestCheckNotStranding: retiring the old root (no ca_rollover, only the new
// root in client_ca_files) is refused while a live certificate depends on
// it; allowed once it's revoked. Cutover trust (both roots) strands nothing.
func TestCheckNotStranding(t *testing.T) {
	cfg, _, st, live := retireFixture(t)
	newRoot := mustRead(t, cfg.CACertFile)
	ctx := context.Background()
	if err := checkNotStranding(ctx, cfg, st, newRoot); err != nil {
		t.Errorf("cutover (both roots trusted): %v", err)
	}

	retired := *cfg
	retired.CARollover = nil
	retired.ClientCAFiles = []string{cfg.CACertFile}
	err := checkNotStranding(ctx, &retired, st, newRoot)
	if err == nil || !strings.Contains(err.Error(), "acme/AG-1") || !strings.Contains(err.Error(), "1 unexpired, unrevoked") || !strings.Contains(err.Error(), "estd rollover status") {
		t.Fatalf("retired too early: %v", err)
	}
	st.Revoke(ctx, live.SerialNumber, store.Revocation{RevokedAt: time.Now(), ReasonCode: 1})
	if err := checkNotStranding(ctx, &retired, st, newRoot); err != nil {
		t.Errorf("retired after revoking it: %v", err)
	}
	// A certificate dated ahead (a development build's fake clock) that
	// the roots cover isn't stranded; one they don't cover is.
	future := time.Now().Add(400 * 24 * time.Hour)
	issueIntoFrom(t, st, cfg.CACertFile, strings.TrimSuffix(cfg.CACertFile, ".crt")+".key", 301, future, future.Add(365*24*time.Hour), "acme/AG-6")
	if err := checkNotStranding(ctx, &retired, st, newRoot); err != nil {
		t.Errorf("a certificate dated ahead: %v", err)
	}
	// An ejbca-style setup has no local CA certificate.
	if err := checkNotStranding(ctx, &retired, st, nil); err != nil {
		t.Errorf("no issuing certificate: %v", err)
	}
}

func mustRead(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	c, err := readCertFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRun_RefusesPrematureRetirement: estd itself refuses to start.
func TestRun_RefusesPrematureRetirement(t *testing.T) {
	cfg, _, _, _ := retireFixture(t)
	cfg.CARollover = nil
	cfg.ClientCAFiles = []string{cfg.CACertFile}
	path := filepath.Join(t.TempDir(), "retired.json")
	saveConfig(t, cfg, path)
	// If the check didn't refuse, run would serve forever: fail fast.
	done := make(chan error, 1)
	go func() { done <- run(path) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "could never renew") {
			t.Errorf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("estd started although retiring the old root would strand a machine")
	}
}

// TestRolloverStatus_OnlyOldRootsCertificates: status lists what the old
// root issued, not certificates from some third CA (which the startup
// check, not status, is about).
func TestRolloverStatus_OnlyOldRootsCertificates(t *testing.T) {
	_, cfgPath, st, live := retireFixture(t)
	st.Revoke(context.Background(), live.SerialNumber, store.Revocation{RevokedAt: time.Now(), ReasonCode: store.ReasonSuperseded})
	_, otherDir := rolloverFixture(t, "Some Other CA")
	issueInto(t, st, filepath.Join(otherDir, "ca.crt"), filepath.Join(otherDir, "ca.key"), 301, time.Now().Add(24*time.Hour), "kiosk/K-1")
	var out bytes.Buffer
	if err := rolloverStatus(context.Background(), cfgPath, time.Now(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Ready to retire") || strings.Contains(out.String(), "K-1") {
		t.Errorf("status:\n%s", out.String())
	}
}

func TestRolloverStatus_Usage(t *testing.T) {
	if code, _, stderr := runRolloverCmd("status"); code != 2 || !strings.Contains(stderr, "-config is required") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
}
