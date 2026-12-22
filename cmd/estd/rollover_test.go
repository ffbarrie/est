package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/revocation"
	"github.com/ffbarrie/est/internal/store"
)

// rolloverFixture writes a local-backend config whose CA is a real
// self-signed root with its key, and returns the config path and dir.
func rolloverFixture(t *testing.T, cn string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn, Organization: []string{"Casino"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	caCert, caKey := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	os.WriteFile(caCert, pemBlock("CERTIFICATE", der), 0o644)
	os.WriteFile(caKey, pemBlock("PRIVATE KEY", keyDER), 0o600)
	cfg := map[string]any{
		"listen_addr": ":8443", "server_cert_file": caCert, "server_key_file": caKey,
		"client_ca_files": []string{caCert}, "ca_cert_file": caCert, "ca_key_file": caKey,
		"store_dir": filepath.Join(dir, "data"), "cert_validity": "1h",
	}
	data, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, dir
}

func runRolloverCmd(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := runRollover(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRollover_CreatesLoadableSet(t *testing.T) {
	cfgPath, dir := rolloverFixture(t, "Casino Root CA")
	out := filepath.Join(dir, "rollover")
	code, stdout, stderr := runRolloverCmd("-config", cfgPath, "-out", out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"Casino Root CA G2", "SHA-256", `"ca_rollover"`, "new-with-old.crt"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if fi, err := os.Stat(filepath.Join(out, "new-ca.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("new-ca.key: %v %v", fi, err)
	}

	// What it wrote is exactly what estd accepts at startup.
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CARollover = &config.CARolloverConfig{
		NewCACertFile:      filepath.Join(out, "new-ca.crt"),
		NewWithOldCertFile: filepath.Join(out, "new-with-old.crt"),
		OldWithNewCertFile: filepath.Join(out, "old-with-new.crt"),
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cas, err := newCASetup(cfg)
	if err != nil {
		t.Fatalf("newCASetup with the rollover: %v", err)
	}
	r := cas.rollover.r
	if r.NewWithNew.Subject.Organization[0] != "Casino" {
		t.Errorf("new root lost the rest of the subject: %s", r.NewWithNew.Subject)
	}

	// Never overwritten.
	if code, _, stderr := runRolloverCmd("-config", cfgPath, "-out", out); code == 0 || !strings.Contains(stderr, "already exists") {
		t.Fatalf("second run: exit %d, %s", code, stderr)
	}
}

func TestLoadRollover_RefusesAnotherRootsSet(t *testing.T) {
	cfgPath, dir := rolloverFixture(t, "Casino Root CA")
	otherCfg, otherDir := rolloverFixture(t, "Casino Root CA") // same name, different key
	if code, _, stderr := runRolloverCmd("-config", otherCfg, "-out", filepath.Join(otherDir, "r")); code != 0 {
		t.Fatal(stderr)
	}
	cfg, _ := config.Load(cfgPath)
	cfg.CARollover = &config.CARolloverConfig{
		NewCACertFile:      filepath.Join(otherDir, "r", "new-ca.crt"),
		NewWithOldCertFile: filepath.Join(otherDir, "r", "new-with-old.crt"),
		OldWithNewCertFile: filepath.Join(otherDir, "r", "old-with-new.crt"),
	}
	if _, err := newCASetup(cfg); err == nil || !strings.Contains(err.Error(), "NewWithOld") {
		t.Fatalf("newCASetup with another root's set = %v", err)
	}
	_ = dir
}

func TestRollover_Usage(t *testing.T) {
	cfgPath, _ := rolloverFixture(t, "X")
	if code, _, _ := runRolloverCmd("-config", cfgPath); code != 2 {
		t.Errorf("missing -out: exit %d, want 2", code)
	}
	if code, _, _ := runRolloverCmd("-config", cfgPath, "-out", t.TempDir(), "-years", "0"); code != 2 {
		t.Errorf("-years 0: exit %d, want 2", code)
	}
}

func TestNextGenerationName(t *testing.T) {
	for in, want := range map[string]string{
		"Casino Root CA":     "Casino Root CA G2",
		"Casino Root CA G2":  "Casino Root CA G3",
		"Casino Root CA G9":  "Casino Root CA G10",
		"Root CA G2 Primary": "Root CA G2 Primary G2",
	} {
		if got := nextGenerationName(in); got != want {
			t.Errorf("nextGenerationName(%q) = %q, want %q", in, got, want)
		}
	}
}

// cutoverFixture runs `estd rollover` on a fresh local CA and returns the
// config switched to the cutover phase the way the README describes, the
// rollover directory, and the fixture directory.
func cutoverFixture(t *testing.T) (*config.Config, string, string) {
	t.Helper()
	cfgPath, dir := rolloverFixture(t, "Casino Root CA")
	out := filepath.Join(dir, "rollover")
	if code, _, stderr := runRolloverCmd("-config", cfgPath, "-out", out); code != 0 {
		t.Fatal(stderr)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CARollover = &config.CARolloverConfig{
		NewCACertFile:      filepath.Join(out, "new-ca.crt"),
		NewWithOldCertFile: filepath.Join(out, "new-with-old.crt"),
		OldWithNewCertFile: filepath.Join(out, "old-with-new.crt"),
	}
	cfg.CACertFile, cfg.CAKeyFile = filepath.Join(out, "new-ca.crt"), filepath.Join(out, "new-ca.key")
	cfg.ClientCAFiles = []string{filepath.Join(dir, "ca.crt"), filepath.Join(out, "new-ca.crt")}
	cfg.CARollover.OldCACertFile = filepath.Join(dir, "ca.crt")
	return cfg, out, dir
}

func loadFor(t *testing.T, cfg *config.Config) (*ca.Rollover, ca.RolloverPhase, error) {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cas, err := newCASetup(cfg)
	if err != nil {
		return nil, 0, err
	}
	return cas.rollover.r, cas.rollover.phase, nil
}

func TestLoadRollover_Cutover(t *testing.T) {
	cfg, _, _ := cutoverFixture(t)
	r, phase, err := loadFor(t, cfg)
	if err != nil || phase != ca.RolloverCutover {
		t.Fatalf("phase %v, err %v", phase, err)
	}
	if got := r.Served(phase); len(got) != 3 || r.OldWithOld == nil || !got[0].Equal(r.OldWithOld) {
		t.Fatalf("cutover serves %d extra certificates, want the old root and the two links", len(got))
	}
}

func TestLoadRollover_CutoverNeedsBothRootsInClientCAs(t *testing.T) {
	cfg, out, dir := cutoverFixture(t)
	cfg.ClientCAFiles = []string{filepath.Join(dir, "ca.crt")}
	if _, _, err := loadFor(t, cfg); err == nil || !strings.Contains(err.Error(), "does not include the new root") {
		t.Fatalf("without the new root: %v", err)
	}
	cfg.ClientCAFiles = []string{filepath.Join(out, "new-ca.crt")}
	if _, _, err := loadFor(t, cfg); err == nil || !strings.Contains(err.Error(), "no longer includes the old root") {
		t.Fatalf("without the old root: %v", err)
	}
}

func TestLoadRollover_ServerCertFromNewRootNeedsNewWithOld(t *testing.T) {
	for _, phase := range []string{"prepare", "cutover"} {
		t.Run(phase, func(t *testing.T) {
			cfg, out, dir := cutoverFixture(t)
			if phase == "prepare" {
				cfg.CACertFile, cfg.CAKeyFile = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
				cfg.ClientCAFiles = []string{filepath.Join(dir, "ca.crt")}
			}
			newCert, newKey, err := ca.LoadCAKeyPair(filepath.Join(out, "new-ca.crt"), filepath.Join(out, "new-ca.key"))
			if err != nil {
				t.Fatal(err)
			}
			leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "est.casino.test"},
				DNSNames:  []string{"est.casino.test"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, newCert, leafKey.Public(), newKey)
			if err != nil {
				t.Fatal(err)
			}
			nwo, _ := os.ReadFile(filepath.Join(out, "new-with-old.crt"))
			bare := filepath.Join(dir, "server-bare.crt")
			chained := filepath.Join(dir, "server-chained.crt")
			os.WriteFile(bare, pemBlock("CERTIFICATE", der), 0o644)
			os.WriteFile(chained, append(pemBlock("CERTIFICATE", der), nwo...), 0o644)

			cfg.ServerCertFile = bare
			if _, _, err := loadFor(t, cfg); err == nil || !strings.Contains(err.Error(), "lacks NewWithOld") {
				t.Fatalf("server cert from the new root without NewWithOld: %v", err)
			}
			cfg.ServerCertFile = chained
			if _, p, err := loadFor(t, cfg); err != nil || p.String() != phase {
				t.Fatalf("with NewWithOld in the chain: phase %v, err %v", p, err)
			}
		})
	}
}

func TestLoadRollover_CutoverNeedsOldRoot(t *testing.T) {
	cfg, _, _ := cutoverFixture(t)
	cfg.CARollover.OldCACertFile = ""
	if _, _, err := loadFor(t, cfg); err == nil || !strings.Contains(err.Error(), "old_ca_cert_file is required") {
		t.Fatalf("cutover without old_ca_cert_file: %v", err)
	}
	// Another root with the old root's name is not the old root.
	_, otherDir := rolloverFixture(t, "Casino Root CA")
	cfg.CARollover.OldCACertFile = filepath.Join(otherDir, "ca.crt")
	if _, _, err := loadFor(t, cfg); err == nil {
		t.Fatal("cutover accepted an old_ca_cert_file the links don't describe")
	}
}

// TestRevocation_Cutover: with the local backend and revocation, cutover
// publishes for both roots. Certificates issued before the cutover point
// at /crl, so that stays the old root's CRL, signed with the old key; the
// new root's is at /crl/<id>, which the local CA now puts in what it
// issues.
func TestRevocation_Cutover(t *testing.T) {
	cfg, out, dir := cutoverFixture(t)
	cfg.Revocation = &config.RevocationConfig{ListenAddr: "127.0.0.1:0", BaseURL: "http://revocation.casino.test"}
	if err := cfg.Validate(); err != nil { // as estd does before setting up the CA
		t.Fatal(err)
	}
	if _, err := newCASetup(cfg); err == nil || !strings.Contains(err.Error(), "old_ca_key_file is required") {
		t.Fatalf("revocation without old_ca_key_file: %v", err)
	}
	cfg.CARollover.OldCAKeyFile = filepath.Join(out, "new-ca.key") // wrong key
	if _, err := newCASetup(cfg); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched old key: %v", err)
	}
	cfg.CARollover.OldCAKeyFile = filepath.Join(dir, "ca.key")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cas, err := newCASetup(cfg)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := newRevocationService(cfg, cas, st)
	if err != nil {
		t.Fatal(err)
	}
	oldCert, _ := readCertFile(filepath.Join(dir, "ca.crt"))
	newCert := cas.caCert
	wantCDP := "http://revocation.casino.test/crl/" + revocation.CAID(newCert)
	if got := cas.local.CRLDistributionPoints; len(got) != 1 || got[0] != wantCDP {
		t.Errorf("new certificates' CRL URL %v, want %s", got, wantCDP)
	}

	srv := httptest.NewServer(pub.Handler())
	t.Cleanup(srv.Close)
	crlFrom := func(path string, issuer *x509.Certificate) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		der, _ := io.ReadAll(resp.Body)
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if err := crl.CheckSignatureFrom(issuer); err != nil {
			t.Fatalf("%s is not signed by %s: %v", path, issuer.Subject, err)
		}
	}
	crlFrom("/crl", oldCert)
	crlFrom("/crl/"+revocation.CAID(newCert), newCert)
}

// TestCASetup_IssuedExtKeyUsage: the local CA issues with the configured EKU
// (client auth by default; GSA EGMs, which are also TLS servers, need both).
func TestCASetup_IssuedExtKeyUsage(t *testing.T) {
	cfgPath, _ := rolloverFixture(t, "Casino Root CA")
	for _, tc := range []struct {
		cfg  []string
		want []x509.ExtKeyUsage
	}{
		{nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		{[]string{"clientAuth", "serverAuth"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}},
		{[]string{"serverAuth"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
	} {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		cfg.IssuedExtKeyUsage = tc.cfg
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		cas, err := newCASetup(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cas.local.ExtKeyUsage, tc.want) {
			t.Errorf("%v: ExtKeyUsage %v, want %v", tc.cfg, cas.local.ExtKeyUsage, tc.want)
		}
	}
}
