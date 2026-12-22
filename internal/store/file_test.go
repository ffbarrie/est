package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func genTestCert(t *testing.T, serial int64) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "store-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func TestFileStore_PutGetRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "store")
	fs, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("store dir not created: %v", err)
	}

	serial := big.NewInt(0xABCDEF)
	cert := genTestCert(t, 42)
	meta := Metadata{Requester: "client01", RemoteAddr: "192.0.2.1:1234", ReceivedAt: time.Now()}

	if err := fs.PutCSR(context.Background(), serial, []byte("fake csr der"), meta); err != nil {
		t.Fatalf("PutCSR: %v", err)
	}
	if err := fs.PutCertificate(context.Background(), serial, cert.Raw, meta); err != nil {
		t.Fatalf("PutCertificate: %v", err)
	}

	got, err := fs.GetCertificate(context.Background(), serial)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if got.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Errorf("SerialNumber = %v, want %v", got.SerialNumber, cert.SerialNumber)
	}

	csrDER, err := os.ReadFile(fs.csrPath(serial))
	if err != nil {
		t.Fatalf("read csr file: %v", err)
	}
	if string(csrDER) != "fake csr der" {
		t.Errorf("csr file contents = %q", csrDER)
	}

	metaJSON, err := os.ReadFile(fs.certMetaPath(serial))
	if err != nil {
		t.Fatalf("read metadata file: %v", err)
	}
	if !strings.Contains(string(metaJSON), "client01") {
		t.Errorf("metadata file missing requester: %s", metaJSON)
	}
}

func TestFileStore_GetCertificate_NotFound(t *testing.T) {
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	if _, err := fs.GetCertificate(context.Background(), big.NewInt(999)); err == nil {
		t.Error("GetCertificate for missing serial: expected error, got nil")
	}
}

func TestFileStore_ConcurrentPuts(t *testing.T) {
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			serial := big.NewInt(int64(i + 1))
			cert := genTestCert(t, int64(i+1))
			meta := Metadata{Requester: "concurrent", ReceivedAt: time.Now()}
			if err := fs.PutCertificate(context.Background(), serial, cert.Raw, meta); err != nil {
				t.Errorf("PutCertificate(%d): %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		serial := big.NewInt(int64(i + 1))
		if _, err := fs.GetCertificate(context.Background(), serial); err != nil {
			t.Errorf("GetCertificate(%d): %v", i, err)
		}
	}

	// No leaked temp files after all writes complete.
	entries, err := os.ReadDir(filepath.Join(fs.dir, "certs"))
	if err != nil {
		t.Fatalf("read certs dir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("leaked temp file: %s", e.Name())
		}
	}
}

func TestFileStore_GetMetadata(t *testing.T) {
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	ctx := context.Background()
	if _, err := fs.GetMetadata(ctx, big.NewInt(1)); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing metadata err = %v, want ErrNotFound", err)
	}
	if _, err := fs.GetCertificate(ctx, big.NewInt(1)); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing certificate err = %v, want ErrNotFound", err)
	}

	cert := genTestCert(t, 7)
	meta := Metadata{Requester: "egm", Vendor: "acme", DeviceSerial: "AG-1", DeviceAttributes: map[string]string{"k": "v"}}
	if err := fs.PutCertificate(ctx, big.NewInt(7), cert.Raw, meta); err != nil {
		t.Fatalf("PutCertificate: %v", err)
	}
	got, err := fs.GetMetadata(ctx, big.NewInt(7))
	if err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if got.Vendor != "acme" || got.DeviceSerial != "AG-1" || got.DeviceAttributes["k"] != "v" {
		t.Errorf("metadata = %+v", got)
	}
}

func TestFileStore_DeviceIndex(t *testing.T) {
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	ctx := context.Background()
	cert := genTestCert(t, 1)
	put := func(serial int64, vendor, device string) {
		t.Helper()
		if err := fs.PutCertificate(ctx, big.NewInt(serial), cert.Raw, Metadata{Vendor: vendor, DeviceSerial: device}); err != nil {
			t.Fatalf("PutCertificate(%d): %v", serial, err)
		}
	}
	put(10, "acme", "AG/1 weird:chars") // device serials are hex-encoded into file names
	put(11, "acme", "AG/1 weird:chars")
	put(11, "acme", "AG/1 weird:chars") // re-put doesn't duplicate the index entry
	put(12, "other", "AG/1 weird:chars")
	put(13, "", "")

	got, err := fs.CertificatesForDevice(ctx, "acme", "AG/1 weird:chars")
	if err != nil {
		t.Fatalf("CertificatesForDevice: %v", err)
	}
	if len(got) != 2 || got[0].Int64() != 10 || got[1].Int64() != 11 {
		t.Errorf("acme device certs = %v, want [10 11]", got)
	}
	if got, _ := fs.CertificatesForDevice(ctx, "acme", "unknown"); len(got) != 0 {
		t.Errorf("unknown device certs = %v, want none", got)
	}

	if err := fs.PutCertificate(ctx, big.NewInt(14), cert.Raw, Metadata{Vendor: "../x", DeviceSerial: "D"}); err == nil {
		t.Error("expected error for path-like vendor in device index")
	}
}

func TestFileStore_Revocation(t *testing.T) {
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	ctx := context.Background()
	serial := big.NewInt(99)

	if rev, err := fs.Revocation(ctx, serial); err != nil || rev != nil {
		t.Fatalf("before revoke: rev=%v err=%v, want nil, nil", rev, err)
	}
	first := Revocation{RevokedAt: time.Now().Truncate(time.Second), Reason: "superseded", SupersededBy: "abc"}
	if err := fs.Revoke(ctx, serial, first); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := fs.Revoke(ctx, serial, Revocation{Reason: "second"}); err != nil {
		t.Fatalf("second Revoke: %v", err)
	}
	rev, err := fs.Revocation(ctx, serial)
	if err != nil || rev == nil {
		t.Fatalf("Revocation: rev=%v err=%v", rev, err)
	}
	if rev.Reason != "superseded" || rev.SupersededBy != "abc" || !rev.RevokedAt.Equal(first.RevokedAt) {
		t.Errorf("revocation = %+v, want the first record kept", rev)
	}
}

func TestFileStore_ListRevocations(t *testing.T) {
	dir := t.TempDir()
	fs, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	ctx := context.Background()
	if got, err := fs.ListRevocations(ctx); err != nil || len(got) != 0 {
		t.Fatalf("empty store: %v, %v", got, err)
	}
	for _, n := range []int64{0x10, 0xabcdef} {
		if err := fs.Revoke(ctx, big.NewInt(n), Revocation{Reason: "superseded", ReasonCode: ReasonSuperseded}); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
	}
	// Strays in the directory are ignored.
	if err := os.WriteFile(filepath.Join(dir, "revoked", ".tmp-x.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "revoked", "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := fs.ListRevocations(ctx)
	if err != nil {
		t.Fatalf("ListRevocations: %v", err)
	}
	seen := map[int64]int{}
	for _, r := range got {
		seen[r.Serial.Int64()] = r.ReasonCode
	}
	if len(got) != 2 || seen[0x10] != ReasonSuperseded || seen[0xabcdef] != ReasonSuperseded {
		t.Errorf("ListRevocations = %+v", got)
	}
}

// TestFileStore_ListCertificates: every stored certificate, nothing else
// (CSRs, metadata, revocation records, stray files).
func TestFileStore_ListCertificates(t *testing.T) {
	ctx := context.Background()
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := fs.ListCertificates(ctx); err != nil || len(got) != 0 {
		t.Fatalf("empty store: %v %v", got, err)
	}
	want := map[int64]bool{}
	for _, n := range []int64{7, 0x1234, 99999} {
		c := genTestCert(t, n)
		if err := fs.PutCertificate(ctx, c.SerialNumber, c.Raw, Metadata{}); err != nil {
			t.Fatal(err)
		}
		want[n] = true
	}
	fs.PutCSR(ctx, big.NewInt(5), []byte("csr"), Metadata{})
	fs.Revoke(ctx, big.NewInt(7), Revocation{RevokedAt: time.Now()})
	os.WriteFile(filepath.Join(fs.dir, "certs", ".tmp-123.der"), []byte("junk"), 0o600)
	os.WriteFile(filepath.Join(fs.dir, "certs", "notes.txt"), []byte("junk"), 0o600)
	os.WriteFile(filepath.Join(fs.dir, "certs", "garbage.der"), []byte("junk"), 0o600) // not a hex serial

	got, err := fs.ListCertificates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d certificates, want %d", len(got), len(want))
	}
	for _, c := range got {
		if !want[c.SerialNumber.Int64()] {
			t.Errorf("unexpected certificate %v", c.SerialNumber)
		}
	}
}
