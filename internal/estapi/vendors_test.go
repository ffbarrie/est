package estapi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/pkcs7"
	"github.com/ffbarrie/est/internal/store"
)

// issueFactoryCert mints a device factory certificate (IDevID) from a
// vendor CA, with the device serial in the subject serialNumber attribute
// (empty serial omits it).
func (tc testCA) issueFactoryCert(t *testing.T, serial string) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate device key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "EGM " + serial, Organization: []string{"Acme Gaming"}, SerialNumber: serial},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tc.cert, key.Public(), tc.key)
	if err != nil {
		t.Fatalf("create factory cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse factory cert: %v", err)
	}
	return cert, key
}

// deviceCSR builds a CSR with the given CN and subject serialNumber,
// returning its DER and private key.
func deviceCSR(t *testing.T, cn, serial string) ([]byte, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CSR key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn, SerialNumber: serial},
	}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return der, key
}

// egmCSR builds the CSR a registered fixture device sends, asking for its
// registered identity. "acme" is a GSA vendor (gsa-g2s profile): CN = the
// EGM ID "ACM_<serial>", OU = G2S_egm. "other" (serials OT-*) is a generic
// vendor: CN = the record's common_name, "device-<serial>", no OU. Both
// carry serialNumber = serial.
func egmCSR(t *testing.T, serial string) ([]byte, crypto.Signer) {
	t.Helper()
	if strings.HasPrefix(serial, "OT-") {
		return csrWithSubject(t, pkix.Name{CommonName: "device-" + serial, SerialNumber: serial})
	}
	return csrWithSubject(t, pkix.Name{CommonName: "ACM_" + serial, OrganizationalUnit: []string{devices.OUG2SEGM}, SerialNumber: serial})
}

func csrWithSubject(t *testing.T, subject pkix.Name) ([]byte, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

type vendorFixture struct {
	ts       *httptest.Server
	op       testCA // operator CA: issues operational certs, trusted as client_ca_files
	acme     testCA // vendor "acme" factory CA
	other    testCA // vendor "other" factory CA
	storeDir string
	// The vendors' metadata files (with a registry); the registry
	// re-reads a file when its size or modification time changes.
	acmeMeta, otherMeta string
	store               *store.FileStore // nil when a fake store was injected
}

// newVendorTestServer starts a server whose operator CA is op, with two
// vendors configured: "acme" (registered serials AG-000123, AG-000124) and
// "other" (registered serial OT-1).
func newVendorTestServer(t *testing.T, withRegistry bool) vendorFixture {
	t.Helper()
	return newVendorTestServerWithStore(t, withRegistry, nil)
}

// newVendorTestServerWithStore is newVendorTestServer with st in place of
// a FileStore (nil means a FileStore in f.storeDir).
func newVendorTestServerWithStore(t *testing.T, withRegistry bool, st store.Store) vendorFixture {
	t.Helper()
	return newVendorTestServerFull(t, withRegistry, st, nil)
}

// newVendorTestServerFull also lets the test wrap the CA backend (nil:
// the plain local CA) and adjust the server before it starts.
func newVendorTestServerFull(t *testing.T, withRegistry bool, st store.Store, wrapCA func(ca.CABackend) ca.CABackend, opts ...func(*Server)) vendorFixture {
	t.Helper()
	f := vendorFixture{op: newTestCA(t), acme: newTestCA(t), other: newTestCA(t), storeDir: t.TempDir()}

	var err error
	if st == nil {
		f.store, err = store.NewFileStore(f.storeDir)
		if err != nil {
			t.Fatalf("NewFileStore: %v", err)
		}
		st = f.store
	}
	var backend ca.CABackend = ca.NewLocalCA(f.op.cert, f.op.key, ca.RandomSerialSource{}, time.Hour)
	if wrapCA != nil {
		backend = wrapCA(backend)
	}
	srv := NewServer(backend, st, nil)

	srv.Vendors, err = NewVendorAnchors([]*x509.Certificate{f.op.cert}, map[string][]*x509.Certificate{
		"acme":  {f.acme.cert},
		"other": {f.other.cert},
	})
	if err != nil {
		t.Fatalf("NewVendorAnchors: %v", err)
	}

	if withRegistry {
		dir := t.TempDir()
		acmeFile := filepath.Join(dir, "acme.json")
		otherFile := filepath.Join(dir, "other.json")
		writeTestFile(t, acmeFile, `{"devices": [
			{"serial_number": "AG-000123", "egm_id": "ACM_AG-000123", "model": "Phoenix 27", "attributes": {"cabinet": "upright"}},
			{"serial_number": "AG-000124", "egm_id": "ACM_AG-000124"}
		]}`)
		writeTestFile(t, otherFile, `{"devices": [{"serial_number": "OT-1", "common_name": "device-OT-1"}]}`)
		reg, err := devices.NewFileRegistry(map[string]devices.Source{
			"acme":  {Path: acmeFile, Profile: devices.ProfileGSAG2S, ManufacturerID: "ACM"},
			"other": {Path: otherFile, Profile: devices.ProfileGeneric},
		})
		if err != nil {
			t.Fatalf("NewFileRegistry: %v", err)
		}
		srv.Devices = reg
		f.acmeMeta, f.otherMeta = acmeFile, otherFile
	}

	for _, opt := range opts {
		opt(srv)
	}
	f.ts = httptest.NewUnstartedServer(srv.Handler())
	pool := x509.NewCertPool()
	for _, c := range []*x509.Certificate{f.op.cert, f.acme.cert, f.other.cert} {
		pool.AddCert(c)
	}
	f.ts.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	f.ts.StartTLS()
	t.Cleanup(f.ts.Close)
	return f
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// post sends csr to endpoint authenticated as cert/key and returns the
// status and, on 200, the single issued certificate.
func (f vendorFixture) post(t *testing.T, endpoint string, cert *x509.Certificate, key crypto.Signer, csr []byte) (int, *x509.Certificate) {
	t.Helper()
	resp, err := clientFor(t, f.ts, cert, key).Post(f.ts.URL+"/.well-known/est/"+endpoint, contentTypePKCS10, newBase64Reader(csr))
	if err != nil {
		t.Fatalf("POST /%s: %v", endpoint, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	der, err := base64.StdEncoding.Strict().DecodeString(string(body))
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	certs, err := pkcs7.DecodeCertsOnly(der)
	if err != nil || len(certs) != 1 {
		t.Fatalf("decode pkcs7: %v (%d certs)", err, len(certs))
	}
	return resp.StatusCode, certs[0]
}

func TestBootstrap_RegisteredDeviceEnrollsThenReenrolls(t *testing.T) {
	f := newVendorTestServer(t, true)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")

	csr, opKey := egmCSR(t, "AG-000123")
	status, opCert := f.post(t, "simpleenroll", factoryCert, factoryKey, csr)
	if status != http.StatusOK {
		t.Fatalf("bootstrap simpleenroll status = %d, want 200", status)
	}
	if opCert.Subject.SerialNumber != "AG-000123" || opCert.Issuer.CommonName != f.op.cert.Subject.CommonName {
		t.Errorf("operational cert subject=%q issuer=%q", opCert.Subject, opCert.Issuer)
	}

	// The stored metadata records the vendor and its device record.
	metaPath := filepath.Join(f.storeDir, "certs", fmt.Sprintf("%040x", opCert.SerialNumber)+".json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("read stored metadata: %v", err)
	}
	var meta store.Metadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatalf("unmarshal metadata: %v", err)
	}
	if meta.Vendor != "acme" || meta.DeviceSerial != "AG-000123" || meta.DeviceModel != "Phoenix 27" || meta.DeviceAttributes["cabinet"] != "upright" {
		t.Errorf("stored metadata = %+v", meta)
	}

	// The new operational certificate renews through /simplereenroll.
	csr2, _ := egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simplereenroll", opCert, opKey, csr2); status != http.StatusOK {
		t.Errorf("reenroll with operational cert status = %d, want 200", status)
	}
	// ...but cannot change the bound device serial.
	csr3, _ := egmCSR(t, "AG-000124")
	if status, _ := f.post(t, "simplereenroll", opCert, opKey, csr3); status != http.StatusForbidden {
		t.Errorf("reenroll changing serial status = %d, want 403", status)
	}
}

func TestBootstrap_Rejections(t *testing.T) {
	f := newVendorTestServer(t, true)
	cases := []struct {
		name       string
		vendor     testCA
		certSer    string
		csrSer     string
		endpoint   string
		wantStatus int
	}{
		{"unregistered serial", f.acme, "AG-999999", "AG-999999", "simpleenroll", http.StatusForbidden},
		{"serial registered under another vendor", f.acme, "OT-1", "OT-1", "simpleenroll", http.StatusForbidden},
		{"factory cert has no serialNumber", f.acme, "", "", "simpleenroll", http.StatusForbidden},
		{"CSR asks for a different device", f.acme, "AG-000123", "AG-000124", "simpleenroll", http.StatusForbidden},
		{"CSR omits serialNumber", f.acme, "AG-000123", "", "simpleenroll", http.StatusForbidden},
		{"factory cert on simplereenroll", f.acme, "AG-000123", "AG-000123", "simplereenroll", http.StatusForbidden},
		{"other vendor's registered device", f.other, "OT-1", "OT-1", "simpleenroll", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := tc.vendor.issueFactoryCert(t, tc.certSer)
			csr, _ := egmCSR(t, tc.csrSer)
			if status, _ := f.post(t, tc.endpoint, cert, key, csr); status != tc.wantStatus {
				t.Errorf("status = %d, want %d", status, tc.wantStatus)
			}
		})
	}
}

func TestBootstrap_OperationalCertUnaffectedByVendors(t *testing.T) {
	f := newVendorTestServer(t, true)
	cert, key := f.op.issueLeaf(t, "existing-client.example.test")
	csr, _ := deviceCSR(t, "existing-client.example.test", "")
	if status, _ := f.post(t, "simpleenroll", cert, key, csr); status != http.StatusOK {
		t.Errorf("operational simpleenroll status = %d, want 200", status)
	}
}

func TestBootstrap_NoRegistryIs500(t *testing.T) {
	f := newVendorTestServer(t, false)
	cert, key := f.acme.issueFactoryCert(t, "AG-000123")
	csr, _ := egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simpleenroll", cert, key, csr); status != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", status)
	}
}

func TestNewVendorAnchors_RejectsOverlap(t *testing.T) {
	op, a, b := newTestCA(t), newTestCA(t), newTestCA(t)
	if _, err := NewVendorAnchors([]*x509.Certificate{op.cert}, map[string][]*x509.Certificate{"acme": {op.cert}}); err == nil {
		t.Error("expected error for vendor anchor that is also operational")
	}
	if _, err := NewVendorAnchors(nil, map[string][]*x509.Certificate{"acme": {a.cert}, "other": {a.cert}}); err == nil {
		t.Error("expected error for anchor shared by two vendors")
	}
	if _, err := NewVendorAnchors(nil, map[string][]*x509.Certificate{"acme": {}}); err == nil {
		t.Error("expected error for vendor with no anchors")
	}
	if _, err := NewVendorAnchors([]*x509.Certificate{op.cert}, map[string][]*x509.Certificate{"acme": {a.cert}, "other": {b.cert}}); err != nil {
		t.Errorf("distinct anchors: unexpected error %v", err)
	}
}

func TestVendorFor_AmbiguousChains(t *testing.T) {
	op, a := newTestCA(t), newTestCA(t)
	va, err := NewVendorAnchors([]*x509.Certificate{op.cert}, map[string][]*x509.Certificate{"acme": {a.cert}})
	if err != nil {
		t.Fatalf("NewVendorAnchors: %v", err)
	}
	leaf, _ := a.issueLeaf(t, "x")
	r := httptest.NewRequest(http.MethodPost, "/", nil)

	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, a.cert}}}
	if id, ok, err := va.vendorFor(r); err != nil || !ok || id != "acme" {
		t.Errorf("vendor chain: id=%q ok=%v err=%v", id, ok, err)
	}

	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, op.cert}}}
	if _, ok, err := va.vendorFor(r); err != nil || ok {
		t.Errorf("operational chain: ok=%v err=%v", ok, err)
	}

	// e.g. a cross-signed intermediate that verifies to both kinds of anchor
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, a.cert}, {leaf, op.cert}}}
	if _, _, err := va.vendorFor(r); err == nil {
		t.Error("mixed chains: expected ambiguity error")
	}

	var nilVA *VendorAnchors
	if _, ok, err := nilVA.vendorFor(r); ok || err != nil {
		t.Errorf("nil VendorAnchors: ok=%v err=%v, want operational", ok, err)
	}
}

func TestLoadPEMCertificates(t *testing.T) {
	a, b := newTestCA(t), newTestCA(t)
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})...) // skipped
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.cert.Raw})...)
	writeTestFile(t, bundle, string(data))
	certs, err := LoadPEMCertificates(bundle)
	if err != nil || len(certs) != 2 {
		t.Fatalf("LoadPEMCertificates = %d certs, err %v; want 2", len(certs), err)
	}

	empty := filepath.Join(dir, "empty.pem")
	writeTestFile(t, empty, "nothing here")
	if _, err := LoadPEMCertificates(empty); err == nil {
		t.Error("expected error for file with no certificates")
	}
	if _, err := LoadPEMCertificates(filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("expected error for missing file")
	}
}
