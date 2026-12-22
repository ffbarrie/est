package estapi

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/store"
)

func storedMeta(t *testing.T, f vendorFixture, serial *big.Int) store.Metadata {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.storeDir, "certs", fmt.Sprintf("%040x", serial)+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta store.Metadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	return meta
}

// postBody is post for a refusal: the status and the server's reason.
func (f vendorFixture) postBody(t *testing.T, endpoint string, cert *x509.Certificate, key crypto.Signer, csr []byte) (int, string) {
	t.Helper()
	resp, err := clientFor(t, f.ts, cert, key).Post(f.ts.URL+"/.well-known/est/"+endpoint, contentTypePKCS10, newBase64Reader(csr))
	if err != nil {
		t.Fatalf("POST /%s: %v", endpoint, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// TestRenewal_FollowsRegisteredIdentity: a device certificate renews only
// while it is still the device's registered identity. When the vendor's
// record changes the identity, renewal is refused and the device must
// bootstrap again to get the new one; when the record goes, so does
// renewal. Other record changes (model) are picked up on renewal.
func TestRenewal_FollowsRegisteredIdentity(t *testing.T) {
	f := newVendorTestServer(t, true)
	factoryCert, factoryKey := f.other.issueFactoryCert(t, "OT-1")
	csr, opKey := egmCSR(t, "OT-1") // CN=device-OT-1
	status, opCert := f.post(t, "simpleenroll", factoryCert, factoryKey, csr)
	if status != http.StatusOK {
		t.Fatalf("bootstrap: %d", status)
	}
	renew := func(cert *x509.Certificate, key crypto.Signer, cn string) (int, string) {
		csr, _ := csrWithSubject(t, pkix.Name{CommonName: cn, SerialNumber: "OT-1"})
		return f.postBody(t, "simplereenroll", cert, key, csr)
	}
	if status, body := renew(opCert, opKey, "device-OT-1"); status != http.StatusOK {
		t.Fatalf("renewal, unchanged record: %d %s", status, body)
	}

	// Same identity, new model: renewal follows the record.
	writeTestFile(t, f.otherMeta, `{"devices": [{"serial_number": "OT-1", "common_name": "device-OT-1", "model": "Kiosk 2"}]}`)
	csr, _ = egmCSR(t, "OT-1")
	status, renewed := f.post(t, "simplereenroll", opCert, opKey, csr)
	if status != http.StatusOK {
		t.Fatalf("renewal after a model change: %d", status)
	}
	if m := storedMeta(t, f, renewed.SerialNumber); m.Vendor != "other" || m.DeviceSerial != "OT-1" || m.DeviceModel != "Kiosk 2" {
		t.Errorf("stored metadata %+v", m)
	}

	// The vendor relabels the device: the old identity no longer renews,
	// and the device can't ask for the new one with its old certificate.
	writeTestFile(t, f.otherMeta, `{"devices": [{"serial_number": "OT-1", "common_name": "kiosk-1.floor"}]}`)
	if status, body := renew(opCert, opKey, "device-OT-1"); status != http.StatusForbidden || !strings.Contains(body, "bootstrap again") {
		t.Errorf("renewal of the old identity: %d %q", status, body)
	}
	if status, _ := renew(opCert, opKey, "kiosk-1.floor"); status != http.StatusForbidden {
		t.Errorf("renewal into the new identity with the old certificate: %d", status)
	}
	// Bootstrapping again issues it, and that renews.
	csr, newKey := csrWithSubject(t, pkix.Name{CommonName: "kiosk-1.floor", SerialNumber: "OT-1"})
	status, relabelled := f.post(t, "simpleenroll", factoryCert, factoryKey, csr)
	if status != http.StatusOK || relabelled.Subject.CommonName != "kiosk-1.floor" {
		t.Fatalf("re-bootstrap: %d", status)
	}
	if status, body := renew(relabelled, newKey, "kiosk-1.floor"); status != http.StatusOK {
		t.Errorf("renewal of the new identity: %d %s", status, body)
	}

	// The vendor withdraws the device: no more renewals.
	writeTestFile(t, f.otherMeta, `{"devices": []}`)
	if status, body := renew(relabelled, newKey, "kiosk-1.floor"); status != http.StatusForbidden || !strings.Contains(body, "not registered") {
		t.Errorf("renewal of a withdrawn device: %d %q", status, body)
	}
}

// TestRenewal_GSAEGMIDChanged: the same for a gsa-g2s vendor's EGM ID.
func TestRenewal_GSAEGMIDChanged(t *testing.T) {
	f := newVendorTestServer(t, true)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	csr, opKey := egmCSR(t, "AG-000123")
	status, opCert := f.post(t, "simpleenroll", factoryCert, factoryKey, csr)
	if status != http.StatusOK {
		t.Fatalf("bootstrap: %d", status)
	}
	writeTestFile(t, f.acmeMeta, `{"devices": [{"serial_number": "AG-000123", "egm_id": "ACM_000123"}]}`)
	csr, _ = egmCSR(t, "AG-000123") // still asks for ACM_AG-000123
	if status, body := f.postBody(t, "simplereenroll", opCert, opKey, csr); status != http.StatusForbidden || !strings.Contains(body, "bootstrap again") {
		t.Errorf("renewal after the EGM ID changed: %d %q", status, body)
	}
}

// TestCheckStillRegistered_VendorRemoved: a device certificate whose vendor
// is no longer configured (or with no registry at all) gets the same answer
// as a withdrawn device, not a server error.
func TestCheckStillRegistered_VendorRemoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "acme.json")
	writeTestFile(t, path, `{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_1"}]}`)
	reg, err := devices.NewFileRegistry(map[string]devices.Source{"acme": {Path: path, Profile: devices.ProfileGSAG2S, ManufacturerID: "ACM"}})
	if err != nil {
		t.Fatal(err)
	}
	der, _ := csrWithSubject(t, pkix.Name{CommonName: "device-OT-1", SerialNumber: "OT-1"})
	csr, _ := x509.ParseCertificateRequest(der)
	issued := &store.Metadata{Vendor: "other", DeviceSerial: "OT-1"}
	req := httptest.NewRequest(http.MethodPost, "/.well-known/est/simplereenroll", nil)
	for name, s := range map[string]*Server{"vendor removed": {Devices: reg}, "no registry": {}} {
		dev, status, msg := s.checkStillRegistered(req, "simplereenroll", issued, csr)
		if dev != nil || status != http.StatusForbidden || !strings.Contains(msg, "not registered") {
			t.Errorf("%s: %v %d %q", name, dev, status, msg)
		}
	}

	// The stored link and the CSR must name the same device: a CSR with
	// another serial never renews against this record, even with the
	// record's own identity.
	s := &Server{Devices: reg}
	der, _ = csrWithSubject(t, pkix.Name{CommonName: "ACM_1", OrganizationalUnit: []string{devices.OUG2SEGM}, SerialNumber: "AG-2"})
	csr, _ = x509.ParseCertificateRequest(der)
	if dev, status, _ := s.checkStillRegistered(req, "simplereenroll", &store.Metadata{Vendor: "acme", DeviceSerial: "AG-1"}, csr); dev != nil || status != http.StatusForbidden {
		t.Errorf("CSR for another serial: %v %d", dev, status)
	}
	der, _ = csrWithSubject(t, pkix.Name{CommonName: "ACM_1", OrganizationalUnit: []string{devices.OUG2SEGM}, SerialNumber: "AG-1"})
	csr, _ = x509.ParseCertificateRequest(der)
	if dev, status, msg := s.checkStillRegistered(req, "simplereenroll", &store.Metadata{Vendor: "acme", DeviceSerial: "AG-1"}, csr); dev == nil {
		t.Errorf("matching CSR refused: %d %q", status, msg)
	}
}

// TestOnRevoke: a re-bootstrap, which revokes the device's earlier
// certificates, tells the revocation publisher (a cached CRL is rebuilt at
// once); a first bootstrap revokes nothing and doesn't.
func TestOnRevoke(t *testing.T) {
	var calls atomic.Int32
	f := newVendorTestServerFull(t, true, nil, nil, func(s *Server) { s.OnRevoke = func() { calls.Add(1) } })
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	for i, want := range []int32{0, 1, 2} {
		csr, _ := egmCSR(t, "AG-000123")
		if status, _ := f.post(t, "simpleenroll", factoryCert, factoryKey, csr); status != http.StatusOK {
			t.Fatalf("bootstrap %d: %d", i+1, status)
		}
		if got := calls.Load(); got != want {
			t.Errorf("after bootstrap %d: OnRevoke called %d times, want %d", i+1, got, want)
		}
	}
}
