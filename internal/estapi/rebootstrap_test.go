package estapi

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/store"
	"math/big"
	"net/http"
	"sync"
	"testing"
)

func (f vendorFixture) revoked(t *testing.T, serial *big.Int) bool {
	t.Helper()
	rev, err := f.store.Revocation(context.Background(), serial)
	if err != nil {
		t.Fatalf("Revocation: %v", err)
	}
	return rev != nil
}

// bootstrap enrolls device serial
// with the given factory credentials, returning the operational cert/key.
func (f vendorFixture) bootstrap(t *testing.T, factoryCert *x509.Certificate, factoryKey crypto.Signer, serial string) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	csr, key := deviceCSR(t, "egm-"+serial, serial)
	status, cert := f.post(t, "simpleenroll", factoryCert, factoryKey, csr)
	if status != http.StatusOK {
		t.Fatalf("bootstrap %s: status %d", serial, status)
	}
	return cert, key
}

// TestRAMClearLifecycle walks a slot machine through bootstrap, renewal,
// a RAM clear (back to its factory identity) and re-bootstrap.
func TestRAMClearLifecycle(t *testing.T) {
	f := newVendorTestServer(t, true)
	ctx := context.Background()
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")

	// Day one: bootstrap, then a routine renewal.
	op1, key1 := f.bootstrap(t, factoryCert, factoryKey, "AG-000123")
	csr, key2 := deviceCSR(t, "egm-AG-000123", "AG-000123")
	status, op2 := f.post(t, "simplereenroll", op1, key1, csr)
	if status != http.StatusOK {
		t.Fatalf("renewal status = %d, want 200", status)
	}

	// The renewed certificate stays linked to the device.
	meta2, err := f.store.GetMetadata(ctx, op2.SerialNumber)
	if err != nil {
		t.Fatalf("GetMetadata(op2): %v", err)
	}
	if meta2.Vendor != "acme" || meta2.DeviceSerial != "AG-000123" || meta2.Rebootstrap {
		t.Errorf("renewed cert metadata = %+v", meta2)
	}

	// RAM clear: the device has lost op1/op2 and their keys, and
	// bootstraps again with its factory certificate.
	op3, key3 := f.bootstrap(t, factoryCert, factoryKey, "AG-000123")

	meta3, err := f.store.GetMetadata(ctx, op3.SerialNumber)
	if err != nil {
		t.Fatalf("GetMetadata(op3): %v", err)
	}
	if !meta3.Rebootstrap || len(meta3.SupersededCertificates) != 2 {
		t.Errorf("re-bootstrap metadata = %+v, want Rebootstrap with 2 superseded", meta3)
	}
	for name, c := range map[string]*x509.Certificate{"op1": op1, "op2": op2} {
		if !f.revoked(t, c.SerialNumber) {
			t.Errorf("%s not revoked after re-bootstrap", name)
		}
		rev, _ := f.store.Revocation(ctx, c.SerialNumber)
		if rev != nil && rev.SupersededBy != op3.SerialNumber.Text(16) {
			t.Errorf("%s SupersededBy = %q, want %q", name, rev.SupersededBy, op3.SerialNumber.Text(16))
		}
	}
	if f.revoked(t, op3.SerialNumber) {
		t.Error("new certificate op3 is revoked")
	}

	// Superseded certificates are refused on both endpoints...
	for _, ep := range []string{"simplereenroll", "simpleenroll"} {
		csr, _ := deviceCSR(t, "egm-AG-000123", "AG-000123")
		if status, _ := f.post(t, ep, op2, key2, csr); status != http.StatusForbidden {
			t.Errorf("%s with superseded op2: status = %d, want 403", ep, status)
		}
	}
	// ...while the new one renews normally.
	csr, _ = deviceCSR(t, "egm-AG-000123", "AG-000123")
	if status, _ := f.post(t, "simplereenroll", op3, key3, csr); status != http.StatusOK {
		t.Errorf("renewal with op3: status = %d, want 200", status)
	}

	// A third bootstrap revokes op3 and its renewal, but doesn't re-revoke
	// (or re-list) op1/op2.
	op5, _ := f.bootstrap(t, factoryCert, factoryKey, "AG-000123")
	meta5, _ := f.store.GetMetadata(ctx, op5.SerialNumber)
	if len(meta5.SupersededCertificates) != 2 {
		t.Errorf("third bootstrap superseded %v, want op3 and its renewal only", meta5.SupersededCertificates)
	}
	rev1, _ := f.store.Revocation(ctx, op1.SerialNumber)
	if rev1.SupersededBy != op3.SerialNumber.Text(16) {
		t.Errorf("op1's original revocation record was overwritten: %+v", rev1)
	}
}

func TestRebootstrap_OtherDevicesUnaffected(t *testing.T) {
	f := newVendorTestServer(t, true)
	fc1, fk1 := f.acme.issueFactoryCert(t, "AG-000123")
	fc2, fk2 := f.acme.issueFactoryCert(t, "AG-000124")
	opA, _ := f.bootstrap(t, fc2, fk2, "AG-000124")
	f.bootstrap(t, fc1, fk1, "AG-000123")
	f.bootstrap(t, fc1, fk1, "AG-000123")
	if f.revoked(t, opA.SerialNumber) {
		t.Error("re-bootstrapping AG-000123 revoked AG-000124's certificate")
	}
}

// TestRebootstrap_ConcurrentLeavesOneLiveCertificate: simultaneous
// bootstraps of one device (e.g. a retry storm) must still end with
// exactly one unrevoked certificate.
func TestRebootstrap_ConcurrentLeavesOneLiveCertificate(t *testing.T) {
	f := newVendorTestServer(t, true)
	fc, fk := f.acme.issueFactoryCert(t, "AG-000123")

	const n = 8
	var wg sync.WaitGroup
	statuses := make([]int, n)
	for i := 0; i < n; i++ {
		csr, _ := deviceCSR(t, "egm", "AG-000123")
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			statuses[i], _ = f.post(t, "simpleenroll", fc, fk, csr)
		}(i)
	}
	wg.Wait()
	for i, s := range statuses {
		if s != http.StatusOK {
			t.Fatalf("request %d: status %d", i, s)
		}
	}

	serials, err := f.store.CertificatesForDevice(context.Background(), "acme", "AG-000123")
	if err != nil || len(serials) != n {
		t.Fatalf("CertificatesForDevice = %d, err %v; want %d", len(serials), err, n)
	}
	live := 0
	for _, s := range serials {
		if !f.revoked(t, s) {
			live++
		}
	}
	if live != 1 {
		t.Errorf("live certificates = %d, want exactly 1", live)
	}
}

func TestEnrollStoreErrorsAre500(t *testing.T) {
	t.Run("device index lookup", func(t *testing.T) {
		f := newVendorTestServerWithStore(t, true, &fakeStore{deviceCertsErr: errors.New("disk on fire")})
		fc, fk := f.acme.issueFactoryCert(t, "AG-000123")
		csr, _ := deviceCSR(t, "egm", "AG-000123")
		if status, _ := f.post(t, "simpleenroll", fc, fk, csr); status != http.StatusInternalServerError {
			t.Errorf("status = %d, want 500", status)
		}
	})
	t.Run("issued-certificate lookup", func(t *testing.T) {
		f := newVendorTestServerWithStore(t, true, &fakeStore{getCertErr: errors.New("disk on fire")})
		cert, key := f.op.issueLeaf(t, "client")
		csr, _ := deviceCSR(t, "client", "")
		for _, ep := range []string{"simpleenroll", "simplereenroll"} {
			if status, _ := f.post(t, ep, cert, key, csr); status != http.StatusInternalServerError {
				t.Errorf("%s status = %d, want 500", ep, status)
			}
		}
	})
}

// revokingCA is a CA backend that keeps its own revocation state, like the
// openssl backend: it records what estd passes to the ca.Revoker hook.
type revokingCA struct {
	ca.CABackend
	mu      sync.Mutex
	revoked map[string]int // serial hex -> reason
	failing bool
}

func (r *revokingCA) RevokeCertificate(ctx context.Context, cert *x509.Certificate, reason int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failing {
		return errors.New("CA database unavailable")
	}
	r.revoked[cert.SerialNumber.Text(16)] = reason
	return nil
}

func TestRebootstrap_CallsBackendRevoker(t *testing.T) {
	backend := &revokingCA{revoked: map[string]int{}}
	f := newVendorTestServerFull(t, true, nil, func(c ca.CABackend) ca.CABackend {
		backend.CABackend = c
		return backend
	})
	fc, fk := f.acme.issueFactoryCert(t, "AG-000123")
	op1, key1 := f.bootstrap(t, fc, fk, "AG-000123")
	csr, _ := deviceCSR(t, "egm-AG-000123", "AG-000123")
	if status, _ := f.post(t, "simplereenroll", op1, key1, csr); status != http.StatusOK {
		t.Fatalf("renewal: %d", status)
	}
	if len(backend.revoked) != 0 {
		t.Fatalf("backend revoked %v before any re-bootstrap", backend.revoked)
	}

	// The backend is down during the re-bootstrap: estd fails the request
	// rather than leave the CA's own revocation state behind its store.
	backend.failing = true
	csr2, _ := deviceCSR(t, "egm-AG-000123", "AG-000123")
	if status, _ := f.post(t, "simpleenroll", fc, fk, csr2); status != http.StatusInternalServerError {
		t.Fatalf("re-bootstrap with failing backend: %d, want 500", status)
	}

	// The machine retries: the earlier certificates (already revoked in
	// estd's store by the failed attempt) reach the backend now.
	backend.failing = false
	f.bootstrap(t, fc, fk, "AG-000123")
	serials, _ := f.store.CertificatesForDevice(context.Background(), "acme", "AG-000123")
	if len(serials) != 4 { // bootstrap, renewal, failed attempt's cert, retry's cert
		t.Fatalf("device certificates = %d, want 4", len(serials))
	}
	for _, s := range serials[:3] {
		if reason, ok := backend.revoked[s.Text(16)]; !ok || reason != store.ReasonSuperseded {
			t.Errorf("backend: %s revoked=%v reason=%d, want superseded", s.Text(16), ok, reason)
		}
	}
	if _, ok := backend.revoked[serials[3].Text(16)]; ok {
		t.Error("backend revoked the new certificate")
	}
}
