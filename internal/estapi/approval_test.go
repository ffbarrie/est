package estapi

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/store"
)

// approvalFixture is a vendor test server whose "acme" vendor requires
// approval per policy ("other" never does).
func approvalFixture(t *testing.T, policy string) vendorFixture {
	t.Helper()
	return newVendorTestServerFull(t, true, nil, nil, func(s *Server) {
		s.Approval = &ApprovalPolicy{Require: map[string]string{"acme": policy}, RetryAfter: 90 * time.Second}
	})
}

// acmeCSRWithKey is egmCSR for an acme serial, with the given key, so a
// test can repeat a request with the same key.
func acmeCSRWithKey(t *testing.T, serial string, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "ACM_" + serial, OrganizationalUnit: []string{devices.OUG2SEGM}, SerialNumber: serial},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func newP256(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keySHA256(t *testing.T, csrDER []byte) string {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	return KeyFingerprint(csr)
}

// postRaw is post, keeping the response headers and body.
func (f vendorFixture) postRaw(t *testing.T, cert *x509.Certificate, key crypto.Signer, csr []byte) (int, http.Header, string) {
	t.Helper()
	resp, err := clientFor(t, f.ts, cert, key).Post(f.ts.URL+"/.well-known/est/simpleenroll", contentTypePKCS10, newBase64Reader(csr))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(body)
}

// decide records the operator's decision on the request for (serial, key),
// as estd approve does.
func (f vendorFixture) decide(t *testing.T, serial, keyFP, state string, until time.Time) {
	t.Helper()
	ctx := context.Background()
	id := store.ApprovalID("acme", serial, keyFP)
	req, err := f.store.ApprovalRequest(ctx, id)
	if err != nil || req == nil {
		t.Fatalf("ApprovalRequest(%s): %v, %v", id, req, err)
	}
	req.State, req.DecidedAt, req.DecidedBy, req.ApprovedUntil = state, time.Now(), "test", until
	if err := f.store.PutApprovalRequest(ctx, *req); err != nil {
		t.Fatalf("PutApprovalRequest: %v", err)
	}
}

func (f vendorFixture) approvals(t *testing.T) []store.ApprovalRequest {
	t.Helper()
	all, err := f.store.ListApprovalRequests(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestApproval_RebootstrapHeldUntilApproved(t *testing.T) {
	f := approvalFixture(t, ApproveRebootstrap)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")

	// A first bootstrap isn't held under "rebootstrap".
	op1, _ := f.bootstrap(t, factoryCert, factoryKey, "AG-000123")
	if n := len(f.approvals(t)); n != 0 {
		t.Fatalf("first bootstrap left %d approval records", n)
	}

	// A re-bootstrap waits: 202 + Retry-After, recorded once however often
	// the device asks.
	key := newP256(t)
	csr := acmeCSRWithKey(t, "AG-000123", key)
	fp := keySHA256(t, csr)
	for i := 0; i < 3; i++ {
		status, hdr, body := f.postRaw(t, factoryCert, factoryKey, csr)
		if status != http.StatusAccepted || hdr.Get("Retry-After") != "90" || !strings.Contains(body, "awaiting operator approval") {
			t.Fatalf("held re-bootstrap #%d: %d Retry-After=%q %q", i, status, hdr.Get("Retry-After"), body)
		}
	}
	all := f.approvals(t)
	if len(all) != 1 || all[0].State != store.ApprovalPending || !all[0].Rebootstrap ||
		all[0].KeySHA256 != fp || all[0].Vendor != "acme" || all[0].DeviceSerial != "AG-000123" ||
		!strings.Contains(all[0].Subject, "ACM_AG-000123") || all[0].RemoteAddr == "" {
		t.Fatalf("approval records = %+v", all)
	}
	if f.revoked(t, op1.SerialNumber) {
		t.Fatal("a held re-bootstrap revoked the device's certificate")
	}

	// Another key for the same device (a clone) stays held after the
	// operator approves the first.
	f.decide(t, "AG-000123", fp, store.ApprovalApproved, time.Now().Add(time.Hour))
	clone := acmeCSRWithKey(t, "AG-000123", newP256(t))
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, clone); status != http.StatusAccepted {
		t.Fatalf("clone's key after approval of another: %d, want 202", status)
	}

	// The approved key enrolls, once: the approval is consumed and the
	// earlier certificate revoked.
	status, op2 := f.post(t, "simpleenroll", factoryCert, factoryKey, csr)
	if status != http.StatusOK {
		t.Fatalf("approved re-bootstrap: %d, want 200", status)
	}
	if !f.revoked(t, op1.SerialNumber) || f.revoked(t, op2.SerialNumber) {
		t.Error("approved re-bootstrap didn't supersede op1")
	}
	if r, _ := f.store.ApprovalRequest(context.Background(), store.ApprovalID("acme", "AG-000123", fp)); r != nil {
		t.Errorf("approval not consumed: %+v", r)
	}
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, csr); status != http.StatusAccepted {
		t.Errorf("approved key, second use: %d, want 202", status)
	}
}

func TestApproval_AllHoldsFirstBootstrap(t *testing.T) {
	f := approvalFixture(t, ApproveAll)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	csr := acmeCSRWithKey(t, "AG-000123", newP256(t))
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, csr); status != http.StatusAccepted {
		t.Fatalf("first bootstrap under \"all\": %d, want 202", status)
	}
	if all := f.approvals(t); len(all) != 1 || all[0].Rebootstrap {
		t.Fatalf("records = %+v, want one first-bootstrap request", all)
	}

	// Vendors without a policy are unaffected.
	otherCert, otherKey := f.other.issueFactoryCert(t, "OT-1")
	csr2, _ := egmCSR(t, "OT-1")
	if status, _ := f.post(t, "simpleenroll", otherCert, otherKey, csr2); status != http.StatusOK {
		t.Errorf("vendor without require_approval: %d, want 200", status)
	}
}

func TestApproval_Denied(t *testing.T) {
	f := approvalFixture(t, ApproveAll)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	csr := acmeCSRWithKey(t, "AG-000123", newP256(t))
	f.postRaw(t, factoryCert, factoryKey, csr)
	f.decide(t, "AG-000123", keySHA256(t, csr), store.ApprovalDenied, time.Time{})
	status, _, body := f.postRaw(t, factoryCert, factoryKey, csr)
	if status != http.StatusForbidden || !strings.Contains(body, "refused") {
		t.Fatalf("denied request: %d %q, want 403", status, body)
	}
	// A denied record stays: asking again doesn't requeue it.
	if all := f.approvals(t); len(all) != 1 || all[0].State != store.ApprovalDenied {
		t.Errorf("records = %+v", all)
	}
}

func TestApproval_LapsedApprovalWaitsAgain(t *testing.T) {
	f := approvalFixture(t, ApproveAll)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	csr := acmeCSRWithKey(t, "AG-000123", newP256(t))
	f.postRaw(t, factoryCert, factoryKey, csr)
	f.decide(t, "AG-000123", keySHA256(t, csr), store.ApprovalApproved, time.Now().Add(-time.Second))
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, csr); status != http.StatusAccepted {
		t.Fatalf("lapsed approval: %d, want 202", status)
	}
	if all := f.approvals(t); len(all) != 1 || all[0].State != store.ApprovalPending || all[0].DecidedBy != "" {
		t.Errorf("records = %+v, want the request pending again", all)
	}
}

func TestApproval_PendingCap(t *testing.T) {
	f := approvalFixture(t, ApproveAll)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	var first []byte
	for i := 0; i < maxPendingPerDevice; i++ {
		csr := acmeCSRWithKey(t, "AG-000123", newP256(t))
		if i == 0 {
			first = csr
		}
		if status, _, _ := f.postRaw(t, factoryCert, factoryKey, csr); status != http.StatusAccepted {
			t.Fatalf("request %d: %d, want 202", i, status)
		}
	}
	extra := acmeCSRWithKey(t, "AG-000123", newP256(t))
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, extra); status != http.StatusTooManyRequests {
		t.Fatalf("request over the cap: %d, want 429", status)
	}
	// A request already queued still gets its 202.
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, first); status != http.StatusAccepted {
		t.Errorf("queued request at the cap: %d, want 202", status)
	}
	// An approval that lapsed goes back to pending even at the cap: the
	// operator already looked at it once.
	f.decide(t, "AG-000123", keySHA256(t, first), store.ApprovalApproved, time.Now().Add(-time.Second))
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, acmeCSRWithKey(t, "AG-000123", newP256(t))); status != http.StatusAccepted {
		t.Fatalf("refilling the cap: %d, want 202", status)
	}
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, first); status != http.StatusAccepted {
		t.Errorf("lapsed approval at the cap: %d, want 202", status)
	}
	// Another device has its own allowance.
	otherDev, otherKey := f.acme.issueFactoryCert(t, "AG-000124")
	if status, _, _ := f.postRaw(t, otherDev, otherKey, acmeCSRWithKey(t, "AG-000124", newP256(t))); status != http.StatusAccepted {
		t.Errorf("another device: %d, want 202", status)
	}
}

func TestApproval_BadKeyNotQueued(t *testing.T) {
	f := approvalFixture(t, ApproveAll)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	weak, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr := acmeCSRWithKey(t, "AG-000123", weak)
	if status, _, _ := f.postRaw(t, factoryCert, factoryKey, csr); status != http.StatusBadRequest {
		t.Fatalf("P-224 key: %d, want 400", status)
	}
	if n := len(f.approvals(t)); n != 0 {
		t.Errorf("a refused key was queued (%d records)", n)
	}
}
