package estapi

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/faults"
)

func TestForcedFailures(t *testing.T) {
	set := faults.NewSet()
	f, hub := observed(t, func(s *Server) { s.Faults = set })
	cert, key := f.acme.issueFactoryCert(t, "AG-000123")

	// 503 with Retry-After for this device's enrollment, once.
	if _, err := set.Add(faults.Rule{Action: faults.ActionStatus, Status: 503, Message: "CA down",
		RetryAfter: faults.Duration(30 * time.Second), Endpoint: "simpleenroll", Device: "AG-000123", Times: 1}); err != nil {
		t.Fatal(err)
	}
	csr, _ := egmCSR(t, "AG-000123")
	status, hdr, body := f.postRaw(t, cert, key, csr)
	if status != 503 || hdr.Get("Retry-After") != "30" || !strings.Contains(body, "CA down") {
		t.Fatalf("forced 503: %d %q %q", status, hdr.Get("Retry-After"), body)
	}
	_, steps, resp := lastRequest(t, hub)
	stepsEqual(t, "forced 503", steps, "forced failure:fail")
	if resp.Status != 503 || resp.Fields["retry_after"] != "30 s" {
		t.Errorf("response %+v", resp)
	}

	// Handle, then drop: the certificate is issued and stored, the client
	// gets nothing.
	if _, err := set.Add(faults.Rule{Action: faults.ActionDropAfter, Endpoint: "simpleenroll", Times: 1}); err != nil {
		t.Fatal(err)
	}
	csr, _ = egmCSR(t, "AG-000123")
	client := clientFor(t, f.ts, cert, key)
	client.Transport.(*http.Transport).DisableKeepAlives = true
	if r, err := client.Post(f.ts.URL+"/.well-known/est/simpleenroll", contentTypePKCS10, newBase64Reader(csr)); err == nil {
		r.Body.Close()
		t.Fatalf("drop_after: got %d", r.StatusCode)
	}
	issued, _ := f.store.CertificatesForDevice(context.Background(), "acme", "AG-000123")
	if len(issued) != 1 {
		t.Errorf("drop_after: %d certificates stored, want 1", len(issued))
	}
	_, steps, resp = lastRequest(t, hub)
	if len(steps) == 0 || steps[0] != "forced failure:fail" || steps[len(steps)-1] != "issue:ok" ||
		!strings.Contains(resp.Detail, "handled with 200, then the connection was dropped") {
		t.Errorf("drop_after trace: %v %+v", steps, resp)
	}

	// The retry — the machine never got its certificate — re-bootstraps.
	csr, _ = egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simpleenroll", cert, key, csr); status != 200 {
		t.Fatalf("retry: %d", status)
	}
	_, steps, _ = lastRequest(t, hub)
	stepsEqual(t, "retry", steps,
		"certificate request:info", "trust anchor:ok", "factory CRL:info", "vendor list:ok", "identity:ok", "earlier certificates:info", "issue:ok", "revoke earlier:ok")
	if len(set.List()) != 0 {
		t.Errorf("rules left %+v", set.List())
	}
}

// TestFaults_SetAfterHandler: estd may attach the fault injector after it
// built the handler; it still applies.
func TestFaults_SetAfterHandler(t *testing.T) {
	var srv *Server
	f := newVendorTestServerFull(t, true, nil, nil, func(s *Server) { srv = s })
	set := faults.NewSet()
	srv.Faults = set
	if _, err := set.Add(faults.Rule{Action: faults.ActionStatus, Status: 418, Endpoint: "simpleenroll"}); err != nil {
		t.Fatal(err)
	}
	cert, key := f.acme.issueFactoryCert(t, "AG-000123")
	csr, _ := egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simpleenroll", cert, key, csr); status != 418 {
		t.Errorf("fault set after the handler was built: %d, want 418", status)
	}
}

func TestServerNow(t *testing.T) {
	s := &Server{}
	if d := time.Since(s.Now()); d < 0 || d > time.Second {
		t.Errorf("no Clock: %v from the real time", d)
	}
	fake := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	s.Clock = func() time.Time { return fake }
	if !s.Now().Equal(fake) {
		t.Errorf("Clock not used: %v", s.Now())
	}
}
