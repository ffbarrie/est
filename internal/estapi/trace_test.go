package estapi

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/observe"
)

// observed starts a vendor test server whose requests are traced to hub.
func observed(t *testing.T, opts ...func(*Server)) (vendorFixture, *observe.Hub) {
	t.Helper()
	hub := observe.NewHub(1000)
	f := newVendorTestServerFull(t, true, nil, nil, append([]func(*Server){func(s *Server) { s.Observe = hub }}, opts...)...)
	return f, hub
}

// lastRequest returns the events of the newest request: its request
// event, steps "name:outcome", and response.
func lastRequest(t *testing.T, hub *observe.Hub) (observe.Event, []string, observe.Event) {
	t.Helper()
	var req, resp observe.Event
	var steps []string
	all := hub.Since(0)
	id := ""
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Type == observe.TypeRequest {
			id = all[i].Request
			break
		}
	}
	for _, e := range all {
		if e.Request != id {
			continue
		}
		switch e.Type {
		case observe.TypeRequest:
			req = e
		case observe.TypeStep:
			steps = append(steps, e.Step+":"+string(e.Outcome))
		case observe.TypeResponse:
			resp = e
		}
	}
	return req, steps, resp
}

func stepsEqual(t *testing.T, name string, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, " | ") != strings.Join(want, " | ") {
		t.Errorf("%s steps:\n got  %s\n want %s", name, strings.Join(got, " | "), strings.Join(want, " | "))
	}
}

func TestTrace_Bootstrap(t *testing.T) {
	f, hub := observed(t)
	cert, key := f.acme.issueFactoryCert(t, "AG-000123")
	csr, _ := egmCSR(t, "AG-000123")
	status, op := f.post(t, "simpleenroll", cert, key, csr)
	if status != http.StatusOK {
		t.Fatalf("bootstrap: %d", status)
	}
	req, steps, resp := lastRequest(t, hub)
	if req.Endpoint != "simpleenroll" || len(req.Certs) < 1 || req.Certs[0].Role != "client" || !strings.Contains(req.Certs[0].Subject, "AG-000123") {
		t.Errorf("request %+v", req)
	}
	stepsEqual(t, "first bootstrap", steps,
		"certificate request:info", "trust anchor:ok", "factory CRL:info", "vendor list:ok", "identity:ok", "earlier certificates:info", "issue:ok")
	if resp.Status != 200 || resp.Outcome != observe.OK || resp.DurationMS <= 0 {
		t.Errorf("response %+v", resp)
	}
	for _, e := range hub.Since(0) {
		if e.Step == "issue" && (len(e.Certs) != 1 || e.Certs[0].Serial != op.SerialNumber.Text(16)) {
			t.Errorf("issued certificate in the trace: %+v", e.Certs)
		}
		if e.Step == "vendor list" && e.Fields["device"] != "acme/AG-000123" {
			t.Errorf("vendor list fields %+v", e.Fields)
		}
		if e.Step == "trust anchor" && e.Fields["vendor"] != "acme" {
			t.Errorf("trust anchor fields %+v", e.Fields)
		}
	}

	// A re-bootstrap revokes the earlier certificate, and says so.
	csr, _ = egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simpleenroll", cert, key, csr); status != http.StatusOK {
		t.Fatalf("re-bootstrap: %d", status)
	}
	_, steps, _ = lastRequest(t, hub)
	stepsEqual(t, "re-bootstrap", steps,
		"certificate request:info", "trust anchor:ok", "factory CRL:info", "vendor list:ok", "identity:ok", "earlier certificates:info", "issue:ok", "revoke earlier:ok")

	// Renewal with an operational certificate issued to a device.
	factory2, factoryKey2 := f.acme.issueFactoryCert(t, "AG-000124")
	op2, key2 := f.bootstrap(t, factory2, factoryKey2, "AG-000124")
	csr, _ = egmCSR(t, "AG-000124")
	if status, _ := f.post(t, "simplereenroll", op2, key2, csr); status != http.StatusOK {
		t.Fatalf("renewal: %d", status)
	}
	_, steps, resp = lastRequest(t, hub)
	stepsEqual(t, "renewal", steps,
		"certificate request:info", "trust anchor:ok", "issued here:info", "revocation:ok", "identity:ok", "vendor list:ok", "issue:ok")
	if resp.Status != 200 {
		t.Errorf("renewal response %+v", resp)
	}
}

func TestTrace_Refusals(t *testing.T) {
	f, hub := observed(t)

	// Not on the vendor's list.
	cert, key := f.acme.issueFactoryCert(t, "AG-999999")
	csr, _ := egmCSR(t, "AG-999999")
	if status, _ := f.post(t, "simpleenroll", cert, key, csr); status != http.StatusForbidden {
		t.Fatalf("unlisted: %d", status)
	}
	_, steps, resp := lastRequest(t, hub)
	stepsEqual(t, "unlisted", steps, "certificate request:info", "trust anchor:ok", "factory CRL:info", "vendor list:fail")
	if resp.Status != 403 || resp.Outcome != observe.Fail || resp.Detail != "device is not registered with this operator" {
		t.Errorf("response %+v", resp)
	}

	// The request asks for another serial.
	cert, key = f.acme.issueFactoryCert(t, "AG-000123")
	csr, _ = egmCSR(t, "AG-000124")
	f.post(t, "simpleenroll", cert, key, csr)
	_, steps, _ = lastRequest(t, hub)
	stepsEqual(t, "wrong serial", steps, "certificate request:info", "trust anchor:ok", "factory CRL:info", "vendor list:ok", "identity:fail")

	// A factory certificate can't renew.
	csr, _ = egmCSR(t, "AG-000123")
	f.post(t, "simplereenroll", cert, key, csr)
	_, steps, resp = lastRequest(t, hub)
	stepsEqual(t, "factory renewal", steps, "certificate request:info", "trust anchor:ok", "renewal:fail")
	if resp.Status != 403 {
		t.Errorf("factory renewal %+v", resp)
	}

	// No client certificate.
	resp2, err := f.ts.Client().Post(f.ts.URL+"/.well-known/est/simpleenroll", contentTypePKCS10, newBase64Reader(csr))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	_, steps, resp = lastRequest(t, hub)
	stepsEqual(t, "anonymous", steps, "client certificate:fail")
	if resp.Status != 401 {
		t.Errorf("anonymous %+v", resp)
	}

	// /cacerts.
	r3, err := f.ts.Client().Get(f.ts.URL + "/.well-known/est/cacerts")
	if err != nil {
		t.Fatal(err)
	}
	r3.Body.Close()
	req, steps, resp := lastRequest(t, hub)
	stepsEqual(t, "cacerts", steps, "CA certificates:ok")
	if req.Endpoint != "cacerts" || len(req.Certs) != 0 || resp.Status != 200 {
		t.Errorf("cacerts %+v %+v", req, resp)
	}
}

func TestTrace_Approval(t *testing.T) {
	f, hub := observed(t, func(s *Server) {
		s.Approval = &ApprovalPolicy{Require: map[string]string{"acme": ApproveAll}, RetryAfter: 30 * time.Second}
	})
	cert, key := f.acme.issueFactoryCert(t, "AG-000123")
	csr := acmeCSRWithKey(t, "AG-000123", newP256(t))
	if status, _, _ := f.postRaw(t, cert, key, csr); status != http.StatusAccepted {
		t.Fatalf("held: %d", status)
	}
	_, steps, resp := lastRequest(t, hub)
	stepsEqual(t, "held", steps,
		"certificate request:info", "trust anchor:ok", "factory CRL:info", "vendor list:ok", "identity:ok", "earlier certificates:info", "operator approval:hold")
	if resp.Status != 202 || resp.Outcome != observe.Hold || resp.Fields["retry_after"] != "30 s" || !strings.Contains(resp.Detail, "awaiting operator approval") {
		t.Errorf("held response %+v", resp)
	}
	for _, e := range hub.Since(0) {
		if e.Step == "operator approval" && (!strings.Contains(e.Detail, "estd approve -device acme/AG-000123 -key ") || len(e.Fields["key_sha256"]) != 64) {
			t.Errorf("approval step %+v", e)
		}
	}
}

func TestTrace_Off(t *testing.T) {
	// Without a hub nothing is traced, and requests work as before.
	f := newVendorTestServer(t, true)
	cert, key := f.acme.issueFactoryCert(t, "AG-000123")
	csr, _ := egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simpleenroll", cert, key, csr); status != http.StatusOK {
		t.Fatalf("bootstrap without observation: %d", status)
	}
}
