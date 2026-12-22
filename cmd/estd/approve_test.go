package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/estapi"
	"github.com/ffbarrie/est/internal/store"
)

const (
	keyA = "aaaaaaaa11111111aaaaaaaa11111111aaaaaaaa11111111aaaaaaaa11111111"
	keyB = "aaaaaaaa22222222aaaaaaaa22222222aaaaaaaa22222222aaaaaaaa22222222"
)

// approveFixture is revokeFixture's config and store with two pending
// requests from acme/AG-000123 (keys A and B, sharing an 8-digit prefix).
func approveFixture(t *testing.T) (string, *store.FileStore) {
	t.Helper()
	cfg, st := revokeFixture(t)
	for _, k := range []string{keyA, keyB} {
		err := st.CreateApprovalRequest(context.Background(), store.ApprovalRequest{
			Vendor: "acme", DeviceSerial: "AG-000123", KeySHA256: k, Subject: "CN=ACM_000123",
			Rebootstrap: true, RequestedAt: time.Now().UTC(), RemoteAddr: "192.0.2.7:5000", State: store.ApprovalPending,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return cfg, st
}

func runApproveT(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runApprove(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func approvalState(t *testing.T, st *store.FileStore, key string) *store.ApprovalRequest {
	t.Helper()
	r, err := st.ApprovalRequest(context.Background(), store.ApprovalID("acme", "AG-000123", key))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestApprove_List(t *testing.T) {
	cfg, _ := approveFixture(t)
	code, out, errOut := runApproveT(t, "", "-config", cfg, "-list")
	if code != 0 || strings.Count(out, "acme/AG-000123  pending") != 2 || !strings.Contains(out, keyA) ||
		!strings.Contains(out, "re-bootstrap") || !strings.Contains(out, "192.0.2.7") {
		t.Errorf("list: %d\n%s%s", code, out, errOut)
	}
}

func TestApprove_ApproveAndDeny(t *testing.T) {
	cfg, st := approveFixture(t)

	// An ambiguous prefix is refused.
	if code, _, errOut := runApproveT(t, "", "-config", cfg, "-device", "acme/AG-000123", "-key", "aaaaaaaa", "-yes"); code != 1 || !strings.Contains(errOut, "2 requests") {
		t.Errorf("ambiguous prefix: %d %s", code, errOut)
	}
	// Not confirmed: nothing changes.
	if code, out, _ := runApproveT(t, "no\n", "-config", cfg, "-device", "acme/AG-000123", "-key", keyA[:16]); code != 1 || !strings.Contains(out, "revokes them") {
		t.Errorf("unconfirmed: %d %s", code, out)
	}
	if r := approvalState(t, st, keyA); r.State != store.ApprovalPending {
		t.Fatalf("unconfirmed approval changed the record: %+v", r)
	}

	before := time.Now()
	code, out, errOut := runApproveT(t, "yes\n", "-config", cfg, "-device", "acme/AG-000123", "-key", strings.ToUpper(keyA[:16]), "-by", "fred", "-comment", "TICKET-1")
	if code != 0 || !strings.Contains(out, "Approved until") {
		t.Fatalf("approve: %d %s%s", code, out, errOut)
	}
	r := approvalState(t, st, keyA)
	if r.State != store.ApprovalApproved || r.DecidedBy != "fred" || r.Comment != "TICKET-1" ||
		r.ApprovedUntil.Before(before.Add(24*time.Hour-2*time.Second)) || r.ApprovedUntil.After(time.Now().Add(24*time.Hour)) {
		t.Errorf("approved record = %+v", r)
	}
	// A decided request can't be decided again.
	if code, _, errOut := runApproveT(t, "", "-config", cfg, "-device", "acme/AG-000123", "-key", keyA, "-deny", "-yes"); code != 1 || !strings.Contains(errOut, "already approved") {
		t.Errorf("re-decide: %d %s", code, errOut)
	}

	if code, out, _ := runApproveT(t, "", "-config", cfg, "-device", "acme/AG-000123", "-key", keyB[:16], "-deny", "-yes"); code != 0 || !strings.Contains(out, "Denied") {
		t.Errorf("deny: %d %s", code, out)
	}
	if r := approvalState(t, st, keyB); r.State != store.ApprovalDenied || !r.ApprovedUntil.IsZero() {
		t.Errorf("denied record = %+v", r)
	}
	if _, out, _ := runApproveT(t, "", "-config", cfg, "-list"); !strings.Contains(out, `by fred: "TICKET-1"`) || !strings.Contains(out, "denied") {
		t.Errorf("list after decisions:\n%s", out)
	}
}

func TestApprove_Errors(t *testing.T) {
	cfg, _ := approveFixture(t)
	for name, tc := range map[string]struct {
		args []string
		code int
		msg  string
	}{
		"no config":       {[]string{"-list"}, 2, "required"},
		"list and device": {[]string{"-config", cfg, "-list", "-device", "acme/AG-000123", "-key", keyA}, 2, "required"},
		"device, no key":  {[]string{"-config", cfg, "-device", "acme/AG-000123"}, 2, "required"},
		"bad device":      {[]string{"-config", cfg, "-device", "AG-000123", "-key", keyA}, 1, "<vendor>/<device serial>"},
		"short key":       {[]string{"-config", cfg, "-device", "acme/AG-000123", "-key", "aaaa"}, 1, "8 hex digits"},
		"other device":    {[]string{"-config", cfg, "-device", "acme/AG-000124", "-key", keyA}, 1, "no request"},
	} {
		code, _, errOut := runApproveT(t, "", tc.args...)
		if code != tc.code || !strings.Contains(errOut, tc.msg) {
			t.Errorf("%s: %d %q, want %d %q", name, code, errOut, tc.code, tc.msg)
		}
	}
}

func TestApprovalPolicy(t *testing.T) {
	cfg := &config.Config{Vendors: []config.VendorConfig{{ID: "a"}, {ID: "b", RequireApproval: "none"}}}
	if p := approvalPolicy(cfg); p != nil {
		t.Errorf("no vendor holds requests, got %+v", p)
	}
	cfg.Vendors = append(cfg.Vendors, config.VendorConfig{ID: "c", RequireApproval: "rebootstrap"}, config.VendorConfig{ID: "d", RequireApproval: "all"})
	cfg.Approval = &config.ApprovalConfig{RetryAfter: config.Duration(30 * time.Second)}
	p := approvalPolicy(cfg)
	if p == nil || len(p.Require) != 2 || p.Require["c"] != estapi.ApproveRebootstrap || p.Require["d"] != estapi.ApproveAll || p.RetryAfter != 30*time.Second {
		t.Errorf("policy = %+v", p)
	}
}
