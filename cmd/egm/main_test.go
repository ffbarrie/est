package main

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffbarrie/est/internal/vendorpki"
)

// TestFactoryFloor runs the machine's side of the production line through
// the CLI, with the vendor's factory CA (vendorpki) signing in between.
func TestFactoryFloor(t *testing.T) {
	work := t.TempDir()
	pki := filepath.Join(work, "pki")
	if err := vendorpki.Init(pki, "Acme Gaming", "ACM"); err != nil {
		t.Fatalf("Init: %v", err)
	}
	machine := filepath.Join(work, "AG-000123")
	csrPath := filepath.Join(work, "req.pem")
	chainPath := filepath.Join(work, "chain.pem")

	step := func(name string, args []string, wantCode int, wantOut string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run(args, strings.NewReader(""), &stdout, &stderr); code != wantCode {
			t.Errorf("%s: exit code = %d, want %d (stderr: %s)", name, code, wantCode, stderr.String())
		}
		if wantOut != "" && !strings.Contains(stdout.String()+stderr.String(), wantOut) {
			t.Errorf("%s: stdout = %q, want it to contain %q", name, stdout.String(), wantOut)
		}
	}

	step("no args", nil, 2, "")
	step("help", []string{"help"}, 0, "factory-csr")
	step("unknown", []string{"frob"}, 2, "")
	step("status before anything", []string{"status", "-dir", machine}, 1, "")
	step("csr missing serial", []string{"factory-csr", "-dir", machine}, 2, "")
	step("csr missing EGM ID", []string{"factory-csr", "-dir", machine, "-serial", "AG-000123"}, 1, "-egm-id is required")
	step("factory-csr", []string{"factory-csr", "-dir", machine, "-serial", "AG-000123", "-egm-id", "ACM_000123", "-out", csrPath}, 0, csrPath)
	step("factory-csr again", []string{"factory-csr", "-dir", machine, "-serial", "AG-000123", "-egm-id", "ACM_000123"}, 1, "")
	step("status before install", []string{"status", "-dir", machine}, 0, "not yet installed")

	// The factory CA signs the request.
	data, err := os.ReadFile(csrPath)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(data)
	chain, err := vendorpki.Sign(pki, b.Bytes, vendorpki.SignOptions{Serial: "AG-000123", CommonName: "Phoenix 27", EGMID: "ACM_000123"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := os.WriteFile(chainPath, vendorpki.ChainPEM(chain), 0o644); err != nil {
		t.Fatal(err)
	}

	step("install missing chain", []string{"factory-install", "-dir", machine}, 2, "")
	step("install unreadable root", []string{"factory-install", "-dir", machine, "-chain", chainPath, "-root", filepath.Join(work, "nope")}, 1, "")
	step("factory-install", []string{"factory-install", "-dir", machine, "-chain", chainPath, "-root", vendorpki.RootCertPath(pki)}, 0, "SERIALNUMBER=AG-000123")
	step("factory-install again", []string{"factory-install", "-dir", machine, "-chain", chainPath}, 1, "")
	step("status", []string{"status", "-dir", machine}, 0, "9999-12-31")
	step("status shows no operator identity", []string{"status", "-dir", machine}, 0, "none (run egm enroll)")
	step("enroll missing dir", []string{"enroll"}, 2, "")
	step("enroll before commissioning", []string{"enroll", "-dir", machine}, 1, "")
	step("reenroll missing dir", []string{"reenroll"}, 2, "")
	step("reenroll before enrolling", []string{"reenroll", "-dir", machine}, 1, "")
	step("ram-clear missing dir", []string{"ram-clear"}, 2, "")
	step("ram-clear not a machine", []string{"ram-clear", "-dir", work, "-yes"}, 1, "")
	step("ram-clear declined", []string{"ram-clear", "-dir", machine}, 1, "")
	step("ram-clear", []string{"ram-clear", "-dir", machine, "-yes"}, 0, "back to factory state")
	step("factory identity survives", []string{"status", "-dir", machine}, 0, "9999-12-31")
	step("status missing dir flag", []string{"status"}, 2, "")

	// The machine's own clock.
	step("clock behind", []string{"-clock", "-1d", "status", "-dir", machine}, 0, "NOT YET VALID")
	step("clock shown", []string{"-clock=400d", "status", "-dir", machine}, 0, "(+400d from the real time)")
	step("clock real", []string{"status", "-dir", machine}, 0, "")
	step("clock missing value", []string{"-clock"}, 2, "needs an offset")
	step("clock bad value", []string{"-clock", "soon", "status", "-dir", machine}, 2, "clock offset")
	step("clock without command", []string{"-clock", "1d"}, 2, "")
}
