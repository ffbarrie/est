package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffbarrie/est/internal/egm"
)

func TestRun(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	out := filepath.Join(t.TempDir(), "machines")
	work := t.TempDir()

	// A machine on the line produces its CSR (the egm side of the flow).
	m := egm.Open(filepath.Join(work, "AG-000777"))
	csrPEM, err := m.FactoryCSR("AG-000777")
	if err != nil {
		t.Fatalf("FactoryCSR: %v", err)
	}
	csrPath := filepath.Join(work, "req.pem")
	if err := os.WriteFile(csrPath, csrPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	notCSR := filepath.Join(work, "not-a-csr.pem")
	if err := os.WriteFile(notCSR, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	chainOut := filepath.Join(work, "chain.pem")

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{"no args", nil, 2, ""},
		{"help", []string{"help"}, 0, "Commands:"},
		{"unknown command", []string{"frob"}, 2, ""},
		{"init missing flags", []string{"init", "-dir", pki}, 2, ""},
		{"issue before init", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-1"}, 1, ""},
		{"init", []string{"init", "-dir", pki, "-vendor", "Acme Gaming"}, 0, "root.crt"},
		{"init again", []string{"init", "-dir", pki, "-vendor", "Acme Gaming"}, 1, ""},
		{"sign missing flags", []string{"sign", "-dir", pki, "-csr", csrPath}, 2, ""},
		{"sign not a CSR", []string{"sign", "-dir", pki, "-csr", notCSR, "-serial", "AG-000777", "-out", chainOut}, 1, ""},
		{"sign serial mismatch", []string{"sign", "-dir", pki, "-csr", csrPath, "-serial", "AG-000778", "-out", chainOut}, 1, ""},
		{"sign", []string{"sign", "-dir", pki, "-csr", csrPath, "-serial", "AG-000777", "-out", chainOut}, 0, "SERIALNUMBER=AG-000777"},
		{"sign same serial again", []string{"sign", "-dir", pki, "-csr", csrPath, "-serial", "AG-000777", "-out", chainOut}, 1, ""},
		{"issue missing serial", []string{"issue", "-dir", pki, "-out", out}, 2, ""},
		{"issue", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-000123", "-cn", "Phoenix 27"}, 0, "SERIALNUMBER=AG-000123"},
		{"issue same serial", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-000123"}, 1, ""},
		{"bad flag", []string{"issue", "-nope"}, 2, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tc.args, &stdout, &stderr); code != tc.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tc.wantCode, stderr.String())
			}
			if tc.wantOut != "" && !strings.Contains(stdout.String(), tc.wantOut) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tc.wantOut)
			}
		})
	}

	// The signed chain installs on the machine that requested it.
	chainPEM, err := os.ReadFile(chainOut)
	if err != nil {
		t.Fatalf("read chain: %v", err)
	}
	if err := m.InstallFactoryCert(chainPEM, readRoot(pki)); err != nil {
		t.Errorf("install signed chain: %v", err)
	}
	// The issue shortcut produced a complete machine.
	issued := egm.Open(filepath.Join(out, "AG-000123"))
	if c, err := issued.FactoryCertificate(); err != nil || c == nil || c.Subject.CommonName != "Phoenix 27" {
		t.Errorf("issued machine factory cert = %v, %v", c, err)
	}
}
