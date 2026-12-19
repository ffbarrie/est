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
	csrPEM, err := m.FactoryCSR("AG-000777", "TST_"+"AG-000777")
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
	metaA := filepath.Join(work, "casino-a.json")
	metaB := filepath.Join(work, "casino-b.json")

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
		{"issue before init", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-1", "-egm-id", "TST_AG-1"}, 1, ""},
		{"init", []string{"init", "-dir", pki, "-vendor", "Acme Gaming", "-gsa-id", "TST"}, 0, "root.crt"},
		{"init again", []string{"init", "-dir", pki, "-vendor", "Acme Gaming", "-gsa-id", "TST"}, 1, ""},
		{"sign missing flags", []string{"sign", "-dir", pki, "-csr", csrPath}, 2, ""},
		{"sign not a CSR", []string{"sign", "-dir", pki, "-csr", notCSR, "-serial", "AG-000777", "-egm-id", "TST_AG-000777", "-out", chainOut}, 1, ""},
		{"sign serial mismatch", []string{"sign", "-dir", pki, "-csr", csrPath, "-serial", "AG-000778", "-egm-id", "TST_AG-000778", "-out", chainOut}, 1, ""},
		{"sign", []string{"sign", "-dir", pki, "-csr", csrPath, "-serial", "AG-000777", "-egm-id", "TST_AG-000777", "-out", chainOut}, 0, "SERIALNUMBER=AG-000777"},
		{"sign same serial again", []string{"sign", "-dir", pki, "-csr", csrPath, "-serial", "AG-000777", "-egm-id", "TST_AG-000777", "-out", chainOut}, 1, ""},
		{"issue missing serial", []string{"issue", "-dir", pki, "-out", out}, 2, ""},
		{"issue", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-000123", "-egm-id", "TST_AG-000123", "-cn", "Phoenix 27"}, 0, "SERIALNUMBER=AG-000123"},
		{"issue same serial", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-000123", "-egm-id", "TST_AG-000123"}, 1, ""},
		{"bad flag", []string{"issue", "-nope"}, 2, ""},
		{"ship missing flags", []string{"ship", "-dir", pki, "-operator", "casino-a"}, 2, ""},
		{"ship bad attr", []string{"ship", "-dir", pki, "-operator", "casino-a", "-out", metaA, "-serial", "AG-000123", "-attr", "nokey"}, 2, ""},
		{"ship never issued", []string{"ship", "-dir", pki, "-operator", "casino-a", "-out", metaA, "-serial", "AG-404"}, 1, ""},
		{"ship", []string{"ship", "-dir", pki, "-operator", "casino-a", "-out", metaA, "-serial", "AG-000123,AG-000777", "-model", "Phoenix 27", "-attr", "cabinet=upright"}, 0, "Shipped 2"},
		{"ship elsewhere", []string{"ship", "-dir", pki, "-operator", "casino-b", "-out", metaB, "-serial", "AG-000123"}, 1, ""},
		{"unship missing flags", []string{"unship", "-dir", pki}, 2, ""},
		{"unship wrong operator", []string{"unship", "-dir", pki, "-operator", "casino-b", "-out", metaB, "-serial", "AG-000123"}, 1, ""},
		{"unship", []string{"unship", "-dir", pki, "-operator", "casino-a", "-out", metaA, "-serial", "AG-000123"}, 0, "Removed 1"},
		{"ship after transfer", []string{"ship", "-dir", pki, "-operator", "casino-b", "-out", metaB, "-serial", "AG-000123"}, 0, "Shipped 1"},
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
	// After the transfer each casino expects exactly its own machines.
	for path, want := range map[string]string{metaA: "AG-000777", metaB: "AG-000123"} {
		data, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(data), want) || strings.Count(string(data), "serial_number") != 1 {
			t.Errorf("%s = %s (err %v), want only %s", path, data, err, want)
		}
	}
	// The issue shortcut produced a complete machine.
	issued := egm.Open(filepath.Join(out, "AG-000123"))
	if c, err := issued.FactoryCertificate(); err != nil || c == nil || c.Subject.CommonName != "Phoenix 27" {
		t.Errorf("issued machine factory cert = %v, %v", c, err)
	}
}

// TestRun_WithoutGSA: a vendor that doesn't make GSA G2S EGMs needs no GSA
// ID, and signs device CSRs without EGM IDs.
func TestRun_WithoutGSA(t *testing.T) {
	work := t.TempDir()
	pki := filepath.Join(work, "pki")
	m := egm.Open(filepath.Join(work, "K-1"))
	csrPEM, err := m.FactoryCSR("K-1", "TST_K-1") // the simulator's CSR; its subject's serial is what's checked
	if err != nil {
		t.Fatal(err)
	}
	csrPath := filepath.Join(work, "req.pem")
	os.WriteFile(csrPath, csrPEM, 0o644)
	for _, args := range [][]string{
		{"init", "-dir", pki, "-vendor", "Kiosk Co"},
		{"sign", "-dir", pki, "-csr", csrPath, "-serial", "K-1", "-out", filepath.Join(work, "chain.pem")},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
		}
	}
}
