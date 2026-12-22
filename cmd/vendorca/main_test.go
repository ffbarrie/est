package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffbarrie/est/internal/egm"
	"github.com/ffbarrie/est/internal/estclient"
)

func TestRun(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	out := filepath.Join(t.TempDir(), "machines")
	work := t.TempDir()

	// A machine on the line produces its CSR (the egm side of the flow).
	m := egm.Open(filepath.Join(work, "AG-000777"))
	csrPEM, err := egm.FactoryCSR(m, "AG-000777", "TST_"+"AG-000777")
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
		{"ship", []string{"ship", "-dir", pki, "-operator", "casino-a", "-out", metaA, "-serial", "AG-000123,AG-000777", "-model", "Phoenix 27", "-attr", "cabinet=upright"}, 0, "signed, sequence 1, 2 device(s)"},
		{"ship elsewhere", []string{"ship", "-dir", pki, "-operator", "casino-b", "-out", metaB, "-serial", "AG-000123"}, 1, ""},
		{"unship missing flags", []string{"unship", "-dir", pki}, 2, ""},
		{"unship wrong operator", []string{"unship", "-dir", pki, "-operator", "casino-b", "-out", metaB, "-serial", "AG-000123"}, 1, ""},
		{"unship", []string{"unship", "-dir", pki, "-operator", "casino-a", "-out", metaA, "-serial", "AG-000123"}, 0, "signed, sequence 2, 1 device(s)"},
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
		data, err := signedPayload(path)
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
	m := estclient.Open(filepath.Join(work, "K-1")) // a generic device
	csrPEM, err := m.FactoryCSR("K-1", nil)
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

// TestIssue_GenericDevice: without -egm-id, issue makes a generic device.
func TestIssue_GenericDevice(t *testing.T) {
	work := t.TempDir()
	pki, out := filepath.Join(work, "pki"), filepath.Join(work, "devices")
	for _, args := range [][]string{
		{"init", "-dir", pki, "-vendor", "Kiosk Co"},
		{"issue", "-dir", pki, "-out", out, "-serial", "K-1", "-cn", "Cashier Kiosk"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
		}
	}
	d := estclient.Open(filepath.Join(out, "K-1"))
	if c, err := d.FactoryCertificate(); err != nil || c == nil || c.Subject.SerialNumber != "K-1" {
		t.Fatalf("factory cert %v, %v", c, err)
	}
	if cn, ous, err := d.Profile.Identity(d); err != nil || cn != "K-1" || ous != nil {
		t.Errorf("identity %q %v, %v", cn, ous, err)
	}
	if id, _ := d.FactoryFile("egm-id"); id != "" {
		t.Errorf("generic device has an EGM ID %q", id)
	}
}

// signedPayload is the payload of a signed metadata file.
func signedPayload(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var jws struct{ Payload string }
	if err := json.Unmarshal(data, &jws); err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(jws.Payload)
}

func TestMetadataSigner(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init", "-dir", pki, "-vendor", "Acme Gaming"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init: %s", stderr.String())
	}
	if code := run([]string{"metadata-signer", "-dir", pki}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "renew") {
		t.Errorf("second signer without -renew: %d %s", code, stderr.String())
	}
	stdout.Reset()
	if code := run([]string{"metadata-signer", "-dir", pki, "-renew"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Metadata Signer") {
		t.Errorf("renew: %d %s %s", code, stdout.String(), stderr.String())
	}
	if code := run([]string{"metadata-signer"}, &stdout, &stderr); code != 2 {
		t.Errorf("no -dir: %d", code)
	}
}

func TestRevokeAndCRL(t *testing.T) {
	dir := t.TempDir()
	pki := filepath.Join(dir, "pki")
	crl := filepath.Join(dir, "acme-crl.pem")
	var stdout, stderr bytes.Buffer
	run1 := func(args ...string) (int, string) {
		stdout.Reset()
		stderr.Reset()
		code := run(args, &stdout, &stderr)
		return code, stdout.String() + stderr.String()
	}
	if code, out := run1("init", "-dir", pki, "-vendor", "Acme Gaming"); code != 0 {
		t.Fatal(out)
	}
	if code, out := run1("issue", "-dir", pki, "-serial", "AG-1", "-out", filepath.Join(dir, "m1")); code != 0 {
		t.Fatal(out)
	}
	if code, out := run1("crl", "-dir", pki, "-out", crl); code != 0 || !strings.Contains(out, "CRL number 1, 0 revoked") {
		t.Errorf("crl: %d %s", code, out)
	}
	if code, out := run1("revoke", "-dir", pki, "-serial", "AG-1"); code != 0 || !strings.Contains(out, "keyCompromise") || !strings.Contains(out, "vendorca crl") {
		t.Errorf("revoke: %d %s", code, out)
	}
	if code, out := run1("revoke", "-dir", pki, "-serial", "AG-1"); code != 1 || !strings.Contains(out, "already revoked") {
		t.Errorf("revoke again: %d %s", code, out)
	}
	if code, out := run1("crl", "-dir", pki, "-out", crl, "-validity", "48h"); code != 0 || !strings.Contains(out, "CRL number 2, 1 revoked") {
		t.Errorf("crl after revoke: %d %s", code, out)
	}
	for _, args := range [][]string{
		{"revoke", "-dir", pki},
		{"revoke", "-dir", pki, "-serial", "AG-1", "-reason", "whim"},
		{"crl", "-dir", pki},
		{"crl", "-dir", pki, "-out", crl, "-validity", "-1h"},
	} {
		if code, _ := run1(args...); code != 2 {
			t.Errorf("%v: %d, want 2", args, code)
		}
	}
}
