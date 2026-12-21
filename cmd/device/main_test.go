package main

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffbarrie/est/internal/estclient"
	"github.com/ffbarrie/est/internal/vendorpki"
)

// TestFactoryFloor runs a generic device's side of the production line
// through the CLI, with a vendor without GSA IDs signing in between.
func TestFactoryFloor(t *testing.T) {
	work := t.TempDir()
	pki := filepath.Join(work, "pki")
	if err := vendorpki.Init(pki, "Kiosk Co", ""); err != nil {
		t.Fatalf("Init: %v", err)
	}
	dev := filepath.Join(work, "K-1")
	csrPath, chainPath := filepath.Join(work, "req.pem"), filepath.Join(work, "chain.pem")

	step := func(name string, args []string, wantCode int, wantOut string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run(args, strings.NewReader(""), &stdout, &stderr); code != wantCode {
			t.Errorf("%s: exit code = %d, want %d (stderr: %s)", name, code, wantCode, stderr.String())
		}
		if wantOut != "" && !strings.Contains(stdout.String()+stderr.String(), wantOut) {
			t.Errorf("%s: output = %q, want it to contain %q", name, stdout.String()+stderr.String(), wantOut)
		}
		return stdout.String()
	}

	step("help", []string{"help"}, 0, "device simulates a networked device")
	step("unknown", []string{"frob"}, 2, "device: unknown command")
	step("csr missing serial", []string{"factory-csr", "-dir", dev}, 2, "-dir and -serial are required")
	step("csr bad common name", []string{"factory-csr", "-dir", dev, "-serial", "K-1", "-cn", " lead"}, 1, "invalid common name")
	step("factory-csr", []string{"factory-csr", "-dir", dev, "-serial", "K-1", "-cn", "kiosk-1.floor", "-out", csrPath}, 0, csrPath)
	step("status before install", []string{"status", "-dir", dev}, 0, `common name:       "kiosk-1.floor"`)

	data, _ := os.ReadFile(csrPath)
	b, _ := pem.Decode(data)
	chain, err := vendorpki.Sign(pki, b.Bytes, vendorpki.SignOptions{Serial: "K-1", CommonName: "Cashier Kiosk"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	os.WriteFile(chainPath, vendorpki.ChainPEM(chain), 0o644)
	step("factory-install", []string{"factory-install", "-dir", dev, "-chain", chainPath, "-root", vendorpki.RootCertPath(pki)}, 0, "SERIALNUMBER=K-1")
	out := step("status", []string{"status", "-dir", dev}, 0, "Device K-1")
	if strings.Contains(out, "EGM ID") || !strings.Contains(out, "none (run device enroll)") {
		t.Errorf("status:\n%s", out)
	}
	step("enroll before commissioning", []string{"enroll", "-dir", dev}, 1, "")
	step("ram-clear", []string{"ram-clear", "-dir", dev, "-yes"}, 0, "Re-commission with device cacerts, then device enroll")

	// The device is a generic one: it asks for CN = its common name.
	d := estclient.Open(dev)
	if cn, ous, err := d.Profile.Identity(d); err != nil || cn != "kiosk-1.floor" || ous != nil {
		t.Errorf("identity %q %v, %v", cn, ous, err)
	}
}

// TestSerialAsCommonName: without -cn the device asks for CN = its serial.
func TestSerialAsCommonName(t *testing.T) {
	dev := filepath.Join(t.TempDir(), "K-2")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"factory-csr", "-dir", dev, "-serial", "K-2"}, nil, &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	d := estclient.Open(dev)
	if cn, _, err := d.Profile.Identity(d); err != nil || cn != "K-2" {
		t.Errorf("CN %q, %v", cn, err)
	}
	stdout.Reset()
	run([]string{"status", "-dir", dev}, nil, &stdout, &stderr)
	if !strings.Contains(stdout.String(), "(the serial number)") {
		t.Errorf("status:\n%s", stdout.String())
	}
}
