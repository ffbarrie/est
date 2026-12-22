package vendorpki

import (
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// issueSerials signs a factory certificate for each serial, so they count
// as this factory's machines.
func issueSerials(t *testing.T, pki string, serials ...string) {
	t.Helper()
	for _, s := range serials {
		if _, err := Sign(pki, deviceCSR(t, newP256(t), pkix.Name{SerialNumber: s}), SignOptions{EGMID: "ACM_" + s, Serial: s}); err != nil {
			t.Fatalf("Sign %s: %v", s, err)
		}
	}
}

func readMeta(t *testing.T, path string) map[string]ShippedDevice {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var list []ShippedDevice
	if isSignedMetadata(raw) {
		p, err := readSignedMetadata(raw)
		if err != nil {
			t.Fatalf("readSignedMetadata: %v", err)
		}
		list = p.Devices
	} else {
		var mf metadataFile
		if err := json.Unmarshal(raw, &mf); err != nil {
			t.Fatal(err)
		}
		list = mf.Devices
	}
	out := map[string]ShippedDevice{}
	for _, d := range list {
		out[d.SerialNumber] = d
	}
	return out
}

// devicesJSON is the "devices" document of a metadata file: the file
// itself if plain, the signed payload if signed.
func devicesJSON(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !isSignedMetadata(raw) {
		return raw
	}
	var jws jwsFlattened
	if err := json.Unmarshal(raw, &jws); err != nil {
		t.Fatal(err)
	}
	p, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestShip_WritesOperatorMetadata(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1", "AG-2", "AG-3")
	meta := filepath.Join(t.TempDir(), "casino-a", "acme-devices.json")

	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"AG-2", "AG-1"},
		Model: "Phoenix 27", Attributes: map[string]string{"cabinet": "upright"}}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"AG-3"}, Model: "Phoenix 32"}); err != nil {
		t.Fatalf("second Ship: %v", err)
	}

	got := readMeta(t, meta)
	if len(got) != 3 || got["AG-1"].Model != "Phoenix 27" || got["AG-1"].Attributes["cabinet"] != "upright" || got["AG-3"].Model != "Phoenix 32" {
		t.Errorf("metadata = %+v", got)
	}

	// Exact on-disk shape: the file estd reads as device_metadata_file —
	// a "devices" array, sorted by serial, no vendor field, no extras.
	raw := devicesJSON(t, meta)
	var shape struct {
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(shape.Devices) != 3 || shape.Devices[0]["serial_number"] != "AG-1" || shape.Devices[2]["serial_number"] != "AG-3" {
		t.Errorf("devices not sorted by serial: %s", raw)
	}
	for _, d := range shape.Devices {
		// Each record carries the EGM ID assigned at the factory, which
		// estd requires as the machine's operator certificate CN.
		if d["egm_id"] != "ACM_"+d["serial_number"].(string) {
			t.Errorf("egm_id %v for %v", d["egm_id"], d["serial_number"])
		}
		for k := range d {
			if k != "serial_number" && k != "egm_id" && k != "model" && k != "attributes" {
				t.Errorf("unexpected field %q in %s", k, raw)
			}
		}
	}
	if info, _ := os.Stat(meta); info.Mode().Perm() != 0o644 {
		t.Errorf("metadata file mode = %v, want 0644 (readable by estd)", info.Mode().Perm())
	}

	// Re-shipping to the same operator updates the record.
	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"AG-1"}, Model: "Phoenix 27 Deluxe"}); err != nil {
		t.Fatalf("re-ship: %v", err)
	}
	if got := readMeta(t, meta); got["AG-1"].Model != "Phoenix 27 Deluxe" || got["AG-1"].Attributes != nil || len(got) != 3 {
		t.Errorf("after re-ship: %+v", got)
	}
}

func TestShip_KeepsOtherRecords(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1")
	meta := filepath.Join(t.TempDir(), "acme-devices.json")
	if err := os.WriteFile(meta, []byte(`{"devices": [{"serial_number": "LEGACY-9", "model": "Old"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"AG-1"}}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	if got := readMeta(t, meta); got["LEGACY-9"].Model != "Old" || len(got) != 2 {
		t.Errorf("existing record lost: %+v", got)
	}
}

func TestShip_Refusals(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1", "AG-2")
	dir := t.TempDir()
	metaA := filepath.Join(dir, "a.json")
	metaB := filepath.Join(dir, "b.json")
	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"AG-1"}}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"devices": [{"serial_number": "X", "vendor": "other"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		opts    ShipOptions
		wantErr error
	}{
		{"never issued", ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"AG-999"}}, ErrNotIssued},
		{"shipped elsewhere", ShipOptions{Operator: "casino-b", MetadataFile: metaB, Serials: []string{"AG-1"}}, ErrShippedElsewhere},
		{"one bad serial spoils the batch", ShipOptions{Operator: "casino-b", MetadataFile: metaB, Serials: []string{"AG-2", "AG-1"}}, ErrShippedElsewhere},
		{"duplicate in batch", ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"AG-2", "AG-2"}}, nil},
		{"no serials", ShipOptions{Operator: "casino-a", MetadataFile: metaA}, nil},
		{"bad operator", ShipOptions{Operator: "../x", MetadataFile: metaA, Serials: []string{"AG-2"}}, nil},
		{"no metadata file", ShipOptions{Operator: "casino-a", Serials: []string{"AG-2"}}, nil},
		{"invalid serial", ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"a b"}}, nil},
		{"malformed existing file", ShipOptions{Operator: "casino-a", MetadataFile: bad, Serials: []string{"AG-2"}}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Ship(pki, tc.opts)
			if err == nil || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
	// Refused shipments changed nothing.
	if _, err := os.Stat(metaB); !os.IsNotExist(err) {
		t.Error("refused shipment created casino-b's file")
	}
	if got := readMeta(t, metaA); len(got) != 1 {
		t.Errorf("casino-a file changed: %+v", got)
	}
	if _, err := Ship(t.TempDir(), ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"AG-1"}}); err == nil {
		t.Error("Ship without a PKI: expected error")
	}
}

// TestTransfer moves a machine from one casino to another.
func TestTransfer(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1", "AG-2")
	dir := t.TempDir()
	metaA, metaB := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"AG-1", "AG-2"}}); err != nil {
		t.Fatalf("Ship: %v", err)
	}

	if _, err := Unship(pki, "casino-b", metaB, []string{"AG-1"}); !errors.Is(err, ErrNotShipped) {
		t.Errorf("unship from wrong operator err = %v, want ErrNotShipped", err)
	}
	if _, err := Unship(pki, "casino-a", metaA, []string{"AG-1"}); err != nil {
		t.Fatalf("Unship: %v", err)
	}
	if got := readMeta(t, metaA); len(got) != 1 || got["AG-2"].SerialNumber == "" {
		t.Errorf("casino-a after unship = %+v, want only AG-2", got)
	}
	if _, err := Unship(pki, "casino-a", metaA, []string{"AG-1"}); !errors.Is(err, ErrNotShipped) {
		t.Errorf("second unship err = %v, want ErrNotShipped", err)
	}
	if _, err := Ship(pki, ShipOptions{Operator: "casino-b", MetadataFile: metaB, Serials: []string{"AG-1"}}); err != nil {
		t.Fatalf("ship to casino-b after unship: %v", err)
	}
	if got := readMeta(t, metaB); len(got) != 1 {
		t.Errorf("casino-b = %+v", got)
	}

	// The ledger records where each machine is.
	ledger, err := readLedger(pki)
	if err != nil {
		t.Fatalf("readLedger: %v", err)
	}
	if ledger["AG-1"].Operator != "casino-b" || ledger["AG-2"].Operator != "casino-a" {
		t.Errorf("ledger = %+v", ledger)
	}

	for name, call := range map[string]func() error{
		"no serials":   func() error { _, err := Unship(pki, "casino-a", metaA, nil); return err },
		"bad operator": func() error { _, err := Unship(pki, "a/b", metaA, []string{"AG-2"}); return err },
		"no PKI":       func() error { _, err := Unship(t.TempDir(), "casino-a", metaA, []string{"AG-2"}); return err },
	} {
		if err := call(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

// TestShip_WithoutEGMID: a device signed without an EGM ID ships without
// one, so a generic estd vendor accepts its metadata.
func TestShip_WithoutEGMID(t *testing.T) {
	pki := initPKI(t)
	if _, err := Sign(pki, deviceCSR(t, newP256(t), pkix.Name{SerialNumber: "K-1"}), SignOptions{Serial: "K-1"}); err != nil {
		t.Fatal(err)
	}
	meta := filepath.Join(t.TempDir(), "devices.json")
	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"K-1"}}); err != nil {
		t.Fatal(err)
	}
	raw := devicesJSON(t, meta)
	if strings.Contains(string(raw), "egm_id") {
		t.Errorf("egm_id written for a device without one: %s", raw)
	}
}
