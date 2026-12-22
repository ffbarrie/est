package devices

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// touchLater writes content and bumps the mtime forward, so the change is
// detected even on filesystems with coarse timestamp granularity.
func touchLater(t *testing.T, path, content string) {
	t.Helper()
	writeFile(t, path, content)
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}

func TestFileRegistry_Lookup(t *testing.T) {
	dir := t.TempDir()
	acme := filepath.Join(dir, "acme.json")
	other := filepath.Join(dir, "other.json")
	writeFile(t, acme, `{"devices": [
		{"serial_number": "AG-000123", "egm_id": "ACM_AG-000123", "model": "Phoenix 27", "attributes": {"cabinet": "upright"}}
	]}`)
	writeFile(t, other, `{"devices": [{"serial_number": "OT-1", "egm_id": "OTH_OT-1"}]}`)

	r, err := NewFileRegistry(map[string]Source{"acme": {Path: acme, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}, "other": {Path: other, Profile: ProfileGSAG2S, ManufacturerID: "OTH"}})
	if d, err := r.Lookup(context.Background(), "acme", "AG-000123"); err == nil {
		if cn, ous := d.Identity(); cn != "ACM_AG-000123" || len(ous) != 1 || ous[0] != OUG2SEGM {
			t.Errorf("GSA identity %q %v", cn, ous)
		}
	}
	if err != nil {
		t.Fatalf("NewFileRegistry: %v", err)
	}

	d, err := r.Lookup(context.Background(), "acme", "AG-000123")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if d.Vendor != "acme" || d.Model != "Phoenix 27" || d.Attributes["cabinet"] != "upright" {
		t.Errorf("device = %+v", d)
	}

	// A serial registered by one vendor is unknown under another: the
	// manufacturer is implicit in whose metadata the record arrived in.
	if _, err := r.Lookup(context.Background(), "other", "AG-000123"); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("cross-vendor lookup err = %v, want ErrUnknownDevice", err)
	}
	if _, err := r.Lookup(context.Background(), "acme", "ag-000123"); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("case-different lookup err = %v, want ErrUnknownDevice (exact match)", err)
	}
	if _, err := r.Lookup(context.Background(), "nobody", "AG-000123"); !errors.Is(err, ErrUnknownVendor) || errors.Is(err, ErrUnknownDevice) {
		t.Errorf("unknown-vendor lookup err = %v, want ErrUnknownVendor", err)
	}
}

func TestFileRegistry_VendorFieldInFileRejected(t *testing.T) {
	// "vendor" is not part of the file format: a vendor must not be able
	// to assert a different manufacturer inside its own metadata.
	path := filepath.Join(t.TempDir(), "acme.json")
	writeFile(t, path, `{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_AG-1", "vendor": "other"}]}`)
	if _, err := NewFileRegistry(map[string]Source{"acme": {Path: path, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}}); err == nil {
		t.Fatal("expected error for unknown field \"vendor\", got nil")
	}
}

func TestNewFileRegistry_ManufacturerIDs(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	writeFile(t, a, `{"devices": []}`)
	writeFile(t, b, `{"devices": []}`)
	for name, src := range map[string]map[string]Source{
		"invalid prefix": {"acme": {Path: a, Profile: ProfileGSAG2S, ManufacturerID: "AC"}},
		"lowercase":      {"acme": {Path: a, Profile: ProfileGSAG2S, ManufacturerID: "acm"}},
		"shared prefix":  {"acme": {Path: a, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}, "other": {Path: b, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}},
	} {
		if _, err := NewFileRegistry(src); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestFileRegistry_GenericProfile: without the GSA profile a record may name
// the CN its device gets (default: the serial), and egm_id is refused.
func TestFileRegistry_GenericProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kiosk.json")
	writeFile(t, path, `{"devices": [{"serial_number": "K-1"}, {"serial_number": "K-2", "common_name": "kiosk-2.casino.test"}]}`)
	r, err := NewFileRegistry(map[string]Source{"kio": {Path: path}})
	if err != nil {
		t.Fatal(err)
	}
	for serial, want := range map[string]string{"K-1": "K-1", "K-2": "kiosk-2.casino.test"} {
		d, err := r.Lookup(context.Background(), "kio", serial)
		if err != nil {
			t.Fatal(err)
		}
		if cn, ous := d.Identity(); cn != want || ous != nil || d.Profile != ProfileGeneric {
			t.Errorf("%s: identity %q %v, profile %q", serial, cn, ous, d.Profile)
		}
	}
	writeFile(t, path, `{"devices": [{"serial_number": "K-1", "egm_id": "ACM_1"}]}`)
	if _, err := NewFileRegistry(map[string]Source{"kio": {Path: path}}); err == nil {
		t.Error("egm_id accepted for a generic vendor")
	}
	if _, err := NewFileRegistry(map[string]Source{"kio": {Path: path, Profile: "gsa"}}); err == nil {
		t.Error("unknown profile accepted")
	}
	writeFile(t, path, `{"devices": [{"serial_number": "K-1", "egm_id": "ACM_1", "common_name": "x"}]}`)
	if _, err := NewFileRegistry(map[string]Source{"acme": {Path: path, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}}); err == nil {
		t.Error("common_name accepted for a gsa-g2s vendor")
	}
}

// TestParseMetadata_NameRules: serials and common_names go into operator
// certificate subjects, so they're 1-64 printable ASCII characters without
// leading or trailing spaces, and the CN each device would get (common_name,
// serial or EGM ID) is unique within the vendor, also ignoring case and
// spaces.
func TestParseMetadata_NameRules(t *testing.T) {
	long := strings.Repeat("x", MaxNameLength)
	ok := map[string]string{
		"64-character common_name":     `[{"serial_number": "K-1", "common_name": "` + long + `"}]`,
		"64-character serial":          `[{"serial_number": "` + long + `"}]`,
		"inner spaces and punctuation": `[{"serial_number": "K-1", "common_name": "Kiosk 1 (east) #2"}]`,
		"distinct CNs":                 `[{"serial_number": "K-1"}, {"serial_number": "K-2", "common_name": "K-3"}, {"serial_number": "K-3", "common_name": "K-1x"}]`,
	}
	for name, devs := range ok {
		if _, err := parseMetadata("kio", ProfileGeneric, "", []byte(`{"devices": `+devs+`}`)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]string{
		"65-character common_name":            `[{"serial_number": "K-1", "common_name": "` + long + `x"}]`,
		"65-character serial":                 `[{"serial_number": "` + long + `x"}]`,
		"control character":                   `[{"serial_number": "K-1", "common_name": "kiosk\u0000"}]`,
		"newline in serial":                   `[{"serial_number": "K-1\n"}]`,
		"non-ASCII (look-alike)":              `[{"serial_number": "K-1", "common_name": "kiоsk"}]`,
		"leading space":                       `[{"serial_number": "K-1", "common_name": " kiosk"}]`,
		"trailing space":                      `[{"serial_number": "K-1 "}]`,
		"same common_name":                    `[{"serial_number": "K-1", "common_name": "kiosk"}, {"serial_number": "K-2", "common_name": "kiosk"}]`,
		"common_name differing in case":       `[{"serial_number": "K-1", "common_name": "Kiosk"}, {"serial_number": "K-2", "common_name": "kiosk"}]`,
		"common_name equal to another serial": `[{"serial_number": "K-1"}, {"serial_number": "K-2", "common_name": "k-1"}]`,
		"serials differing in case":           `[{"serial_number": "k-1"}, {"serial_number": "K-1"}]`,
		"spaces collapse":                     `[{"serial_number": "K-1", "common_name": "a  b"}, {"serial_number": "K-2", "common_name": "a b"}]`,
	}
	for name, devs := range bad {
		if _, err := parseMetadata("kio", ProfileGeneric, "", []byte(`{"devices": `+devs+`}`)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// EGM IDs follow GSA's pattern, not the generic name rules: spaces are
	// allowed anywhere after the '_', and uniqueness ignores them.
	if _, err := parseMetadata("acme", ProfileGSAG2S, "ACM", []byte(`{"devices": [{"serial_number": "0", "egm_id": "ACM_0 "}]}`)); err != nil {
		t.Errorf("EGM ID with a trailing space: %v", err)
	}
	if _, err := parseMetadata("acme", ProfileGSAG2S, "ACM", []byte(`{"devices": [{"serial_number": "0", "egm_id": "ACM_0 "}, {"serial_number": "1", "egm_id": "ACM_0"}]}`)); err == nil {
		t.Error("EGM IDs differing only in a trailing space accepted")
	}
	// Serials are checked with the GSA profile too.
	if _, err := parseMetadata("acme", ProfileGSAG2S, "ACM", []byte(`{"devices": [{"serial_number": "`+long+`x", "egm_id": "ACM_1"}]}`)); err == nil {
		t.Error("gsa-g2s: 65-character serial accepted")
	}
}

// TestDeviceIdentity: the profile alone decides the identity; a stray EGM ID
// never gives a generic device a GSA role.
func TestDeviceIdentity(t *testing.T) {
	for _, tc := range []struct {
		dev    Device
		cn, ou string
	}{
		{Device{SerialNumber: "K-1"}, "K-1", ""},
		{Device{SerialNumber: "K-1", Profile: ProfileGeneric, CommonName: "k1", EGMID: "ACM_1"}, "k1", ""},
		{Device{SerialNumber: "K-1", Profile: ProfileGeneric, EGMID: "ACM_1"}, "K-1", ""},
		{Device{SerialNumber: "K-1", Profile: ProfileGSAG2S, EGMID: "ACM_1"}, "ACM_1", OUG2SEGM},
	} {
		cn, ous := tc.dev.Identity()
		if cn != tc.cn || strings.Join(ous, ",") != tc.ou {
			t.Errorf("%+v: identity %q %v, want %q %q", tc.dev, cn, ous, tc.cn, tc.ou)
		}
	}
}

func TestCheckEGMID(t *testing.T) {
	for _, ok := range []string{"ACM_1", "ACM_ leading space", "ACM_00:1A:2B:3C:4D:5E", "ACM_a=b,c+\"d\"", "ACM_1234567890123456789012345678"} {
		if err := CheckEGMID(ok, "ACM"); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	if FoldName(" ACM_A  b ") != FoldName("acm_a b") || FoldName("ACM_ A") == FoldName("ACM_A") {
		t.Error("folding")
	}
}

func TestNewFileRegistry_Errors(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"malformed JSON":                        `{"devices": [`,
		"missing serial":                        `{"devices": [{"model": "X"}]}`,
		"missing egm_id":                        `{"devices": [{"serial_number": "A"}]}`,
		"other vendor prefix":                   `{"devices": [{"serial_number": "A", "egm_id": "OTH_A"}]}`,
		"no underscore":                         `{"devices": [{"serial_number": "A", "egm_id": "ACM-A"}]}`,
		"lowercase prefix":                      `{"devices": [{"serial_number": "A", "egm_id": "acm_A"}]}`,
		"suffix too long":                       `{"devices": [{"serial_number": "A", "egm_id": "ACM_12345678901234567890123456789"}]}`,
		"non-ASCII suffix":                      `{"devices": [{"serial_number": "A", "egm_id": "ACM_caf\u00e9"}]}`,
		"duplicate egm_id":                      `{"devices": [{"serial_number": "A", "egm_id": "ACM_1"}, {"serial_number": "B", "egm_id": "ACM_1"}]}`,
		"egm_id equal ignoring case and spaces": `{"devices": [{"serial_number": "A", "egm_id": "ACM_x  y"}, {"serial_number": "B", "egm_id": "ACM_X y "}]}`,
		"duplicate serial":                      `{"devices": [{"serial_number": "A", "egm_id": "ACM_A"}, {"serial_number": "A", "egm_id": "ACM_A"}]}`,
		"unknown top field":                     `{"device": []}`,
		"trailing structure":                    `[]`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
			writeFile(t, path, content)
			if _, err := NewFileRegistry(map[string]Source{"acme": {Path: path, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}}); err == nil {
				t.Errorf("expected error, got nil")
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		if _, err := NewFileRegistry(map[string]Source{"acme": {Path: filepath.Join(dir, "nope.json"), Profile: ProfileGSAG2S, ManufacturerID: "ACM"}}); err == nil {
			t.Error("expected error, got nil")
		}
	})
}

func TestFileRegistry_ReloadsOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acme.json")
	writeFile(t, path, `{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_AG-1"}]}`)
	r, err := NewFileRegistry(map[string]Source{"acme": {Path: path, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}})
	if err != nil {
		t.Fatalf("NewFileRegistry: %v", err)
	}
	if _, err := r.Lookup(context.Background(), "acme", "AG-2"); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("before reload: err = %v, want ErrUnknownDevice", err)
	}

	touchLater(t, path, `{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_AG-1"}, {"serial_number": "AG-2", "egm_id": "ACM_AG-2"}]}`)
	if _, err := r.Lookup(context.Background(), "acme", "AG-2"); err != nil {
		t.Fatalf("after reload: %v", err)
	}
}

func TestFileRegistry_BadReloadKeepsPreviousRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acme.json")
	writeFile(t, path, `{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_AG-1"}]}`)
	r, err := NewFileRegistry(map[string]Source{"acme": {Path: path, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}})
	if err != nil {
		t.Fatalf("NewFileRegistry: %v", err)
	}

	touchLater(t, path, `{"devices": [ this is not json`)
	if _, err := r.Lookup(context.Background(), "acme", "AG-1"); err != nil {
		t.Fatalf("after bad reload: %v (previous records should stay in effect)", err)
	}

	// A subsequent good file is picked up again.
	later := time.Now().Add(2 * time.Minute)
	writeFile(t, path, `{"devices": [{"serial_number": "AG-9", "egm_id": "ACM_AG-9"}]}`)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	if _, err := r.Lookup(context.Background(), "acme", "AG-9"); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	if _, err := r.Lookup(context.Background(), "acme", "AG-1"); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("AG-1 after recovery: err = %v, want ErrUnknownDevice (removed from file)", err)
	}
}

func TestFileRegistry_LookupReturnsCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acme.json")
	writeFile(t, path, `{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_AG-1", "model": "M"}]}`)
	r, err := NewFileRegistry(map[string]Source{"acme": {Path: path, Profile: ProfileGSAG2S, ManufacturerID: "ACM"}})
	if err != nil {
		t.Fatalf("NewFileRegistry: %v", err)
	}
	d, _ := r.Lookup(context.Background(), "acme", "AG-1")
	d.Model = "mutated"
	d2, _ := r.Lookup(context.Background(), "acme", "AG-1")
	if d2.Model != "M" {
		t.Errorf("registry state mutated through returned pointer: Model = %q", d2.Model)
	}
}
