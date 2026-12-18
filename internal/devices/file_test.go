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
		{"serial_number": "AG-000123", "model": "Phoenix 27", "attributes": {"cabinet": "upright"}}
	]}`)
	writeFile(t, other, `{"devices": [{"serial_number": "OT-1"}]}`)

	r, err := NewFileRegistry(map[string]string{"acme": acme, "other": other})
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
	if _, err := r.Lookup(context.Background(), "nobody", "AG-000123"); err == nil || errors.Is(err, ErrUnknownDevice) {
		t.Errorf("unknown-vendor lookup err = %v, want a non-ErrUnknownDevice error", err)
	}
}

func TestFileRegistry_VendorFieldInFileRejected(t *testing.T) {
	// "vendor" is not part of the file format: a vendor must not be able
	// to assert a different manufacturer inside its own metadata.
	path := filepath.Join(t.TempDir(), "acme.json")
	writeFile(t, path, `{"devices": [{"serial_number": "AG-1", "vendor": "other"}]}`)
	if _, err := NewFileRegistry(map[string]string{"acme": path}); err == nil {
		t.Fatal("expected error for unknown field \"vendor\", got nil")
	}
}

func TestNewFileRegistry_Errors(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"malformed JSON":     `{"devices": [`,
		"missing serial":     `{"devices": [{"model": "X"}]}`,
		"duplicate serial":   `{"devices": [{"serial_number": "A"}, {"serial_number": "A"}]}`,
		"unknown top field":  `{"device": []}`,
		"trailing structure": `[]`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
			writeFile(t, path, content)
			if _, err := NewFileRegistry(map[string]string{"acme": path}); err == nil {
				t.Errorf("expected error, got nil")
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		if _, err := NewFileRegistry(map[string]string{"acme": filepath.Join(dir, "nope.json")}); err == nil {
			t.Error("expected error, got nil")
		}
	})
}

func TestFileRegistry_ReloadsOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acme.json")
	writeFile(t, path, `{"devices": [{"serial_number": "AG-1"}]}`)
	r, err := NewFileRegistry(map[string]string{"acme": path})
	if err != nil {
		t.Fatalf("NewFileRegistry: %v", err)
	}
	if _, err := r.Lookup(context.Background(), "acme", "AG-2"); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("before reload: err = %v, want ErrUnknownDevice", err)
	}

	touchLater(t, path, `{"devices": [{"serial_number": "AG-1"}, {"serial_number": "AG-2"}]}`)
	if _, err := r.Lookup(context.Background(), "acme", "AG-2"); err != nil {
		t.Fatalf("after reload: %v", err)
	}
}

func TestFileRegistry_BadReloadKeepsPreviousRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acme.json")
	writeFile(t, path, `{"devices": [{"serial_number": "AG-1"}]}`)
	r, err := NewFileRegistry(map[string]string{"acme": path})
	if err != nil {
		t.Fatalf("NewFileRegistry: %v", err)
	}

	touchLater(t, path, `{"devices": [ this is not json`)
	if _, err := r.Lookup(context.Background(), "acme", "AG-1"); err != nil {
		t.Fatalf("after bad reload: %v (previous records should stay in effect)", err)
	}

	// A subsequent good file is picked up again.
	later := time.Now().Add(2 * time.Minute)
	writeFile(t, path, `{"devices": [{"serial_number": "AG-9"}]}`)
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
	writeFile(t, path, `{"devices": [{"serial_number": "AG-1", "model": "M"}]}`)
	r, err := NewFileRegistry(map[string]string{"acme": path})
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
