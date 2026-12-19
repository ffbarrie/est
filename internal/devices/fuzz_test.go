package devices

import "testing"

// FuzzParseMetadata: vendors are only semi-trusted, and their metadata
// decides which machines may bootstrap. Whatever parses must be a clean
// record set: every device has a non-empty serial (its map key), the
// vendor is the one whose file it came from, and no record can claim a
// different vendor.
func FuzzParseMetadata(f *testing.F) {
	f.Add([]byte(`{"devices": [{"serial_number": "AG-000123", "model": "Phoenix 27", "attributes": {"cabinet": "upright"}}]}`))
	f.Add([]byte(`{"devices": []}`))
	f.Add([]byte(`{"devices": [{"serial_number": "A"}, {"serial_number": "A"}]}`))
	f.Add([]byte(`{"devices": [{"serial_number": "A", "vendor": "other"}]}`))
	f.Add([]byte(`{"devices": [{"model": "no serial"}]}`))
	f.Add([]byte(`{"devices": null}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{`))

	f.Fuzz(func(t *testing.T, data []byte) {
		devices, err := parseMetadata("acme", data)
		if err != nil {
			if devices != nil {
				t.Fatal("non-nil result returned with an error")
			}
			return
		}
		for serial, d := range devices {
			if serial == "" || d.SerialNumber != serial {
				t.Fatalf("record keyed %q has serial %q", serial, d.SerialNumber)
			}
			if d.Vendor != "acme" {
				t.Fatalf("record %q claims vendor %q", serial, d.Vendor)
			}
		}
	})
}
