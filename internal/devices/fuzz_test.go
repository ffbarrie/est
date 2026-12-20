package devices

import "testing"

// FuzzParseMetadata: vendors are only semi-trusted, and their metadata
// decides which machines may bootstrap. Whatever parses must be a clean
// record set: every device has a non-empty serial (its map key), the
// vendor is the one whose file it came from, no record can claim a
// different vendor, and every EGM ID is well formed, carries the vendor's
// prefix and is unique even ignoring case and spaces.
func FuzzParseMetadata(f *testing.F) {
	f.Add([]byte(`{"devices": [{"serial_number": "AG-000123", "egm_id": "ACM_AG-000123", "model": "Phoenix 27", "attributes": {"cabinet": "upright"}}]}`))
	f.Add([]byte(`{"devices": [{"serial_number": "A", "egm_id": "ACM_x y"}, {"serial_number": "B", "egm_id": "ACM_X  y"}]}`))
	f.Add([]byte(`{"devices": [{"serial_number": "A", "egm_id": "OTH_1"}]}`))
	f.Add([]byte(`{"devices": []}`))
	f.Add([]byte(`{"devices": [{"serial_number": "A"}, {"serial_number": "A"}]}`))
	f.Add([]byte(`{"devices": [{"serial_number": "A", "vendor": "other"}]}`))
	f.Add([]byte(`{"devices": [{"model": "no serial"}]}`))
	f.Add([]byte(`{"devices": null}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{`))

	f.Add([]byte(`{"devices": [{"serial_number": "K-1", "common_name": "kiosk"}]}`))
	// A trailing space is valid in an EGM ID (GSA: [ -~] after the '_').
	f.Add([]byte(`{"devices": [{"serial_number": "0", "egm_id": "ACM_0 "}]}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, profile := range []string{ProfileGeneric, ProfileGSAG2S} {
			devices, err := parseMetadata("acme", profile, "ACM", data)
			if err != nil {
				if devices != nil {
					t.Fatal("non-nil result returned with an error")
				}
				continue
			}
			folded := map[string]string{}
			for serial, d := range devices {
				if serial == "" || d.SerialNumber != serial {
					t.Fatalf("record keyed %q has serial %q", serial, d.SerialNumber)
				}
				if d.Vendor != "acme" || d.Profile != profile {
					t.Fatalf("record %q claims vendor %q, profile %q", serial, d.Vendor, d.Profile)
				}
				cn, ous := d.Identity()
				if checkName("serial", serial) != nil {
					t.Fatalf("record %q accepted with an invalid serial", serial)
				}
				// Generic CNs follow the name rules; EGM IDs follow GSA's
				// t_uniqueIdentifier32 instead, which allows spaces anywhere
				// after the '_' (checked below).
				if profile == ProfileGeneric && checkName("cn", cn) != nil {
					t.Fatalf("record %q accepted with CN %q", serial, cn)
				}
				if prev, dup := folded[FoldName(cn)]; dup {
					t.Fatalf("records %q and %q would share CN %q", prev, serial, cn)
				}
				folded[FoldName(cn)] = serial
				if profile == ProfileGeneric {
					if d.EGMID != "" || cn == "" || ous != nil {
						t.Fatalf("generic record %q: egm_id %q, identity %q %v", serial, d.EGMID, cn, ous)
					}
					continue
				}
				if err := CheckEGMID(d.EGMID, "ACM"); err != nil {
					t.Fatalf("record %q accepted with %v", serial, err)
				}
				if cn != d.EGMID || len(ous) != 1 || ous[0] != OUG2SEGM {
					t.Fatalf("GSA record %q: identity %q %v", serial, cn, ous)
				}
			}
		}
	})
}
