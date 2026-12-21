package devices

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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

// FuzzVerifySignedMetadata: a signed metadata file is attacker-reachable
// (anyone who can write the file). Whatever VerifySignedMetadata accepts
// must be a payload the vendor's signer actually signed — here, one of the
// seeds — for this operator, with a sequence, from the document signer.
func FuzzVerifySignedMetadata(f *testing.F) {
	root, signer, key := fuzzSigner(f)
	now := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	x5c := []string{base64.StdEncoding.EncodeToString(signer.Raw)}
	signed := map[string]bool{}
	add := func(header, payload string) []byte {
		b64 := base64.RawURLEncoding
		h, p := b64.EncodeToString([]byte(header)), b64.EncodeToString([]byte(payload))
		digest := sha256.Sum256([]byte(h + "." + p))
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			f.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		ps := sha256.Sum256([]byte(payload))
		signed[hex.EncodeToString(ps[:])] = true
		data := []byte(`{"protected":"` + h + `","payload":"` + p + `","signature":"` + b64.EncodeToString(sig) + `"}`)
		f.Add(data)
		return data
	}
	hdr, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": SignedMetadataType, "x5c": x5c})
	valid := add(string(hdr), `{"operator":"dev-casino","sequence":3,"issued_at":"2027-06-01T00:00:00Z","devices":[{"serial_number":"AG-1","egm_id":"ACM_AG-1"}]}`)
	if _, err := VerifySignedMetadata(valid, []*x509.Certificate{root}, "dev-casino", now); err != nil {
		f.Fatalf("the valid seed doesn't verify, so the property would be vacuous: %v", err)
	}
	add(string(hdr), `{"operator":"dev-casino","sequence":4,"issued_at":"2027-06-02T00:00:00Z","devices":[]}`)
	add(string(hdr), `{"operator":"other","sequence":4,"issued_at":"2027-06-02T00:00:00Z","devices":[]}`)
	add(string(hdr), `{"operator":"dev-casino","sequence":0,"issued_at":"2027-06-02T00:00:00Z","devices":[]}`)
	hdr384, _ := json.Marshal(map[string]any{"alg": "ES384", "x5c": x5c})
	add(string(hdr384), `{"operator":"dev-casino","sequence":5,"issued_at":"2027-06-02T00:00:00Z","devices":[]}`)
	f.Add([]byte(`{"protected":"","payload":"","signature":""}`))
	f.Add([]byte(`{"devices":[]}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		sm, err := VerifySignedMetadata(data, []*x509.Certificate{root}, "dev-casino", now)
		if err != nil {
			if sm != nil {
				t.Fatal("result returned with an error")
			}
			return
		}
		if !signed[sm.Digest] {
			t.Fatalf("accepted a payload the signer never signed: digest %s", sm.Digest)
		}
		if sm.Operator != "dev-casino" || sm.Sequence == 0 || sm.IssuedAt.IsZero() || sm.Devices == nil || !sm.Signer.Equal(signer) {
			t.Fatalf("accepted %+v", sm)
		}
		if !isSigned(data) {
			t.Fatal("accepted input that isSigned doesn't recognize, so the registry would read it as a plain list")
		}
	})
}

// fuzzSigner loads the fixed test signer in testdata/signer (fixed keys, so
// saved crashers replay).
func fuzzSigner(f *testing.F) (*x509.Certificate, *x509.Certificate, *ecdsa.PrivateKey) {
	f.Helper()
	load := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("testdata", "signer", name))
		if err != nil {
			f.Fatal(err)
		}
		b, _ := pem.Decode(data)
		if b == nil {
			f.Fatalf("%s: no PEM", name)
		}
		return b.Bytes
	}
	root, err := x509.ParseCertificate(load("root.pem"))
	if err != nil {
		f.Fatal(err)
	}
	signer, err := x509.ParseCertificate(load("signer.pem"))
	if err != nil {
		f.Fatal(err)
	}
	k, err := x509.ParsePKCS8PrivateKey(load("signer.key"))
	if err != nil {
		f.Fatal(err)
	}
	return root, signer, k.(*ecdsa.PrivateKey)
}
