package devices

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// metadataFile is the on-disk JSON shape of one vendor's metadata:
//
//	{
//	  "devices": [
//	    {"serial_number": "AG-000123", "egm_id": "ACM_AG-000123",
//	     "model": "Phoenix 27", "attributes": {"cabinet": "upright"}}
//	  ]
//	}
//
// The top level is an object rather than a bare array so it can grow
// (e.g. a generation timestamp or a vendor signature) without a format
// break. Unknown fields are rejected so a typo doesn't silently drop data.
type metadataFile struct {
	Devices []Device `json:"devices"`
}

// FileRegistry is a Registry backed by one JSON metadata file per vendor.
//
// Each file is reloaded automatically when its modification time or size
// changes, checked on every Lookup, so a vendor's new shipments take
// effect without restarting the server. If a changed file fails to parse,
// the previously loaded records stay in effect and the error is logged:
// a bad drop from a vendor must not lock out that vendor's already-
// registered devices. Replace files atomically (write a temp file, then
// rename) so a half-written file is never observed.
type FileRegistry struct {
	vendors map[string]*vendorFile
}

// Source is where one vendor's metadata comes from, and how to read it.
type Source struct {
	// Path is the vendor's metadata file.
	Path string
	// Profile is the vendor's identity profile: ProfileGeneric (also "")
	// or ProfileGSAG2S.
	Profile string
	// ManufacturerID is the vendor's GSA manufacturer prefix (see
	// ValidManufacturerID), with ProfileGSAG2S only: every EGM ID in the
	// file must start with it.
	ManufacturerID string
}

type vendorFile struct {
	vendorID       string
	path           string
	profile        string
	manufacturerID string

	mu      sync.Mutex
	modTime time.Time
	size    int64
	devices map[string]*Device
}

// NewFileRegistry loads one metadata file per vendor; sources maps vendor
// ID to its source. Every file must load successfully: a missing or
// malformed file at startup is an error, not something to discover on the
// first enrollment attempt. Manufacturer IDs must be valid and distinct,
// which (with every EGM ID starting with its vendor's prefix) keeps EGM
// IDs unique across vendors.
func NewFileRegistry(sources map[string]Source) (*FileRegistry, error) {
	r := &FileRegistry{vendors: make(map[string]*vendorFile, len(sources))}
	prefixes := make(map[string]string, len(sources))
	for vendorID, src := range sources {
		switch src.Profile {
		case "":
			src.Profile = ProfileGeneric
		case ProfileGeneric:
		case ProfileGSAG2S:
			if !ValidManufacturerID(src.ManufacturerID) {
				return nil, fmt.Errorf("devices: vendor %q: GSA manufacturer ID %q must be 3 characters A-Z/0-9", vendorID, src.ManufacturerID)
			}
			if other, dup := prefixes[src.ManufacturerID]; dup {
				return nil, fmt.Errorf("devices: vendors %q and %q share GSA manufacturer ID %q", other, vendorID, src.ManufacturerID)
			}
			prefixes[src.ManufacturerID] = vendorID
		default:
			return nil, fmt.Errorf("devices: vendor %q: unknown identity profile %q", vendorID, src.Profile)
		}
		vf := &vendorFile{vendorID: vendorID, path: src.Path, profile: src.Profile, manufacturerID: src.ManufacturerID}
		if _, err := vf.reloadIfChanged(); err != nil {
			return nil, err
		}
		r.vendors[vendorID] = vf
	}
	return r, nil
}

// Lookup implements Registry.
func (r *FileRegistry) Lookup(ctx context.Context, vendorID, serial string) (*Device, error) {
	vf, ok := r.vendors[vendorID]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownVendor, vendorID)
	}
	return vf.lookup(serial)
}

func (vf *vendorFile) lookup(serial string) (*Device, error) {
	vf.mu.Lock()
	defer vf.mu.Unlock()

	if reloaded, err := vf.reloadIfChangedLocked(); err != nil {
		slog.Error("devices: reload failed, keeping previously loaded metadata",
			"vendor", vf.vendorID, "file", vf.path, "err", err)
	} else if reloaded {
		slog.Info("devices: reloaded metadata", "vendor", vf.vendorID, "file", vf.path, "devices", len(vf.devices))
	}

	d, ok := vf.devices[serial]
	if !ok {
		return nil, ErrUnknownDevice
	}
	// Callers get a copy so they can't mutate the registry's state.
	cp := *d
	if d.Attributes != nil {
		cp.Attributes = make(map[string]string, len(d.Attributes))
		for k, v := range d.Attributes {
			cp.Attributes[k] = v
		}
	}
	return &cp, nil
}

func (vf *vendorFile) reloadIfChanged() (bool, error) {
	vf.mu.Lock()
	defer vf.mu.Unlock()
	return vf.reloadIfChangedLocked()
}

func (vf *vendorFile) reloadIfChangedLocked() (bool, error) {
	info, err := os.Stat(vf.path)
	if err != nil {
		return false, fmt.Errorf("devices: %s metadata: %w", vf.vendorID, err)
	}
	if vf.devices != nil && info.ModTime().Equal(vf.modTime) && info.Size() == vf.size {
		return false, nil
	}

	devices, err := parseMetadataFile(vf.vendorID, vf.profile, vf.manufacturerID, vf.path)
	if err != nil {
		// Record the stat anyway so a broken file is reported once, not on
		// every lookup, until it changes again.
		if vf.devices != nil {
			vf.modTime, vf.size = info.ModTime(), info.Size()
		}
		return false, err
	}
	vf.devices, vf.modTime, vf.size = devices, info.ModTime(), info.Size()
	return true, nil
}

func parseMetadataFile(vendorID, profile, manufacturerID, path string) (map[string]*Device, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("devices: read %s metadata: %w", vendorID, err)
	}
	devices, err := parseMetadata(vendorID, profile, manufacturerID, data)
	if err != nil {
		return nil, fmt.Errorf("devices: %s metadata %s: %w", vendorID, path, err)
	}
	return devices, nil
}

// parseMetadata parses one vendor's metadata file contents. Vendors are
// only semi-trusted, so FuzzParseMetadata exercises this path. Every device
// needs a unique serial number (1-64 printable ASCII characters). With the
// gsa-g2s profile it also needs a valid EGM ID with the vendor's
// manufacturer prefix (and no common_name); with the generic profile an
// optional common_name (1-64 printable ASCII characters) and no egm_id.
// The CN each device would get is unique within the vendor, even after
// case and space folding (FoldName).
func parseMetadata(vendorID, profile, manufacturerID string, data []byte) (map[string]*Device, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var mf metadataFile
	if err := dec.Decode(&mf); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	devices := make(map[string]*Device, len(mf.Devices))
	cns := make(map[string]string, len(mf.Devices)) // folded CN -> serial
	for i := range mf.Devices {
		d := mf.Devices[i]
		if d.SerialNumber == "" {
			return nil, fmt.Errorf("device #%d has no serial_number", i+1)
		}
		if err := checkName("serial_number", d.SerialNumber); err != nil {
			return nil, fmt.Errorf("device #%d: %w", i+1, err)
		}
		if _, dup := devices[d.SerialNumber]; dup {
			return nil, fmt.Errorf("duplicate serial_number %q", d.SerialNumber)
		}
		if profile == ProfileGSAG2S {
			if d.CommonName != "" {
				return nil, fmt.Errorf("device %q: common_name isn't used with the %s profile (the CN is the egm_id)", d.SerialNumber, ProfileGSAG2S)
			}
			if err := CheckEGMID(d.EGMID, manufacturerID); err != nil {
				return nil, fmt.Errorf("device %q: %w", d.SerialNumber, err)
			}
		} else {
			if d.EGMID != "" {
				return nil, fmt.Errorf("device %q: egm_id is only for vendors with the %s identity profile", d.SerialNumber, ProfileGSAG2S)
			}
			if d.CommonName != "" {
				if err := checkName("common_name", d.CommonName); err != nil {
					return nil, fmt.Errorf("device %q: %w", d.SerialNumber, err)
				}
			}
		}
		d.Profile = profile
		// Every device's CN — EGM ID, common_name or serial — is unique
		// within the vendor, also ignoring case and spaces.
		cn, _ := d.Identity()
		folded := FoldName(cn)
		if other, dup := cns[folded]; dup {
			return nil, fmt.Errorf("devices %q and %q would get the same CN (ignoring case and spaces): %q", other, d.SerialNumber, cn)
		}
		cns[folded] = d.SerialNumber
		d.Vendor = vendorID
		devices[d.SerialNumber] = &d
	}
	return devices, nil
}

var _ Registry = (*FileRegistry)(nil)
