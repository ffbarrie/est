package devices

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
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

	// Anchors are the vendor's trust anchors, which a signed metadata
	// file's signer must chain to (see VerifySignedMetadata).
	Anchors []*x509.Certificate
	// RequireSigned refuses a plain (unsigned) metadata file. A signed
	// file is verified whether or not this is set.
	RequireSigned bool
	// Operator is who estd is: a signed file must name it.
	Operator string
	// Sequences remembers the highest sequence accepted per vendor, so an
	// older signed list put back in place is refused, also across
	// restarts; and, for CRLPath, the highest CRL number per issuer. Nil:
	// not checked (read-only tools).
	Sequences SequenceStore

	// CRLPath, if set, is the vendor's factory CRL file (see
	// ParseFactoryCRLs), verified against Anchors and reloaded when it
	// changes.
	CRLPath string
}

// SequenceStore persists, per vendor, the sequence and payload digest of
// the newest signed metadata file accepted. *store.FileStore implements it.
type SequenceStore interface {
	// MetadataSequence returns 0, "" if none was recorded.
	MetadataSequence(ctx context.Context, vendorID string) (seq uint64, digest string, err error)
	SetMetadataSequence(ctx context.Context, vendorID string, seq uint64, digest string) error
}

// ErrMetadataRollback means a signed metadata file is older than one
// already accepted, or has the same sequence with different content.
var ErrMetadataRollback = errors.New("devices: signed metadata replays or rolls back an accepted list")

type vendorFile struct {
	vendorID       string
	path           string
	profile        string
	manufacturerID string
	src            Source
	sequence       uint64 // of the loaded signed file; 0 if plain

	crlMu      sync.Mutex
	crls       *FactoryCRLs // nil until loaded, or with no CRLPath
	crlLoaded  bool
	crlModTime time.Time
	crlSize    int64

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
		if src.CRLPath != "" && len(src.Anchors) == 0 {
			return nil, fmt.Errorf("devices: vendor %q: a CRL file needs the vendor's trust anchors to verify it", vendorID)
		}
		if src.RequireSigned && len(src.Anchors) == 0 {
			return nil, fmt.Errorf("devices: vendor %q: signed metadata required but no trust anchors given", vendorID)
		}
		vf := &vendorFile{vendorID: vendorID, path: src.Path, profile: src.Profile, manufacturerID: src.ManufacturerID, src: src}
		if _, err := vf.reloadIfChanged(); err != nil {
			return nil, err
		}
		if _, err := vf.reloadCRLsIfChanged(); err != nil {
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
		slog.Info("devices: reloaded metadata", "vendor", vf.vendorID, "file", vf.path, "devices", len(vf.devices), "signed_sequence", vf.sequence)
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

	devices, seq, err := vf.load()
	if err != nil {
		// Record the stat anyway so a broken file is reported once, not on
		// every lookup, until it changes again.
		if vf.devices != nil {
			vf.modTime, vf.size = info.ModTime(), info.Size()
		}
		return false, err
	}
	vf.devices, vf.sequence, vf.modTime, vf.size = devices, seq, info.ModTime(), info.Size()
	return true, nil
}

// load reads and checks the vendor's file: plain, or signed (verified,
// for this operator, not older than the last accepted, which it then
// records).
func (vf *vendorFile) load() (map[string]*Device, uint64, error) {
	data, err := os.ReadFile(vf.path)
	if err != nil {
		return nil, 0, fmt.Errorf("devices: read %s metadata: %w", vf.vendorID, err)
	}
	wrap := func(err error) error { return fmt.Errorf("devices: %s metadata %s: %w", vf.vendorID, vf.path, err) }
	if !isSigned(data) {
		if vf.src.RequireSigned {
			return nil, 0, wrap(errors.New("the vendor's metadata must be signed (require_signed_metadata), and this file isn't"))
		}
		devices, err := parseMetadata(vf.vendorID, vf.profile, vf.manufacturerID, data)
		if err != nil {
			return nil, 0, wrap(err)
		}
		return devices, 0, nil
	}
	if vf.src.Operator == "" {
		return nil, 0, wrap(errors.New("the file is signed, but estd has no operator_id to check it against"))
	}
	sm, err := VerifySignedMetadata(data, vf.src.Anchors, vf.src.Operator, time.Now())
	if err != nil {
		return nil, 0, wrap(err)
	}
	ctx := context.Background()
	if vf.src.Sequences != nil {
		last, digest, err := vf.src.Sequences.MetadataSequence(ctx, vf.vendorID)
		if err != nil {
			return nil, 0, wrap(err)
		}
		if sm.Sequence < last {
			return nil, 0, wrap(fmt.Errorf("%w: sequence %d, already accepted %d", ErrMetadataRollback, sm.Sequence, last))
		}
		if sm.Sequence == last && sm.Digest != digest {
			return nil, 0, wrap(fmt.Errorf("%w: sequence %d was already accepted with other content", ErrMetadataRollback, sm.Sequence))
		}
	}
	devices, err := checkDevices(vf.vendorID, vf.profile, vf.manufacturerID, sm.Devices)
	if err != nil {
		return nil, 0, wrap(err)
	}
	if vf.src.Sequences != nil {
		if err := vf.src.Sequences.SetMetadataSequence(ctx, vf.vendorID, sm.Sequence, sm.Digest); err != nil {
			return nil, 0, wrap(err)
		}
	}
	return devices, sm.Sequence, nil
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
	return checkDevices(vendorID, profile, manufacturerID, mf.Devices)
}

// checkDevices applies parseMetadata's rules to a device list, from a
// plain or a signed file.
func checkDevices(vendorID, profile, manufacturerID string, list []Device) (map[string]*Device, error) {
	devices := make(map[string]*Device, len(list))
	cns := make(map[string]string, len(list)) // folded CN -> serial
	for i := range list {
		d := list[i]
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
