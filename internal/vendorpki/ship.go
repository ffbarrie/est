package vendorpki

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Shipping is the vendor's side of the device-metadata channel: when
// machines ship to an operator, the vendor tells that operator which
// serial numbers to expect by delivering a metadata file. The file's
// format is the one estd reads for a vendor's device_metadata_file:
//
//	{"devices": [{"serial_number": "...", "model": "...", "attributes": {...}}]}
//
// The vendor is not named inside it; the operator knows whose file it is.
// This package defines its own copy of that shape rather than importing
// estd's internal/devices, since the two sides belong to different
// organizations and share only the file format.
//
// The vendor also keeps its own ledger, <pkiDir>/shipments.json, mapping
// each shipped serial to the operator it was shipped to. A serial is at
// one operator at a time: shipping it elsewhere requires unshipping it
// first (a transfer), so the same machine is never expected by two
// casinos at once.

// ShippedDevice is one record in an operator's metadata file.
type ShippedDevice struct {
	SerialNumber string            `json:"serial_number"`
	EGMID        string            `json:"egm_id,omitempty"`
	Model        string            `json:"model,omitempty"`
	Attributes   map[string]string `json:"attributes,omitempty"`
}

type metadataFile struct {
	Devices []ShippedDevice `json:"devices"`
}

type shipment struct {
	Operator  string    `json:"operator"`
	ShippedAt time.Time `json:"shipped_at"`
}

const shipmentsFile = "shipments.json"

// Errors returned by Ship and Unship.
var (
	// ErrNotIssued: the serial was never issued a factory certificate by
	// this factory CA, so it isn't one of this vendor's machines.
	ErrNotIssued = errors.New("vendorpki: no factory certificate was issued for this serial")

	// ErrShippedElsewhere: the serial is currently shipped to a different
	// operator; unship it there first.
	ErrShippedElsewhere = errors.New("vendorpki: serial is shipped to a different operator")

	// ErrNotShipped: Unship was asked to remove a serial that isn't
	// shipped to that operator.
	ErrNotShipped = errors.New("vendorpki: serial is not shipped to this operator")
)

var operatorPattern = serialPattern // same safe character set

// ShipOptions describes one shipment.
type ShipOptions struct {
	// Operator identifies the receiving operator in the vendor's ledger
	// (e.g. "bclc-casino-12"). Same character rules as serial numbers.
	Operator string

	// MetadataFile is the operator's metadata file to create or update:
	// the file the operator configures as this vendor's
	// device_metadata_file. It is replaced atomically, so a running estd
	// hot-reloads a complete file.
	MetadataFile string

	// Serials are the machines in this shipment.
	Serials []string

	// Model and Attributes are recorded for every machine in the
	// shipment. Re-shipping a serial to the same operator replaces its
	// record.
	Model      string
	Attributes map[string]string
}

// Ship records a shipment: every serial must have been issued by this
// factory CA and must not currently be shipped to another operator. The
// operator's metadata file gains (or updates) a record per serial, and the
// vendor's ledger records where each serial went. Records already in the
// metadata file for other serials are kept.
func Ship(pkiDir string, opts ShipOptions) error {
	if !operatorPattern.MatchString(opts.Operator) {
		return fmt.Errorf("vendorpki: invalid operator %q: use letters, digits, '.', '_' and '-' (max 64)", opts.Operator)
	}
	if opts.MetadataFile == "" {
		return errors.New("vendorpki: metadata file is required")
	}
	if len(opts.Serials) == 0 {
		return errors.New("vendorpki: no serials to ship")
	}

	ledger, err := readLedger(pkiDir)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, serial := range opts.Serials {
		if !serialPattern.MatchString(serial) {
			return fmt.Errorf("vendorpki: invalid serial %q", serial)
		}
		if seen[serial] {
			return fmt.Errorf("vendorpki: serial %s listed twice in one shipment", serial)
		}
		seen[serial] = true
		if _, err := os.Stat(filepath.Join(pkiDir, issuedDirName, serial+".crt")); err != nil {
			return fmt.Errorf("%w: %s", ErrNotIssued, serial)
		}
		if s, ok := ledger[serial]; ok && s.Operator != opts.Operator {
			return fmt.Errorf("%w: %s is at %q; unship it there first", ErrShippedElsewhere, serial, s.Operator)
		}
	}

	mf, err := readMetadataFile(opts.MetadataFile)
	if err != nil {
		return err
	}
	bySerial := make(map[string]ShippedDevice, len(mf.Devices)+len(opts.Serials))
	for _, d := range mf.Devices {
		bySerial[d.SerialNumber] = d
	}
	egmIDs := make(map[string]string, len(opts.Serials))
	for _, serial := range opts.Serials {
		id, err := EGMID(pkiDir, serial)
		if err != nil {
			return err
		}
		egmIDs[serial] = id
	}
	now := time.Now().UTC()
	for _, serial := range opts.Serials {
		bySerial[serial] = ShippedDevice{SerialNumber: serial, EGMID: egmIDs[serial], Model: opts.Model, Attributes: copyAttrs(opts.Attributes)}
		ledger[serial] = shipment{Operator: opts.Operator, ShippedAt: now}
	}

	if err := writeMetadataFile(opts.MetadataFile, bySerial); err != nil {
		return err
	}
	return writeLedger(pkiDir, ledger)
}

// Unship removes serials from an operator's metadata file and the vendor's
// ledger — the first half of moving a machine to another operator (or
// retiring it). Each serial must currently be shipped to that operator.
func Unship(pkiDir, operator, metadataFile string, serials []string) error {
	if !operatorPattern.MatchString(operator) {
		return fmt.Errorf("vendorpki: invalid operator %q", operator)
	}
	if len(serials) == 0 {
		return errors.New("vendorpki: no serials to unship")
	}
	ledger, err := readLedger(pkiDir)
	if err != nil {
		return err
	}
	for _, serial := range serials {
		if s, ok := ledger[serial]; !ok || s.Operator != operator {
			return fmt.Errorf("%w: %s (operator %q)", ErrNotShipped, serial, operator)
		}
	}
	mf, err := readMetadataFile(metadataFile)
	if err != nil {
		return err
	}
	bySerial := make(map[string]ShippedDevice, len(mf.Devices))
	for _, d := range mf.Devices {
		bySerial[d.SerialNumber] = d
	}
	for _, serial := range serials {
		delete(bySerial, serial)
		delete(ledger, serial)
	}
	if err := writeMetadataFile(metadataFile, bySerial); err != nil {
		return err
	}
	return writeLedger(pkiDir, ledger)
}

func copyAttrs(a map[string]string) map[string]string {
	if len(a) == 0 {
		return nil
	}
	out := make(map[string]string, len(a))
	for k, v := range a {
		out[k] = v
	}
	return out
}

func readLedger(pkiDir string) (map[string]shipment, error) {
	if _, err := os.Stat(filepath.Join(pkiDir, vendorFile)); err != nil {
		return nil, fmt.Errorf("vendorpki: not a factory PKI (run init first?): %w", err)
	}
	ledger := map[string]shipment{}
	data, err := os.ReadFile(filepath.Join(pkiDir, shipmentsFile))
	if errors.Is(err, os.ErrNotExist) {
		return ledger, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vendorpki: read %s: %w", shipmentsFile, err)
	}
	if err := json.Unmarshal(data, &ledger); err != nil {
		return nil, fmt.Errorf("vendorpki: parse %s: %w", shipmentsFile, err)
	}
	return ledger, nil
}

func writeLedger(pkiDir string, ledger map[string]shipment) error {
	data, err := json.MarshalIndent(ledger, "", "  ") // map keys are sorted
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(pkiDir, shipmentsFile), append(data, '\n'), 0o644)
}

// readMetadataFile reads an operator metadata file, strictly (same rules
// as estd: unknown fields rejected). A missing file is an empty one.
func readMetadataFile(path string) (*metadataFile, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &metadataFile{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vendorpki: read %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var mf metadataFile
	if err := dec.Decode(&mf); err != nil {
		return nil, fmt.Errorf("vendorpki: parse %s: %w", path, err)
	}
	return &mf, nil
}

func writeMetadataFile(path string, bySerial map[string]ShippedDevice) error {
	mf := metadataFile{Devices: make([]ShippedDevice, 0, len(bySerial))}
	for _, d := range bySerial {
		mf.Devices = append(mf.Devices, d)
	}
	sort.Slice(mf.Devices, func(i, j int) bool { return mf.Devices[i].SerialNumber < mf.Devices[j].SerialNumber })
	data, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'), 0o644)
}

// writeFileAtomic replaces path via a temp file and rename, so a reader
// (estd hot-reloading the metadata) never sees a partial file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("vendorpki: create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("vendorpki: create temp file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("vendorpki: write %s: %w", tmp.Name(), err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), perm); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("vendorpki: replace %s: %w", path, err)
	}
	return nil
}
