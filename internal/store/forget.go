//go:build estddev

package store

// Development build only (go build -tags estddev): listing the devices
// estd knows and forgetting one of them, so it can bootstrap again as if
// new. Nothing here is compiled into a production estd.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// vendorIDPattern matches config's vendor IDs; anything else can't name a
// directory of the store.
var vendorIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// DeviceSummary is one device estd has records of.
type DeviceSummary struct {
	Vendor       string `json:"vendor"`
	Device       string `json:"device"` // the serialNumber
	Certificates int    `json:"certificates"`
	Revoked      int    `json:"revoked"`
	Approvals    int    `json:"approvals"`
}

// CertificateRecord is one certificate estd issued to a device.
type CertificateRecord struct {
	Serial    *big.Int  `json:"-"`
	SerialHex string    `json:"serial"`
	Subject   string    `json:"subject,omitempty"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	Revoked   bool      `json:"revoked"`
}

// DeviceRecords is everything estd keeps for one device.
type DeviceRecords struct {
	Vendor       string              `json:"vendor"`
	Device       string              `json:"device"`
	Certificates []CertificateRecord `json:"certificates"`
	// ApprovalIDs are the device's requests held for operator approval.
	ApprovalIDs []string `json:"approvals"`
}

// Empty reports whether there is nothing on record for the device.
func (r *DeviceRecords) Empty() bool { return len(r.Certificates) == 0 && len(r.ApprovalIDs) == 0 }

// Serials returns the certificates' serial numbers.
func (r *DeviceRecords) Serials() []*big.Int {
	out := make([]*big.Int, len(r.Certificates))
	for i, c := range r.Certificates {
		out[i] = c.Serial
	}
	return out
}

// ListDevices returns every device with certificates or approval requests
// on record, by vendor and serialNumber.
func (s *FileStore) ListDevices(ctx context.Context) ([]DeviceSummary, error) {
	byKey := map[[2]string]*DeviceSummary{}
	get := func(vendor, device string) *DeviceSummary {
		k := [2]string{vendor, device}
		if d := byKey[k]; d != nil {
			return d
		}
		d := &DeviceSummary{Vendor: vendor, Device: device}
		byKey[k] = d
		return d
	}
	vendors, err := os.ReadDir(filepath.Join(s.dir, "devices"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("store: list devices: %w", err)
	}
	for _, v := range vendors {
		if !v.IsDir() || !vendorIDPattern.MatchString(v.Name()) {
			continue
		}
		files, err := os.ReadDir(filepath.Join(s.dir, "devices", v.Name()))
		if err != nil {
			return nil, fmt.Errorf("store: list devices: %w", err)
		}
		for _, f := range files {
			name, err := hex.DecodeString(f.Name())
			if err != nil || f.IsDir() {
				continue // a temp file, or not ours
			}
			serials, err := s.CertificatesForDevice(ctx, v.Name(), string(name))
			if err != nil {
				return nil, err
			}
			d := get(v.Name(), string(name))
			d.Certificates = len(serials)
			for _, n := range serials {
				if _, err := os.Stat(s.revokedPath(n)); err == nil {
					d.Revoked++
				}
			}
		}
	}
	approvals, err := s.ListApprovalRequests(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range approvals {
		get(a.Vendor, a.DeviceSerial).Approvals++
	}
	out := make([]DeviceSummary, 0, len(byKey))
	for _, d := range byKey {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Vendor != out[j].Vendor {
			return out[i].Vendor < out[j].Vendor
		}
		return out[i].Device < out[j].Device
	})
	return out, nil
}

// DeviceRecords returns what estd keeps for (vendor, device): the
// certificates in its device index and its approval requests.
func (s *FileStore) DeviceRecords(ctx context.Context, vendor, device string) (*DeviceRecords, error) {
	if !vendorIDPattern.MatchString(vendor) {
		return nil, fmt.Errorf("store: vendor %q: not a vendor ID", vendor)
	}
	if device == "" {
		return nil, errors.New("store: no device serialNumber")
	}
	recs := &DeviceRecords{Vendor: vendor, Device: device, Certificates: []CertificateRecord{}, ApprovalIDs: []string{}}
	serials, err := s.CertificatesForDevice(ctx, vendor, device)
	if err != nil {
		return nil, err
	}
	for _, n := range serials {
		c := CertificateRecord{Serial: n, SerialHex: n.Text(16)}
		if cert, err := s.GetCertificate(ctx, n); err == nil {
			c.Subject, c.NotAfter = cert.Subject.String(), cert.NotAfter
		} else if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if _, err := os.Stat(s.revokedPath(n)); err == nil {
			c.Revoked = true
		}
		recs.Certificates = append(recs.Certificates, c)
	}
	approvals, err := s.ListApprovalRequests(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range approvals {
		if a.Vendor == vendor && a.DeviceSerial == device {
			recs.ApprovalIDs = append(recs.ApprovalIDs, a.ID)
		}
	}
	sort.Strings(recs.ApprovalIDs)
	return recs, nil
}

// ForgetDevice deletes recs (from DeviceRecords): each certificate's CSR,
// certificate, metadata and revocation record, the approval requests and
// the device index, so the device can bootstrap as if new. Files already
// gone are not an error.
func (s *FileStore) ForgetDevice(ctx context.Context, recs *DeviceRecords) error {
	if !vendorIDPattern.MatchString(recs.Vendor) || recs.Device == "" {
		return fmt.Errorf("store: forget %s/%s: not a device", recs.Vendor, recs.Device)
	}
	var paths []string
	for _, c := range recs.Certificates {
		paths = append(paths, s.csrPath(c.Serial), s.certPath(c.Serial), s.certMetaPath(c.Serial), s.revokedPath(c.Serial))
	}
	for _, id := range recs.ApprovalIDs {
		if !validApprovalID(id) {
			return fmt.Errorf("store: approval ID %q", id)
		}
		paths = append(paths, s.approvalPath(id))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The index last: if a removal fails, the device is still listed and
	// a second reset finishes the job.
	paths = append(paths, s.deviceIndexPath(recs.Vendor, recs.Device))
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("store: forget %s/%s: %w", recs.Vendor, recs.Device, err)
		}
	}
	return nil
}
