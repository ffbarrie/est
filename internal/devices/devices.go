// Package devices holds the operator's record of which devices each
// manufacturer has shipped: the "second channel", separate from the
// devices' own factory certificates, through which vendors deliver
// metadata for every slot machine (or other device) they supply.
//
// A factory certificate (IDevID) proves a device is a genuine unit from a
// given manufacturer. It does not prove that the device belongs to this
// operator. The registry answers that second question: a device may
// bootstrap-enroll only if its manufacturer has also delivered a metadata
// record for its serial number through this channel. The manufacturer is
// implicit in which vendor's metadata a record arrived in, never taken
// from the record itself.
package devices

import (
	"context"
	"errors"
)

// Device is one vendor-supplied metadata record.
type Device struct {
	// Vendor is the configured vendor ID whose metadata this record came
	// from. It is set by the registry, not read from the metadata file,
	// so a vendor cannot claim another vendor's devices.
	Vendor string `json:"-"`

	// SerialNumber is the device's serial number, matched exactly
	// (case-sensitive, no normalization) against the subject serialNumber
	// attribute (OID 2.5.4.5) of the device's factory certificate.
	SerialNumber string `json:"serial_number"`

	// Profile is the vendor's identity profile (ProfileGeneric or
	// ProfileGSAG2S), set by the registry like Vendor.
	Profile string `json:"-"`

	// CommonName is the CN the device's operator certificate gets, with
	// the generic profile. Optional; defaults to SerialNumber. Not used
	// with the gsa-g2s profile, where the CN is the EGM ID.
	CommonName string `json:"common_name,omitempty"`

	// EGMID is the device's G2S EGM ID with the gsa-g2s profile, assigned
	// by the manufacturer (its GSA prefix, '_', then the manufacturer's own
	// scheme); the operator certificate's CN must be exactly this (GSA
	// Network & Security Specification v2.1 §2.6.4). Required with that
	// profile, refused with the generic one.
	EGMID string `json:"egm_id,omitempty"`

	// Model is the vendor's model name or number, if supplied.
	Model string `json:"model,omitempty"`

	// Attributes carries any further vendor-supplied fields (cabinet type,
	// firmware version, ship date, ...). The server does not interpret
	// them; they are recorded alongside issued certificates.
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Identity returns the subject CN and OUs the device's operator
// certificate must carry (besides its serialNumber), per its profile.
func (d *Device) Identity() (cn string, ous []string) {
	if d.Profile == ProfileGSAG2S {
		return d.EGMID, []string{OUG2SEGM}
	}
	if d.CommonName != "" {
		return d.CommonName, nil
	}
	return d.SerialNumber, nil
}

// ErrUnknownDevice indicates no metadata record exists for the requested
// vendor and serial number.
var ErrUnknownDevice = errors.New("devices: no metadata record for this vendor and serial number")

// ErrUnknownVendor indicates the registry has no such vendor. At bootstrap
// that is a configuration error (every trusted vendor has metadata); for a
// device certificate issued earlier it means the vendor has since been
// removed, so its devices are no longer registered.
var ErrUnknownVendor = errors.New("devices: unknown vendor")

// Registry looks up vendor-supplied device metadata. Like ca.CABackend and
// store.Store, it is an extension seam: FileRegistry is the first
// implementation, and a database- or API-backed one can replace it without
// touching the HTTP layer.
type Registry interface {
	// Lookup returns the metadata record for serial from vendorID's
	// metadata, or ErrUnknownDevice if there is none.
	Lookup(ctx context.Context, vendorID, serial string) (*Device, error)
}
