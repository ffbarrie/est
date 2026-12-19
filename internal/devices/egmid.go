package devices

import (
	"fmt"
	"regexp"
	"strings"
)

// G2S identifiers (GSA G2S schema, t_uniqueIdentifier32): a GSA-assigned
// 3-character manufacturer prefix, an underscore, then 1-28 printable
// ASCII characters (space through '~') in a scheme of the manufacturer's
// choosing — a MAC address, an incrementing number, anything, as long as
// it's unique. A G2S EGM's certificate carries its EGM ID as the subject
// CN (GSA Network & Security Specification v2.1 §2.6.4).
var (
	egmIDPattern        = regexp.MustCompile(`^[A-Z0-9]{3}_[ -~]{1,28}$`)
	manufacturerPattern = regexp.MustCompile(`^[A-Z0-9]{3}$`)
)

// Identity profiles: what identity a vendor's devices get at bootstrap.
const (
	// ProfileGeneric: CN = the record's common_name (default: the serial
	// number), no OU. For any device.
	ProfileGeneric = "generic"
	// ProfileGSAG2S: GSA G2S EGMs (GSA Network & Security Specification
	// v2.1 §2.6.4): CN = the record's egm_id, OU = G2S_egm.
	ProfileGSAG2S = "gsa-g2s"
)

// OUG2SEGM is the Organizational Unit that identifies the G2S EGM role
// (GSA Network & Security Specification v2.1, Table 2.2). Roles are fixed
// strings: peers accept or refuse a connection on the OU alone.
const OUG2SEGM = "G2S_egm"

// ValidManufacturerID reports whether id is a GSA manufacturer prefix as it
// appears in EGM IDs: exactly three characters, A-Z or 0-9.
func ValidManufacturerID(id string) bool { return manufacturerPattern.MatchString(id) }

// CheckEGMID reports whether id is a well-formed EGM ID for the
// manufacturer with the given prefix.
func CheckEGMID(id, manufacturerID string) error {
	if !egmIDPattern.MatchString(id) {
		return fmt.Errorf("egm_id %q is not a G2S unique identifier (3 characters A-Z/0-9, '_', then 1-28 printable ASCII characters)", id)
	}
	if id[:3] != manufacturerID {
		return fmt.Errorf("egm_id %q does not start with this vendor's GSA manufacturer ID %q", id, manufacturerID)
	}
	return nil
}

// FoldEGMID is the form under which two EGM IDs count as the same for
// uniqueness: case-folded, with leading and trailing spaces removed and
// runs of spaces collapsed. G2S compares IDs exactly, but X.509 name
// matching (RFC 5280 §7.1, RFC 4518) ignores case and insignificant spaces
// in a CN, so IDs differing only that way could be confused by a TLS
// library. estd refuses them rather than risk it.
func FoldEGMID(id string) string {
	return strings.ToLower(strings.Join(strings.Fields(id), " "))
}
