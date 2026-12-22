// Package egm is the GSA G2S electronic gaming machine (slot machine)
// profile of the simulated EST client in internal/estclient.
//
// A slot machine is a device like any other, except for the identity it
// asks its operator for (GSA Network & Security Specification v2.1
// §2.6.4): CN = its G2S EGM ID, programmed on the production line, and
// OU = G2S_egm, the role it acts in. It accepts only an operator
// certificate naming exactly that identity, and refuses an EST server
// whose TLS certificate carries a GSA role (the certificate service is not
// a GSA end entity). Everything else is estclient's.
//
// Like estclient, nothing here imports the vendor CA or estd packages.
package egm

import (
	"crypto/x509"
	"fmt"
	"regexp"
	"strings"

	"github.com/ffbarrie/est/internal/estclient"
)

// EGMIDFile is where the line programs the EGM ID, under factory/.
const EGMIDFile = "egm-id"

// RoleOU is the Organizational Unit of the G2S EGM role (GSA Network &
// Security Specification v2.1, Table 2.2). A machine's operator
// certificate carries it, and only it.
const RoleOU = "G2S_egm"

// G2S unique identifier (GSA G2S schema t_uniqueIdentifier32): the
// manufacturer's GSA prefix, '_', then 1-28 printable ASCII characters. A
// machine's own copy, independent of estd's.
var egmIDPattern = regexp.MustCompile(`^[A-Z0-9]{3}_[ -~]{1,28}$`)

// Profile is the G2S EGM identity profile.
var Profile = estclient.Profile{
	Name: "G2S EGM",
	Identity: func(d *estclient.Device) (string, []string, error) {
		id, err := EGMID(d)
		if err != nil {
			return "", nil, err
		}
		return id, []string{RoleOU}, nil
	},
	CheckServer: CheckNotGSARole,
}

// Open returns the slot machine stored in dir (which need not exist yet).
func Open(dir string) *estclient.Device { return &estclient.Device{Dir: dir, Profile: Profile} }

// FactoryCSR is the production-line step on a slot machine: estclient's
// FactoryCSR, also programming the machine's G2S EGM ID.
func FactoryCSR(d *estclient.Device, serial, egmID string) ([]byte, error) {
	if !egmIDPattern.MatchString(egmID) {
		return nil, fmt.Errorf("egm: invalid EGM ID %q: a G2S unique identifier (3 characters A-Z/0-9, '_', then 1-28 printable ASCII characters)", egmID)
	}
	return d.FactoryCSR(serial, map[string]string{EGMIDFile: egmID})
}

// EGMID returns the machine's G2S EGM ID, programmed at the factory along
// with its serial number. An EGM ID may legitimately contain spaces; only
// the final newline is stripped.
func EGMID(d *estclient.Device) (string, error) {
	id, err := d.FactoryFile(EGMIDFile)
	if err != nil {
		return "", err
	}
	if id == "" {
		return "", fmt.Errorf("egm: no EGM ID in %s (run factory-csr first?)", d.Dir)
	}
	return id, nil
}

// CheckNotGSARole refuses an EST server whose TLS certificate carries a GSA
// application-layer role (an OU starting G2S_, PUI_ or S2S_). The
// certificate service isn't a GSA end entity; a certificate made for a G2S
// host or any other role must not be accepted as the EST server's, nor the
// EST server's mistaken for one.
func CheckNotGSARole(cert *x509.Certificate) error {
	for _, ou := range cert.Subject.OrganizationalUnit {
		for _, p := range []string{"G2S_", "PUI_", "S2S_"} {
			if strings.HasPrefix(ou, p) {
				return fmt.Errorf("egm: EST server certificate %q carries the GSA role %q; the certificate service must not be a GSA end entity", cert.Subject, ou)
			}
		}
	}
	return nil
}
