package estclient

import (
	"crypto/x509"
	"fmt"
	"strings"
)

// The core tests run a device of a GSA-like test profile — CN = an ID
// programmed at the factory, OU = a fixed role, and an EST server refused if
// it carries a role — which exercises every part of the Profile hook.
// internal/egm has the real GSA G2S EGM profile and its own tests.

const (
	RoleOU     = "G2S_egm"
	testIDFile = "egm-id"
)

var testProfile = Profile{
	Name: "test EGM",
	Identity: func(d *Device) (string, []string, error) {
		id, err := d.FactoryFile(testIDFile)
		if err != nil || id == "" {
			return "", nil, fmt.Errorf("no %s: %v", testIDFile, err)
		}
		return id, []string{RoleOU}, nil
	},
	CheckServer: func(cert *x509.Certificate) error {
		for _, ou := range cert.Subject.OrganizationalUnit {
			if strings.HasPrefix(ou, "G2S_") || strings.HasPrefix(ou, "PUI_") || strings.HasPrefix(ou, "S2S_") {
				return fmt.Errorf("EST server certificate carries the GSA role %q", ou)
			}
		}
		return nil
	},
}

// openTest opens a device of the test profile.
func openTest(dir string) *Device { return &Device{Dir: dir, Profile: testProfile} }
