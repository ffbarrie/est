package estapi

import (
	"crypto/x509"
	"fmt"
	"strings"
)

// GSA (Gaming Standards Association) specifics, used only when a vendor has
// the gsa-g2s identity profile. The identity itself (CN = EGM ID, OU =
// G2S_egm) comes from the device record via devices.Device.Identity.

// gsaRoleOU reports whether ou names a GSA application-layer role (GSA
// Network & Security Specification v2.1, Table 2.2: G2S_host, G2S_egm,
// PUI_host, S2S_system, ...; more may be added, hence the prefixes).
func gsaRoleOU(ou string) bool {
	for _, p := range []string{"G2S_", "PUI_", "S2S_"} {
		if strings.HasPrefix(ou, p) {
			return true
		}
	}
	return false
}

// CheckNotGSAEndEntity refuses estd's own TLS certificate if it carries a
// GSA role. estd is a certificate service, not a GSA end entity: where GSA
// devices enroll, an EGM checking roles (§2.6.4.4) must never be able to
// take it for a G2S host, or any other role.
func CheckNotGSAEndEntity(cert *x509.Certificate) error {
	for _, ou := range cert.Subject.OrganizationalUnit {
		if gsaRoleOU(ou) {
			return fmt.Errorf("estapi: server certificate %q has the GSA role OU %q; estd is a certificate service, not a GSA end entity, and its certificate must not carry a GSA role", cert.Subject, ou)
		}
	}
	return nil
}
