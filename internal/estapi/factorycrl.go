package estapi

import (
	"log/slog"
	"net/http"

	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/observe"
)

// checkFactoryRevocation refuses a bootstrap whose factory chain the
// vendor's CRL revokes (when the registry knows vendor CRLs). It only
// refuses: certificates estd already issued to the device keep working
// until an operator revokes them (estd revoke -device), and the log says
// how many there are. It returns 0 when the bootstrap may go on.
func (s *Server) checkFactoryRevocation(r *http.Request, vendorID, serial string) (int, string) {
	chk, ok := s.Devices.(devices.FactoryRevocationChecker)
	if !ok || r.TLS == nil {
		return 0, ""
	}
	rev, err := chk.CheckFactoryChains(r.Context(), vendorID, r.TLS.VerifiedChains)
	if err != nil {
		slog.Error("simpleenroll: factory CRL check failed", "vendor", vendorID, "err", err)
		trace(r).Step("factory CRL", observe.Fail, err.Error())
		return http.StatusInternalServerError, "internal error"
	}
	if rev == nil {
		if chk.HasFactoryCRL(vendorID) {
			trace(r).Step("factory CRL", observe.OK, "not revoked by the vendor")
		} else {
			trace(r).Step("factory CRL", observe.Info, "this vendor ships no CRL file (crl_file): not checked")
		}
		return 0, ""
	}
	attrs := []any{"vendor", vendorID, "device_serial", serial, "revoked", rev.Certificate.Subject.String(),
		"revoked_serial", rev.Certificate.SerialNumber.Text(16), "revoked_at", rev.RevokedAt, "reason", rev.Reason}
	if rev.Stale {
		attrs = append(attrs, "crl_past_next_update", true)
	}
	if s.Store != nil {
		if issued, err := s.Store.CertificatesForDevice(r.Context(), vendorID, serial); err == nil && len(issued) > 0 {
			attrs = append(attrs, "operational_certificates", len(issued),
				"note", "estd issued this device certificates that stay valid; estd revoke -device "+vendorID+"/"+serial+" to revoke them")
		}
	}
	slog.Warn("simpleenroll: factory certificate revoked by the vendor", attrs...)
	trace(r).Step("factory CRL", observe.Fail, rev.Error())
	what := "factory certificate"
	if rev.Certificate.IsCA {
		what = "factory certificate's issuing CA"
	}
	return http.StatusForbidden, "the " + what + " was revoked by the vendor"
}
