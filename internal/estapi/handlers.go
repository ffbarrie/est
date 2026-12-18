package estapi

import (
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/pkcs7"
	"github.com/ffbarrie/est/internal/store"
)

// handleCACerts implements GET /.well-known/est/cacerts. No client
// certificate is required (see BuildTLSConfig): this is EST's bootstrap
// endpoint for clients that don't have one yet.
func (s *Server) handleCACerts(w http.ResponseWriter, r *http.Request) {
	certs, err := s.CA.CACertificates(r.Context())
	if err != nil {
		slog.Error("cacerts: backend error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	der, err := pkcs7.EncodeCertsOnly(certs)
	if err != nil {
		slog.Error("cacerts: encode error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writePKCS7Response(w, der)
}

// handleSimpleEnroll implements POST /.well-known/est/simpleenroll. Per the
// v1 auth decision, the client must present an mTLS certificate the server
// already trusts (there is no HTTP Basic/Digest fallback). If that
// certificate is a vendor's factory certificate, the bootstrap checks in
// authorizeBootstrap apply as well.
func (s *Server) handleSimpleEnroll(w http.ResponseWriter, r *http.Request) {
	peer, err := peerCertificate(r)
	if err != nil {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}

	csr, err := decodeCSRBody(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	meta := requestMetadata(r, peer)

	vendorID, isVendor, err := s.Vendors.vendorFor(r)
	if err != nil {
		slog.Warn("simpleenroll: rejected", "reason", err, "peer", peer.Subject.String())
		http.Error(w, "client certificate trust is ambiguous", http.StatusForbidden)
		return
	}
	if isVendor {
		dev, status, msg := s.authorizeBootstrap(r, vendorID, peer, csr)
		if dev == nil {
			slog.Warn("simpleenroll: bootstrap rejected", "vendor", vendorID,
				"serial", peer.Subject.SerialNumber, "reason", msg)
			http.Error(w, msg, status)
			return
		}
		meta.Vendor = dev.Vendor
		meta.DeviceSerial = dev.SerialNumber
		meta.DeviceModel = dev.Model
		meta.DeviceAttributes = dev.Attributes
	}

	s.issueAndRespond(w, r, csr, meta)
}

// authorizeBootstrap applies the factory-certificate policy to an initial
// enrollment authenticated with vendorID's trust anchor:
//
//  1. the factory certificate must carry a subject serialNumber (OID
//     2.5.4.5, where IEEE 802.1AR places a device's serial number);
//  2. the vendor must have delivered a metadata record for that serial
//     number through the device-metadata channel (internal/devices) —
//     the certificate proves the device is genuine, the metadata proves
//     it was shipped to this operator;
//  3. the CSR's subject serialNumber must equal it, so a device can only
//     ever obtain an operational certificate in its own name.
//
// It returns the device record on success; otherwise nil, an HTTP status
// and a client-facing message.
func (s *Server) authorizeBootstrap(r *http.Request, vendorID string, peer *x509.Certificate, csr *x509.CertificateRequest) (*devices.Device, int, string) {
	if s.Devices == nil {
		slog.Error("simpleenroll: vendor trust configured without a device registry", "vendor", vendorID)
		return nil, http.StatusInternalServerError, "internal error"
	}
	serial := peer.Subject.SerialNumber
	if serial == "" {
		return nil, http.StatusForbidden, "factory certificate has no subject serialNumber"
	}
	dev, err := s.Devices.Lookup(r.Context(), vendorID, serial)
	if errors.Is(err, devices.ErrUnknownDevice) {
		return nil, http.StatusForbidden, "device is not registered with this operator"
	}
	if err != nil {
		slog.Error("simpleenroll: device registry error", "vendor", vendorID, "err", err)
		return nil, http.StatusInternalServerError, "internal error"
	}
	if csr.Subject.SerialNumber != serial {
		return nil, http.StatusForbidden, "CSR subject serialNumber must match the factory certificate"
	}
	return dev, 0, ""
}

// handleSimpleReenroll implements POST /.well-known/est/simplereenroll. The
// CSR's identity must match the authenticated client certificate's
// identity (see identitiesMatch); anything else is rejected. A factory
// certificate can't be used here: re-enrollment renews an operational
// certificate, and initial enrollment goes through /simpleenroll.
func (s *Server) handleSimpleReenroll(w http.ResponseWriter, r *http.Request) {
	peer, err := peerCertificate(r)
	if err != nil {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}

	csr, err := decodeCSRBody(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	vendorID, isVendor, err := s.Vendors.vendorFor(r)
	if err != nil {
		http.Error(w, "client certificate trust is ambiguous", http.StatusForbidden)
		return
	}
	if isVendor {
		slog.Warn("simplereenroll: factory certificate rejected", "vendor", vendorID, "serial", peer.Subject.SerialNumber)
		http.Error(w, "re-enrollment requires an operator-issued certificate; use /simpleenroll for initial enrollment", http.StatusForbidden)
		return
	}

	if !identitiesMatch(peer, csr) {
		http.Error(w, "CSR identity does not match authenticated client certificate", http.StatusForbidden)
		return
	}

	s.issueAndRespond(w, r, csr, requestMetadata(r, peer))
}

// requestMetadata is the store.Metadata common to every enrollment:
// who authenticated, from where, and when.
func requestMetadata(r *http.Request, peer *x509.Certificate) store.Metadata {
	return store.Metadata{
		Requester:  peer.Subject.CommonName,
		RemoteAddr: r.RemoteAddr,
		ReceivedAt: time.Now(),
	}
}

// issueAndRespond signs csr via the CA backend, persists the CSR and
// issued certificate with meta, and writes the certs-only PKCS#7 response.
func (s *Server) issueAndRespond(w http.ResponseWriter, r *http.Request, csr *x509.CertificateRequest, meta store.Metadata) {
	cert, err := s.CA.IssueCertificate(r.Context(), csr)
	if err != nil {
		if errors.Is(err, ca.ErrInvalidCSRSignature) {
			http.Error(w, "CSR signature does not verify", http.StatusBadRequest)
			return
		}
		slog.Error("issue certificate: backend error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if err := s.Store.PutCSR(r.Context(), cert.SerialNumber, csr.Raw, meta); err != nil {
		slog.Error("persist CSR", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := s.Store.PutCertificate(r.Context(), cert.SerialNumber, cert.Raw, meta); err != nil {
		slog.Error("persist certificate", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	der, err := pkcs7.EncodeCertsOnly([]*x509.Certificate{cert})
	if err != nil {
		slog.Error("encode issued certificate", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if meta.Vendor != "" {
		slog.Info("bootstrap enrollment", "vendor", meta.Vendor, "device_serial", meta.DeviceSerial,
			"cert_serial", cert.SerialNumber.Text(16), "subject", cert.Subject.String())
	}
	writePKCS7Response(w, der)
}

// handleCSRAttrs implements GET /.well-known/est/csrattrs. Per RFC 7030
// §4.5, the server SHOULD NOT require client authentication for this
// endpoint — no client-certificate check is performed here (the TLS layer
// already permits anonymous connections via VerifyClientCertIfGiven).
func (s *Server) handleCSRAttrs(w http.ResponseWriter, r *http.Request) {
	if len(s.CSRAttrsDER) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeBase64Response(w, contentTypeCSRAttrs, s.CSRAttrsDER)
}
