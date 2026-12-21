package estapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/observe"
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
	// During a root rollover: the new root and both link certificates
	// after the current CA (RFC 7030 §4.1.3).
	certs = append(certs[:len(certs):len(certs)], s.RolloverCerts...)
	detail := fmt.Sprintf("%d certificate(s)", len(certs))
	if len(s.RolloverCerts) > 0 {
		detail += fmt.Sprintf(", %d of them for the root rollover", len(s.RolloverCerts))
	}
	cs := make([]observe.Cert, 0, len(certs))
	for _, c := range certs {
		cs = append(cs, observe.SummarizeCert("ca", c))
	}
	trace(r).StepCert("CA certificates", observe.OK, detail, cs...)

	der, err := pkcs7.EncodeCertsOnly(certs)
	if err != nil {
		slog.Error("cacerts: encode error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writePKCS7Response(w, der)
}

// handleSimpleEnroll implements POST /.well-known/est/simpleenroll. The
// client must present an mTLS certificate the server already trusts (there
// is no HTTP Basic/Digest fallback), and what it may enroll depends on
// which kind of trust anchor that certificate chains to:
//
//   - a vendor's factory certificate: bootstrap enrollment of the device
//     it names, subject to authorizeBootstrap (see bootstrapEnroll);
//   - an operational certificate: a new certificate for the same identity
//     only (identitiesMatch), exactly as /simplereenroll allows. A client
//     certificate is never a licence to enroll arbitrary other identities.
func (s *Server) handleSimpleEnroll(w http.ResponseWriter, r *http.Request) {
	peer, csr, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	vendorID, isVendor, err := s.Vendors.vendorFor(r)
	if err != nil {
		slog.Warn("simpleenroll: rejected", "reason", err, "peer", peer.Subject.String())
		trace(r).Step("trust anchor", observe.Fail, err.Error())
		http.Error(w, "client certificate trust is ambiguous", http.StatusForbidden)
		return
	}
	traceAnchor(r, vendorID, isVendor)
	if isVendor {
		s.bootstrapEnroll(w, r, vendorID, peer, csr)
		return
	}
	s.operationalEnroll(w, r, "simpleenroll", peer, csr)
}

// handleSimpleReenroll implements POST /.well-known/est/simplereenroll. The
// CSR's identity must match the authenticated client certificate's
// identity (see identitiesMatch); anything else is rejected. A factory
// certificate can't be used here: re-enrollment renews an operational
// certificate, and initial enrollment goes through /simpleenroll.
func (s *Server) handleSimpleReenroll(w http.ResponseWriter, r *http.Request) {
	peer, csr, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	vendorID, isVendor, err := s.Vendors.vendorFor(r)
	if err != nil {
		trace(r).Step("trust anchor", observe.Fail, err.Error())
		http.Error(w, "client certificate trust is ambiguous", http.StatusForbidden)
		return
	}
	traceAnchor(r, vendorID, isVendor)
	if isVendor {
		trace(r).Step("renewal", observe.Fail, "a factory certificate can't renew; it may only bootstrap with /simpleenroll")
		slog.Warn("simplereenroll: factory certificate rejected", "vendor", vendorID, "serial", peer.Subject.SerialNumber)
		http.Error(w, "re-enrollment requires an operator-issued certificate; use /simpleenroll for initial enrollment", http.StatusForbidden)
		return
	}
	s.operationalEnroll(w, r, "simplereenroll", peer, csr)
}

// operationalEnroll serves /simpleenroll and /simplereenroll for a client
// authenticated with an operational certificate: the certificate must not
// have been revoked by this server, and the CSR must request the same
// identity. If the client certificate was issued to a device, the new
// certificate stays linked to that device.
func (s *Server) operationalEnroll(w http.ResponseWriter, r *http.Request, endpoint string, peer *x509.Certificate, csr *x509.CertificateRequest) {
	issuedMeta, err := s.issuedHere(r, peer)
	if err != nil {
		slog.Error(endpoint+": store error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	switch {
	case issuedMeta == nil:
		trace(r).Step("issued here", observe.Info, "the client certificate wasn't issued by this estd (trusted through client_ca_files)")
	case issuedMeta.DeviceSerial != "":
		trace(r).Step("issued here", observe.Info, "issued by this estd to a device", "device", issuedMeta.Vendor+"/"+issuedMeta.DeviceSerial)
	default:
		trace(r).Step("issued here", observe.Info, "issued by this estd")
	}
	if issuedMeta != nil {
		rev, err := s.Store.Revocation(r.Context(), peer.SerialNumber)
		if err != nil {
			slog.Error(endpoint+": store error", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if rev != nil {
			slog.Warn(endpoint+": revoked certificate rejected", "cert_serial", peer.SerialNumber.Text(16),
				"reason", rev.Reason, "device_serial", issuedMeta.DeviceSerial)
			trace(r).Step("revocation", observe.Fail, "the client certificate was revoked: "+rev.Reason)
			http.Error(w, "client certificate has been revoked", http.StatusForbidden)
			return
		}
		trace(r).Step("revocation", observe.OK, "not revoked")
	}

	if !identitiesMatch(peer, csr) {
		trace(r).Step("identity", observe.Fail, "the request's subject or SANs differ from the client certificate's")
		http.Error(w, "CSR identity does not match authenticated client certificate", http.StatusForbidden)
		return
	}
	trace(r).Step("identity", observe.OK, "same subject and SANs as the client certificate")

	meta := requestMetadata(r, peer)
	if issuedMeta != nil && issuedMeta.DeviceSerial != "" {
		dev, status, msg := s.checkStillRegistered(r, endpoint, issuedMeta, csr)
		if dev == nil {
			trace(r).Step("vendor list", observe.Fail, msg, "device", issuedMeta.Vendor+"/"+issuedMeta.DeviceSerial)
			http.Error(w, msg, status)
			return
		}
		trace(r).Step("vendor list", observe.OK, "still registered, with the same identity", "device", dev.Vendor+"/"+dev.SerialNumber)
		meta.Vendor = dev.Vendor
		meta.DeviceSerial = dev.SerialNumber
		meta.DeviceModel = dev.Model
		meta.DeviceAttributes = dev.Attributes
	}

	cert, ok := s.issueAndStore(w, r, csr, meta)
	if !ok {
		return
	}
	s.respondWithCert(w, cert)
}

// checkStillRegistered: a certificate issued to a device (at vendor
// bootstrap, or renewed from one) renews only while the device is still
// registered and the certificate is still exactly its registered identity.
// If the vendor's metadata dropped the device, or changed its identity (a
// new common_name, or the vendor moved to another identity profile), the
// device must bootstrap again — a RAM clear — to be issued the new one;
// estd never carries an outdated identity forward. It returns the current
// record, or nil, an HTTP status and a client-facing message.
func (s *Server) checkStillRegistered(r *http.Request, endpoint string, issued *store.Metadata, csr *x509.CertificateRequest) (*devices.Device, int, string) {
	if s.Devices == nil {
		slog.Warn(endpoint+": device certificate, but no device registry", "vendor", issued.Vendor, "device_serial", issued.DeviceSerial)
		return nil, http.StatusForbidden, "device is not registered with this operator"
	}
	dev, err := s.Devices.Lookup(r.Context(), issued.Vendor, issued.DeviceSerial)
	if errors.Is(err, devices.ErrUnknownDevice) || errors.Is(err, devices.ErrUnknownVendor) {
		slog.Warn(endpoint+": device no longer registered", "vendor", issued.Vendor, "device_serial", issued.DeviceSerial)
		return nil, http.StatusForbidden, "device is not registered with this operator"
	}
	if err != nil {
		slog.Error(endpoint+": device registry error", "vendor", issued.Vendor, "err", err)
		return nil, http.StatusInternalServerError, "internal error"
	}
	if csr.Subject.SerialNumber != dev.SerialNumber {
		return nil, http.StatusForbidden, "CSR subject serialNumber does not match the device"
	}
	if err := checkBootstrapSubject(csr, dev); err != nil {
		slog.Warn(endpoint+": device identity changed since issuance", "vendor", dev.Vendor, "device_serial", dev.SerialNumber, "err", err)
		return nil, http.StatusForbidden, "this device's registered identity has changed; bootstrap again with the factory certificate (e.g. after a RAM clear) to be issued it: " + err.Error()
	}
	return dev, 0, ""
}

// issuedHere returns the stored metadata for peer if this server issued
// that exact certificate, or nil if it did not (e.g. a certificate minted
// directly by the operator's CA and trusted via client_ca_files). The DER
// is compared, not just the serial number, so a certificate from another
// CA that happens to share a serial can't inherit a device link or
// revocation.
func (s *Server) issuedHere(r *http.Request, peer *x509.Certificate) (*store.Metadata, error) {
	stored, err := s.Store.GetCertificate(r.Context(), peer.SerialNumber)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(stored.Raw, peer.Raw) {
		return nil, nil
	}
	return s.Store.GetMetadata(r.Context(), peer.SerialNumber)
}

// bootstrapEnroll serves /simpleenroll for a vendor's factory certificate.
// After authorizeBootstrap passes, it issues the device a new operational
// certificate and revokes every earlier certificate on record for the
// device. A second bootstrap of the same device is expected after a RAM
// clear (the device is back to its factory identity, its operational key
// is gone), so it is allowed — but flagged in the log and the stored
// metadata, and it leaves exactly one live certificate per device.
func (s *Server) bootstrapEnroll(w http.ResponseWriter, r *http.Request, vendorID string, peer *x509.Certificate, csr *x509.CertificateRequest) {
	dev, status, msg := s.authorizeBootstrap(r, vendorID, peer, csr)
	if dev == nil {
		slog.Warn("simpleenroll: bootstrap rejected", "vendor", vendorID,
			"serial", peer.Subject.SerialNumber, "reason", msg)
		http.Error(w, msg, status)
		return
	}

	// Serialize bootstraps of the same device so two concurrent ones can't
	// each miss the other's certificate and leave both live.
	unlock := s.lockDevice(dev.Vendor, dev.SerialNumber)
	defer unlock()

	prior, err := s.Store.CertificatesForDevice(r.Context(), dev.Vendor, dev.SerialNumber)
	if err != nil {
		slog.Error("simpleenroll: store error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var toRevoke []*big.Int
	priorReason := make(map[string]int, len(prior)) // serial hex -> reason recorded (or to be recorded)
	for _, serial := range prior {
		rev, err := s.Store.Revocation(r.Context(), serial)
		if err != nil {
			slog.Error("simpleenroll: store error", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if rev == nil {
			toRevoke = append(toRevoke, serial)
			priorReason[serial.Text(16)] = store.ReasonSuperseded
		} else {
			priorReason[serial.Text(16)] = rev.ReasonCode
		}
	}

	if len(prior) == 0 {
		trace(r).Step("earlier certificates", observe.Info, "none: a first bootstrap")
	} else {
		trace(r).Step("earlier certificates", observe.Info, fmt.Sprintf(
			"%d on record: a re-bootstrap (after a RAM clear, or a clone); %d will be revoked once the new one is issued", len(prior), len(toRevoke)))
	}

	// The vendor's approval policy: a held request gets 202 (or 403 if the
	// operator denied it) and goes no further.
	consumeApproval, ok := s.holdForApproval(w, r, dev, csr, len(prior) > 0)
	if !ok {
		return
	}

	meta := requestMetadata(r, peer)
	meta.Vendor = dev.Vendor
	meta.DeviceSerial = dev.SerialNumber
	meta.DeviceModel = dev.Model
	meta.DeviceAttributes = dev.Attributes
	meta.Rebootstrap = len(prior) > 0
	for _, serial := range toRevoke {
		meta.SupersededCertificates = append(meta.SupersededCertificates, serial.Text(16))
	}

	cert, ok := s.issueAndStore(w, r, csr, meta)
	if !ok {
		return
	}

	// With the local CA and a "revocation" config, internal/revocation
	// publishes these records as CRL entries and OCSP "revoked" answers.
	//
	// Revoke only after the replacement is safely stored and indexed: if
	// a revocation fails, the device's retry finds the new certificate in
	// the index too and revokes it along with the stragglers.
	if len(prior) > 0 && s.OnRevoke != nil {
		defer s.OnRevoke() // after the store and the CA backend, whatever happens
	}
	for _, serial := range toRevoke {
		rev := store.Revocation{RevokedAt: time.Now(), Reason: "superseded: device re-bootstrapped",
			ReasonCode: store.ReasonSuperseded, SupersededBy: cert.SerialNumber.Text(16)}
		if err := s.Store.Revoke(r.Context(), serial, rev); err != nil {
			slog.Error("simpleenroll: revoke superseded certificate", "cert_serial", serial.Text(16), "err", err)
			trace(r).Step("revoke earlier", observe.Fail, err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	if len(toRevoke) > 0 {
		trace(r).Step("revoke earlier", observe.OK, fmt.Sprintf("%d certificate(s) revoked as superseded", len(toRevoke)))
	}

	// Tell a CA that keeps its own revocation state (ca.Revoker). Every
	// earlier certificate is passed, not just the ones revoked now: the
	// hook is idempotent, so one that failed on an earlier attempt is
	// retried here and the CA catches up with the store.
	if err := s.revokeInBackend(r, prior, priorReason); err != nil {
		slog.Error("simpleenroll: CA backend revocation failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if meta.Rebootstrap {
		slog.Warn("re-bootstrap enrollment", "vendor", dev.Vendor, "device_serial", dev.SerialNumber,
			"cert_serial", cert.SerialNumber.Text(16), "prior_certificates", len(prior), "revoked", len(toRevoke))
	} else {
		slog.Info("bootstrap enrollment", "vendor", dev.Vendor, "device_serial", dev.SerialNumber,
			"cert_serial", cert.SerialNumber.Text(16), "subject", cert.Subject.String())
	}
	// Only now that everything succeeded: a request that failed after
	// issuance retries under the same approval.
	consumeApproval()
	s.respondWithCert(w, cert)
}

// revokeInBackend passes revocations to the CA backend if it implements
// ca.Revoker; reasons maps hex serial to RFC 5280 reason code.
func (s *Server) revokeInBackend(r *http.Request, serials []*big.Int, reasons map[string]int) error {
	revoker, ok := s.CA.(ca.Revoker)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.caTimeout())
	defer cancel()
	for _, serial := range serials {
		cert, err := s.Store.GetCertificate(ctx, serial)
		if err != nil {
			return fmt.Errorf("load certificate %s: %w", serial.Text(16), err)
		}
		if err := revoker.RevokeCertificate(ctx, cert, reasons[serial.Text(16)]); err != nil {
			return fmt.Errorf("revoke %s: %w", serial.Text(16), err)
		}
	}
	return nil
}

// lockDevice takes the per-device bootstrap lock and returns its release.
func (s *Server) lockDevice(vendor, serial string) func() {
	mu, _ := s.deviceLocks.LoadOrStore(vendor+"\x00"+serial, &sync.Mutex{})
	m := mu.(*sync.Mutex)
	m.Lock()
	return m.Unlock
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
		trace(r).Step("factory certificate", observe.Fail, "no subject serialNumber")
		return nil, http.StatusForbidden, "factory certificate has no subject serialNumber"
	}
	if status, msg := s.checkFactoryRevocation(r, vendorID, serial); status != 0 {
		return nil, status, msg
	}
	device := vendorID + "/" + serial
	dev, err := s.Devices.Lookup(r.Context(), vendorID, serial)
	if errors.Is(err, devices.ErrUnknownDevice) {
		trace(r).Step("vendor list", observe.Fail, "not on the vendor's list of machines shipped here", "device", device)
		return nil, http.StatusForbidden, "device is not registered with this operator"
	}
	if err != nil {
		slog.Error("simpleenroll: device registry error", "vendor", vendorID, "err", err)
		trace(r).Step("vendor list", observe.Fail, err.Error(), "device", device)
		return nil, http.StatusInternalServerError, "internal error"
	}
	kv := []string{"device", device}
	if dev.Model != "" {
		kv = append(kv, "model", dev.Model)
	}
	trace(r).Step("vendor list", observe.OK, "on the vendor's list of machines shipped here", kv...)
	if csr.Subject.SerialNumber != serial {
		trace(r).Step("identity", observe.Fail, "the request's serialNumber "+csr.Subject.SerialNumber+" isn't the factory certificate's")
		return nil, http.StatusForbidden, "CSR subject serialNumber must match the factory certificate"
	}
	if err := checkBootstrapSubject(csr, dev); err != nil {
		trace(r).Step("identity", observe.Fail, err.Error())
		return nil, http.StatusForbidden, err.Error()
	}
	trace(r).Step("identity", observe.OK, "the registered identity: "+csr.Subject.String())
	return dev, 0, ""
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

// issueAndStore signs csr via the CA backend and persists the CSR and the
// issued certificate with meta. On failure it writes the error response
// and returns false.
func (s *Server) issueAndStore(w http.ResponseWriter, r *http.Request, csr *x509.CertificateRequest, meta store.Metadata) (*x509.Certificate, bool) {
	if err := checkKeyPolicy(csr.PublicKey); err != nil {
		trace(r).Step("key policy", observe.Fail, err.Error())
		http.Error(w, "CSR key: "+err.Error(), http.StatusBadRequest)
		return nil, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.caTimeout())
	defer cancel()
	cert, err := s.CA.IssueCertificate(ctx, csr)
	if err != nil {
		trace(r).Step("issue", observe.Fail, err.Error())
		if errors.Is(err, ca.ErrInvalidCSRSignature) {
			http.Error(w, "CSR signature does not verify", http.StatusBadRequest)
			return nil, false
		}
		if isTimeout(err) && r.Context().Err() == nil {
			// RFC 7030 §4.2.3: 503 with Retry-After for a server that
			// can't answer now; nothing was stored, so a retry is safe.
			slog.Error("issue certificate: CA backend timed out", "timeout", s.caTimeout())
			w.Header().Set("Retry-After", "60")
			http.Error(w, "certificate authority unavailable, retry later", http.StatusServiceUnavailable)
			return nil, false
		}
		slog.Error("issue certificate: backend error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil, false
	}

	if err := s.Store.PutCSR(r.Context(), cert.SerialNumber, csr.Raw, meta); err != nil {
		slog.Error("persist CSR", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil, false
	}
	if err := s.Store.PutCertificate(r.Context(), cert.SerialNumber, cert.Raw, meta); err != nil {
		slog.Error("persist certificate", "err", err)
		trace(r).Step("issue", observe.Fail, "storing the certificate: "+err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil, false
	}
	trace(r).StepCert("issue", observe.OK, "issued and stored", observe.SummarizeCert("issued", cert))
	return cert, true
}

// isTimeout: the CA backend didn't answer in time — our deadline, or a
// backend's own client timeout (EJBCA's HTTP client).
func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// respondWithCert writes cert as the certs-only PKCS#7 response.
func (s *Server) respondWithCert(w http.ResponseWriter, cert *x509.Certificate) {
	der, err := pkcs7.EncodeCertsOnly([]*x509.Certificate{cert})
	if err != nil {
		slog.Error("encode issued certificate", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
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
