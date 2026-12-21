// Package estapi implements the RFC 7030 (EST) HTTP endpoints on top of a
// ca.CABackend and a store.Store.
package estapi

import (
	"crypto/x509"
	"net/http"
	"sync"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/observe"
	"github.com/ffbarrie/est/internal/store"
)

// DefaultCATimeout is how long estd waits for the CA backend (EJBCA over
// the network, an openssl process) on one request. The EST listener's
// write timeout must be longer, or a certificate could be issued and
// stored but never delivered.
const DefaultCATimeout = 30 * time.Second

func (s *Server) caTimeout() time.Duration {
	if s.CATimeout > 0 {
		return s.CATimeout
	}
	return DefaultCATimeout
}

// Server holds the dependencies shared by the EST HTTP handlers.
type Server struct {
	CA    ca.CABackend
	Store store.Store

	// CSRAttrsDER is the pre-encoded DER response for GET /csrattrs
	// (computed once at startup, since the response is static and
	// server-wide — see internal/csrattrs). Nil/empty means no CSR
	// attribute requirements are configured; the handler responds 204.
	CSRAttrsDER []byte

	// Vendors classifies client certificates as factory certificates
	// (IDevIDs) of a configured vendor, or as operational ones. Nil means
	// no vendors are configured: every verified client certificate is
	// operational, the pre-vendor behavior.
	Vendors *VendorAnchors

	// Devices holds vendor-supplied device metadata, consulted before a
	// factory certificate may bootstrap-enroll. Required whenever Vendors
	// is set.
	Devices devices.Registry

	// RolloverCerts are served from /cacerts after the CA backend's own
	// certificates during a root key rollover (RFC 7030 §4.1.3): the new
	// root and the two link certificates. Nil outside a rollover.
	RolloverCerts []*x509.Certificate

	// Approval, if set, holds bootstraps for an operator's approval per
	// vendor (202 + Retry-After until `estd approve`).
	Approval *ApprovalPolicy

	// OnRevoke, if set, is called after a request has recorded
	// revocations (a device re-bootstrapped), e.g. so a cached CRL is
	// rebuilt at once instead of at its next scheduled look at the store.
	OnRevoke func()

	// Clock, if set, is the server's clock for checking client
	// certificates (the development build's fake clock; estd puts it in
	// its TLS configuration through Now). nil: time.Now.
	Clock func() time.Time

	// CATimeout bounds each call to the CA backend (issuing, revoking);
	// zero means DefaultCATimeout. A backend that doesn't answer in time
	// gets the client a 503 with Retry-After instead of a hung request.
	CATimeout time.Duration

	// Observe, if set, traces every request: its steps and outcome go to
	// this hub, for the web page and `estd watch` (see internal/observe).
	Observe *observe.Hub

	// Faults, if set, may answer, delay or drop a request before the EST
	// handlers see it: forced failures for testing clients. Only the
	// development build of estd sets it (internal/faults).
	Faults FaultInjector

	// deviceLocks serializes bootstrap enrollments per device (key:
	// vendor + NUL + device serial). Zero value is ready to use.
	deviceLocks sync.Map
}

// NewServer constructs a Server. csrAttrsDER is the pre-encoded /csrattrs
// response body (nil if none is configured).
func NewServer(caBackend ca.CABackend, st store.Store, csrAttrsDER []byte) *Server {
	return &Server{CA: caBackend, Store: st, CSRAttrsDER: csrAttrsDER}
}

// Handler returns the http.Handler implementing the EST endpoints:
// GET /.well-known/est/cacerts, POST /.well-known/est/simpleenroll,
// POST /.well-known/est/simplereenroll, and GET /.well-known/est/csrattrs.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/est/cacerts", s.handleCACerts)
	mux.HandleFunc("POST /.well-known/est/simpleenroll", s.handleSimpleEnroll)
	mux.HandleFunc("POST /.well-known/est/simplereenroll", s.handleSimpleReenroll)
	mux.HandleFunc("GET /.well-known/est/csrattrs", s.handleCSRAttrs)
	return s.traced(s.faulted(mux))
}

// Now is the server's time: Clock, or the real time.
func (s *Server) Now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}
