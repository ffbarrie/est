package estapi

import (
	"crypto/x509"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/ffbarrie/est/internal/observe"
)

// trace is the request's observation trace (nil when observation is off;
// every method of a nil *observe.Trace does nothing).
func trace(r *http.Request) *observe.Trace { return observe.FromContext(r.Context()) }

// traced wraps the EST handler so that, with Server.Observe set, every
// request is traced: who connected with which certificates, the steps the
// handlers record, and the answer (status, error text, Retry-After).
func (s *Server) traced(next http.Handler) http.Handler {
	if s.Observe == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, "/.well-known/est/")
		t := s.Observe.Begin(r, endpoint)
		rec := &responseRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r.WithContext(observe.WithTrace(r.Context(), t)))
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		detail := http.StatusText(status)
		if status >= 300 || status == http.StatusAccepted {
			if msg := strings.TrimSpace(rec.body.String()); msg != "" {
				detail = msg
			}
		}
		var kv []string
		if ra := w.Header().Get("Retry-After"); ra != "" {
			kv = append(kv, "retry_after", ra+" s")
		}
		t.End(status, detail, kv...)
	})
}

// maxErrorText is how much of an error response the trace keeps.
const maxErrorText = 512

// responseRecorder notes the status and the start of an error body.
type responseRecorder struct {
	http.ResponseWriter
	status int
	body   strings.Builder
}

func (rr *responseRecorder) WriteHeader(code int) {
	if rr.status == 0 {
		rr.status = code
	}
	rr.ResponseWriter.WriteHeader(code)
}

func (rr *responseRecorder) Write(b []byte) (int, error) {
	if rr.status == 0 {
		rr.status = http.StatusOK
	}
	if (rr.status >= 300 || rr.status == http.StatusAccepted) && rr.body.Len() < maxErrorText {
		chunk := b
		if room := maxErrorText - rr.body.Len(); len(chunk) > room {
			chunk = chunk[:room]
		}
		if utf8.Valid(chunk) {
			rr.body.Write(chunk)
		}
	}
	return rr.ResponseWriter.Write(b)
}

// authenticate requires a client certificate and a parseable CSR for the
// enroll endpoints, tracing both; on failure it has answered the request.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*x509.Certificate, *x509.CertificateRequest, bool) {
	peer, err := peerCertificate(r)
	if err != nil {
		trace(r).Step("client certificate", observe.Fail, "none presented")
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return nil, nil, false
	}
	csr, err := decodeCSRBody(r)
	if err != nil {
		trace(r).Step("certificate request", observe.Fail, err.Error())
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	trace(r).StepCert("certificate request", observe.Info, csr.Subject.String(), observe.SummarizeCSR(csr))
	return peer, csr, true
}

// traceAnchor records which kind of trust anchor the client chained to.
func traceAnchor(r *http.Request, vendorID string, isVendor bool) {
	if isVendor {
		trace(r).Step("trust anchor", observe.OK, "a factory certificate of vendor "+vendorID, "vendor", vendorID)
		return
	}
	trace(r).Step("trust anchor", observe.OK, "an operational certificate (client_ca_files)")
}

// FaultInjector may take over a request (internal/faults): Intercept
// answers it (or drops it) and returns true, or returns false to let next
// handle it, possibly after a delay.
type FaultInjector interface {
	Intercept(w http.ResponseWriter, r *http.Request, next http.Handler) bool
}

// faulted runs Server.Faults, inside the trace so a forced failure shows
// as a step of the request. It looks at Faults on every request, so it may
// be set after Handler was built.
func (s *Server) faulted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Faults != nil && s.Faults.Intercept(w, r, next) {
			return
		}
		next.ServeHTTP(w, r)
	})
}
