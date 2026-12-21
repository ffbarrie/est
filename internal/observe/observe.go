// Package observe lets people watch what estd does: every EST request as
// a series of named steps (which trust anchor the client chained to, the
// vendor's list, the identity check, approval, issuance, ...) with its
// outcome, plus estd's own log lines. Events go to an in-memory Hub, which
// keeps the most recent ones and streams them to subscribers: the web page
// and `estd watch` (see Handler).
//
// Events carry certificates and requests, never private keys. Nothing here
// is persisted: the Hub forgets old events, and a restart forgets all.
package observe

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Outcome of a step.
type Outcome string

const (
	OK   Outcome = "ok"   // a check passed, or work done
	Fail Outcome = "fail" // the request is refused (or failed) here
	Hold Outcome = "hold" // waiting: e.g. for an operator's approval
	Info Outcome = "info" // a fact worth seeing, no decision
)

// Event types.
const (
	TypeRequest  = "request"  // a request arrived (with the client's certificates)
	TypeStep     = "step"     // one step of a request
	TypeResponse = "response" // the request's answer
	TypeLog      = "log"      // a line of estd's log
)

// Cert summarizes a certificate (or a CSR: Role "csr", no issuer or dates).
type Cert struct {
	Role      string    `json:"role"` // e.g. "client", "chain", "issued", "csr"
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer,omitempty"`
	Serial    string    `json:"serial,omitempty"` // hex
	NotBefore time.Time `json:"not_before,omitzero"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	Key       string    `json:"key"`
	SHA256    string    `json:"sha256"` // of the DER (for a CSR: of its public key)
	IsCA      bool      `json:"is_ca,omitempty"`
	EKU       []string  `json:"eku,omitempty"`
	PEM       string    `json:"pem,omitempty"`
}

// Event is one thing that happened.
type Event struct {
	Seq        uint64            `json:"seq"`
	Time       time.Time         `json:"time"`
	Type       string            `json:"type"`
	Request    string            `json:"request,omitempty"` // request ID, for request/step/response
	Endpoint   string            `json:"endpoint,omitempty"`
	Remote     string            `json:"remote,omitempty"`
	Step       string            `json:"step,omitempty"`
	Outcome    Outcome           `json:"outcome,omitempty"`
	Detail     string            `json:"detail,omitempty"`
	Status     int               `json:"status,omitempty"`
	DurationMS float64           `json:"duration_ms,omitempty"`
	Level      string            `json:"level,omitempty"` // for log events
	Certs      []Cert            `json:"certs,omitempty"`
	Fields     map[string]string `json:"fields,omitempty"`
}

// DefaultBuffer is how many recent events a Hub keeps.
const DefaultBuffer = 5000

// Hub keeps the most recent events and streams new ones to subscribers.
// The zero value is not usable; use NewHub.
type Hub struct {
	mu       sync.Mutex
	ring     []Event
	size     int
	seq      uint64
	requests uint64
	subs     map[chan Event]struct{}
}

// NewHub returns a Hub keeping the last size events (DefaultBuffer if
// size <= 0).
func NewHub(size int) *Hub {
	if size <= 0 {
		size = DefaultBuffer
	}
	return &Hub{size: size, subs: map[chan Event]struct{}{}}
}

// Publish records e (numbering it and stamping its time if unset) and
// sends it to every subscriber. A subscriber too slow to keep up is
// disconnected rather than allowed to block estd or miss events silently:
// it can reconnect and replay from the last sequence it saw.
func (h *Hub) Publish(e Event) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	e.Seq = h.seq
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	if len(h.ring) < h.size {
		h.ring = append(h.ring, e)
	} else {
		copy(h.ring, h.ring[1:])
		h.ring[len(h.ring)-1] = e
	}
	for ch := range h.subs {
		select {
		case ch <- e:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// Latest is the sequence number of the newest event (0 if none yet).
func (h *Hub) Latest() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seq
}

// Since returns the kept events with a sequence number above seq, oldest
// first.
func (h *Hub) Since(seq uint64) []Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, e := range h.ring {
		if e.Seq > seq {
			return append([]Event(nil), h.ring[i:]...)
		}
	}
	return nil
}

// Subscribe returns a channel of new events and a function to stop. The
// channel is closed when the subscriber falls more than buffer events
// behind, or after stop.
func (h *Hub) Subscribe(buffer int) (<-chan Event, func()) {
	_, ch, stop := h.SubscribeSince(^uint64(0), buffer)
	return ch, stop
}

// SubscribeSince subscribes and returns the kept events after seq, with
// no event lost or repeated between the two.
func (h *Hub) SubscribeSince(seq uint64, buffer int) ([]Event, <-chan Event, func()) {
	ch := make(chan Event, buffer)
	h.mu.Lock()
	var past []Event
	for i, e := range h.ring {
		if e.Seq > seq {
			past = append([]Event(nil), h.ring[i:]...)
			break
		}
	}
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	var once sync.Once
	return past, ch, func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if _, ok := h.subs[ch]; ok {
				delete(h.subs, ch)
				close(ch)
			}
		})
	}
}

// Trace records one request's events. A nil *Trace does nothing, so code
// can call it whether or not observation is on.
type Trace struct {
	hub      *Hub
	id       string
	endpoint string
	start    time.Time
}

// Begin starts the trace of request r to endpoint, recording the client
// certificate chain it presented (as verified, if TLS verified it).
func (h *Hub) Begin(r *http.Request, endpoint string) *Trace {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	h.requests++
	id := strconv.FormatUint(h.requests, 10)
	h.mu.Unlock()
	t := &Trace{hub: h, id: id, endpoint: endpoint, start: time.Now()}
	e := Event{Type: TypeRequest, Request: id, Endpoint: endpoint, Remote: r.RemoteAddr,
		Detail: r.Method + " " + r.URL.Path}
	if r.TLS != nil {
		chain := r.TLS.PeerCertificates
		if len(r.TLS.VerifiedChains) > 0 {
			chain = r.TLS.VerifiedChains[0]
		}
		for i, c := range chain {
			role := "chain"
			if i == 0 {
				role = "client"
			}
			e.Certs = append(e.Certs, SummarizeCert(role, c))
		}
	}
	h.Publish(e)
	return t
}

// ID is the request's ID ("" for a nil Trace).
func (t *Trace) ID() string {
	if t == nil {
		return ""
	}
	return t.id
}

// Step records a step of the request. kv are field name/value pairs.
func (t *Trace) Step(step string, outcome Outcome, detail string, kv ...string) {
	if t == nil {
		return
	}
	t.hub.Publish(Event{Type: TypeStep, Request: t.id, Endpoint: t.endpoint, Step: step, Outcome: outcome,
		Detail: detail, Fields: fields(kv)})
}

// StepCert records a step that concerns certificates (or a CSR).
func (t *Trace) StepCert(step string, outcome Outcome, detail string, certs ...Cert) {
	if t == nil {
		return
	}
	t.hub.Publish(Event{Type: TypeStep, Request: t.id, Endpoint: t.endpoint, Step: step, Outcome: outcome,
		Detail: detail, Certs: certs})
}

// End records the request's answer.
func (t *Trace) End(status int, detail string, kv ...string) {
	if t == nil {
		return
	}
	outcome := OK
	switch {
	case status == http.StatusAccepted:
		outcome = Hold
	case status >= 400, status == 0: // 0: no answer was sent
		outcome = Fail
	}
	t.hub.Publish(Event{Type: TypeResponse, Request: t.id, Endpoint: t.endpoint, Status: status, Outcome: outcome,
		Detail: detail, DurationMS: float64(time.Since(t.start).Microseconds()) / 1000, Fields: fields(kv)})
}

func fields(kv []string) map[string]string {
	if len(kv) < 2 {
		return nil
	}
	m := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

type traceKey struct{}

// WithTrace returns ctx carrying t.
func WithTrace(ctx context.Context, t *Trace) context.Context {
	if t == nil {
		return ctx
	}
	return context.WithValue(ctx, traceKey{}, t)
}

// FromContext returns the request's Trace, or nil.
func FromContext(ctx context.Context) *Trace {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	return t
}

// SummarizeCert describes c for an event.
func SummarizeCert(role string, c *x509.Certificate) Cert {
	sum := sha256.Sum256(c.Raw)
	out := Cert{Role: role, Subject: c.Subject.String(), Issuer: c.Issuer.String(), Serial: c.SerialNumber.Text(16),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(), Key: keyName(c.PublicKey),
		SHA256: hex.EncodeToString(sum[:]), IsCA: c.IsCA,
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))}
	for _, u := range c.ExtKeyUsage {
		out.EKU = append(out.EKU, ekuName(u))
	}
	for _, oid := range c.UnknownExtKeyUsage {
		out.EKU = append(out.EKU, oid.String())
	}
	return out
}

// SummarizeCSR describes csr for an event (SHA256 = of its public key, as
// `estd approve` shows it).
func SummarizeCSR(csr *x509.CertificateRequest) Cert {
	sum := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	return Cert{Role: "csr", Subject: csr.Subject.String(), Key: keyName(csr.PublicKey), SHA256: hex.EncodeToString(sum[:]),
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}))}
}

func keyName(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	}
	return fmt.Sprintf("%T", pub)
}

func ekuName(u x509.ExtKeyUsage) string {
	switch u {
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	case x509.ExtKeyUsageOCSPSigning:
		return "OCSPSigning"
	case x509.ExtKeyUsageAny:
		return "any"
	case x509.ExtKeyUsageCodeSigning:
		return "codeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "emailProtection"
	case x509.ExtKeyUsageTimeStamping:
		return "timeStamping"
	}
	return fmt.Sprintf("eku(%d)", int(u))
}
