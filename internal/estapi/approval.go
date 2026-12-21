package estapi

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/observe"
	"github.com/ffbarrie/est/internal/store"
)

// Operator approval of bootstrap enrollments (RFC 7030 §4.2.3). A vendor's
// policy decides which bootstraps wait: none, re-bootstraps only (a device
// that already has certificates — after a RAM clear, or a clone of it), or
// all. A waiting request gets 202 Accepted with Retry-After; the device
// repeats it, with the same key, until the operator approves it (`estd
// approve`), which lets exactly that key through once, or denies it (403).

// When bootstraps wait for an operator.
const (
	ApproveNone        = "none"
	ApproveRebootstrap = "rebootstrap"
	ApproveAll         = "all"
)

// DefaultApprovalRetryAfter is the Retry-After of a held request.
const DefaultApprovalRetryAfter = time.Minute

// maxPendingPerDevice bounds the requests one device can have waiting: a
// device presenting a new key each time could otherwise fill the store.
// A few are plenty to show an operator a genuine request next to a clone's.
const maxPendingPerDevice = 5

// ApprovalPolicy says which bootstraps wait for an operator.
type ApprovalPolicy struct {
	// Require maps vendor IDs to ApproveRebootstrap or ApproveAll; a vendor
	// not listed (or ApproveNone) never waits.
	Require map[string]string
	// RetryAfter is sent with 202 (default DefaultApprovalRetryAfter).
	RetryAfter time.Duration
}

func (p *ApprovalPolicy) needs(vendor string, rebootstrap bool) bool {
	if p == nil {
		return false
	}
	switch p.Require[vendor] {
	case ApproveAll:
		return true
	case ApproveRebootstrap:
		return rebootstrap
	}
	return false
}

func (p *ApprovalPolicy) retryAfter() time.Duration {
	if p.RetryAfter > 0 {
		return p.RetryAfter
	}
	return DefaultApprovalRetryAfter
}

// KeyFingerprint is how an approval names the key it's for: the hex
// SHA-256 of the CSR's SubjectPublicKeyInfo.
func KeyFingerprint(csr *x509.CertificateRequest) string {
	sum := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// holdForApproval runs the vendor's approval policy for a bootstrap of dev
// (rebootstrap: it already has certificates). If the request may go ahead
// it returns ok and a function to call once the certificate is issued
// (consuming the approval); otherwise it has answered the request: 202
// while it waits, 403 if denied.
func (s *Server) holdForApproval(w http.ResponseWriter, r *http.Request, dev *devices.Device, csr *x509.CertificateRequest, rebootstrap bool) (consume func(), ok bool) {
	noop := func() {}
	if !s.Approval.needs(dev.Vendor, rebootstrap) {
		return noop, true
	}
	// Don't queue what would be refused anyway.
	if err := checkKeyPolicy(csr.PublicKey); err != nil {
		trace(r).Step("key policy", observe.Fail, err.Error())
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, false
	}
	ctx := r.Context()
	keyFP := KeyFingerprint(csr)
	id := store.ApprovalID(dev.Vendor, dev.SerialNumber, keyFP)
	req, err := s.Store.ApprovalRequest(ctx, id)
	if err != nil {
		slog.Error("simpleenroll: approval store error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil, false
	}
	now := time.Now()
	log := slog.With("vendor", dev.Vendor, "device_serial", dev.SerialNumber, "key_sha256", keyFP, "rebootstrap", rebootstrap)

	switch {
	case req != nil && req.State == store.ApprovalApproved && now.Before(req.ApprovedUntil):
		log.Info("simpleenroll: bootstrap approved by the operator", "approved_by", req.DecidedBy)
		trace(r).Step("operator approval", observe.OK, "approved by "+req.DecidedBy, "key_sha256", keyFP)
		return func() {
			if err := s.Store.DeleteApprovalRequest(ctx, id); err != nil {
				slog.Error("simpleenroll: consume approval", "id", id, "err", err)
			}
		}, true

	case req != nil && req.State == store.ApprovalDenied:
		log.Warn("simpleenroll: bootstrap refused by the operator", "decided_by", req.DecidedBy)
		trace(r).Step("operator approval", observe.Fail, "denied by "+req.DecidedBy, "key_sha256", keyFP)
		http.Error(w, "the operator refused this enrollment request", http.StatusForbidden)
		return nil, false

	case req != nil && req.State == store.ApprovalPending:
		// Still waiting.

	default:
		// New, or an approval that lapsed unused: it waits (again).
		pending, err := s.pendingForDevice(r, dev)
		if err != nil {
			slog.Error("simpleenroll: approval store error", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return nil, false
		}
		if req == nil && pending >= maxPendingPerDevice {
			log.Warn("simpleenroll: too many requests awaiting approval for this device", "pending", pending)
			trace(r).Step("operator approval", observe.Fail, fmt.Sprintf("%d requests from this device already await approval", pending))
			http.Error(w, "too many enrollment requests awaiting approval for this device", http.StatusTooManyRequests)
			return nil, false
		}
		rec := store.ApprovalRequest{
			Vendor: dev.Vendor, DeviceSerial: dev.SerialNumber, KeySHA256: keyFP,
			Subject: csr.Subject.String(), Rebootstrap: rebootstrap,
			RequestedAt: now.UTC().Truncate(time.Second), RemoteAddr: r.RemoteAddr, State: store.ApprovalPending,
		}
		if req == nil {
			err = s.Store.CreateApprovalRequest(ctx, rec)
			if errors.Is(err, store.ErrExists) {
				err = nil // a concurrent request created it
			}
		} else {
			rec.ID = id
			err = s.Store.PutApprovalRequest(ctx, rec)
		}
		if err != nil {
			slog.Error("simpleenroll: record approval request", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return nil, false
		}
		log.Warn("simpleenroll: bootstrap held for operator approval (estd approve)", "subject", rec.Subject)
	}

	trace(r).Step("operator approval", observe.Hold,
		fmt.Sprintf("waiting for the operator: estd approve -device %s/%s -key %s", dev.Vendor, dev.SerialNumber, keyFP[:16]),
		"key_sha256", keyFP)
	w.Header().Set("Retry-After", strconv.Itoa(int(s.Approval.retryAfter().Seconds())))
	http.Error(w, "enrollment request awaiting operator approval", http.StatusAccepted)
	return nil, false
}

// pendingForDevice counts dev's requests awaiting a decision.
func (s *Server) pendingForDevice(r *http.Request, dev *devices.Device) (int, error) {
	all, err := s.Store.ListApprovalRequests(r.Context())
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range all {
		if a.Vendor == dev.Vendor && a.DeviceSerial == dev.SerialNumber && a.State == store.ApprovalPending {
			n++
		}
	}
	return n, nil
}
