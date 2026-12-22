// Package faults makes estd fail on purpose, for developers testing an EST
// client: answer a request with a chosen status, hold it with 202, delay
// it, or drop the connection, for chosen endpoints and devices, a set
// number of times or until removed.
//
// It is only compiled into the development build of estd (build tag
// estddev, cmd/estd/dev_on.go); the production binary doesn't contain it.
// Rules live in memory and are managed at runtime over the observation
// listener (Handler): from the observation page and `estd fail`.
package faults

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ffbarrie/est/internal/observe"
)

// Actions.
const (
	// ActionStatus answers with Status (400-599), Message and optional
	// RetryAfter, instead of handling the request.
	ActionStatus = "status"
	// ActionPending answers 202 Accepted with Retry-After, as estd does
	// while a request awaits operator approval.
	ActionPending = "pending"
	// ActionDelay waits Delay, then handles the request normally.
	ActionDelay = "delay"
	// ActionDrop closes the connection without answering.
	ActionDrop = "drop"
	// ActionDropAfter handles the request fully (a certificate is issued
	// and stored), then closes the connection instead of answering.
	ActionDropAfter = "drop_after"
)

// Endpoints a rule may name ("" = any).
var endpoints = map[string]bool{"": true, "cacerts": true, "simpleenroll": true, "simplereenroll": true, "csrattrs": true}

// MaxDelay bounds ActionDelay (the EST listener's write timeout is 60 s,
// and a longer wait mostly tests that).
const MaxDelay = 2 * time.Minute

// MaxRules bounds how many rules may exist at once.
const MaxRules = 100

// Rule is one forced failure.
type Rule struct {
	ID int `json:"id"`
	// Endpoint is the EST operation, without the /.well-known/est/ prefix;
	// "" matches any.
	Endpoint string `json:"endpoint,omitempty"`
	// Device matches the client certificate's subject serialNumber (the
	// device serial, in a factory or an operational certificate); "" any.
	Device string `json:"device,omitempty"`

	Action     string   `json:"action"`
	Status     int      `json:"status,omitempty"`
	Message    string   `json:"message,omitempty"`
	RetryAfter Duration `json:"retry_after,omitempty"`
	Delay      Duration `json:"delay,omitempty"`

	// Times is how many matching requests it applies to; 0 = until removed.
	Times int `json:"times,omitempty"`
	// Remaining (for Times > 0) and Hits are kept by the set.
	Remaining int       `json:"remaining,omitempty"`
	Hits      int       `json:"hits"`
	Created   time.Time `json:"created"`
}

// Duration is a time.Duration that reads and writes as "5s", "1m30s".
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`a duration is a string such as "5s" or "1m30s"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Validate checks a rule as submitted.
func (r *Rule) Validate() error {
	if !endpoints[r.Endpoint] {
		return fmt.Errorf("endpoint %q: use cacerts, simpleenroll, simplereenroll, csrattrs or leave it empty for any", r.Endpoint)
	}
	if len(r.Device) > 64 || len(r.Message) > 512 {
		return errors.New("device is at most 64 characters, message at most 512")
	}
	if r.Times < 0 {
		return errors.New("times must not be negative (0 = until removed)")
	}
	if r.RetryAfter < 0 || time.Duration(r.RetryAfter) > 24*time.Hour {
		return errors.New("retry_after must be between 0 and 24h")
	}
	switch r.Action {
	case ActionStatus:
		if r.Status < 400 || r.Status > 599 {
			return errors.New("status must be 400-599 (use pending for 202)")
		}
	case ActionPending: // always 202: status is refused below
	case ActionDelay:
		if r.Delay <= 0 || time.Duration(r.Delay) > MaxDelay {
			return fmt.Errorf("delay must be between 0 and %s", MaxDelay)
		}
	case ActionDrop, ActionDropAfter:
	default:
		return fmt.Errorf("action %q: use status, pending, delay, drop or drop_after", r.Action)
	}
	if r.Action != ActionDelay && r.Delay != 0 {
		return errors.New("delay applies only to the delay action")
	}
	if r.Action != ActionStatus && r.Action != ActionPending && (r.Message != "" || r.RetryAfter != 0) {
		return errors.New("message and retry_after apply only to status and pending")
	}
	if r.Action != ActionStatus && r.Status != 0 {
		return errors.New("status applies only to the status action")
	}
	return nil
}

// Describe is a short human description, as the trace shows it.
func (r *Rule) Describe() string {
	switch r.Action {
	case ActionStatus:
		return fmt.Sprintf("answer %d", r.Status)
	case ActionPending:
		return "answer 202 pending"
	case ActionDelay:
		return "wait " + time.Duration(r.Delay).String() + ", then handle normally"
	case ActionDrop:
		return "drop the connection without answering"
	case ActionDropAfter:
		return "handle the request, then drop the connection instead of answering"
	}
	return r.Action
}

// Set is the current rules. The zero value is not usable; use NewSet.
type Set struct {
	mu     sync.Mutex
	rules  []*Rule
	nextID int
	now    func() time.Time
}

// NewSet returns an empty Set.
func NewSet() *Set { return &Set{nextID: 1, now: time.Now} }

// Add validates r and adds it, returning the stored copy.
func (s *Set) Add(r Rule) (Rule, error) {
	if err := r.Validate(); err != nil {
		return Rule{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rules) >= MaxRules {
		return Rule{}, fmt.Errorf("at most %d rules; remove some first", MaxRules)
	}
	r.ID, r.Hits, r.Remaining, r.Created = s.nextID, 0, r.Times, s.now().UTC().Truncate(time.Second)
	s.nextID++
	stored := r
	s.rules = append(s.rules, &stored)
	return stored, nil
}

// List returns the rules, oldest first.
func (s *Set) List() []Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Rule, len(s.rules))
	for i, r := range s.rules {
		out[i] = *r
	}
	return out
}

// Remove deletes rule id; false if there is none.
func (s *Set) Remove(id int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.rules {
		if r.ID == id {
			s.rules = append(s.rules[:i], s.rules[i+1:]...)
			return true
		}
	}
	return false
}

// Clear removes every rule and returns how many there were.
func (s *Set) Clear() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.rules)
	s.rules = nil
	return n
}

// take finds the first rule matching endpoint and device, counts the hit
// (a rule with Times that runs out is removed) and returns a copy.
func (s *Set) take(endpoint, device string) (Rule, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.rules {
		if (r.Endpoint != "" && r.Endpoint != endpoint) || (r.Device != "" && r.Device != device) {
			continue
		}
		r.Hits++
		if r.Times > 0 {
			r.Remaining--
			if r.Remaining <= 0 {
				s.rules = append(s.rules[:i], s.rules[i+1:]...)
			}
		}
		return *r, true
	}
	return Rule{}, false
}

// Intercept applies the first rule matching r, if any: it answers r (or
// drops it) and returns true, or delays it and returns false so the caller
// handles it. next handles the request for ActionDropAfter.
func (s *Set) Intercept(w http.ResponseWriter, r *http.Request, next http.Handler) bool {
	endpoint := strings.TrimPrefix(r.URL.Path, "/.well-known/est/")
	device := ""
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		device = r.TLS.PeerCertificates[0].Subject.SerialNumber
	}
	rule, ok := s.take(endpoint, device)
	if !ok {
		return false
	}
	t := observe.FromContext(r.Context())
	left := ""
	if rule.Times > 0 {
		left = fmt.Sprintf(" (%d more)", rule.Remaining)
	}
	t.Step("forced failure", observe.Fail, fmt.Sprintf("rule %d: %s%s", rule.ID, rule.Describe(), left))
	slog.Warn("forced failure", "rule", rule.ID, "action", rule.Action, "endpoint", endpoint, "device", device)

	switch rule.Action {
	case ActionStatus, ActionPending:
		status, msg := rule.Status, rule.Message
		if rule.Action == ActionPending {
			status = http.StatusAccepted
			if msg == "" {
				msg = "enrollment request pending (forced)"
			}
			if rule.RetryAfter == 0 {
				rule.RetryAfter = Duration(time.Minute)
			}
		}
		if msg == "" {
			msg = http.StatusText(status) + " (forced)"
		}
		if rule.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(time.Duration(rule.RetryAfter).Seconds())))
		}
		http.Error(w, msg, status)
		return true
	case ActionDelay:
		select {
		case <-time.After(time.Duration(rule.Delay)):
		case <-r.Context().Done():
		}
		return false
	case ActionDrop:
		t.End(0, "connection dropped (forced), no answer sent")
		panic(http.ErrAbortHandler)
	case ActionDropAfter:
		rec := &discard{header: http.Header{}}
		next.ServeHTTP(rec, r)
		t.End(0, fmt.Sprintf("handled with %d, then the connection was dropped (forced): the client got no answer", rec.statusOr200()))
		panic(http.ErrAbortHandler)
	}
	return false
}

// discard is a ResponseWriter that keeps only the status.
type discard struct {
	header http.Header
	status int
}

func (d *discard) Header() http.Header         { return d.header }
func (d *discard) Write(b []byte) (int, error) { d.statusOr200(); return len(b), nil }
func (d *discard) WriteHeader(code int) {
	if d.status == 0 {
		d.status = code
	}
}
func (d *discard) statusOr200() int {
	if d.status == 0 {
		d.status = http.StatusOK
	}
	return d.status
}

// Handler serves the rules for the observation page and `estd fail`, under
// /dev/faults:
//
//	GET    /dev/faults        {"rules": [...]}
//	POST   /dev/faults        a rule (JSON) → the stored rule, 201
//	DELETE /dev/faults        every rule → {"removed": n}
//	DELETE /dev/faults/{id}   one rule → 204
//
// Changes need a JSON request (POST) and, when the browser sends Origin,
// this listener's own origin, so another web page can't set rules.
func Handler(s *Set) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dev/faults", func(w http.ResponseWriter, r *http.Request) {
		rules := s.List()
		sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
		writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
	})
	mux.HandleFunc("POST /dev/faults", func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			http.Error(w, "send the rule as application/json", http.StatusUnsupportedMediaType)
			return
		}
		var rule Rule
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rule); err != nil {
			http.Error(w, "rule: "+err.Error(), http.StatusBadRequest)
			return
		}
		stored, err := s.Add(rule)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		slog.Warn("forced failure rule added", "rule", stored.ID, "action", stored.Action, "describe", stored.Describe(),
			"endpoint", stored.Endpoint, "device", stored.Device, "times", stored.Times)
		writeJSON(w, http.StatusCreated, stored)
	})
	mux.HandleFunc("DELETE /dev/faults", func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		n := s.Clear()
		slog.Warn("forced failure rules cleared", "removed", n)
		writeJSON(w, http.StatusOK, map[string]int{"removed": n})
	})
	mux.HandleFunc("DELETE /dev/faults/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil || !s.Remove(id) {
			http.Error(w, "no such rule", http.StatusNotFound)
			return
		}
		slog.Warn("forced failure rule removed", "rule", id)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// sameOrigin: no Origin header (a command-line client), or the origin of
// the page this listener serves.
func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o == "" || o == "http://"+r.Host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
