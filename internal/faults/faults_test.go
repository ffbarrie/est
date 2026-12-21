package faults

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/observe"
)

func TestValidate(t *testing.T) {
	ok := []Rule{
		{Action: ActionStatus, Status: 503, RetryAfter: Duration(30 * time.Second), Message: "busy"},
		{Action: ActionPending},
		{Action: ActionPending, RetryAfter: Duration(5 * time.Second), Message: "wait"},
		{Action: ActionDelay, Delay: Duration(time.Second), Endpoint: "simpleenroll", Device: "AG-1"},
		{Action: ActionDrop, Endpoint: "cacerts"},
		{Action: ActionDropAfter, Times: 3},
	}
	for _, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	bad := map[string]Rule{
		"no action":        {},
		"unknown action":   {Action: "explode"},
		"status 200":       {Action: ActionStatus, Status: 200},
		"status 600":       {Action: ActionStatus, Status: 600},
		"pending status":   {Action: ActionPending, Status: 202},
		"no delay":         {Action: ActionDelay},
		"long delay":       {Action: ActionDelay, Delay: Duration(3 * time.Minute)},
		"delay on drop":    {Action: ActionDrop, Delay: Duration(time.Second)},
		"message on drop":  {Action: ActionDrop, Message: "x"},
		"status on drop":   {Action: ActionDrop, Status: 500},
		"bad endpoint":     {Action: ActionDrop, Endpoint: "fullcmc"},
		"negative times":   {Action: ActionDrop, Times: -1},
		"long device":      {Action: ActionDrop, Device: strings.Repeat("x", 65)},
		"negative retry":   {Action: ActionPending, RetryAfter: Duration(-time.Second)},
		"retry over a day": {Action: ActionPending, RetryAfter: Duration(25 * time.Hour)},
		"retry on delay":   {Action: ActionDelay, Delay: Duration(time.Second), RetryAfter: Duration(time.Second)},
	}
	for name, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSet(t *testing.T) {
	s := NewSet()
	s.now = func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }
	if _, err := s.Add(Rule{Action: "nope"}); err == nil {
		t.Fatal("invalid rule added")
	}
	r1, _ := s.Add(Rule{Action: ActionDrop, Endpoint: "simpleenroll", Device: "AG-1", Times: 2, ID: 99, Hits: 7})
	r2, _ := s.Add(Rule{Action: ActionStatus, Status: 500})
	if r1.ID != 1 || r2.ID != 2 || r1.Remaining != 2 || r1.Hits != 0 || r1.Created.IsZero() {
		t.Fatalf("stored %+v %+v", r1, r2)
	}
	// The first matching rule applies; device and endpoint must both match.
	if r, ok := s.take("simpleenroll", "AG-1"); !ok || r.ID != 1 || r.Remaining != 1 || r.Hits != 1 {
		t.Errorf("first take: %+v %v", r, ok)
	}
	if r, _ := s.take("simpleenroll", "AG-2"); r.ID != 2 {
		t.Errorf("other device: rule %d", r.ID)
	}
	if r, _ := s.take("cacerts", "AG-1"); r.ID != 2 {
		t.Errorf("other endpoint: rule %d", r.ID)
	}
	// Times runs out: the rule goes away.
	if r, _ := s.take("simpleenroll", "AG-1"); r.ID != 1 || r.Remaining != 0 {
		t.Errorf("last take: %+v", r)
	}
	if l := s.List(); len(l) != 1 || l[0].ID != 2 || l[0].Hits != 2 {
		t.Errorf("after running out: %+v", l)
	}
	if s.Remove(1) || !s.Remove(2) || len(s.List()) != 0 {
		t.Error("remove")
	}
	if _, ok := s.take("cacerts", ""); ok {
		t.Error("matched with no rules")
	}
	for i := 0; i < MaxRules; i++ {
		if _, err := s.Add(Rule{Action: ActionDrop}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Add(Rule{Action: ActionDrop}); err == nil {
		t.Error("more than MaxRules")
	}
	if n := s.Clear(); n != MaxRules || len(s.List()) != 0 {
		t.Errorf("clear: %d", n)
	}
}

// serve runs s in front of a handler that counts what it handles and
// answers 200 "handled", traced into hub.
func serve(t *testing.T, s *Set, hub *observe.Hub) (*httptest.Server, *int32) {
	t.Helper()
	var handled int32
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&handled, 1)
		_, _ = io.WriteString(w, "handled")
	})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// As estd does: a client certificate, and a trace.
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{SerialNumber: r.Header.Get("X-Serial")}}}}
		tr := hub.Begin(r, strings.TrimPrefix(r.URL.Path, "/.well-known/est/"))
		r = r.WithContext(observe.WithTrace(r.Context(), tr))
		if s.Intercept(w, r, next) {
			return
		}
		next.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, &handled
}

func get(t *testing.T, srv *httptest.Server, path, serial string) (*http.Response, string, error) {
	t.Helper()
	req, _ := http.NewRequest("GET", srv.URL+"/.well-known/est/"+path, nil)
	req.Header.Set("X-Serial", serial)
	// A fresh connection each time: Go's client retries an idempotent
	// request whose reused connection closes, which would hide a drop.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b), nil
}

func steps(hub *observe.Hub) []string {
	var out []string
	for _, e := range hub.Since(0) {
		if e.Type == observe.TypeStep {
			out = append(out, e.Detail)
		}
	}
	return out
}

func TestIntercept(t *testing.T) {
	s := NewSet()
	hub := observe.NewHub(100)
	srv, handled := serve(t, s, hub)

	// No rule: handled normally.
	if resp, body, _ := get(t, srv, "cacerts", ""); resp.StatusCode != 200 || body != "handled" {
		t.Fatalf("no rule: %d %q", resp.StatusCode, body)
	}

	// status, once, for one device.
	s.Add(Rule{Action: ActionStatus, Status: 503, Message: "CA down", RetryAfter: Duration(30 * time.Second), Device: "AG-1", Times: 1})
	if resp, body, _ := get(t, srv, "simpleenroll", "AG-2"); resp.StatusCode != 200 {
		t.Errorf("other device: %d %q", resp.StatusCode, body)
	}
	resp, body, _ := get(t, srv, "simpleenroll", "AG-1")
	if resp.StatusCode != 503 || strings.TrimSpace(body) != "CA down" || resp.Header.Get("Retry-After") != "30" {
		t.Errorf("status: %d %q %q", resp.StatusCode, body, resp.Header.Get("Retry-After"))
	}
	if resp, _, _ := get(t, srv, "simpleenroll", "AG-1"); resp.StatusCode != 200 {
		t.Errorf("after times ran out: %d", resp.StatusCode)
	}
	if st := steps(hub); len(st) != 1 || !strings.Contains(st[0], "rule 1: answer 503 (0 more)") {
		t.Errorf("trace steps %q", st)
	}

	// status without message or Retry-After.
	s.Add(Rule{Action: ActionStatus, Status: 500, Times: 1})
	resp, body, _ = get(t, srv, "cacerts", "")
	if resp.StatusCode != 500 || !strings.Contains(body, "Internal Server Error (forced)") || resp.Header.Get("Retry-After") != "" {
		t.Errorf("bare status: %d %q %q", resp.StatusCode, body, resp.Header.Get("Retry-After"))
	}

	// pending: 202, default Retry-After 60.
	s.Add(Rule{Action: ActionPending, Times: 1})
	resp, body, _ = get(t, srv, "simpleenroll", "")
	if resp.StatusCode != 202 || resp.Header.Get("Retry-After") != "60" || !strings.Contains(body, "pending (forced)") {
		t.Errorf("pending: %d %q %q", resp.StatusCode, body, resp.Header.Get("Retry-After"))
	}

	// delay, then handled.
	before := atomic.LoadInt32(handled)
	s.Add(Rule{Action: ActionDelay, Delay: Duration(150 * time.Millisecond), Times: 1})
	start := time.Now()
	resp, body, _ = get(t, srv, "simpleenroll", "")
	if resp.StatusCode != 200 || body != "handled" || time.Since(start) < 150*time.Millisecond || atomic.LoadInt32(handled) != before+1 {
		t.Errorf("delay: %d %q after %s", resp.StatusCode, body, time.Since(start))
	}

	// drop: no answer, not handled.
	before = atomic.LoadInt32(handled)
	s.Add(Rule{Action: ActionDrop, Times: 1})
	if _, _, err := get(t, srv, "simpleenroll", ""); err == nil {
		t.Error("drop: got an answer")
	}
	if atomic.LoadInt32(handled) != before {
		t.Error("drop: the request was handled")
	}

	// drop_after: handled, but no answer.
	s.Add(Rule{Action: ActionDropAfter, Times: 1})
	if _, _, err := get(t, srv, "simpleenroll", ""); err == nil {
		t.Error("drop_after: got an answer")
	}
	if atomic.LoadInt32(handled) != before+1 {
		t.Error("drop_after: the request wasn't handled")
	}
	var ends []observe.Event
	for _, e := range hub.Since(0) {
		if e.Type == observe.TypeResponse {
			ends = append(ends, e)
		}
	}
	last := ends[len(ends)-1]
	if !strings.Contains(last.Detail, "handled with 200, then the connection was dropped") {
		t.Errorf("drop_after trace: %+v", last)
	}
	if !strings.Contains(ends[len(ends)-2].Detail, "connection dropped (forced)") {
		t.Errorf("drop trace: %+v", ends[len(ends)-2])
	}
	if len(s.List()) != 0 {
		t.Errorf("rules left: %+v", s.List())
	}
}

func TestHandler(t *testing.T) {
	s := NewSet()
	srv := httptest.NewServer(Handler(s))
	t.Cleanup(srv.Close)
	do := func(method, path, body string, header map[string]string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	jsonCT := map[string]string{"Content-Type": "application/json"}

	code, body := do("POST", "/dev/faults", `{"action":"status","status":503,"retry_after":"30s","endpoint":"simpleenroll","times":2}`, jsonCT)
	var stored Rule
	_ = json.Unmarshal([]byte(body), &stored)
	if code != 201 || stored.ID != 1 || time.Duration(stored.RetryAfter) != 30*time.Second || stored.Remaining != 2 {
		t.Fatalf("add: %d %s", code, body)
	}
	if code, body := do("GET", "/dev/faults", "", nil); code != 200 || !strings.Contains(body, `"retry_after":"30s"`) || !strings.Contains(body, `"id":1`) {
		t.Errorf("list: %d %s", code, body)
	}
	for name, c := range map[string]struct {
		method, path, body string
		header             map[string]string
		want               int
	}{
		"form post":             {"POST", "/dev/faults", `{"action":"drop"}`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 415},
		"other origin":          {"POST", "/dev/faults", `{"action":"drop"}`, map[string]string{"Content-Type": "application/json", "Origin": "http://evil.example"}, 403},
		"unknown field":         {"POST", "/dev/faults", `{"action":"drop","boom":1}`, jsonCT, 400},
		"bad duration":          {"POST", "/dev/faults", `{"action":"delay","delay":5}`, jsonCT, 400},
		"invalid rule":          {"POST", "/dev/faults", `{"action":"status","status":200}`, jsonCT, 400},
		"delete elsewhere":      {"DELETE", "/dev/faults", "", map[string]string{"Origin": "http://evil.example"}, 403},
		"delete one, elsewhere": {"DELETE", "/dev/faults/1", "", map[string]string{"Origin": "http://evil.example"}, 403},
		"delete missing":        {"DELETE", "/dev/faults/42", "", nil, 404},
		"delete non-number":     {"DELETE", "/dev/faults/x", "", nil, 404},
	} {
		if code, body := do(c.method, c.path, c.body, c.header); code != c.want {
			t.Errorf("%s: %d %s, want %d", name, code, body, c.want)
		}
	}
	// Same origin (the page itself) is fine.
	host := strings.TrimPrefix(srv.URL, "http://")
	if code, _ := do("POST", "/dev/faults", `{"action":"drop"}`, map[string]string{"Content-Type": "application/json", "Origin": "http://" + host}); code != 201 {
		t.Errorf("same origin: %d", code)
	}
	if code, _ := do("DELETE", "/dev/faults/1", "", nil); code != 204 || len(s.List()) != 1 {
		t.Errorf("delete one: %d, %d left", code, len(s.List()))
	}
	if code, body := do("DELETE", "/dev/faults", "", nil); code != 200 || !strings.Contains(body, `"removed":1`) {
		t.Errorf("delete all: %d %s", code, body)
	}
	big := bytes.Repeat([]byte("x"), 20<<10)
	if code, _ := do("POST", "/dev/faults", `{"action":"drop","message":"`+string(big)+`"}`, jsonCT); code != 400 {
		t.Errorf("oversized: %d", code)
	}
}
