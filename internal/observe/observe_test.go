package observe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHub_RingAndSince(t *testing.T) {
	h := NewHub(3)
	for i := 0; i < 5; i++ {
		h.Publish(Event{Type: TypeLog, Detail: string(rune('a' + i))})
	}
	if h.Latest() != 5 {
		t.Fatalf("Latest = %d", h.Latest())
	}
	all := h.Since(0)
	if len(all) != 3 || all[0].Seq != 3 || all[2].Seq != 5 || all[0].Detail != "c" || all[0].Time.IsZero() {
		t.Fatalf("kept %+v", all)
	}
	if got := h.Since(4); len(got) != 1 || got[0].Seq != 5 {
		t.Errorf("Since(4) = %+v", got)
	}
	if got := h.Since(5); got != nil {
		t.Errorf("Since(latest) = %+v", got)
	}
	if NewHub(0).size != DefaultBuffer {
		t.Error("default buffer")
	}
}

func TestHub_Subscribe(t *testing.T) {
	h := NewHub(10)
	h.Publish(Event{Detail: "before"})
	past, ch, stop := h.SubscribeSince(0, 2)
	if len(past) != 1 || past[0].Detail != "before" {
		t.Fatalf("past %+v", past)
	}
	h.Publish(Event{Detail: "live"})
	if e := <-ch; e.Detail != "live" || e.Seq != 2 {
		t.Errorf("live %+v", e)
	}
	// A subscriber that falls behind is cut off, not blocked on.
	for i := 0; i < 3; i++ {
		h.Publish(Event{Detail: "flood"})
	}
	n := 0
	for range ch {
		n++
	}
	if n != 2 {
		t.Errorf("got %d buffered events before the cut-off, want 2", n)
	}
	stop() // after being cut off: no panic
	stop()

	ch2, stop2 := h.Subscribe(1)
	stop2()
	if _, ok := <-ch2; ok {
		t.Error("channel open after stop")
	}
	h.Publish(Event{}) // no subscribers: fine
}

func TestNilHubAndTrace(t *testing.T) {
	var h *Hub
	h.Publish(Event{})
	tr := h.Begin(httptest.NewRequest("GET", "/", nil), "x")
	if tr != nil || tr.ID() != "" {
		t.Fatal("nil hub gave a trace")
	}
	tr.Step("s", OK, "d")
	tr.StepCert("s", OK, "d")
	tr.End(200, "")
	if FromContext(context.Background()) != nil || FromContext(WithTrace(context.Background(), nil)) != nil {
		t.Error("trace from an empty context")
	}
}

func testCert(t *testing.T) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x1234), Subject: pkix.Name{CommonName: "ACM_000123", OrganizationalUnit: []string{"G2S_egm"}},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestTrace(t *testing.T) {
	h := NewHub(100)
	cert := testCert(t)
	r := httptest.NewRequest("POST", "/.well-known/est/simpleenroll", nil)
	r.RemoteAddr = "192.0.2.7:5000"
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	tr := h.Begin(r, "simpleenroll")
	if FromContext(WithTrace(context.Background(), tr)) != tr || tr.ID() != "1" {
		t.Fatal("trace in context")
	}
	tr.Step("vendor list", OK, "on the list", "device", "acme/AG-1", "odd")
	tr.StepCert("issue", OK, "issued", SummarizeCert("issued", cert))
	tr.End(202, "waiting", "retry_after", "60 s")
	tr2 := h.Begin(httptest.NewRequest("GET", "/x", nil), "cacerts")
	tr2.End(403, "no")
	tr2.End(200, "")

	ev := h.Since(0)
	if len(ev) != 7 {
		t.Fatalf("%d events", len(ev))
	}
	req := ev[0]
	if req.Type != TypeRequest || req.Remote != "192.0.2.7:5000" || len(req.Certs) != 1 || req.Certs[0].Role != "client" ||
		req.Certs[0].Subject != "CN=ACM_000123,OU=G2S_egm" || req.Detail != "POST /.well-known/est/simpleenroll" {
		t.Errorf("request event %+v", req)
	}
	if s := ev[1]; s.Step != "vendor list" || s.Outcome != OK || s.Fields["device"] != "acme/AG-1" || len(s.Fields) != 1 || s.Request != "1" {
		t.Errorf("step %+v", s)
	}
	if s := ev[2]; len(s.Certs) != 1 || s.Certs[0].Serial != "1234" || s.Certs[0].Key != "ECDSA P-256" ||
		strings.Join(s.Certs[0].EKU, ",") != "clientAuth,serverAuth" || !strings.Contains(s.Certs[0].PEM, "BEGIN CERTIFICATE") || len(s.Certs[0].SHA256) != 64 {
		t.Errorf("cert step %+v", s.Certs)
	}
	if e := ev[3]; e.Type != TypeResponse || e.Outcome != Hold || e.Status != 202 || e.Fields["retry_after"] != "60 s" || e.DurationMS < 0 {
		t.Errorf("response %+v", e)
	}
	if ev[4].Request != "2" || ev[5].Outcome != Fail || ev[6].Outcome != OK {
		t.Errorf("second request %+v %+v %+v", ev[4], ev[5], ev[6])
	}
	// Verified chains, when present, are what is shown.
	r.TLS.VerifiedChains = [][]*x509.Certificate{{cert, cert}}
	h.Begin(r, "x")
	if last := h.Since(7); len(last[0].Certs) != 2 || last[0].Certs[1].Role != "chain" {
		t.Errorf("verified chain %+v", last[0].Certs)
	}
}

func TestSummarizeCSR(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, k)
	csr, _ := x509.ParseCertificateRequest(der)
	c := SummarizeCSR(csr)
	if c.Role != "csr" || c.Subject != "CN=x" || c.Key != "ECDSA P-384" || len(c.SHA256) != 64 || !strings.Contains(c.PEM, "CERTIFICATE REQUEST") {
		t.Errorf("%+v", c)
	}
}

func TestLogHandler(t *testing.T) {
	h := NewHub(100)
	var out strings.Builder
	logger := slog.New(LogHandler(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelWarn}), h))
	logger.Debug("debug line")
	logger.Info("loaded", "vendor", "acme")
	logger.With("a", 1).WithGroup("g").Warn("careful", "b", 2)
	tr := h.Begin(httptest.NewRequest("GET", "/", nil), "x")
	logger.ErrorContext(WithTrace(context.Background(), tr), "broke")

	var logs []Event
	for _, e := range h.Since(0) {
		if e.Type == TypeLog {
			logs = append(logs, e)
		}
	}
	if len(logs) != 3 {
		t.Fatalf("log events %+v", logs)
	}
	if logs[0].Detail != "loaded" || logs[0].Level != "INFO" || logs[0].Fields["vendor"] != "acme" {
		t.Errorf("%+v", logs[0])
	}
	if logs[1].Fields["a"] != "1" || logs[1].Fields["g.b"] != "2" || logs[1].Level != "WARN" {
		t.Errorf("%+v", logs[1])
	}
	if logs[2].Request != tr.ID() {
		t.Errorf("request ID on a log line: %+v", logs[2])
	}
	// The wrapped handler still gets what its level allows, and only that.
	if strings.Contains(out.String(), "loaded") || !strings.Contains(out.String(), "careful") || !strings.Contains(out.String(), "broke") {
		t.Errorf("text log:\n%s", out.String())
	}

	// Debug lines go to a handler that wants them, never to the hub.
	h2 := NewHub(10)
	var dbg strings.Builder
	slog.New(LogHandler(slog.NewTextHandler(&dbg, &slog.HandlerOptions{Level: slog.LevelDebug}), h2)).Debug("detail")
	if len(h2.Since(0)) != 0 || !strings.Contains(dbg.String(), "detail") {
		t.Errorf("debug: %d events, text %q", len(h2.Since(0)), dbg.String())
	}
}

// readSSE reads events from an SSE stream until n data events arrive.
func readSSE(t *testing.T, body io.Reader, n int) (names []string, events []Event) {
	t.Helper()
	sc := bufio.NewScanner(body)
	name := ""
	for sc.Scan() && len(events) < n {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "event: "):
			name = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			if name != "" {
				names = append(names, name)
				name = ""
				continue
			}
			var e Event
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &e); err != nil {
				t.Fatal(err)
			}
			events = append(events, e)
		}
	}
	return names, events
}

func TestHandler(t *testing.T) {
	h := NewHub(100)
	h.Publish(Event{Type: TypeLog, Detail: "one"})
	h.Publish(Event{Type: TypeLog, Detail: "two"})
	srv := httptest.NewServer(Handler(h))
	// Registered first, so it runs last: after the streams are closed
	// (Close waits for open connections).
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(page), "estd · live requests") ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("page: %d %s", resp.StatusCode, resp.Header)
	}
	if strings.Contains(string(page), "innerHTML") {
		t.Error("the page uses innerHTML; build it with text nodes")
	}
	if resp, _ := http.Get(srv.URL + "/nope"); resp.StatusCode != 404 {
		t.Errorf("unknown path: %d", resp.StatusCode)
	}

	resp, err = http.Get(srv.URL + "/api/events?since=1")
	if err != nil {
		t.Fatal(err)
	}
	var got []Event
	_ = json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if len(got) != 1 || got[0].Detail != "two" {
		t.Errorf("api since=1: %+v", got)
	}
	if resp, _ := http.Get(srv.URL + "/api/events?since=x"); resp.StatusCode != 400 {
		t.Errorf("bad since: %d", resp.StatusCode)
	}
	resp, _ = http.Get(srv.URL + "/api/events?since=9")
	body, _ := io.ReadAll(resp.Body)
	if strings.TrimSpace(string(body)) != "[]" {
		t.Errorf("nothing new: %q", body)
	}

	stream := func(query string, header map[string]string) *http.Response {
		req, _ := http.NewRequest("GET", srv.URL+"/events"+query, nil)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("content type %q", ct)
		}
		return resp
	}

	// Replay from Last-Event-ID, then live.
	resp = stream("", map[string]string{"Last-Event-ID": "1"})
	go func() { time.Sleep(50 * time.Millisecond); h.Publish(Event{Type: TypeLog, Detail: "three"}) }()
	names, events := readSSE(t, resp.Body, 2)
	if len(names) != 0 || len(events) != 2 || events[0].Detail != "two" || events[1].Detail != "three" {
		t.Errorf("replay + live: %v %+v", names, events)
	}

	// since=now: new events only.
	resp = stream("?since=now", nil)
	go func() { time.Sleep(50 * time.Millisecond); h.Publish(Event{Type: TypeLog, Detail: "four"}) }()
	_, events = readSSE(t, resp.Body, 1)
	if len(events) != 1 || events[0].Detail != "four" {
		t.Errorf("since=now: %+v", events)
	}

	// A resume point from before a restart: reset, then everything kept.
	resp = stream("?since=500", nil)
	names, events = readSSE(t, resp.Body, 4)
	if len(names) != 1 || names[0] != "reset" || len(events) != 4 || events[0].Detail != "one" {
		t.Errorf("after restart: %v %+v", names, events)
	}

	if resp, _ := http.Get(srv.URL + "/events?since=-1"); resp.StatusCode != 400 {
		t.Errorf("bad since on the stream: %d", resp.StatusCode)
	}
}

func TestTrace_EndOutcome(t *testing.T) {
	for status, want := range map[int]Outcome{200: OK, 202: Hold, 400: Fail, 503: Fail, 0: Fail} {
		h := NewHub(10)
		tr := h.Begin(httptest.NewRequest("GET", "/.well-known/est/cacerts", nil), "cacerts")
		tr.End(status, "")
		ev := h.Since(0)
		if got := ev[len(ev)-1].Outcome; got != want {
			t.Errorf("End(%d): outcome %q, want %q", status, got, want)
		}
	}
}
