//go:build estddev

package devclock

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"400d": 400 * 24 * time.Hour, "+400d": 400 * 24 * time.Hour, "1d12h": 36 * time.Hour,
		"25h": 25 * time.Hour, "-90m": -90 * time.Minute, "-30d": -30 * 24 * time.Hour, "0": 0, "0d": 0,
	} {
		if got, err := Parse(in); err != nil || got != want {
			t.Errorf("Parse(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "d", "x", "1y", "1d-2h", "--1h", "d5h", "99999d", "1.5d"} {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
	for d, want := range map[time.Duration]string{0: "0", 400 * 24 * time.Hour: "400d", 36 * time.Hour: "1d12h0m0s",
		-2 * time.Hour: "-2h0m0s", -24 * time.Hour: "-1d"} {
		if got := Format(d); got != want {
			t.Errorf("Format(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestClock(t *testing.T) {
	real := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	c := &Clock{real: func() time.Time { return real }}
	if !c.Now().Equal(real) || c.Offset() != 0 {
		t.Fatal("zero clock isn't the real time")
	}
	if err := c.Advance(25 * time.Hour); err != nil || !c.Now().Equal(real.Add(25*time.Hour)) {
		t.Errorf("advance: %v %v", c.Now(), err)
	}
	if err := c.Advance(-26 * time.Hour); err != nil || c.Offset() != -time.Hour {
		t.Errorf("back: %v %v", c.Offset(), err)
	}
	if d := c.Describe(); d != "estd's clock is 1h0m0s behind the real time: 2026-12-21 11:00:00 UTC" {
		t.Errorf("Describe: %q", d)
	}
	c.Set(400 * 24 * time.Hour)
	if d := c.Describe(); d != "estd's clock is 400d ahead of the real time: 2028-01-25 12:00:00 UTC" {
		t.Errorf("Describe: %q", d)
	}
	if err := c.Set(MaxOffset + time.Hour); err == nil || c.Offset() != 400*24*time.Hour {
		t.Error("an offset beyond the limit was accepted")
	}
	if err := c.Advance(MaxOffset); err == nil {
		t.Error("advance beyond the limit accepted")
	}
	if err := c.Set(-MaxOffset); err != nil {
		t.Errorf("-MaxOffset: %v", err)
	}
}

func TestHandler(t *testing.T) {
	c := &Clock{}
	srv := httptest.NewServer(Handler(c))
	t.Cleanup(srv.Close)
	call := func(method, ctype, origin, body string) (int, State) {
		req, _ := http.NewRequest(method, srv.URL+"/dev/clock", strings.NewReader(body))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var st State
		json.NewDecoder(resp.Body).Decode(&st)
		return resp.StatusCode, st
	}
	if code, st := call("GET", "", "", ""); code != 200 || st.Offset != "0" || st.Now.Sub(st.Real) != 0 {
		t.Errorf("GET: %d %+v", code, st)
	}
	const js = "application/json"
	if code, st := call("POST", js, srv.URL, `{"advance":"400d"}`); code != 200 || st.Offset != "400d" || st.Now.Sub(st.Real) != 400*24*time.Hour {
		t.Errorf("advance: %d %+v", code, st)
	}
	if code, st := call("POST", js, "", `{"advance":"-1d"}`); code != 200 || st.Offset != "399d" {
		t.Errorf("advance back: %d %+v", code, st)
	}
	for name, c2 := range map[string]struct {
		ctype, origin, body string
		want                int
	}{
		"both":          {js, "", `{"advance":"1h","offset":"0"}`, 400},
		"neither":       {js, "", `{}`, 400},
		"bad value":     {js, "", `{"advance":"soon"}`, 400},
		"too far":       {js, "", `{"advance":"36600d"}`, 400},
		"unknown field": {js, "", `{"freeze":true}`, 400},
		"cross-origin":  {js, "http://evil.example", `{"offset":"0"}`, 403},
		"form":          {"text/plain", "", `{"offset":"0"}`, 415},
	} {
		if code, _ := call("POST", c2.ctype, c2.origin, c2.body); code != c2.want {
			t.Errorf("%s: %d, want %d", name, code, c2.want)
		}
	}
	if c.Offset() != 399*24*time.Hour {
		t.Errorf("a refused request moved the clock: %v", c.Offset())
	}
	if code, st := call("POST", js, "", `{"offset":"0"}`); code != 200 || st.Offset != "0" || c.Offset() != 0 {
		t.Errorf("reset: %d %+v", code, st)
	}
}
