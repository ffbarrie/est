//go:build estddev

package main

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ffbarrie/est/internal/devclock"
)

func TestClockCLI(t *testing.T) {
	c := &devclock.Clock{}
	srv := httptest.NewServer(devclock.Handler(c))
	t.Cleanup(srv.Close)
	u := srv.URL
	if code, out, _ := runClockT("-url", u); code != 0 || !strings.Contains(out, "(the real time)") {
		t.Errorf("show: %d %q", code, out)
	}
	if code, out, _ := runClockT("-advance", "400d", "-url", u); code != 0 || !strings.Contains(out, "(offset 400d)") || !strings.Contains(out, "real time:") {
		t.Errorf("advance: %d %q", code, out)
	}
	if code, out, _ := runClockT("-advance", "-1d", "-url", u); code != 0 || !strings.Contains(out, "(offset 399d)") {
		t.Errorf("advance back: %d %q", code, out)
	}
	if code, out, _ := runClockT("-offset", "25h", "-url", u); code != 0 || !strings.Contains(out, "(offset 1d1h0m0s)") {
		t.Errorf("offset: %d %q", code, out)
	}
	if code, _, errOut := runClockT("-advance", "soon", "-url", u); code != 1 || !strings.Contains(errOut, "400 Bad Request") {
		t.Errorf("bad value: %d %q", code, errOut)
	}
	if code, out, _ := runClockT("-reset", "-url", u); code != 0 || !strings.Contains(out, "(the real time)") || c.Offset() != 0 {
		t.Errorf("reset: %d %q", code, out)
	}
}
