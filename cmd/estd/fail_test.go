package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ffbarrie/est/internal/faults"
)

func runFailT(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runFail(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestFailCLI(t *testing.T) {
	set := faults.NewSet()
	srv := httptest.NewServer(faults.Handler(set))
	t.Cleanup(srv.Close)
	url := srv.URL

	if code, out, _ := runFailT("list", "-url", url); code != 0 || !strings.Contains(out, "No forced failures") {
		t.Errorf("empty list: %d %q", code, out)
	}
	code, out, errOut := runFailT("add", "-url", url, "-action", "status", "-status", "503", "-message", "CA down",
		"-retry-after", "30s", "-endpoint", "simpleenroll", "-device", "AG-000123", "-times", "2")
	if code != 0 || !strings.Contains(out, `Rule 1: answer 503 "CA down" with Retry-After 30s, for simpleenroll from AG-000123, 2 of 2 left`) {
		t.Errorf("add: %d %q %q", code, out, errOut)
	}
	if code, out, _ := runFailT("add", "-url", url+"/", "-action", "delay", "-delay", "5s"); code != 0 ||
		!strings.Contains(out, "Rule 2: wait 5s, then handle normally, for any endpoint from any device, until removed") {
		t.Errorf("add delay: %d %q", code, out)
	}
	for _, a := range []string{"pending", "drop", "drop_after"} {
		if code, _, errOut := runFailT("add", "-url", url, "-action", a); code != 0 {
			t.Errorf("add %s: %d %q", a, code, errOut)
		}
	}
	if code, out, _ := runFailT("list", "-url", url); code != 0 || strings.Count(out, "Rule ") != 5 ||
		!strings.Contains(out, "answer 202 pending") || !strings.Contains(out, "handle, then drop the connection") {
		t.Errorf("list: %d %q", code, out)
	}
	if code, out, _ := runFailT("clear", "-url", url, "-id", "1"); code != 0 || !strings.Contains(out, "Removed rule 1") {
		t.Errorf("clear one: %d %q", code, out)
	}
	if code, _, errOut := runFailT("clear", "-url", url, "-id", "1"); code != 1 || !strings.Contains(errOut, "no such rule") {
		t.Errorf("clear missing: %d %q", code, errOut)
	}
	if code, out, _ := runFailT("clear", "-url", url); code != 0 || !strings.Contains(out, "Removed 4 rule(s)") || len(set.List()) != 0 {
		t.Errorf("clear all: %d %q", code, out)
	}
	if code, _, errOut := runFailT("add", "-url", url, "-action", "status", "-status", "200"); code != 1 || !strings.Contains(errOut, "400-599") {
		t.Errorf("invalid rule: %d %q", code, errOut)
	}

	// A production estd (or another server): a clear message.
	plain := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)
	if code, _, errOut := runFailT("list", "-url", plain.URL); code != 1 || !strings.Contains(errOut, "isn't a development build") {
		t.Errorf("production estd: %d %q", code, errOut)
	}
	for _, args := range [][]string{{}, {"explode"}, {"add", "-bogus"}} {
		if code, _, _ := runFailT(args...); code != 2 {
			t.Errorf("%v: %d, want 2", args, code)
		}
	}
}
