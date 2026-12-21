package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func runClockT(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runClock(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestClockCLI_Usage(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"-advance", "1d", "-reset"}, {"-offset", "1d", "-advance", "1h"}, {"-bogus"}} {
		if code, _, _ := runClockT(args...); code != 2 {
			t.Errorf("%v: %d, want 2", args, code)
		}
	}
	plain := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)
	if code, _, errOut := runClockT("-url", plain.URL); code != 1 || !strings.Contains(errOut, "isn't a development build") {
		t.Errorf("production estd: %d %q", code, errOut)
	}
}
