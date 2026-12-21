package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func runResetT(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runReset(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestResetCLI_Usage(t *testing.T) {
	for _, args := range [][]string{{}, {"-yes"}, {"list", "-device", "X"}, {"list", "-yes"}, {"-device", "X", "extra"}, {"-bogus"}} {
		if code, _, _ := runResetT(args...); code != 2 {
			t.Errorf("%v: %d, want 2", args, code)
		}
	}
	plain := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)
	for _, args := range [][]string{{"list", "-url", plain.URL}, {"-device", "AG-1", "-yes", "-url", plain.URL}} {
		if code, _, errOut := runResetT(args...); code != 1 || !strings.Contains(errOut, "isn't a development build") {
			t.Errorf("%v against a production estd: %d %q", args, code, errOut)
		}
	}
}
