package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	out := filepath.Join(t.TempDir(), "devices")

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{"no args", nil, 2, ""},
		{"help", []string{"help"}, 0, "Commands:"},
		{"unknown command", []string{"frob"}, 2, ""},
		{"init missing flags", []string{"init", "-dir", pki}, 2, ""},
		{"issue before init", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-1"}, 1, ""},
		{"init", []string{"init", "-dir", pki, "-vendor", "Acme Gaming"}, 0, "root.crt"},
		{"init again", []string{"init", "-dir", pki, "-vendor", "Acme Gaming"}, 1, ""},
		{"issue missing serial", []string{"issue", "-dir", pki, "-out", out}, 2, ""},
		{"issue", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-000123", "-cn", "Phoenix 27"}, 0, "SERIALNUMBER=AG-000123"},
		{"issue same serial", []string{"issue", "-dir", pki, "-out", out, "-serial", "AG-000123"}, 1, ""},
		{"bad flag", []string{"issue", "-nope"}, 2, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tc.args, &stdout, &stderr); code != tc.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tc.wantCode, stderr.String())
			}
			if tc.wantOut != "" && !strings.Contains(stdout.String(), tc.wantOut) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tc.wantOut)
			}
		})
	}

	if _, err := os.Stat(filepath.Join(out, "AG-000123", "chain.pem")); err != nil {
		t.Errorf("device chain not written: %v", err)
	}
}
