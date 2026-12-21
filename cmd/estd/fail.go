package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/config"
)

const failUsage = `Usage:
  estd fail list  [-url http://127.0.0.1:8090]
  estd fail add   [-url ...] -action status|pending|delay|drop|drop_after
                  [-endpoint simpleenroll] [-device AG-000123] [-times N]
                  [-status 503] [-message text] [-retry-after 30s] [-delay 5s]
  estd fail clear [-url ...] [-id N]

Forced failures, for testing EST clients: a development build of estd
(go build -tags estddev) answers matching requests as told instead of
handling them. Rules live in that estd's memory until removed or it
restarts, and show as a "forced failure" step on the observation page and
in estd watch.

Actions:
  status      answer -status (400-599) with -message and optional -retry-after
  pending     answer 202 with Retry-After (-retry-after, default 60s)
  delay       wait -delay (up to 2m), then handle normally
  drop        close the connection without answering
  drop_after  handle the request (a certificate is issued), then close the
              connection instead of answering

A rule matches -endpoint (cacerts, simpleenroll, simplereenroll, csrattrs;
default any) and -device (the client certificate's serialNumber; default
any), for -times requests (default 0: until removed). The first matching
rule applies.
`

// runFail implements "estd fail".
func runFail(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, failUsage)
		return 2
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet("fail "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, failUsage) }
	url := fs.String("url", "http://"+config.DefaultObserveListen, "estd's observation listener")
	var (
		action, endpoint, device, message *string
		status, times, id                 *int
		retryAfter, delay                 *time.Duration
	)
	switch cmd {
	case "add":
		action = fs.String("action", "", "status, pending, delay, drop or drop_after")
		endpoint = fs.String("endpoint", "", "cacerts, simpleenroll, simplereenroll or csrattrs (default any)")
		device = fs.String("device", "", "the client certificate's serialNumber (default any)")
		status = fs.Int("status", 0, "the status to answer (status action)")
		message = fs.String("message", "", "the answer's text (status, pending)")
		retryAfter = fs.Duration("retry-after", 0, "Retry-After to send (status, pending)")
		delay = fs.Duration("delay", 0, "how long to wait (delay)")
		times = fs.Int("times", 0, "how many requests it applies to (0: until removed)")
	case "clear":
		id = fs.Int("id", 0, "the rule to remove (default: all)")
	case "list":
	default:
		fmt.Fprintf(stderr, "estd fail: unknown command %q\n", cmd)
		fmt.Fprint(stderr, failUsage)
		return 2
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	base := strings.TrimSuffix(*url, "/") + "/dev/faults"

	var err error
	switch cmd {
	case "list":
		err = failList(base, stdout)
	case "add":
		rule := map[string]any{"action": *action}
		setIf := func(k string, ok bool, v any) {
			if ok {
				rule[k] = v
			}
		}
		setIf("endpoint", *endpoint != "", *endpoint)
		setIf("device", *device != "", *device)
		setIf("status", *status != 0, *status)
		setIf("message", *message != "", *message)
		setIf("retry_after", *retryAfter != 0, retryAfter.String())
		setIf("delay", *delay != 0, delay.String())
		setIf("times", *times != 0, *times)
		var stored failRule
		if err = failCall(http.MethodPost, base, rule, &stored); err == nil {
			fmt.Fprintf(stdout, "Rule %d: %s\n", stored.ID, stored.describe())
		}
	case "clear":
		if *id != 0 {
			if err = failCall(http.MethodDelete, fmt.Sprintf("%s/%d", base, *id), nil, nil); err == nil {
				fmt.Fprintf(stdout, "Removed rule %d.\n", *id)
			}
		} else {
			var out struct{ Removed int }
			if err = failCall(http.MethodDelete, base, nil, &out); err == nil {
				fmt.Fprintf(stdout, "Removed %d rule(s).\n", out.Removed)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "estd fail:", err)
		return 1
	}
	return 0
}

// failRule is a rule as the dev build reports it.
type failRule struct {
	ID         int    `json:"id"`
	Endpoint   string `json:"endpoint"`
	Device     string `json:"device"`
	Action     string `json:"action"`
	Status     int    `json:"status"`
	Message    string `json:"message"`
	RetryAfter string `json:"retry_after"`
	Delay      string `json:"delay"`
	Times      int    `json:"times"`
	Remaining  int    `json:"remaining"`
	Hits       int    `json:"hits"`
}

func (r failRule) describe() string {
	var what string
	switch r.Action {
	case "status":
		what = fmt.Sprintf("answer %d", r.Status)
		if r.Message != "" {
			what += fmt.Sprintf(" %q", r.Message)
		}
	case "pending":
		what = "answer 202 pending"
	case "delay":
		what = "wait " + r.Delay + ", then handle normally"
	case "drop":
		what = "drop the connection"
	case "drop_after":
		what = "handle, then drop the connection"
	default:
		what = r.Action
	}
	if r.RetryAfter != "" && r.RetryAfter != "0s" {
		what += " with Retry-After " + r.RetryAfter
	}
	ep, dev := r.Endpoint, r.Device
	if ep == "" {
		ep = "any endpoint"
	}
	if dev == "" {
		dev = "any device"
	}
	count := "until removed"
	if r.Times > 0 {
		count = fmt.Sprintf("%d of %d left", r.Remaining, r.Times)
	}
	return fmt.Sprintf("%s, for %s from %s, %s (applied %d time(s))", what, ep, dev, count, r.Hits)
}

func failList(base string, stdout io.Writer) error {
	var out struct{ Rules []failRule }
	if err := failCall(http.MethodGet, base, nil, &out); err != nil {
		return err
	}
	if len(out.Rules) == 0 {
		fmt.Fprintln(stdout, "No forced failures.")
		return nil
	}
	for _, r := range out.Rules {
		fmt.Fprintf(stdout, "Rule %d: %s\n", r.ID, r.describe())
	}
	return nil
}

func failCall(method, url string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusNotFound && (strings.HasSuffix(url, "/dev/faults") || strings.HasSuffix(url, "/dev/devices") || strings.HasSuffix(url, "/dev/clock")):
		return errors.New("this estd has no development tools: it isn't a development build (go build -tags estddev), or isn't the estd you meant")
	case resp.StatusCode >= 300:
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if out != nil && len(msg) > 0 {
		return json.Unmarshal(msg, out)
	}
	return nil
}
