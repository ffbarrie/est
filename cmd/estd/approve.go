package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/estapi"
	"github.com/ffbarrie/est/internal/store"
)

const approveUsage = `Usage:
  estd approve -config <file> -list
  estd approve -config <file> -device <vendor>/<serial> -key <sha256 prefix> [-deny] [-comment text] [-by name] [-yes]

Lists the bootstrap enrollments waiting for an operator (vendors with
"require_approval"), or decides one. A request is named by its device and the
key it asks a certificate for (-key: the fingerprint shown by -list, or a
unique prefix of at least 8 hex digits): approving lets exactly that key
through once, so a second request for the same device — a clone's — stays held.

An approval lapses if the device doesn't come back within approval.validity
(default 24h). Approving a re-bootstrap revokes the device's current
certificates when it enrolls. A denied request is refused (403); the device
must ask with a new key to be reconsidered.

A running estd picks decisions up at the device's next request; no restart.
`

// runApprove implements "estd approve".
func runApprove(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, approveUsage) }
	configPath := fs.String("config", "", "estd JSON config file (required)")
	list := fs.Bool("list", false, "list the requests on record")
	device := fs.String("device", "", "the device, as <vendor>/<device serial>")
	keyPrefix := fs.String("key", "", "the request's key fingerprint (hex SHA-256), or a unique prefix of at least 8 digits")
	deny := fs.Bool("deny", false, "deny the request instead")
	comment := fs.String("comment", "", "free text recorded with the decision (e.g. a ticket number)")
	by := fs.String("by", operatorName(), "who decides, recorded with the decision")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *configPath == "" || *list == (*device != "") || (*device != "" && *keyPrefix == "") {
		fmt.Fprintln(stderr, "estd approve: -config, and either -list or -device with -key, are required")
		fs.Usage()
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err == nil {
		err = cfg.Validate()
	}
	if err != nil {
		fmt.Fprintln(stderr, "estd approve:", err)
		return 1
	}
	st, err := store.NewFileStore(cfg.StoreDir)
	if err != nil {
		fmt.Fprintln(stderr, "estd approve:", err)
		return 1
	}
	ctx := context.Background()
	if *list {
		if err := listApprovals(ctx, st, time.Now(), stdout); err != nil {
			fmt.Fprintln(stderr, "estd approve:", err)
			return 1
		}
		return 0
	}

	req, err := findApproval(ctx, st, *device, *keyPrefix)
	if err != nil {
		fmt.Fprintln(stderr, "estd approve:", err)
		return 1
	}
	verb := "Approve"
	if *deny {
		verb = "Deny"
	}
	describeApproval(stdout, *req, time.Now())
	if req.Rebootstrap && !*deny {
		fmt.Fprintln(stdout, "  This device already has certificates: approving revokes them when it enrolls.")
	}
	if !*yes {
		fmt.Fprintf(stdout, "%s this request? Type yes to continue: ", verb)
		answer, _ := bufio.NewReader(stdin).ReadString('\n')
		if strings.TrimSpace(answer) != "yes" {
			fmt.Fprintln(stderr, "estd approve: not confirmed; nothing changed")
			return 1
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	req.DecidedAt, req.DecidedBy, req.Comment = now, *by, *comment
	if *deny {
		req.State = store.ApprovalDenied
	} else {
		req.State = store.ApprovalApproved
		req.ApprovedUntil = now.Add(cfg.ApprovalValidity())
	}
	if err := st.PutApprovalRequest(ctx, *req); err != nil {
		fmt.Fprintln(stderr, "estd approve:", err)
		return 1
	}
	if *deny {
		fmt.Fprintf(stdout, "Denied. %s's request with this key will be refused (403).\n", *device)
	} else {
		fmt.Fprintf(stdout, "Approved until %s. %s enrolls at its next request.\n", req.ApprovedUntil.Format(time.RFC3339), *device)
	}
	return 0
}

// approvalPolicy builds estd's approval policy from the vendors'
// require_approval settings; nil when no vendor holds requests.
func approvalPolicy(cfg *config.Config) *estapi.ApprovalPolicy {
	var p *estapi.ApprovalPolicy
	for _, v := range cfg.Vendors {
		if v.RequireApproval == "" || v.RequireApproval == estapi.ApproveNone {
			continue
		}
		if p == nil {
			p = &estapi.ApprovalPolicy{Require: map[string]string{}}
			if cfg.Approval != nil {
				p.RetryAfter = time.Duration(cfg.Approval.RetryAfter)
			}
		}
		p.Require[v.ID] = v.RequireApproval
		slog.Info("bootstrap enrollments held for operator approval (estd approve)", "vendor", v.ID, "require_approval", v.RequireApproval)
	}
	return p
}

// operatorName is the default -by: $USER, else the OS account name.
func operatorName() string {
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}

// findApproval finds the undecided request of device ("vendor/serial")
// whose key fingerprint starts with keyPrefix; exactly one must match.
func findApproval(ctx context.Context, st store.Store, device, keyPrefix string) (*store.ApprovalRequest, error) {
	vendor, serial, ok := strings.Cut(device, "/")
	if !ok || vendor == "" || serial == "" {
		return nil, fmt.Errorf("-device %q: want <vendor>/<device serial>", device)
	}
	keyPrefix = strings.ToLower(strings.ReplaceAll(keyPrefix, ":", ""))
	if len(keyPrefix) < 8 {
		return nil, errors.New("-key: give at least 8 hex digits of the fingerprint")
	}
	all, err := st.ListApprovalRequests(ctx)
	if err != nil {
		return nil, err
	}
	var matches []store.ApprovalRequest
	for _, a := range all {
		if a.Vendor == vendor && a.DeviceSerial == serial && strings.HasPrefix(a.KeySHA256, keyPrefix) {
			matches = append(matches, a)
		}
	}
	switch {
	case len(matches) == 0:
		return nil, fmt.Errorf("no request from %s with key %s… on record (estd approve -list)", device, keyPrefix)
	case len(matches) > 1:
		return nil, fmt.Errorf("%d requests from %s match key %s…; give more of the fingerprint", len(matches), device, keyPrefix)
	case matches[0].State != store.ApprovalPending:
		return nil, fmt.Errorf("that request is already %s (by %s, %s)", matches[0].State, matches[0].DecidedBy, matches[0].DecidedAt.Format(time.RFC3339))
	}
	return &matches[0], nil
}

func listApprovals(ctx context.Context, st store.Store, now time.Time, w io.Writer) error {
	all, err := st.ListApprovalRequests(ctx)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		fmt.Fprintln(w, "No enrollment requests on record.")
		return nil
	}
	for _, a := range all {
		describeApproval(w, a, now)
	}
	return nil
}

func describeApproval(w io.Writer, a store.ApprovalRequest, now time.Time) {
	state := a.State
	switch {
	case a.State == store.ApprovalApproved && !now.Before(a.ApprovedUntil):
		state = "approved, lapsed (the device's next request waits again)"
	case a.State == store.ApprovalApproved:
		state = "approved until " + a.ApprovedUntil.Format(time.RFC3339) + ", not used yet"
	case a.State == store.ApprovalDenied:
		state = "denied"
	}
	kind := "first bootstrap"
	if a.Rebootstrap {
		kind = "re-bootstrap (the device already has certificates)"
	}
	fmt.Fprintf(w, "%s/%s  %s\n", a.Vendor, a.DeviceSerial, state)
	fmt.Fprintf(w, "  key:       %s\n", a.KeySHA256)
	fmt.Fprintf(w, "  subject:   %s\n", a.Subject)
	fmt.Fprintf(w, "  requested: %s from %s, %s\n", a.RequestedAt.Format(time.RFC3339), a.RemoteAddr, kind)
	if a.DecidedBy != "" || a.Comment != "" {
		fmt.Fprintf(w, "  decided:   %s by %s", a.DecidedAt.Format(time.RFC3339), a.DecidedBy)
		if a.Comment != "" {
			fmt.Fprintf(w, ": %q", a.Comment)
		}
		fmt.Fprintln(w)
	}
}
