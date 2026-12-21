package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/ffbarrie/est/internal/config"
)

const resetUsage = `usage: estd reset list [-url URL]
       estd reset -device SERIAL [-vendor ID] [-yes] [-url URL]

Development build only: removes everything estd and its CA keep for one
device (certificates, revocations, approval requests, index), so it can
bootstrap again as if new. The device stays on the vendor's list. Without
-yes it only shows what would be removed. Works with the local and openssl
CA backends.
`

// Mirrors of devreset's JSON (estd reset is in both builds).
type resetDevice struct {
	Vendor       string `json:"vendor"`
	Device       string `json:"device"`
	Certificates int    `json:"certificates"`
	Revoked      int    `json:"revoked"`
	Approvals    int    `json:"approvals"`
}

type resetReport struct {
	Vendor       string `json:"vendor"`
	Device       string `json:"device"`
	Certificates []struct {
		Serial  string `json:"serial"`
		Subject string `json:"subject"`
		Revoked bool   `json:"revoked"`
	} `json:"certificates"`
	Approvals      []string `json:"approvals"`
	CARecords      int      `json:"ca_records"`
	CAKeepsRecords bool     `json:"ca_keeps_records"`
	DryRun         bool     `json:"dry_run"`
}

func runReset(args []string, stdout, stderr io.Writer) int {
	list := len(args) > 0 && args[0] == "list"
	if list {
		args = args[1:]
	}
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, resetUsage) }
	url := fs.String("url", "http://"+config.DefaultObserveListen, "estd's observation listener")
	device := fs.String("device", "", "the device's serialNumber")
	vendor := fs.String("vendor", "", "the vendor ID (needed only if the serial is on record for several)")
	yes := fs.Bool("yes", false, "remove; without it, only show what would be removed")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || (!list && *device == "") || (list && (*device != "" || *vendor != "" || *yes)) {
		fmt.Fprint(stderr, resetUsage)
		return 2
	}
	base := strings.TrimRight(*url, "/")
	var err error
	if list {
		err = resetList(base, stdout)
	} else {
		err = resetDo(base, *vendor, *device, !*yes, stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "estd reset: %v\n", err)
		return 1
	}
	return 0
}

func resetList(base string, stdout io.Writer) error {
	var resp struct {
		Devices     []resetDevice `json:"devices"`
		Unsupported string        `json:"unsupported"`
	}
	if err := failCall("GET", base+"/dev/devices", nil, &resp); err != nil {
		return err
	}
	if resp.Unsupported != "" {
		fmt.Fprintf(stdout, "Note: %s.\n", resp.Unsupported)
	}
	if len(resp.Devices) == 0 {
		fmt.Fprintln(stdout, "estd has no records of any device.")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VENDOR\tDEVICE\tCERTIFICATES\tREVOKED\tAPPROVAL REQUESTS")
	for _, d := range resp.Devices {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\n", d.Vendor, d.Device, d.Certificates, d.Revoked, d.Approvals)
	}
	return tw.Flush()
}

func resetDo(base, vendor, device string, dryRun bool, stdout io.Writer) error {
	// A missing /dev/reset looks like any 404: ask /dev/devices first so a
	// production estd gets the clear message.
	if err := failCall("GET", base+"/dev/devices", nil, nil); err != nil {
		return err
	}
	var rep resetReport
	body := map[string]any{"vendor": vendor, "device": device, "dry_run": dryRun}
	if err := failCall("POST", base+"/dev/reset", body, &rep); err != nil {
		return err
	}
	if rep.Vendor == "" {
		return errors.New("unexpected answer from estd")
	}
	verb := "Removed"
	if rep.DryRun {
		verb = "Would remove"
	}
	fmt.Fprintf(stdout, "%s for %s/%s:\n", verb, rep.Vendor, rep.Device)
	for _, c := range rep.Certificates {
		state := ""
		if c.Revoked {
			state = " (revoked)"
		}
		fmt.Fprintf(stdout, "  certificate %s %s%s\n", c.Serial, c.Subject, state)
	}
	if len(rep.Approvals) > 0 {
		fmt.Fprintf(stdout, "  %d approval request(s)\n", len(rep.Approvals))
	}
	switch {
	case rep.DryRun && rep.CAKeepsRecords:
		fmt.Fprintln(stdout, "and the CA's own records of these certificates. Nothing was changed: add -yes to remove them.")
	case rep.DryRun:
		fmt.Fprintln(stdout, "Nothing was changed: add -yes to remove them.")
	default:
		if rep.CAKeepsRecords {
			fmt.Fprintf(stdout, "  %d record(s) in the CA's database\n", rep.CARecords)
		}
		fmt.Fprintln(stdout, "The device can bootstrap again as if new.")
	}
	return nil
}
