// Command vendorca simulates a slot machine manufacturer's factory PKI:
// it creates a two-tier factory CA and issues IEEE 802.1AR-style factory
// certificates (IDevIDs) to devices. It is a stand-in for infrastructure a
// real vendor runs itself; estd never calls it. See internal/vendorpki.
//
// Usage:
//
//	vendorca init  -dir <pki-dir> -vendor "Acme Gaming"
//	vendorca issue -dir <pki-dir> -out <devices-dir> -serial AG-000123 [-cn "Phoenix 27"]
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ffbarrie/est/internal/vendorpki"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `vendorca simulates a device manufacturer's factory PKI.

Commands:
  init   create a two-tier factory CA (root + issuing CA)
  issue  issue a factory certificate (IDevID) to a device

Run "vendorca <command> -h" for a command's flags.
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "issue":
		return runIssue(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "vendorca: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "directory to create the factory PKI in (required)")
	vendor := fs.String("vendor", "", `vendor name, e.g. "Acme Gaming" (required)`)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *vendor == "" {
		fmt.Fprintln(stderr, "vendorca init: -dir and -vendor are required")
		fs.Usage()
		return 2
	}
	if err := vendorpki.Init(*dir, *vendor); err != nil {
		fmt.Fprintln(stderr, "vendorca init:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Created factory PKI for %q in %s\n", *vendor, *dir)
	fmt.Fprintf(stdout, "Trust anchor for operators (estd vendors[].trust_anchor_files): %s\n", vendorpki.RootCertPath(*dir))
	return 0
}

func runIssue(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory created by init (required)")
	out := fs.String("out", "", "devices directory; the identity is written to <out>/<serial>/ (required)")
	serial := fs.String("serial", "", "device serial number, e.g. AG-000123 (required)")
	cn := fs.String("cn", "", `subject common name, e.g. a product line (default "<vendor> EGM")`)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *out == "" || *serial == "" {
		fmt.Fprintln(stderr, "vendorca issue: -dir, -out and -serial are required")
		fs.Usage()
		return 2
	}
	d, err := vendorpki.Issue(*dir, *out, vendorpki.IssueOptions{Serial: *serial, CommonName: *cn})
	if err != nil {
		fmt.Fprintln(stderr, "vendorca issue:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Issued factory certificate for %s (subject %s)\n", *serial, d.Cert.Subject)
	fmt.Fprintf(stdout, "  key:   %s\n  cert:  %s\n  chain: %s (present this in TLS)\n", d.KeyPath, d.CertPath, d.ChainPath)
	return 0
}
