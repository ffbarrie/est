// Command vendorca simulates a slot machine manufacturer's factory PKI:
// it creates a two-tier factory CA and issues IEEE 802.1AR-style factory
// certificates (IDevIDs) to devices. It is a stand-in for infrastructure a
// real vendor runs itself; estd never calls it. See internal/vendorpki.
//
// Usage:
//
//	vendorca init  -dir <pki-dir> -vendor "Acme Gaming"
//	vendorca sign  -dir <pki-dir> -csr req.pem -serial AG-000123 -out chain.pem [-cn "Phoenix 27"]
//	vendorca issue -dir <pki-dir> -out <machines-dir> -serial AG-000123 [-cn "Phoenix 27"]
//
// "sign" is the factory CA's real job: a machine (see cmd/egm) generates
// its key and CSR, and the factory CA certifies it. "issue" is a test-setup
// shortcut that runs the machine's side too, through the same code.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ffbarrie/est/internal/egm"
	"github.com/ffbarrie/est/internal/vendorpki"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `vendorca simulates a device manufacturer's factory PKI.

Commands:
  init   create a two-tier factory CA (root + issuing CA)
  sign   sign a machine's factory CSR (strict: CSR serial must equal -serial)
  issue  shortcut: create a machine, sign its CSR and install the result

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
	case "sign":
		return runSign(args[1:], stdout, stderr)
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

func runSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory created by init (required)")
	csrPath := fs.String("csr", "", "the machine's certificate request, PEM (required)")
	serial := fs.String("serial", "", "serial number the production line is programming; the CSR must carry exactly this (required)")
	cn := fs.String("cn", "", `subject common name, e.g. a product line (default "<vendor> EGM")`)
	out := fs.String("out", "", "write the chain (factory cert + issuing CA, PEM) here (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *csrPath == "" || *serial == "" || *out == "" {
		fmt.Fprintln(stderr, "vendorca sign: -dir, -csr, -serial and -out are required")
		fs.Usage()
		return 2
	}
	data, err := os.ReadFile(*csrPath)
	if err != nil {
		fmt.Fprintln(stderr, "vendorca sign:", err)
		return 1
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		fmt.Fprintf(stderr, "vendorca sign: no PEM CERTIFICATE REQUEST in %s\n", *csrPath)
		return 1
	}
	chain, err := vendorpki.Sign(*dir, block.Bytes, vendorpki.SignOptions{Serial: *serial, CommonName: *cn})
	if err != nil {
		fmt.Fprintln(stderr, "vendorca sign:", err)
		return 1
	}
	if err := os.WriteFile(*out, vendorpki.ChainPEM(chain), 0o644); err != nil {
		fmt.Fprintln(stderr, "vendorca sign:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Issued factory certificate for %s (subject %s)\n", *serial, chain[0].Subject)
	fmt.Fprintf(stdout, "Chain for the machine: %s\n", *out)
	return 0
}

// runIssue is a shortcut for test setups: it runs the whole production-
// line flow for one machine — egm generates its key and CSR, the factory
// CA signs it (same strict Sign path as "vendorca sign"), and the machine
// installs the result — writing a ready machine to <out>/<serial>/.
func runIssue(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory created by init (required)")
	out := fs.String("out", "", "machines directory; the machine is created in <out>/<serial>/ (required)")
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

	m := egm.Open(filepath.Join(*out, *serial))
	csrPEM, err := m.FactoryCSR(*serial)
	if err != nil {
		fmt.Fprintln(stderr, "vendorca issue:", err)
		return 1
	}
	block, _ := pem.Decode(csrPEM)
	chain, err := vendorpki.Sign(*dir, block.Bytes, vendorpki.SignOptions{Serial: *serial, CommonName: *cn})
	if err != nil {
		fmt.Fprintln(stderr, "vendorca issue:", err)
		return 1
	}
	if err := m.InstallFactoryCert(vendorpki.ChainPEM(chain), readRoot(*dir)); err != nil {
		fmt.Fprintln(stderr, "vendorca issue:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Issued factory certificate for %s (subject %s)\n", *serial, chain[0].Subject)
	fmt.Fprintf(stdout, "Machine: %s\n  TLS identity: --cert %s --key %s\n", m.Dir, m.FactoryChainPath(), m.FactoryKeyPath())
	return 0
}

// readRoot loads the vendor root so the machine can verify its chain to it
// on install; nil (skip that check) if it can't be read.
func readRoot(pkiDir string) *x509.Certificate {
	data, err := os.ReadFile(vendorpki.RootCertPath(pkiDir))
	if err != nil {
		return nil
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return c
}
