// Command vendorca simulates a slot machine manufacturer's factory PKI:
// it creates a two-tier factory CA and issues IEEE 802.1AR-style factory
// certificates (IDevIDs) to devices. It is a stand-in for infrastructure a
// real vendor runs itself; estd never calls it. See internal/vendorpki.
//
// Usage:
//
//	vendorca init  -dir <pki-dir> -vendor "Acme Gaming" [-gsa-id ACM]
//	vendorca sign  -dir <pki-dir> -csr req.pem -serial AG-000123 [-egm-id ACM_000123] -out chain.pem [-cn "Phoenix 27"]
//	vendorca issue -dir <pki-dir> -out <machines-dir> -serial AG-000123 [-egm-id ACM_000123] [-cn "Phoenix 27"]
//	vendorca ship   -dir <pki-dir> -operator casino-a -out acme-devices.json -serial AG-000123 [-serial ...] [-model M] [-attr k=v ...]
//	vendorca unship -dir <pki-dir> -operator casino-a -out acme-devices.json -serial AG-000123 [-serial ...]
//	vendorca metadata-signer -dir <pki-dir> [-renew]
//	vendorca revoke -dir <pki-dir> -serial AG-000123 [-reason keyCompromise] [-crl acme-crl.pem]
//	vendorca crl    -dir <pki-dir> -out acme-crl.pem [-validity 720h]
//
// ship and unship sign the operator's device list (see internal/vendorpki)
// when the PKI has a metadata signer, which init creates; metadata-signer
// adds one to an older PKI or renews it.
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
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/egm"
	"github.com/ffbarrie/est/internal/estclient"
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
  ship   tell an operator which machines to expect (writes its device metadata file)
  unship remove machines from an operator's metadata (transfer or retirement)
  metadata-signer  issue (or -renew) the certificate that signs device lists; init creates one
  revoke  revoke a machine's factory certificate (a stolen or cloned identity)
  crl     write the CRL file operators load (estd vendors[].crl_file)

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
	case "ship":
		return runShip(args[1:], stdout, stderr)
	case "unship":
		return runUnship(args[1:], stdout, stderr)
	case "metadata-signer":
		return runMetadataSigner(args[1:], stdout, stderr)
	case "revoke":
		return runRevoke(args[1:], stdout, stderr)
	case "crl":
		return runCRL(args[1:], stdout, stderr)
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
	gsaID := fs.String("gsa-id", "", "for a vendor of GSA G2S EGMs: its GSA manufacturer ID as it begins its EGM IDs, 3 characters A-Z/0-9, e.g. ACM")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *vendor == "" {
		fmt.Fprintln(stderr, "vendorca init: -dir and -vendor are required")
		fs.Usage()
		return 2
	}
	if err := vendorpki.Init(*dir, *vendor, *gsaID); err != nil {
		fmt.Fprintln(stderr, "vendorca init:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Created factory PKI for %q in %s\n", *vendor, *dir)
	fmt.Fprintf(stdout, "Trust anchor for operators (estd vendors[].trust_anchor_files): %s\n", vendorpki.RootCertPath(*dir))
	fmt.Fprintln(stdout, "Device lists shipped to operators will be signed (estd vendors[].require_signed_metadata).")
	return 0
}

func runMetadataSigner(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("metadata-signer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory (required)")
	renew := fs.Bool("renew", false, "replace the current signer (its certificate moves to retired-signers/, its key is deleted)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "vendorca metadata-signer: -dir is required")
		fs.Usage()
		return 2
	}
	cert, err := vendorpki.IssueMetadataSigner(*dir, *renew)
	if err != nil {
		fmt.Fprintln(stderr, "vendorca metadata-signer:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Metadata signer: %s, valid until %s\n", cert.Subject, cert.NotAfter.UTC().Format("2006-01-02"))
	fmt.Fprintln(stdout, "Lists already shipped keep their signature; re-ship (or unship) to sign one with this signer.")
	return 0
}

func runRevoke(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory (required)")
	serial := fs.String("serial", "", "the machine whose factory certificate to revoke (required)")
	reason := fs.String("reason", "keyCompromise", "RFC 5280 reason: unspecified, keyCompromise, affiliationChanged, superseded, cessationOfOperation")
	crlOut := fs.String("crl", "", "also write the CRL file for operators here (as vendorca crl -out)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	code, ok := vendorpki.RevocationReasons[*reason]
	if *dir == "" || *serial == "" || !ok {
		fmt.Fprintln(stderr, "vendorca revoke: -dir and -serial are required, and -reason must be one of the listed reasons")
		fs.Usage()
		return 2
	}
	rec, err := vendorpki.Revoke(*dir, *serial, code)
	if err != nil {
		fmt.Fprintln(stderr, "vendorca revoke:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Revoked the factory certificate of %s (serial %s, %s).\n", rec.DeviceSerial, rec.CertSerial, *reason)
	if *crlOut == "" {
		fmt.Fprintln(stdout, "Operators see it once you write and ship a new CRL file (vendorca crl).")
		return 0
	}
	return writeCRL(*dir, *crlOut, 0, stdout, stderr, "vendorca revoke")
}

func runCRL(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("crl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory (required)")
	out := fs.String("out", "", "CRL file to write, for operators (estd vendors[].crl_file) (required)")
	validity := fs.Duration("validity", vendorpki.DefaultCRLValidity, "time until the CRLs' nextUpdate")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *out == "" || *validity <= 0 {
		fmt.Fprintln(stderr, "vendorca crl: -dir and -out are required, and -validity must be positive")
		fs.Usage()
		return 2
	}
	return writeCRL(*dir, *out, *validity, stdout, stderr, "vendorca crl")
}

func writeCRL(dir, out string, validity time.Duration, stdout, stderr io.Writer, cmd string) int {
	info, err := vendorpki.WriteCRL(dir, out, validity)
	if err != nil {
		fmt.Fprintln(stderr, cmd+":", err)
		return 1
	}
	fmt.Fprintf(stdout, "CRL file: %s (CRL number %d, %d revoked factory certificate(s), next update %s)\n",
		out, info.Number, info.Revoked, info.NextUpdate.Format(time.RFC3339))
	return 0
}

// describeWritten says what ship or unship wrote.
func describeWritten(w io.Writer, path string, wr *vendorpki.Written) {
	if wr.Signed {
		fmt.Fprintf(w, "Operator metadata file: %s (signed, sequence %d, %d device(s))\n", path, wr.Sequence, wr.Devices)
	} else {
		fmt.Fprintf(w, "Operator metadata file: %s (UNSIGNED: this PKI has no metadata signer; see vendorca metadata-signer)\n", path)
	}
}

func runSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory created by init (required)")
	csrPath := fs.String("csr", "", "the machine's certificate request, PEM (required)")
	serial := fs.String("serial", "", "serial number the production line is programming; the CSR must carry exactly this (required)")
	egmID := fs.String("egm-id", "", "for a GSA G2S EGM: the EGM ID the line assigns this machine, starting with the vendor's GSA ID, e.g. ACM_000123")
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
	chain, err := vendorpki.Sign(*dir, block.Bytes, vendorpki.SignOptions{Serial: *serial, CommonName: *cn, EGMID: *egmID})
	if err != nil {
		fmt.Fprintln(stderr, "vendorca sign:", err)
		return 1
	}
	if err := os.WriteFile(*out, vendorpki.ChainPEM(chain), 0o644); err != nil {
		fmt.Fprintln(stderr, "vendorca sign:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Issued factory certificate for %s, EGM ID %q (subject %s)\n", *serial, *egmID, chain[0].Subject)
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
	egmID := fs.String("egm-id", "", "make a GSA G2S slot machine (egm) with this EGM ID, starting with the vendor's GSA ID, e.g. ACM_000123; without it, a generic device")
	cn := fs.String("cn", "", `subject common name, e.g. a product line (default "<vendor> EGM")`)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *out == "" || *serial == "" {
		fmt.Fprintln(stderr, "vendorca issue: -dir, -out and -serial are required")
		fs.Usage()
		return 2
	}

	// The simulated device on the line: a slot machine if it has an EGM
	// ID, otherwise a generic device.
	var m *estclient.Device
	var csrPEM []byte
	var err error
	if *egmID != "" {
		m = egm.Open(filepath.Join(*out, *serial))
		csrPEM, err = egm.FactoryCSR(m, *serial, *egmID)
	} else {
		m = estclient.Open(filepath.Join(*out, *serial))
		csrPEM, err = m.FactoryCSR(*serial, nil)
	}
	if err != nil {
		fmt.Fprintln(stderr, "vendorca issue:", err)
		return 1
	}
	block, _ := pem.Decode(csrPEM)
	chain, err := vendorpki.Sign(*dir, block.Bytes, vendorpki.SignOptions{Serial: *serial, CommonName: *cn, EGMID: *egmID})
	if err != nil {
		fmt.Fprintln(stderr, "vendorca issue:", err)
		return 1
	}
	if err := m.InstallFactoryCert(vendorpki.ChainPEM(chain), readRoot(*dir)); err != nil {
		fmt.Fprintln(stderr, "vendorca issue:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Issued factory certificate for %s, EGM ID %q (subject %s)\n", *serial, *egmID, chain[0].Subject)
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

// listFlag collects a repeatable flag; each value may also be
// comma-separated.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}

func runShip(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ship", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory (required)")
	operator := fs.String("operator", "", "receiving operator's ID in the vendor's ledger, e.g. casino-a (required)")
	out := fs.String("out", "", "the operator's device metadata file to create or update (required)")
	model := fs.String("model", "", "model recorded for every machine in this shipment")
	var serials, attrs listFlag
	fs.Var(&serials, "serial", "serial number to ship; repeat or comma-separate (required)")
	fs.Var(&attrs, "attr", "key=value attribute recorded for every machine; repeatable")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *operator == "" || *out == "" || len(serials) == 0 {
		fmt.Fprintln(stderr, "vendorca ship: -dir, -operator, -out and at least one -serial are required")
		fs.Usage()
		return 2
	}
	attributes := map[string]string{}
	for _, a := range attrs {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			fmt.Fprintf(stderr, "vendorca ship: -attr %q must be key=value\n", a)
			return 2
		}
		attributes[k] = v
	}
	wr, err := vendorpki.Ship(*dir, vendorpki.ShipOptions{
		Operator: *operator, MetadataFile: *out, Serials: serials, Model: *model, Attributes: attributes,
	})
	if err != nil {
		fmt.Fprintln(stderr, "vendorca ship:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Shipped %d machine(s) to %s: %s\n", len(serials), *operator, strings.Join(serials, ", "))
	describeWritten(stdout, *out, wr)
	return 0
}

func runUnship(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("unship", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "factory PKI directory (required)")
	operator := fs.String("operator", "", "operator the machines are currently shipped to (required)")
	out := fs.String("out", "", "that operator's device metadata file (required)")
	var serials listFlag
	fs.Var(&serials, "serial", "serial number to remove; repeat or comma-separate (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *operator == "" || *out == "" || len(serials) == 0 {
		fmt.Fprintln(stderr, "vendorca unship: -dir, -operator, -out and at least one -serial are required")
		fs.Usage()
		return 2
	}
	wr, err := vendorpki.Unship(*dir, *operator, *out, serials)
	if err != nil {
		fmt.Fprintln(stderr, "vendorca unship:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Removed %d machine(s) from %s: %s\n", len(serials), *operator, strings.Join(serials, ", "))
	describeWritten(stdout, *out, wr)
	return 0
}
