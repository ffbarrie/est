// Command egm simulates a slot machine (electronic gaming machine) as a
// PKI client. This first version covers its factory identity, created on
// the production line; later steps add the EST client for its operator
// identity on the casino floor. See internal/egm.
//
// Factory-floor flow, with the vendor's factory CA (vendorca) in the middle:
//
//	egm factory-csr     -dir <machine> -serial AG-000123 [-out req.pem]
//	vendorca sign       -dir <pki> -csr req.pem -serial AG-000123 -out chain.pem
//	egm factory-install -dir <machine> -chain chain.pem [-root <vendor-root.crt>]
//	egm status          -dir <machine>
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
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `egm simulates a slot machine as a PKI client.

Commands:
  factory-csr      generate the factory key in the secure element and a CSR for the factory CA
  factory-install  install the factory certificate chain issued by the factory CA
  status           show the machine's identities

Run "egm <command> -h" for a command's flags.
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "factory-csr":
		return runFactoryCSR(args[1:], stdout, stderr)
	case "factory-install":
		return runFactoryInstall(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "egm: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runFactoryCSR(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("factory-csr", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "machine directory (required)")
	serial := fs.String("serial", "", "the machine's serial number, e.g. AG-000123 (required)")
	out := fs.String("out", "", "also write the CSR (PEM) here, for handing to the factory CA")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *serial == "" {
		fmt.Fprintln(stderr, "egm factory-csr: -dir and -serial are required")
		fs.Usage()
		return 2
	}
	m := egm.Open(*dir)
	csrPEM, err := m.FactoryCSR(*serial)
	if err != nil {
		fmt.Fprintln(stderr, "egm factory-csr:", err)
		return 1
	}
	csrPath := filepath.Join(*dir, egm.FactoryDir, egm.FactoryCSRFile)
	if *out != "" {
		if err := os.WriteFile(*out, csrPEM, 0o644); err != nil {
			fmt.Fprintln(stderr, "egm factory-csr:", err)
			return 1
		}
		csrPath = *out
	}
	fmt.Fprintf(stdout, "Generated factory key in the secure element of %s\n", *serial)
	fmt.Fprintf(stdout, "CSR for the factory CA: %s\n", csrPath)
	return 0
}

func runFactoryInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("factory-install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "machine directory (required)")
	chainPath := fs.String("chain", "", "factory certificate chain from the factory CA: factory cert, then issuing CA (required)")
	rootPath := fs.String("root", "", "vendor root certificate; if given, the chain must verify to it")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *chainPath == "" {
		fmt.Fprintln(stderr, "egm factory-install: -dir and -chain are required")
		fs.Usage()
		return 2
	}
	chainPEM, err := os.ReadFile(*chainPath)
	if err != nil {
		fmt.Fprintln(stderr, "egm factory-install:", err)
		return 1
	}
	var root *x509.Certificate
	if *rootPath != "" {
		if root, err = readCert(*rootPath); err != nil {
			fmt.Fprintln(stderr, "egm factory-install:", err)
			return 1
		}
	}
	m := egm.Open(*dir)
	if err := m.InstallFactoryCert(chainPEM, root); err != nil {
		fmt.Fprintln(stderr, "egm factory-install:", err)
		return 1
	}
	c, _ := m.FactoryCertificate()
	fmt.Fprintf(stdout, "Installed factory certificate: %s\n", c.Subject)
	fmt.Fprintf(stdout, "TLS identity: --cert %s --key %s\n", m.FactoryChainPath(), m.FactoryKeyPath())
	return 0
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "machine directory (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "egm status: -dir is required")
		fs.Usage()
		return 2
	}
	m := egm.Open(*dir)
	serial, err := m.Serial()
	if err != nil {
		fmt.Fprintln(stderr, "egm status:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Machine %s (%s)\n", serial, *dir)
	c, err := m.FactoryCertificate()
	switch {
	case err != nil:
		fmt.Fprintln(stderr, "egm status:", err)
		return 1
	case c == nil:
		fmt.Fprintln(stdout, "  factory identity:  key generated, certificate not yet installed")
	default:
		fmt.Fprintf(stdout, "  factory identity:  %s\n", c.Subject)
		fmt.Fprintf(stdout, "    issued by:       %s\n", c.Issuer)
		fmt.Fprintf(stdout, "    valid until:     %s\n", c.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"))
	}
	fmt.Fprintln(stdout, "  operator identity: none (EST enrollment not implemented yet)")
	return 0
}

func readCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, fmt.Errorf("no PEM certificate in %s", path)
	}
	return x509.ParseCertificate(b.Bytes)
}
