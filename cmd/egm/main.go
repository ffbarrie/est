// Command egm simulates a slot machine (electronic gaming machine) as a
// PKI client. This first version covers its factory identity, created on
// the production line; later steps add the EST client for its operator
// identity on the casino floor. See internal/egm.
//
// Factory-floor flow, with the vendor's factory CA (vendorca) in the middle:
//
//	egm factory-csr     -dir <machine> -serial AG-000123 -egm-id ACM_000123 [-out req.pem]
//	vendorca sign       -dir <pki> -csr req.pem -serial AG-000123 -out chain.pem
//	egm factory-install -dir <machine> -chain chain.pem [-root <vendor-root.crt>]
//	egm status          -dir <machine>
//
// Casino-floor commissioning (RFC 7030 §4.1.1 bootstrap distribution):
//
//	egm cacerts -dir <machine> -server https://est.casino.example:8443 [-fingerprint <sha256>]
//
// Without -fingerprint, the fingerprint is shown and the technician is
// asked to compare it with the operator's published value.
//
// Bootstrap enrollment (RFC 7030 §4.2.1), with the factory identity:
//
//	egm enroll -dir <machine> [-server <url>]
//
// Lifecycle:
//
//	egm reenroll       -dir <machine> [-server <url>]   renewal (RFC 7030 §4.2.2), rekeying
//	egm cacerts-update -dir <machine> [-server <url>]   adopt a new operator root, drop a retired one (rollover, RFC 7030 §4.1.3)
//	egm ram-clear      -dir <machine> [-yes]            back to factory state
//
// reenroll checks for a root rollover first, as cacerts-update does.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/egm"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

const usage = `egm simulates a slot machine as a PKI client.

Commands:
  factory-csr      generate the factory key in the secure element and a CSR for the factory CA
  factory-install  install the factory certificate chain issued by the factory CA
  cacerts          on the casino floor: fetch /cacerts, confirm the operator CA fingerprint, store it
  enroll           bootstrap-enroll with the factory identity: get the operator certificate
  reenroll         renew the operator certificate (new key), authenticating with the current one;
                   adopts a new operator root first if one is being rolled out
  cacerts-update   adopt a new operator root vouched for by the current one, drop a retired one (root rollover)
  ram-clear        simulate a RAM clear: erase all operator state, keep the factory identity
  status           show the machine's identities

Run "egm <command> -h" for a command's flags.
`

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "factory-csr":
		return runFactoryCSR(args[1:], stdout, stderr)
	case "factory-install":
		return runFactoryInstall(args[1:], stdout, stderr)
	case "cacerts":
		return runCACerts(args[1:], stdin, stdout, stderr)
	case "enroll":
		return runEnroll(args[1:], stdout, stderr)
	case "cacerts-update":
		return runCACertsUpdate(args[1:], stdout, stderr)
	case "reenroll":
		return runReenroll(args[1:], stdout, stderr)
	case "ram-clear":
		return runRAMClear(args[1:], stdin, stdout, stderr)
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
	egmID := fs.String("egm-id", "", "the machine's G2S EGM ID assigned by the line, e.g. ACM_000123 (required)")
	out := fs.String("out", "", "also write the CSR (PEM) here, for handing to the factory CA")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *serial == "" || *egmID == "" {
		fmt.Fprintln(stderr, "egm factory-csr: -dir, -serial and -egm-id are required")
		fs.Usage()
		return 2
	}
	m := egm.Open(*dir)
	csrPEM, err := m.FactoryCSR(*serial, *egmID)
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
	if id, err := m.EGMID(); err == nil {
		fmt.Fprintf(stdout, "  EGM ID:            %q\n", id)
	}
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
	anchors, err := m.OperatorTrustAnchors()
	switch {
	case err != nil:
		fmt.Fprintln(stderr, "egm status:", err)
		return 1
	case len(anchors) == 0:
		fmt.Fprintln(stdout, "  operator trust:    not commissioned (run egm cacerts)")
	default:
		for i, a := range anchors {
			label := "  operator trust:    "
			if i > 0 {
				label = "    adopted root:    "
			}
			fmt.Fprintf(stdout, "%s%s\n", label, a.Subject)
			fmt.Fprintf(stdout, "    SHA-256:         %s\n", egm.Fingerprint(a))
			fmt.Fprintf(stdout, "    valid until:     %s\n", a.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"))
		}
	}
	opCert, err := m.OperatorCertificate()
	switch {
	case err != nil:
		fmt.Fprintln(stderr, "egm status:", err)
		return 1
	case opCert == nil:
		fmt.Fprintln(stdout, "  operator identity: none (run egm enroll)")
	default:
		fmt.Fprintf(stdout, "  operator identity: %s\n", opCert.Subject)
		fmt.Fprintf(stdout, "    issued by:       %s\n", opCert.Issuer)
		fmt.Fprintf(stdout, "    valid until:     %s\n", opCert.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"))
	}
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

func runCACerts(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cacerts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "machine directory (required)")
	server := fs.String("server", "", "EST server base URL, e.g. https://est.casino.example:8443 (required)")
	fingerprint := fs.String("fingerprint", "", "operator CA SHA-256 fingerprint as published by the operator; if omitted, the technician is asked to confirm interactively")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *server == "" {
		fmt.Fprintln(stderr, "egm cacerts: -dir and -server are required")
		fs.Usage()
		return 2
	}
	m := egm.Open(*dir)
	if a, err := m.OperatorTrustAnchor(); err == nil && a != nil {
		fmt.Fprintf(stderr, "egm cacerts: already commissioned (operator trust anchor %s); a RAM clear is needed to re-commission\n", a.Subject)
		return 1
	}

	cc, err := egm.FetchCACertsProvisional(context.Background(), *server)
	if err != nil {
		fmt.Fprintln(stderr, "egm cacerts:", err)
		return 1
	}
	if len(cc.Candidates) == 1 {
		fmt.Fprintf(stdout, "EST server %s offers this operator CA (not yet trusted):\n", *server)
	} else {
		fmt.Fprintf(stdout, "EST server %s offers %d operator CAs (not yet trusted); a root rollover is in progress:\n", *server, len(cc.Candidates))
	}
	for i, c := range cc.Candidates {
		prefix := "  "
		if len(cc.Candidates) > 1 {
			prefix = fmt.Sprintf("  [%d] ", i+1)
		}
		fmt.Fprintf(stdout, "%ssubject: %s\n", prefix, c.Subject)
		fmt.Fprintf(stdout, "%sSHA-256: %s\n", strings.Repeat(" ", len(prefix)), egm.Fingerprint(c))
	}

	confirmed := *fingerprint
	if confirmed == "" {
		in := bufio.NewReader(stdin)
		choice := cc.Candidates[0]
		if len(cc.Candidates) > 1 {
			fmt.Fprint(stdout, "Which one matches the fingerprint published by the operator? Type its number: ")
			answer, _ := in.ReadString('\n')
			n, err := strconv.Atoi(strings.TrimSpace(answer))
			if err != nil || n < 1 || n > len(cc.Candidates) {
				fmt.Fprintln(stderr, "egm cacerts: no CA chosen; nothing stored")
				return 1
			}
			choice = cc.Candidates[n-1]
		}
		fmt.Fprintf(stdout, "Compare %s with the fingerprint published by the operator.\nDoes it match exactly? Type yes to trust it: ", egm.Fingerprint(choice))
		answer, _ := in.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
			fmt.Fprintln(stderr, "egm cacerts: not confirmed; nothing stored")
			return 1
		}
		confirmed = egm.Fingerprint(choice)
	}
	if err := m.InstallOperatorTrust(cc, confirmed); err != nil {
		fmt.Fprintln(stderr, "egm cacerts:", err)
		if errors.Is(err, egm.ErrFingerprintMismatch) {
			fmt.Fprintln(stderr, "egm cacerts: do NOT proceed: this may not be the operator's EST server")
		}
		return 1
	}
	fmt.Fprintf(stdout, "Commissioned: operator trust anchor stored in %s\n", filepath.Join(*dir, egm.OperatorDir, egm.OperatorTrustAnchorFile))
	if anchors, err := m.OperatorTrustAnchors(); err == nil && len(anchors) > 1 {
		for _, a := range anchors[1:] {
			fmt.Fprintf(stdout, "Also trusted (rollover, vouched for by the confirmed CA): %s\n  SHA-256: %s\n", a.Subject, egm.Fingerprint(a))
		}
	}
	return 0
}

func runEnroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "machine directory (required)")
	server := fs.String("server", "", "EST server base URL (default: the one used at commissioning)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "egm enroll: -dir is required")
		fs.Usage()
		return 2
	}
	m := egm.Open(*dir)
	cert, err := m.BootstrapEnroll(context.Background(), *server)
	if err != nil {
		fmt.Fprintln(stderr, "egm enroll:", err)
		var pending *egm.PendingError
		if errors.As(err, &pending) {
			return 3 // not a failure: try again after the delay
		}
		return 1
	}
	fmt.Fprintf(stdout, "Enrolled: %s\n", cert.Subject)
	fmt.Fprintf(stdout, "  issued by:   %s\n", cert.Issuer)
	fmt.Fprintf(stdout, "  valid until: %s\n", cert.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(stdout, "Operator TLS identity: --cert %s --key %s\n", m.OperatorChainPath(), m.OperatorKeyPath())
	return 0
}

func runReenroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reenroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "machine directory (required)")
	server := fs.String("server", "", "EST server base URL (default: the one used at commissioning)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "egm reenroll: -dir is required")
		fs.Usage()
		return 2
	}
	m := egm.Open(*dir)
	res, err := m.Reenroll(context.Background(), *server)
	if res != nil {
		reportTrustUpdate(stdout, stderr, "egm reenroll", res.AdoptedAnchors, res.DroppedAnchors, res.TrustUpdateErr)
	}
	if err != nil {
		fmt.Fprintln(stderr, "egm reenroll:", err)
		var pending *egm.PendingError
		if errors.As(err, &pending) {
			return 3
		}
		return 1
	}
	old, renewed := res.Old, res.Renewed
	fmt.Fprintf(stdout, "Renewed: %s (new key)\n", renewed.Subject)
	fmt.Fprintf(stdout, "  previous certificate: serial %s, valid until %s\n", old.SerialNumber.Text(16), old.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(stdout, "  new certificate:      serial %s, valid until %s\n", renewed.SerialNumber.Text(16), renewed.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"))
	return 0
}

// reportTrustUpdate prints the outcome of the rollover check that runs
// before a renewal. A failed check is a warning, not an error: renewal
// doesn't depend on it, and the next renewal tries again.
func reportTrustUpdate(stdout, stderr io.Writer, cmd string, adopted, dropped []*x509.Certificate, err error) {
	if err != nil {
		fmt.Fprintf(stderr, "%s: warning: could not check the operator roots: %v\n", cmd, err)
	}
	for _, a := range adopted {
		fmt.Fprintf(stdout, "Adopted new operator root (vouched for by the current one): %s\n  SHA-256: %s\n", a.Subject, egm.Fingerprint(a))
	}
	for _, d := range dropped {
		why := "retired by the operator"
		if time.Now().After(d.NotAfter) {
			why = "expired"
		}
		fmt.Fprintf(stdout, "No longer trusting operator root (%s): %s\n  SHA-256: %s\n", why, d.Subject, egm.Fingerprint(d))
	}
}

func runCACertsUpdate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cacerts-update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "machine directory (required)")
	server := fs.String("server", "", "EST server base URL (default: the one used at commissioning)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "egm cacerts-update: -dir is required")
		fs.Usage()
		return 2
	}
	up, err := egm.Open(*dir).UpdateOperatorTrust(context.Background(), *server)
	if err != nil {
		fmt.Fprintln(stderr, "egm cacerts-update:", err)
		return 1
	}
	if len(up.Adopted) == 0 && len(up.Dropped) == 0 {
		fmt.Fprintln(stdout, "Operator roots unchanged: nothing to adopt or retire.")
		return 0
	}
	reportTrustUpdate(stdout, stderr, "egm cacerts-update", up.Adopted, up.Dropped, nil)
	return 0
}

func runRAMClear(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ram-clear", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "machine directory (required)")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "egm ram-clear: -dir is required")
		fs.Usage()
		return 2
	}
	m := egm.Open(*dir)
	serial, err := m.Serial()
	if err != nil {
		fmt.Fprintf(stderr, "egm ram-clear: %s is not a machine: %v\n", *dir, err)
		return 1
	}
	if !*yes {
		fmt.Fprintf(stdout, "RAM clear %s: erases the operator trust anchor, EST server and operator certificate and key.\nThe factory identity is kept. Type yes to continue: ", serial)
		answer, _ := bufio.NewReader(stdin).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
			fmt.Fprintln(stderr, "egm ram-clear: cancelled; nothing erased")
			return 1
		}
	}
	if err := m.RAMClear(); err != nil {
		fmt.Fprintln(stderr, "egm ram-clear:", err)
		return 1
	}
	fmt.Fprintf(stdout, "RAM cleared %s: back to factory state. Re-commission with egm cacerts, then egm enroll.\n", serial)
	return 0
}
