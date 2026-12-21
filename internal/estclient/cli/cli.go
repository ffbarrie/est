// Package cli is the command-line front end shared by the simulated EST
// clients: cmd/device (a generic device) and cmd/egm (a GSA G2S slot
// machine). A Program says what differs between them — its name, how a
// device is opened (its identity profile), the identity the production line
// programs — and runs the same commands for both:
//
//	<name> factory-csr     -dir <dir> -serial S [identity flags] [-out req.pem]
//	vendorca sign          -dir <pki> -csr req.pem -serial S -out chain.pem
//	<name> factory-install -dir <dir> -chain chain.pem [-root <vendor-root.crt>]
//	<name> cacerts         -dir <dir> -server https://est.example:8443 [-fingerprint <sha256>]
//	<name> enroll          -dir <dir> [-server <url>] [-wait 30m]  bootstrap enrollment (RFC 7030 §4.2.1)
//	<name> reenroll        -dir <dir> [-server <url>]        renewal (RFC 7030 §4.2.2), rekeying
//	<name> cacerts-update  -dir <dir> [-server <url>]        root rollover (RFC 7030 §4.1.3)
//	<name> ram-clear       -dir <dir> [-yes]                 back to factory state
//	<name> status          -dir <dir>
//
// cacerts is RFC 7030 §4.1.1 bootstrap distribution: without -fingerprint,
// the fingerprint is shown and the technician is asked to compare it with
// the operator's published value. reenroll checks for a root rollover
// first, as cacerts-update does. If the server holds an enrollment for an
// operator's approval (202 + Retry-After, RFC 7030 §4.2.3), enroll exits 3,
// or with -wait keeps asking with the same key until approved, refused or
// out of time.
package cli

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

	"github.com/ffbarrie/est/internal/estclient"
)

// Program is one simulated client's command line.
type Program struct {
	// Name is the command name ("device", "egm"), used in messages.
	Name string
	// Description completes "<name> simulates ...", e.g. "a slot machine".
	Description string
	// Open opens a device of the program's identity profile.
	Open func(dir string) *estclient.Device
	// IdentityFlags registers factory-csr's flags for the identity the line
	// programs, and returns what to call with the serial: it validates them
	// and runs the device's FactoryCSR.
	IdentityFlags func(fs *flag.FlagSet) func(d *estclient.Device, serial string) ([]byte, error)
	// StatusLines prints identity lines for status (e.g. the EGM ID).
	StatusLines func(d *estclient.Device, w io.Writer)

	// clock is the -clock offset: the device's clock runs this far from
	// the real time.
	clock time.Duration
}

// open opens the device with the program's clock.
func (p *Program) open(dir string) *estclient.Device {
	d := p.Open(dir)
	if p.clock != 0 {
		d.Now = p.now
	}
	return d
}

func (p *Program) now() time.Time { return time.Now().Add(p.clock) }

// ParseOffset reads a clock offset: a Go duration ("25h", "-90m") that may
// start with whole days ("400d", "1d12h", "-30d"), at most 100 years.
func ParseOffset(s string) (time.Duration, error) {
	t := strings.TrimPrefix(strings.TrimSpace(s), "+")
	neg := strings.HasPrefix(t, "-")
	t = strings.TrimPrefix(t, "-")
	if t == "" {
		return 0, fmt.Errorf("clock offset %q: whole days, then an optional duration (400d, 1d12h, -90m)", s)
	}
	var days time.Duration
	if i := strings.IndexByte(t, 'd'); i >= 0 {
		n, err := strconv.Atoi(t[:i])
		if err != nil || n < 0 || n > 36600 {
			return 0, fmt.Errorf("clock offset %q: whole days, then an optional duration (400d, 1d12h, -90m)", s)
		}
		days, t = time.Duration(n)*24*time.Hour, t[i+1:]
	}
	var rest time.Duration
	if t != "" {
		var err error
		if rest, err = time.ParseDuration(t); err != nil || rest < 0 {
			return 0, fmt.Errorf("clock offset %q: whole days, then an optional duration (400d, 1d12h, -90m)", s)
		}
	}
	d := days + rest
	if d > 36600*24*time.Hour {
		return 0, fmt.Errorf("clock offset %q: at most 100 years", s)
	}
	if neg {
		d = -d
	}
	return d, nil
}

// Run runs the command line args (without the program name) and returns
// the exit status.
func (p *Program) Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return p.run(args, stdin, stdout, stderr)
}

// kind is what the program's devices are ("device", "G2S EGM").
func (p *Program) kind() string { return p.Open("").Profile.Name }

func (p *Program) usage() string {
	return p.Name + ` simulates ` + p.Description + ` as a PKI client (EST, RFC 7030).

Commands:
  factory-csr      generate the factory key in the secure element and a CSR for the factory CA
  factory-install  install the factory certificate chain issued by the factory CA
  cacerts          on site: fetch /cacerts, confirm the operator CA fingerprint, store it
  enroll           bootstrap-enroll with the factory identity: get the operator certificate
                   (exit 3: held for the operator's approval; -wait keeps asking)
  reenroll         renew the operator certificate (new key), authenticating with the current one;
                   adopts a new operator root first if one is being rolled out
  cacerts-update   adopt a new operator root vouched for by the current one, drop a retired one (root rollover)
  ram-clear        simulate a RAM clear: erase all operator state, keep the factory identity
  status           show the identities

Run "` + p.Name + ` <command> -h" for a command's flags.

Option, before the command:
  -clock OFFSET    run the device's clock OFFSET from the real time (400d, -2h, 1d12h): every
                   certificate check uses it, to try expiry and clock skew (e.g. ` + p.Name + ` -clock 400d status)
`
}

func (p *Program) run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) >= 1 && (args[0] == "-clock" || strings.HasPrefix(args[0], "-clock=")) {
		v, rest := strings.TrimPrefix(args[0], "-clock="), args[1:]
		if args[0] == "-clock" {
			if len(args) < 2 {
				fmt.Fprintln(stderr, p.Name+": -clock needs an offset (400d, -2h)")
				return 2
			}
			v, rest = args[1], args[2:]
		}
		d, err := ParseOffset(v)
		if err != nil {
			fmt.Fprintln(stderr, p.Name+":", err)
			return 2
		}
		p.clock, args = d, rest
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, p.usage())
		return 2
	}
	switch args[0] {
	case "factory-csr":
		return p.runFactoryCSR(args[1:], stdout, stderr)
	case "factory-install":
		return p.runFactoryInstall(args[1:], stdout, stderr)
	case "cacerts":
		return p.runCACerts(args[1:], stdin, stdout, stderr)
	case "enroll":
		return p.runEnroll(args[1:], stdout, stderr)
	case "cacerts-update":
		return p.runCACertsUpdate(args[1:], stdout, stderr)
	case "reenroll":
		return p.runReenroll(args[1:], stdout, stderr)
	case "ram-clear":
		return p.runRAMClear(args[1:], stdin, stdout, stderr)
	case "status":
		return p.runStatus(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, p.usage())
		return 0
	default:
		fmt.Fprintf(stderr, "%s: unknown command %q\n\n%s", p.Name, args[0], p.usage())
		return 2
	}
}

func (p *Program) runFactoryCSR(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("factory-csr", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "device directory (required)")
	serial := fs.String("serial", "", "the device's serial number, e.g. AG-000123 (required)")
	out := fs.String("out", "", "also write the CSR (PEM) here, for handing to the factory CA")
	factoryCSR := p.IdentityFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *serial == "" {
		fmt.Fprintln(stderr, p.Name+" factory-csr: -dir and -serial are required")
		fs.Usage()
		return 2
	}
	csrPEM, err := factoryCSR(p.open(*dir), *serial)
	if err != nil {
		fmt.Fprintln(stderr, p.Name+" factory-csr:", err)
		return 1
	}
	csrPath := filepath.Join(*dir, estclient.FactoryDir, estclient.FactoryCSRFile)
	if *out != "" {
		if err := os.WriteFile(*out, csrPEM, 0o644); err != nil {
			fmt.Fprintln(stderr, p.Name+" factory-csr:", err)
			return 1
		}
		csrPath = *out
	}
	fmt.Fprintf(stdout, "Generated factory key in the secure element of %s\n", *serial)
	fmt.Fprintf(stdout, "CSR for the factory CA: %s\n", csrPath)
	return 0
}

func (p *Program) runFactoryInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("factory-install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "device directory (required)")
	chainPath := fs.String("chain", "", "factory certificate chain from the factory CA: factory cert, then issuing CA (required)")
	rootPath := fs.String("root", "", "vendor root certificate; if given, the chain must verify to it")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *chainPath == "" {
		fmt.Fprintln(stderr, p.Name+" factory-install: -dir and -chain are required")
		fs.Usage()
		return 2
	}
	chainPEM, err := os.ReadFile(*chainPath)
	if err != nil {
		fmt.Fprintln(stderr, p.Name+" factory-install:", err)
		return 1
	}
	var root *x509.Certificate
	if *rootPath != "" {
		if root, err = p.readCert(*rootPath); err != nil {
			fmt.Fprintln(stderr, p.Name+" factory-install:", err)
			return 1
		}
	}
	m := p.open(*dir)
	if err := m.InstallFactoryCert(chainPEM, root); err != nil {
		fmt.Fprintln(stderr, p.Name+" factory-install:", err)
		return 1
	}
	c, _ := m.FactoryCertificate()
	fmt.Fprintf(stdout, "Installed factory certificate: %s\n", c.Subject)
	fmt.Fprintf(stdout, "TLS identity: --cert %s --key %s\n", m.FactoryChainPath(), m.FactoryKeyPath())
	return 0
}

func (p *Program) runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "device directory (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, p.Name+" status: -dir is required")
		fs.Usage()
		return 2
	}
	m := p.open(*dir)
	serial, err := m.Serial()
	if err != nil {
		fmt.Fprintln(stderr, p.Name+" status:", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s %s (%s)\n", strings.ToUpper(p.kind()[:1])+p.kind()[1:], serial, *dir)
	if p.clock != 0 {
		fmt.Fprintf(stdout, "  clock:             %s (%s from the real time)\n", p.now().UTC().Format("2006-01-02 15:04:05 MST"), formatOffset(p.clock))
	}
	if p.StatusLines != nil {
		p.StatusLines(m, stdout)
	}
	c, err := m.FactoryCertificate()
	switch {
	case err != nil:
		fmt.Fprintln(stderr, p.Name+" status:", err)
		return 1
	case c == nil:
		fmt.Fprintln(stdout, "  factory identity:  key generated, certificate not yet installed")
	default:
		fmt.Fprintf(stdout, "  factory identity:  %s\n", c.Subject)
		fmt.Fprintf(stdout, "    issued by:       %s\n", c.Issuer)
		fmt.Fprintf(stdout, "    valid until:     %s%s\n", c.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"), p.validity(c))
	}
	anchors, err := m.OperatorTrustAnchors()
	switch {
	case err != nil:
		fmt.Fprintln(stderr, p.Name+" status:", err)
		return 1
	case len(anchors) == 0:
		fmt.Fprintln(stdout, "  operator trust:    not commissioned (run "+p.Name+" cacerts)")
	default:
		for i, a := range anchors {
			label := "  operator trust:    "
			if i > 0 {
				label = "    adopted root:    "
			}
			fmt.Fprintf(stdout, "%s%s\n", label, a.Subject)
			fmt.Fprintf(stdout, "    SHA-256:         %s\n", estclient.Fingerprint(a))
			fmt.Fprintf(stdout, "    valid until:     %s%s\n", a.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"), p.validity(a))
		}
	}
	opCert, err := m.OperatorCertificate()
	switch {
	case err != nil:
		fmt.Fprintln(stderr, p.Name+" status:", err)
		return 1
	case opCert == nil:
		fmt.Fprintln(stdout, "  operator identity: none (run "+p.Name+" enroll)")
	default:
		fmt.Fprintf(stdout, "  operator identity: %s\n", opCert.Subject)
		fmt.Fprintf(stdout, "    issued by:       %s\n", opCert.Issuer)
		fmt.Fprintf(stdout, "    valid until:     %s%s\n", opCert.NotAfter.UTC().Format("2006-01-02 15:04:05 MST"), p.validity(opCert))
	}
	return 0
}

func (p *Program) readCert(path string) (*x509.Certificate, error) {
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

func (p *Program) runCACerts(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cacerts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "device directory (required)")
	server := fs.String("server", "", "EST server base URL, e.g. https://est.casino.example:8443 (required)")
	fingerprint := fs.String("fingerprint", "", "operator CA SHA-256 fingerprint as published by the operator; if omitted, the technician is asked to confirm interactively")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *server == "" {
		fmt.Fprintln(stderr, p.Name+" cacerts: -dir and -server are required")
		fs.Usage()
		return 2
	}
	m := p.open(*dir)
	if a, err := m.OperatorTrustAnchor(); err == nil && a != nil {
		fmt.Fprintf(stderr, p.Name+" cacerts: already commissioned (operator trust anchor %s); a RAM clear is needed to re-commission\n", a.Subject)
		return 1
	}

	cc, err := estclient.FetchCACertsProvisional(context.Background(), *server)
	if err != nil {
		fmt.Fprintln(stderr, p.Name+" cacerts:", err)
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
		fmt.Fprintf(stdout, "%sSHA-256: %s\n", strings.Repeat(" ", len(prefix)), estclient.Fingerprint(c))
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
				fmt.Fprintln(stderr, p.Name+" cacerts: no CA chosen; nothing stored")
				return 1
			}
			choice = cc.Candidates[n-1]
		}
		fmt.Fprintf(stdout, "Compare %s with the fingerprint published by the operator.\nDoes it match exactly? Type yes to trust it: ", estclient.Fingerprint(choice))
		answer, _ := in.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
			fmt.Fprintln(stderr, p.Name+" cacerts: not confirmed; nothing stored")
			return 1
		}
		confirmed = estclient.Fingerprint(choice)
	}
	if err := m.InstallOperatorTrust(cc, confirmed); err != nil {
		fmt.Fprintln(stderr, p.Name+" cacerts:", err)
		if errors.Is(err, estclient.ErrFingerprintMismatch) {
			fmt.Fprintln(stderr, p.Name+" cacerts: do NOT proceed: this may not be the operator's EST server")
		}
		return 1
	}
	fmt.Fprintf(stdout, "Commissioned: operator trust anchor stored in %s\n", filepath.Join(*dir, estclient.OperatorDir, estclient.OperatorTrustAnchorFile))
	if anchors, err := m.OperatorTrustAnchors(); err == nil && len(anchors) > 1 {
		for _, a := range anchors[1:] {
			fmt.Fprintf(stdout, "Also trusted (rollover, vouched for by the confirmed CA): %s\n  SHA-256: %s\n", a.Subject, estclient.Fingerprint(a))
		}
	}
	return 0
}

func (p *Program) runEnroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "device directory (required)")
	server := fs.String("server", "", "EST server base URL (default: the one used at commissioning)")
	wait := fs.Duration("wait", 0, "if the server holds the request for approval (202), keep asking, as its Retry-After says, for up to this long (e.g. 30m)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *wait < 0 {
		fmt.Fprintln(stderr, p.Name+" enroll: -dir is required, and -wait must not be negative")
		fs.Usage()
		return 2
	}
	m := p.open(*dir)
	enroll := func(ctx context.Context) (*x509.Certificate, error) { return m.BootstrapEnroll(ctx, *server) }
	cert, err := enrollWaiting(context.Background(), enroll, *wait, sleepCtx, func(d time.Duration) {
		fmt.Fprintf(stdout, "Awaiting operator approval; asking again in %s.\n", d)
	})
	if err != nil {
		fmt.Fprintln(stderr, p.Name+" enroll:", err)
		var pending *estclient.PendingError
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

func (p *Program) runReenroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reenroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "device directory (required)")
	server := fs.String("server", "", "EST server base URL (default: the one used at commissioning)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, p.Name+" reenroll: -dir is required")
		fs.Usage()
		return 2
	}
	m := p.open(*dir)
	res, err := m.Reenroll(context.Background(), *server)
	if res != nil {
		p.reportTrustUpdate(stdout, stderr, p.Name+" reenroll", res.AdoptedAnchors, res.DroppedAnchors, res.TrustUpdateErr)
	}
	if err != nil {
		fmt.Fprintln(stderr, p.Name+" reenroll:", err)
		var pending *estclient.PendingError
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
func (p *Program) reportTrustUpdate(stdout, stderr io.Writer, cmd string, adopted, dropped []*x509.Certificate, err error) {
	if err != nil {
		fmt.Fprintf(stderr, "%s: warning: could not check the operator roots: %v\n", cmd, err)
	}
	for _, a := range adopted {
		fmt.Fprintf(stdout, "Adopted new operator root (vouched for by the current one): %s\n  SHA-256: %s\n", a.Subject, estclient.Fingerprint(a))
	}
	for _, d := range dropped {
		why := "retired by the operator"
		if p.now().After(d.NotAfter) {
			why = "expired"
		}
		fmt.Fprintf(stdout, "No longer trusting operator root (%s): %s\n  SHA-256: %s\n", why, d.Subject, estclient.Fingerprint(d))
	}
}

func (p *Program) runCACertsUpdate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cacerts-update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "device directory (required)")
	server := fs.String("server", "", "EST server base URL (default: the one used at commissioning)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, p.Name+" cacerts-update: -dir is required")
		fs.Usage()
		return 2
	}
	up, err := p.open(*dir).UpdateOperatorTrust(context.Background(), *server)
	if err != nil {
		fmt.Fprintln(stderr, p.Name+" cacerts-update:", err)
		return 1
	}
	if len(up.Adopted) == 0 && len(up.Dropped) == 0 {
		fmt.Fprintln(stdout, "Operator roots unchanged: nothing to adopt or retire.")
		return 0
	}
	p.reportTrustUpdate(stdout, stderr, p.Name+" cacerts-update", up.Adopted, up.Dropped, nil)
	return 0
}

func (p *Program) runRAMClear(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ram-clear", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "device directory (required)")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, p.Name+" ram-clear: -dir is required")
		fs.Usage()
		return 2
	}
	m := p.open(*dir)
	serial, err := m.Serial()
	if err != nil {
		fmt.Fprintf(stderr, p.Name+" ram-clear: %s is not a machine: %v\n", *dir, err)
		return 1
	}
	if !*yes {
		fmt.Fprintf(stdout, "RAM clear %s: erases the operator trust anchor, EST server and operator certificate and key.\nThe factory identity is kept. Type yes to continue: ", serial)
		answer, _ := bufio.NewReader(stdin).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
			fmt.Fprintln(stderr, p.Name+" ram-clear: cancelled; nothing erased")
			return 1
		}
	}
	if err := m.RAMClear(); err != nil {
		fmt.Fprintln(stderr, p.Name+" ram-clear:", err)
		return 1
	}
	fmt.Fprintf(stdout, "RAM cleared %s: back to factory state. Re-commission with %s cacerts, then %s enroll.\n", serial, p.Name, p.Name)
	return 0
}

// enrollWaiting runs enroll; while the server holds the request for
// approval (PendingError) it waits as the server's Retry-After says (at
// least a second, never past wait) and asks again, with the same key. With
// wait 0 it asks once. It returns the last PendingError when time runs out.
func enrollWaiting(ctx context.Context, enroll func(context.Context) (*x509.Certificate, error), wait time.Duration,
	sleep func(context.Context, time.Duration) error, waiting func(time.Duration)) (*x509.Certificate, error) {
	deadline := time.Now().Add(wait)
	for {
		cert, err := enroll(ctx)
		var pending *estclient.PendingError
		if !errors.As(err, &pending) {
			return cert, err
		}
		left := time.Until(deadline)
		if left <= 0 {
			return nil, err
		}
		d := max(pending.RetryAfter, time.Second)
		d = min(d, left)
		waiting(d)
		if serr := sleep(ctx, d); serr != nil {
			return nil, err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// validity says when a certificate's validity doesn't cover the device's
// clock.
func (p *Program) validity(c *x509.Certificate) string {
	now := p.now()
	switch {
	case now.After(c.NotAfter):
		return "  (EXPIRED)"
	case now.Before(c.NotBefore):
		return "  (NOT YET VALID: from " + c.NotBefore.UTC().Format("2006-01-02 15:04:05 MST") + ")"
	}
	return ""
}

// formatOffset writes d with whole days first ("400d", "-1d12h0m0s").
func formatOffset(d time.Duration) string {
	sign := "+"
	if d < 0 {
		sign, d = "-", -d
	}
	days, rest := d/(24*time.Hour), d%(24*time.Hour)
	switch {
	case days == 0:
		return sign + rest.String()
	case rest == 0:
		return fmt.Sprintf("%s%dd", sign, days)
	}
	return fmt.Sprintf("%s%dd%s", sign, days, rest)
}
