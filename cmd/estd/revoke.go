package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/store"
)

// revocationReasons are the RFC 5280 §5.3.1 reasons an operator may give.
// certificateHold (6) is deliberately absent: holds are reversible, and
// estd's revocations are permanent.
var revocationReasons = map[string]int{
	"unspecified":          store.ReasonUnspecified,
	"keyCompromise":        1,
	"affiliationChanged":   3,
	"superseded":           store.ReasonSuperseded,
	"cessationOfOperation": 5,
}

const revokeUsage = `estd revoke: revoke certificates issued by estd (operator action).

  estd revoke -config <file> -serial <hex>          [-reason R] [-comment TEXT] [-yes]
  estd revoke -config <file> -device <vendor>/<sn>  [-reason R] [-comment TEXT] [-yes]

-serial revokes one certificate (hex serial, as in "openssl x509 -serial").
-device revokes every certificate estd issued to a machine: its bootstrap
certificate and all renewals.

Reasons (RFC 5280): unspecified, keyCompromise, affiliationChanged,
superseded, cessationOfOperation (default: unspecified).

Revocations are permanent. A running estd refuses the certificates at once
and its CRL and OCSP answers include them; no restart is needed.
`

// runRevoke implements "estd revoke". It writes revocation records to the
// configured store, the same records a re-bootstrap writes.
func runRevoke(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, revokeUsage) }
	configPath := fs.String("config", "", "estd JSON config file (required)")
	serialHex := fs.String("serial", "", "certificate serial number, hex")
	device := fs.String("device", "", "machine as <vendor>/<device serial>, e.g. acme/AG-000123")
	reasonName := fs.String("reason", "unspecified", "RFC 5280 revocation reason")
	comment := fs.String("comment", "", "free text recorded with the revocation (e.g. a ticket number)")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *configPath == "" || (*serialHex == "") == (*device == "") {
		fmt.Fprintln(stderr, "estd revoke: -config and exactly one of -serial or -device are required")
		fs.Usage()
		return 2
	}
	reasonCode, ok := revocationReasons[*reasonName]
	if !ok {
		fmt.Fprintf(stderr, "estd revoke: unknown -reason %q\n", *reasonName)
		fs.Usage()
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err == nil {
		err = cfg.Validate()
	}
	if err != nil {
		fmt.Fprintln(stderr, "estd revoke:", err)
		return 1
	}
	st, err := store.NewFileStore(cfg.StoreDir)
	if err != nil {
		fmt.Fprintln(stderr, "estd revoke:", err)
		return 1
	}
	ctx := context.Background()

	// Collect the certificates to revoke.
	var targets []*big.Int
	var vendorID, deviceSerial string
	if *serialHex != "" {
		serial, ok := new(big.Int).SetString(strings.TrimPrefix(strings.ToLower(strings.ReplaceAll(*serialHex, ":", "")), "0x"), 16)
		if !ok {
			fmt.Fprintf(stderr, "estd revoke: -serial %q is not a hex number\n", *serialHex)
			return 2
		}
		if _, err := st.GetCertificate(ctx, serial); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fmt.Fprintf(stderr, "estd revoke: estd has no certificate with serial %s (only certificates estd issued can be revoked here)\n", serial.Text(16))
			} else {
				fmt.Fprintln(stderr, "estd revoke:", err)
			}
			return 1
		}
		targets = []*big.Int{serial}
	} else {
		var found bool
		vendorID, deviceSerial, found = strings.Cut(*device, "/")
		if !found || vendorID == "" || deviceSerial == "" {
			fmt.Fprintf(stderr, "estd revoke: -device %q must be <vendor>/<device serial>\n", *device)
			return 2
		}
		targets, err = st.CertificatesForDevice(ctx, vendorID, deviceSerial)
		if err != nil {
			fmt.Fprintln(stderr, "estd revoke:", err)
			return 1
		}
		if len(targets) == 0 {
			fmt.Fprintf(stderr, "estd revoke: estd has issued no certificates to %s\n", *device)
			return 1
		}
	}

	// Show what will happen; skip what's already revoked.
	var pending []*big.Int
	reasons := map[string]int{} // serial hex -> RFC 5280 reason, for the CA backend
	for _, serial := range targets {
		desc := serial.Text(16)
		if c, err := st.GetCertificate(ctx, serial); err == nil {
			desc += fmt.Sprintf("  %s  (valid until %s)", c.Subject, c.NotAfter.UTC().Format("2006-01-02"))
		}
		rev, err := st.Revocation(ctx, serial)
		if err != nil {
			fmt.Fprintln(stderr, "estd revoke:", err)
			return 1
		}
		if rev != nil {
			fmt.Fprintf(stdout, "  already revoked: %s (%s)\n", desc, rev.Reason)
			reasons[serial.Text(16)] = rev.ReasonCode
			continue
		}
		reasons[serial.Text(16)] = reasonCode
		fmt.Fprintf(stdout, "  to revoke:       %s\n", desc)
		pending = append(pending, serial)
	}
	if len(pending) == 0 {
		fmt.Fprintln(stdout, "Nothing to revoke.")
		// Still bring a CA that keeps its own revocation state up to date,
		// in case an earlier attempt didn't reach it.
		if code := revokeInBackend(ctx, cfg, st, targets, reasons, stdout, stderr); code != 0 {
			return code
		}
		return 0
	}

	if !*yes {
		fmt.Fprintf(stdout, "Revoke %d certificate(s) with reason %s? This cannot be undone. Type yes to continue: ", len(pending), *reasonName)
		answer, _ := bufio.NewReader(stdin).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
			fmt.Fprintln(stderr, "estd revoke: cancelled; nothing revoked")
			return 1
		}
	}

	reason := "operator: " + *reasonName
	if *comment != "" {
		reason += ": " + *comment
	}
	now := time.Now()
	for _, serial := range pending {
		if err := st.Revoke(ctx, serial, store.Revocation{RevokedAt: now, Reason: reason, ReasonCode: reasonCode}); err != nil {
			fmt.Fprintln(stderr, "estd revoke:", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "Revoked %d certificate(s).\n", len(pending))
	if code := revokeInBackend(ctx, cfg, st, targets, reasons, stdout, stderr); code != 0 {
		return code
	}

	// Revoking a machine's certificates doesn't stop it from bootstrapping
	// again with its factory certificate while its vendor still lists it.
	if deviceSerial != "" && len(cfg.Vendors) > 0 {
		_, files, err := metadataSources(cfg, nil)
		var reg *devices.FileRegistry
		if err == nil {
			// Only the metadata matters here, not the vendors' CRLs.
			for id, src := range files {
				src.CRLPath = ""
				files[id] = src
			}
			reg, err = devices.NewFileRegistry(files)
		}
		if err != nil {
			fmt.Fprintf(stderr, "estd revoke: note: couldn't check vendor metadata: %v\n", err)
		} else {
			if _, err := reg.Lookup(ctx, vendorID, deviceSerial); err == nil {
				fmt.Fprintf(stdout, "WARNING: %s is still in vendor %q's device metadata, so it can bootstrap again with its factory\n"+
					"certificate (unless the vendor's CRL revokes that). To decommission it, also have it removed from that\n"+
					"metadata (vendorca unship).\n", deviceSerial, vendorID)
			} else if !errors.Is(err, devices.ErrUnknownDevice) {
				fmt.Fprintf(stderr, "estd revoke: note: couldn't check vendor metadata: %v\n", err)
			}
		}
	}
	return 0
}

// revokeInBackend passes revocations to the configured CA backend when it
// keeps its own revocation state (ca.Revoker, e.g. the openssl backend's
// index.txt), so its CRL includes them. Every target is passed, including
// ones already revoked in estd's store: the hook is idempotent, and this
// repairs a CA an earlier attempt didn't reach.
func revokeInBackend(ctx context.Context, cfg *config.Config, st store.Store, serials []*big.Int, reasons map[string]int, stdout, stderr io.Writer) int {
	if cfg.CABackend == "local" {
		// estd's store is the local CA's revocation state; nothing to tell,
		// and no reason to load the CA private key here.
		return 0
	}
	cas, err := newCASetup(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "estd revoke: CA backend:", err)
		return 1
	}
	revoker, ok := cas.backend.(ca.Revoker)
	if !ok {
		return 0
	}
	for _, serial := range serials {
		cert, err := st.GetCertificate(ctx, serial)
		if err != nil {
			fmt.Fprintln(stderr, "estd revoke:", err)
			return 1
		}
		if err := revoker.RevokeCertificate(ctx, cert, reasons[serial.Text(16)]); err != nil {
			fmt.Fprintf(stderr, "estd revoke: recorded in estd, but the %s CA backend failed: %v\nRe-run the same command to retry.\n", cfg.CABackend, err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "Passed to the %s CA backend (%d certificate(s)).\n", cfg.CABackend, len(serials))
	return 0
}
