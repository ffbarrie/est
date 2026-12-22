package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/store"
)

// Retiring the old root after a rollover (RFC 7030 §4.1.3 leaves the old
// root in /cacerts "until all certificates issued under it have expired").
//
// Retirement is the last config step: remove ca_rollover and drop the old
// root from client_ca_files. The risk is doing it too early: a machine
// still holding an unexpired certificate from the old root could then
// never authenticate to renew. So estd refuses to start while any such
// certificate exists (revoke it, or wait for it to expire), and `estd
// rollover status` says when that will be.

// strandedCert is a certificate estd issued that is still in use —
// unexpired, unrevoked, and, for a device's certificate, the device's
// newest (an older one was superseded by a renewal, whose machine no
// longer holds its key) — but no longer verifies for client
// authentication against client_ca_files: its holder can't authenticate
// to renew it.
type strandedCert struct {
	cert *x509.Certificate
	meta *store.Metadata // nil if none stored
}

// device names the machine holding it, for operators: vendor/serial, or
// the certificate subject for a certificate not linked to a device.
func (s strandedCert) device() string {
	if s.meta != nil && s.meta.DeviceSerial != "" {
		return s.meta.Vendor + "/" + s.meta.DeviceSerial
	}
	return s.cert.Subject.String()
}

// clientCAPool builds the pool client certificates are verified against
// for renewal: client_ca_files only (vendor anchors authenticate factory
// certificates for bootstrap, never renewals).
func clientCAPool(files []string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		certs, err := parsePEMCerts(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, c := range certs {
			pool.AddCert(c)
		}
	}
	return pool, nil
}

// findStranded lists the store's unexpired, unrevoked certificates that
// don't verify for client auth against clientCAs at now. intermediates
// helps chains through an issuing CA that isn't itself in clientCAs (a
// machine presents its chain in the TLS handshake). Sorted by expiry,
// latest last.
func findStranded(ctx context.Context, st store.Store, clientCAs, intermediates *x509.CertPool, now time.Time) ([]strandedCert, error) {
	certs, err := st.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	var out []strandedCert
	for _, c := range certs {
		if !now.Before(c.NotAfter) {
			continue // expired: nothing to renew
		}
		// Whether the roots still cover it, checked at its own start
		// for a certificate not yet valid (dated ahead, e.g. by a
		// development build's fake clock): it will renew from then.
		at := now
		if at.Before(c.NotBefore) {
			at = c.NotBefore
		}
		if _, err := c.Verify(x509.VerifyOptions{
			Roots: clientCAs, Intermediates: intermediates, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err == nil {
			continue // can still authenticate to renew
		}
		rev, err := st.Revocation(ctx, c.SerialNumber)
		if err != nil {
			return nil, err
		}
		if rev != nil {
			continue // revoked: deliberately out
		}
		meta, err := st.GetMetadata(ctx, c.SerialNumber)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if meta != nil && meta.DeviceSerial != "" {
			serials, err := st.CertificatesForDevice(ctx, meta.Vendor, meta.DeviceSerial)
			if err != nil {
				return nil, err
			}
			if n := len(serials); n > 0 && serials[n-1].Cmp(c.SerialNumber) != 0 {
				continue // superseded: the device renewed (or bootstrapped) since
			}
		}
		out = append(out, strandedCert{cert: c, meta: meta})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].cert.NotAfter.Before(out[j].cert.NotAfter) })
	return out, nil
}

// checkNotStranding refuses to start if the configured trust would strand
// certificates estd issued: typically the old root retired (ca_rollover
// removed, the old root dropped from client_ca_files) before every
// certificate it issued has expired or been revoked.
func checkNotStranding(ctx context.Context, cfg *config.Config, st store.Store, issuing *x509.Certificate) error {
	pool, err := clientCAPool(cfg.ClientCAFiles)
	if err != nil {
		return fmt.Errorf("client_ca_files: %w", err)
	}
	inter := x509.NewCertPool()
	if issuing != nil { // nil with ejbca, whose CA estd fetches live
		inter.AddCert(issuing)
	}
	stranded, err := findStranded(ctx, st, pool, inter, time.Now())
	if err != nil {
		return fmt.Errorf("check issued certificates against client_ca_files: %w", err)
	}
	if len(stranded) == 0 {
		return nil
	}
	last := stranded[len(stranded)-1]
	return fmt.Errorf("%d unexpired, unrevoked certificate(s) estd issued no longer verify against client_ca_files, so their machines could never renew (e.g. %s, issued by %q, valid until %s; the last expires %s). "+
		"If you are retiring a rolled-over root, keep it (ca_rollover and client_ca_files) until they expire, or revoke them with `estd revoke`; `estd rollover status` lists them",
		len(stranded), stranded[0].device(), stranded[0].cert.Issuer.String(), stranded[0].cert.NotAfter.Format(time.RFC3339), last.cert.NotAfter.Format(time.RFC3339))
}

// serverVerifiesTo reports whether the leaf in serverCertFile verifies for
// server authentication with root as the only trust anchor (the rest of
// the file as intermediates).
func serverVerifiesTo(serverCertFile string, root *x509.Certificate, now time.Time) (bool, error) {
	data, err := os.ReadFile(serverCertFile)
	if err != nil {
		return false, fmt.Errorf("server_cert_file: %w", err)
	}
	chain, err := parsePEMCerts(data)
	if err != nil || len(chain) == 0 {
		return false, fmt.Errorf("server_cert_file: no certificate: %v", err)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err = chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err == nil, nil
}

// runRolloverStatus: `estd rollover status -config <file>`.
func runRolloverStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rollover status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "estd JSON config file (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "estd rollover status: -config is required")
		return 2
	}
	if err := rolloverStatus(context.Background(), *configPath, time.Now(), stdout); err != nil {
		fmt.Fprintln(stderr, "estd rollover status:", err)
		return 1
	}
	return 0
}

// rolloverStatus reports where a rollover stands and, in cutover, whether
// the old root can be retired: which certificates it issued are still in
// use, and when the last one expires.
func rolloverStatus(ctx context.Context, configPath string, now time.Time, w io.Writer) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.CARollover == nil {
		fmt.Fprintln(w, "No rollover configured (no ca_rollover).")
		return nil
	}
	current, err := readCertFile(cfg.CACertFile)
	if err != nil {
		return fmt.Errorf("ca_cert_file: %w", err)
	}
	newRoot, err := readCertFile(cfg.CARollover.NewCACertFile)
	if err != nil {
		return fmt.Errorf("ca_rollover.new_ca_cert_file: %w", err)
	}
	if !newRoot.Equal(current) {
		fmt.Fprintf(w, "Prepare phase: estd still issues with the old root %q; machines are adopting the new root %q.\n", current.Subject, newRoot.Subject)
		fmt.Fprintln(w, "Cut over to the new root before retiring the old one.")
		return nil
	}
	if cfg.CARollover.OldCACertFile == "" {
		return errors.New("cutover phase, but ca_rollover.old_ca_cert_file is not set")
	}
	oldRoot, err := readCertFile(cfg.CARollover.OldCACertFile)
	if err != nil {
		return fmt.Errorf("ca_rollover.old_ca_cert_file: %w", err)
	}
	st, err := store.NewFileStore(cfg.StoreDir)
	if err != nil {
		return err
	}

	// The certificates retiring the old root would strand: those that
	// verify only through it. Checked against the new root alone, the
	// trust client_ca_files will have after retirement.
	newOnly := x509.NewCertPool()
	newOnly.AddCert(newRoot)
	stranded, err := findStranded(ctx, st, newOnly, nil, now)
	if err != nil {
		return err
	}
	var fromOld []strandedCert
	for _, s := range stranded {
		if s.cert.CheckSignatureFrom(oldRoot) == nil {
			fromOld = append(fromOld, s)
		}
	}

	// Machines drop the old root once /cacerts stops serving it, so estd's
	// own TLS certificate must verify through the new root by then.
	serverOK, err := serverVerifiesTo(cfg.ServerCertFile, newRoot, now)
	if err != nil {
		return err
	}

	fmt.Fprintf(w, "Cutover phase: estd issues with the new root %q; the old root %q is still served and trusted.\n", newRoot.Subject, oldRoot.Subject)
	if !now.Before(oldRoot.NotAfter) {
		fmt.Fprintf(w, "The old root expired %s.\n", oldRoot.NotAfter.Format(time.RFC3339))
	}
	if !serverOK {
		fmt.Fprintln(w, "\nNot yet: estd's TLS certificate (server_cert_file) doesn't verify through the new root. Machines that drop the")
		fmt.Fprintln(w, "old root could no longer authenticate estd; reissue it from the new root first (keep new-with-old.crt in its")
		fmt.Fprintln(w, "chain until retirement, for machines that haven't adopted the new root).")
	}
	if len(fromOld) == 0 && serverOK {
		fmt.Fprintln(w, "\nReady to retire the old root: no certificate estd issued that is still in use depends on it.")
		fmt.Fprintln(w, "  1. Remove the ca_rollover block from the config.")
		fmt.Fprintf(w, "  2. Remove the old root (%s) from client_ca_files.\n", fingerprint(oldRoot))
		fmt.Fprintln(w, "  3. Optionally drop new-with-old.crt from server_cert_file, and stop publishing the old root's fingerprint.")
		fmt.Fprintln(w, "  4. Restart estd. Machines stop trusting the old root at their next egm reenroll or egm cacerts-update.")
		return nil
	}
	if len(fromOld) == 0 {
		fmt.Fprintln(w, "\nNo certificate estd issued that is still in use depends on the old root any more.")
		return nil
	}
	devices := map[string]bool{}
	for _, s := range fromOld {
		devices[s.device()] = true
	}
	last := fromOld[len(fromOld)-1].cert.NotAfter
	fmt.Fprintf(w, "\nNot yet: %d certificate(s) from the old root are still in use, on %d machine(s); the last expires %s.\n",
		len(fromOld), len(devices), last.Format(time.RFC3339))
	fmt.Fprintln(w, "They renew from the new root at their next egm reenroll. Retire after that, or after they expire, or revoke them (estd revoke).")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  EXPIRES                    MACHINE                         SERIAL")
	for _, s := range fromOld {
		fmt.Fprintf(w, "  %-26s %-31s %s\n", s.cert.NotAfter.Format(time.RFC3339), s.device(), strings.ToUpper(s.cert.SerialNumber.Text(16)))
	}
	return nil
}
