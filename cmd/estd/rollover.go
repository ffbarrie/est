package main

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	opensslca "github.com/ffbarrie/est/internal/ca/openssl"
	"github.com/ffbarrie/est/internal/config"
)

// rolloverSetup is a loaded and checked ca_rollover.
type rolloverSetup struct {
	r     *ca.Rollover
	phase ca.RolloverPhase

	// After cutover: the old root's key (local backend, when revocation
	// is published) and its openssl CA (openssl backend).
	oldKey     crypto.Signer
	oldOpenSSL *opensslca.CA
}

// loadRollover reads cfg.CARollover, works out the phase from ca_cert_file
// (the old root: prepare; the new root: cutover) and checks everything a
// machine depends on in that phase. A misconfigured rollover is a startup
// error: it would teach the fleet nothing, the wrong thing, or lock part
// of it out.
func loadRollover(cfg *config.Config, cas *caSetup) (*rolloverSetup, error) {
	rc := cfg.CARollover
	read := func(path, what string) (*x509.Certificate, error) {
		c, err := readCertFile(path)
		if err != nil {
			return nil, fmt.Errorf("ca_rollover: %s: %w", what, err)
		}
		return c, nil
	}
	ro := &rolloverSetup{r: &ca.Rollover{}}
	r := ro.r
	var err error
	if r.NewWithNew, err = read(rc.NewCACertFile, "new_ca_cert_file"); err != nil {
		return nil, err
	}
	if r.NewWithOld, err = read(rc.NewWithOldCertFile, "new_with_old_cert_file"); err != nil {
		return nil, err
	}
	if r.OldWithNew, err = read(rc.OldWithNewCertFile, "old_with_new_cert_file"); err != nil {
		return nil, err
	}

	cutover := r.NewWithNew.Equal(cas.caCert)
	switch {
	case cutover && rc.OldCACertFile == "":
		return nil, errors.New("ca_rollover (cutover phase): old_ca_cert_file is required: /cacerts keeps serving the old root and its revocations are published under it")
	case cutover:
		if r.OldWithOld, err = read(rc.OldCACertFile, "old_ca_cert_file"); err != nil {
			return nil, err
		}
	case rc.OldCACertFile != "" || rc.OldCAKeyFile != "" || rc.OldOpenSSLConfigFile != "" || rc.OldOCSPResponderCertFile != "":
		slog.Warn("ca_rollover: old_* settings apply after cutover; ignored while ca_cert_file is still the old root")
	}

	if ro.phase, err = ca.CheckRolloverPhase(cas.caCert, r); err != nil {
		return nil, fmt.Errorf("ca_rollover (%s phase): %w", ro.phase, err)
	}
	if err := checkRolloverServerChain(cfg.ServerCertFile, r); err != nil {
		return nil, fmt.Errorf("ca_rollover: %w", err)
	}
	if ro.phase != ca.RolloverCutover {
		return ro, nil
	}
	if err := checkCutoverClientCAs(cfg.ClientCAFiles, r); err != nil {
		return nil, fmt.Errorf("ca_rollover (cutover phase): %w", err)
	}

	switch cfg.CABackend {
	case "local":
		// Only needed to publish the old root's revocations.
		if cfg.Revocation == nil {
			break
		}
		if rc.OldCAKeyFile == "" {
			return nil, errors.New("ca_rollover (cutover phase): old_ca_key_file is required with revocation: the old root's CRL and OCSP responses are still signed with its key")
		}
		oldCert, oldKey, err := ca.LoadCAKeyPair(rc.OldCACertFile, rc.OldCAKeyFile)
		if err != nil {
			return nil, fmt.Errorf("ca_rollover: %w", err)
		}
		if !sameKey(oldCert.PublicKey, oldKey.Public()) {
			return nil, errors.New("ca_rollover: old_ca_key_file does not match old_ca_cert_file")
		}
		ro.oldKey = oldKey
	case "openssl":
		if rc.OldOpenSSLConfigFile == "" {
			return nil, errors.New("ca_rollover (cutover phase): old_openssl_config_file is required: revocations of certificates issued before the cutover go to the old root's openssl CA")
		}
		ro.oldOpenSSL = opensslca.NewCA(cfg.OpenSSLCA.OpenSSLPath, rc.OldOpenSSLConfigFile, r.OldWithOld, cfg.OpenSSLCA.ExtensionsSection)
	}
	return ro, nil
}

func sameKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// checkRolloverServerChain: machines authenticate estd with the roots they
// trust, and a machine that hasn't adopted the new root yet trusts only
// the old one. If estd's TLS certificate is issued by the new root, its
// chain must include NewWithOld, or those machines couldn't connect —
// not even to fetch /cacerts and adopt the new root.
func checkRolloverServerChain(serverCertFile string, r *ca.Rollover) error {
	data, err := os.ReadFile(serverCertFile)
	if err != nil {
		return fmt.Errorf("read server_cert_file: %w", err)
	}
	chain, err := parsePEMCerts(data)
	if err != nil {
		return fmt.Errorf("server_cert_file %s: %w", serverCertFile, err)
	}
	if chain[0].CheckSignatureFrom(r.NewWithNew) != nil {
		return nil // not issued by the new root: machines trusting the old one are unaffected
	}
	for _, c := range chain[1:] {
		if c.Equal(r.NewWithOld) {
			return nil
		}
	}
	return fmt.Errorf("server_cert_file %s is issued by the new root but its chain lacks NewWithOld "+
		"(ca_rollover.new_with_old_cert_file): machines that haven't adopted the new root couldn't authenticate estd; "+
		"append it to the file", serverCertFile)
}

// checkCutoverClientCAs: after cutover, client_ca_files must trust both
// roots — the old one for machines still holding a certificate issued
// before the cutover, the new one for every certificate issued since.
func checkCutoverClientCAs(files []string, r *ca.Rollover) error {
	var haveOld, haveNew bool
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("read client_ca_files: %w", err)
		}
		certs, err := parsePEMCerts(data)
		if err != nil {
			return fmt.Errorf("client_ca_files %s: %w", f, err)
		}
		for _, c := range certs {
			haveOld = haveOld || r.IsOldRoot(c)
			haveNew = haveNew || r.IsNewRoot(c)
		}
	}
	switch {
	case !haveNew:
		return fmt.Errorf("client_ca_files does not include the new root %q: machines couldn't authenticate with the certificates estd now issues; add the new root's certificate", r.NewWithNew.Subject)
	case !haveOld:
		return fmt.Errorf("client_ca_files no longer includes the old root %q: machines still holding a certificate issued before the cutover couldn't renew; keep it until those certificates have expired", r.OldWithNew.Subject)
	}
	return nil
}

func readCertFile(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := parsePEMCerts(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("%s: want exactly one certificate, found %d", path, len(certs))
	}
	return certs[0], nil
}

// fingerprint formats a certificate's SHA-256 fingerprint the way
// `openssl x509 -fingerprint -sha256` does — what an operator publishes.
func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(sum))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

var generationSuffix = regexp.MustCompile(` G([0-9]+)$`)

// nextGenerationName turns "Casino Root CA" into "Casino Root CA G2" and
// "Casino Root CA G2" into "Casino Root CA G3".
func nextGenerationName(cn string) string {
	if m := generationSuffix.FindStringSubmatch(cn); m != nil {
		n, _ := strconv.Atoi(m[1])
		return strings.TrimSuffix(cn, m[0]) + " G" + strconv.Itoa(n+1)
	}
	return cn + " G2"
}

// runRollover implements `estd rollover`: create the new root key and the
// rollover certificates from the current CA, for ca_rollover.
func runRollover(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "status" {
		return runRolloverStatus(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("rollover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "/etc/estd/config.json", "estd config file (ca_cert_file, ca_key_file)")
	caKeyPath := fs.String("ca-key", "", "current CA private key (default: ca_key_file from the config; required for the openssl backend)")
	outDir := fs.String("out", "", "directory to write the new root key and certificates to (required; must not already contain them)")
	cn := fs.String("cn", "", `new root CommonName (default: the current one with a generation suffix, e.g. "Root CA" -> "Root CA G2")`)
	years := fs.Int("years", 20, "new root validity in years")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *outDir == "" {
		fmt.Fprintln(stderr, "estd rollover: -out is required")
		fs.Usage()
		return 2
	}
	if *years < 1 {
		fmt.Fprintln(stderr, "estd rollover: -years must be at least 1")
		return 2
	}
	if err := rollover(*configPath, *caKeyPath, *outDir, *cn, *years, stdout); err != nil {
		fmt.Fprintln(stderr, "estd rollover:", err)
		return 1
	}
	return 0
}

func rollover(configPath, caKeyPath, outDir, cn string, years int, stdout io.Writer) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.CABackend != "local" && cfg.CABackend != "openssl" {
		return fmt.Errorf("ca_backend %q: rollover is for the local and openssl backends (EJBCA manages its own CA certificates)", cfg.CABackend)
	}
	if caKeyPath == "" {
		caKeyPath = cfg.CAKeyFile
	}
	if caKeyPath == "" {
		return errors.New("-ca-key is required: the config has no ca_key_file (openssl backend keeps the key in its own CA directory)")
	}
	oldCert, oldKey, err := ca.LoadCAKeyPair(cfg.CACertFile, caKeyPath)
	if err != nil {
		return err
	}
	if cn == "" {
		cn = nextGenerationName(oldCert.Subject.CommonName)
	}

	names := map[string]string{
		"key":        filepath.Join(outDir, "new-ca.key"),
		"newWithNew": filepath.Join(outDir, "new-ca.crt"),
		"newWithOld": filepath.Join(outDir, "new-with-old.crt"),
		"oldWithNew": filepath.Join(outDir, "old-with-new.crt"),
	}
	for _, p := range names {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%s already exists; a rollover is never overwritten", p)
		}
	}

	r, newKey, err := ca.NewRollover(oldCert, oldKey, cn, time.Duration(years)*365*24*time.Hour)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(newKey)
	if err != nil {
		return fmt.Errorf("marshal new root key: %w", err)
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return err
	}
	// Key first, exclusively: if anything below fails, nothing is served
	// from a half-written set, and rerunning refuses to overwrite the key.
	if err := writeExclusive(names["key"], pemBlock("PRIVATE KEY", keyDER), 0o600); err != nil {
		return err
	}
	for field, c := range map[string]*x509.Certificate{"newWithNew": r.NewWithNew, "newWithOld": r.NewWithOld, "oldWithNew": r.OldWithNew} {
		if err := writeExclusive(names[field], pemBlock("CERTIFICATE", c.Raw), 0o644); err != nil {
			return err
		}
	}

	fmt.Fprintf(stdout, "New root: %s\n  SHA-256: %s\n  valid until %s\n", r.NewWithNew.Subject, fingerprint(r.NewWithNew), r.NewWithNew.NotAfter.UTC().Format("2006-01-02"))
	fmt.Fprintf(stdout, "Current root: %s\n  SHA-256: %s\n\n", oldCert.Subject, fingerprint(oldCert))
	fmt.Fprintf(stdout, "Keep %s offline-grade secret: it becomes the operator root at cutover.\n\n", names["key"])
	fmt.Fprintln(stdout, "To start the rollover, add to the estd config and restart estd:")
	fmt.Fprintf(stdout, "  \"ca_rollover\": {\n    \"new_ca_cert_file\": %q,\n    \"new_with_old_cert_file\": %q,\n    \"old_with_new_cert_file\": %q\n  }\n",
		names["newWithNew"], names["newWithOld"], names["oldWithNew"])
	fmt.Fprintln(stdout, "\nMachines adopt the new root at their next `egm reenroll` (or `egm cacerts-update`).")
	fmt.Fprintln(stdout, "Machines commissioned from now on confirm the current root's fingerprint, as before.")
	fmt.Fprintln(stdout, "\nLater, to cut over to the new root (see README, Root CA key rollover):")
	fmt.Fprintf(stdout, "  - point ca_cert_file and ca_key_file at %s and %s, keeping ca_rollover as it is\n", names["newWithNew"], names["key"])
	fmt.Fprintf(stdout, "  - add %s to client_ca_files, keeping the current root there\n", names["newWithNew"])
	fmt.Fprintf(stdout, "  - if estd's TLS certificate is issued by the new root, append %s to server_cert_file\n", names["newWithOld"])
	fmt.Fprintln(stdout, "  - publish the new root's fingerprint for commissioning; restart estd")
	return nil
}

func parsePEMCerts(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificate found")
	}
	return certs, nil
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// writeExclusive creates path with data, failing if it already exists.
func writeExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
