package openssl

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/ffbarrie/est/internal/ca"
)

// crlReasonNames maps RFC 5280 reason codes to `openssl ca -crl_reason`
// names.
var crlReasonNames = map[int]string{
	0: "unspecified",
	1: "keyCompromise",
	2: "CACompromise",
	3: "affiliationChanged",
	4: "superseded",
	5: "cessationOfOperation",
	6: "certificateHold",
}

// RevokeCertificate implements ca.Revoker with `openssl ca -revoke`, which
// marks the certificate revoked (with the reason) in the CA's index.txt;
// the next `openssl ca -gencrl` includes it. Revoking an already revoked
// certificate is not an error. The certificate goes to openssl via a temp
// file, never a CLI argument.
//
// A certificate this CA didn't issue is skipped, not an error: `openssl ca
// -revoke` would record it anyway, putting another CA's serial on this
// CA's CRL. estd hands over all of a device's earlier certificates on each
// re-bootstrap, which after a root rollover include ones issued under an
// older root; those belong to that root's CA (estd's store still records
// every revocation), and failing here would block the re-bootstrap.
func (c *CA) RevokeCertificate(ctx context.Context, cert *x509.Certificate, reasonCode int) error {
	reason, ok := crlReasonNames[reasonCode]
	if !ok {
		return fmt.Errorf("openssl: unsupported revocation reason code %d", reasonCode)
	}
	if cert.CheckSignatureFrom(c.caCert) != nil {
		slog.Info("openssl: not revoking a certificate this CA didn't issue", "serial", cert.SerialNumber.Text(16), "issuer", cert.Issuer.String())
		return nil
	}
	f, err := os.CreateTemp("", "estd-revoke-*.pem")
	if err != nil {
		return fmt.Errorf("openssl: create temp cert file: %w", err)
	}
	defer os.Remove(f.Name())
	writeErr := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return fmt.Errorf("openssl: write temp cert file: %w", writeErr)
	}

	output, err := c.runCA(ctx, "-batch", "-config", c.configFile, "-revoke", f.Name(), "-crl_reason", reason)
	if err != nil {
		if bytes.Contains(output, []byte("Already revoked")) {
			return nil
		}
		return err
	}
	return nil
}

// GenerateCRL implements ca.CRLGenerator with `openssl ca -gencrl`. The
// operator's openssl.cnf must name a crlnumber file (see
// openssl-ca.example.cnf); openssl increments it on every CRL.
func (c *CA) GenerateCRL(ctx context.Context, validity time.Duration) ([]byte, error) {
	hours := int(math.Ceil(validity.Hours()))
	if hours < 1 {
		hours = 1
	}
	out, err := os.CreateTemp("", "estd-crl-*.pem")
	if err != nil {
		return nil, fmt.Errorf("openssl: create temp CRL file: %w", err)
	}
	outPath := out.Name()
	out.Close()
	defer os.Remove(outPath)

	if _, err := c.runCA(ctx, "-batch", "-config", c.configFile, "-gencrl",
		"-crlhours", strconv.Itoa(hours), "-out", outPath); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		return nil, fmt.Errorf("openssl: read CRL: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "X509 CRL" {
		return nil, fmt.Errorf("openssl: no X509 CRL in openssl ca -gencrl output")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("openssl: parse generated CRL: %w", err)
	}
	if err := crl.CheckSignatureFrom(c.caCert); err != nil {
		return nil, fmt.Errorf("openssl: generated CRL is not signed by the configured CA certificate: %w", err)
	}
	return block.Bytes, nil
}

var (
	_ ca.Revoker      = (*CA)(nil)
	_ ca.CRLGenerator = (*CA)(nil)
)
