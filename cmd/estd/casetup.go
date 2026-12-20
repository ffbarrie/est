package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	ejbcaca "github.com/ffbarrie/est/internal/ca/ejbca"
	opensslca "github.com/ffbarrie/est/internal/ca/openssl"
	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/revocation"
	"github.com/ffbarrie/est/internal/store"
)

// caSetup is the configured CA backend, plus what revocation publishing
// needs to know about it.
type caSetup struct {
	backend ca.CABackend
	caCert  *x509.Certificate // nil for ejbca
	caKey   crypto.Signer     // local backend only: estd holds the CA key
	local   *ca.LocalCA       // local backend only

	rollover *rolloverSetup // nil without ca_rollover
}

// newCASetup builds the CA backend selected by cfg (already validated),
// with the root key rollover applied if one is configured. Both the server
// and `estd revoke` use it, so they drive the same CA(s).
func newCASetup(cfg *config.Config) (*caSetup, error) {
	cas, err := newCurrentCA(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.CARollover != nil {
		if cas.rollover, err = loadRollover(cfg, cas); err != nil {
			return nil, err
		}
		if old := cas.rollover.oldOpenSSL; old != nil {
			// After cutover, revocations of certificates the old root issued
			// go to the old openssl CA, so its CRL includes them.
			cas.backend = &rolloverOpenSSL{CA: cas.backend.(*opensslca.CA), old: old, oldCert: cas.rollover.r.OldWithOld}
		}
	}
	return cas, nil
}

// rolloverOpenSSL is the openssl backend after a root rollover cutover: the
// new root's CA issues, serves /cacerts and generates its CRL (embedded),
// and revocations are routed to whichever CA issued the certificate.
type rolloverOpenSSL struct {
	*opensslca.CA
	old     *opensslca.CA
	oldCert *x509.Certificate
}

// RevokeCertificate implements ca.Revoker, routed by issuer.
func (b *rolloverOpenSSL) RevokeCertificate(ctx context.Context, cert *x509.Certificate, reasonCode int) error {
	if cert.CheckSignatureFrom(b.oldCert) == nil {
		return b.old.RevokeCertificate(ctx, cert, reasonCode)
	}
	return b.CA.RevokeCertificate(ctx, cert, reasonCode)
}

func newCurrentCA(cfg *config.Config) (*caSetup, error) {
	switch cfg.CABackend {
	case "openssl":
		caCert, err := opensslca.LoadCACertificate(cfg.CACertFile)
		if err != nil {
			return nil, err
		}
		return &caSetup{
			backend: opensslca.NewCA(cfg.OpenSSLCA.OpenSSLPath, cfg.OpenSSLCA.ConfigFile, caCert, cfg.OpenSSLCA.ExtensionsSection),
			caCert:  caCert,
		}, nil
	case "ejbca":
		e := cfg.EJBCACA
		backend, err := ejbcaca.NewCA(ejbcaca.Options{
			BaseURL:                e.BaseURL,
			ClientCertFile:         e.ClientCertFile,
			ClientKeyFile:          e.ClientKeyFile,
			ServerCAFile:           e.ServerCAFile,
			CAName:                 e.CAName,
			CASubjectDN:            e.CASubjectDN,
			CertificateProfileName: e.CertificateProfileName,
			EndEntityProfileName:   e.EndEntityProfileName,
		})
		if err != nil {
			return nil, err
		}
		return &caSetup{backend: backend}, nil
	default: // "local", normalized by cfg.Validate
		caCert, caKey, err := ca.LoadCAKeyPair(cfg.CACertFile, cfg.CAKeyFile)
		if err != nil {
			return nil, err
		}
		local := ca.NewLocalCA(caCert, caKey, ca.RandomSerialSource{}, time.Duration(cfg.CertValidity))
		if len(cfg.IssuedExtKeyUsage) > 0 {
			local.ExtKeyUsage = nil
			for _, u := range cfg.IssuedExtKeyUsage {
				switch u {
				case "clientAuth":
					local.ExtKeyUsage = append(local.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
				case "serverAuth":
					local.ExtKeyUsage = append(local.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
				}
			}
		}
		return &caSetup{backend: local, caCert: caCert, caKey: caKey, local: local}, nil
	}
}

// newRevocationService sets up CRL/OCSP publishing for cfg.Revocation:
// with the local backend estd signs the CRL (and OCSP, unless a delegated
// responder is configured) with the CA key and stamps CDP/AIA URLs into
// the certificates it issues; with the openssl backend the CRL comes from
// `openssl ca -gencrl`, OCSP needs a delegated responder, and the URLs
// belong in the operator's openssl.cnf extensions section.
//
// After a root rollover cutover it publishes for both roots: the old
// root's CRL stays at /crl, where certificates issued before the cutover
// point, and the new root's is at /crl/<id>, which the local CA puts in
// the certificates it now issues. OCSP stays at /ocsp for both.
func newRevocationService(cfg *config.Config, cas *caSetup, st store.Store) (*revocation.Publisher, error) {
	r := cfg.Revocation
	cur, err := newIssuerService(cfg, cas.caCert, cas.caKey, cas.backend, r.OCSPResponderCertFile, r.OCSPResponderKeyFile, st)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(r.BaseURL, "/")
	crlURL := base + "/crl"

	pub := revocation.NewPublisher(cur)
	if ro := cas.rollover; ro != nil && ro.phase == ca.RolloverCutover {
		var oldGen ca.CRLGenerator
		if ro.oldOpenSSL != nil {
			oldGen = ro.oldOpenSSL
		}
		old, err := newIssuerService(cfg, ro.r.OldWithOld, ro.oldKey, oldGen, cfg.CARollover.OldOCSPResponderCertFile, cfg.CARollover.OldOCSPResponderKeyFile, st)
		if err != nil {
			return nil, fmt.Errorf("old root: %w", err)
		}
		pub = revocation.NewPublisher(old, cur)
		crlURL = base + "/crl/" + cur.ID()
		slog.Info("revocation: publishing for both roots of the rollover",
			"old_root_crl", base+"/crl", "new_root_crl", crlURL, "old_root_ocsp", old.OCSPEnabled(), "new_root_ocsp", cur.OCSPEnabled())
	}

	if cas.local != nil {
		cas.local.CRLDistributionPoints = []string{crlURL}
		if cur.OCSPEnabled() {
			cas.local.OCSPServers = []string{base + "/ocsp"}
		}
	} else {
		slog.Info("revocation: certificates get their CRL/OCSP URLs from the CA's own extension config",
			"crl_url", crlURL, "ocsp_url", base+"/ocsp", "ocsp_enabled", cur.OCSPEnabled())
	}
	return pub, nil
}

// newIssuerService builds the revocation service for one CA: signed with
// key if estd holds it, else the CRL from gen (when it's a CRLGenerator)
// and OCSP from a delegated responder if one is configured.
func newIssuerService(cfg *config.Config, caCert *x509.Certificate, key crypto.Signer, gen any, responderCert, responderKey string, st store.Store) (*revocation.Service, error) {
	if err := revocation.CheckCA(caCert); err != nil {
		return nil, err
	}
	r := cfg.Revocation
	opts := revocation.Options{
		CRLValidity:  time.Duration(r.CRLValidity),
		OCSPValidity: time.Duration(r.OCSPValidity),
		OCSPHash:     r.OCSPHash(),
		CASigner:     key,
	}
	if g, ok := gen.(ca.CRLGenerator); ok && key == nil {
		opts.CRLGenerator = g
	}
	if responderCert != "" {
		cert, k, err := ca.LoadCAKeyPair(responderCert, responderKey)
		if err != nil {
			return nil, err
		}
		opts.ResponderCert, opts.ResponderSigner = cert, k
	}
	return revocation.New(caCert, st, opts)
}
