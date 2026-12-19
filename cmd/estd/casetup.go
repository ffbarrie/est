package main

import (
	"crypto"
	"crypto/x509"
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
}

// newCASetup builds the CA backend selected by cfg (already validated).
// Both the server and `estd revoke` use it, so they drive the same CA.
func newCASetup(cfg *config.Config) (*caSetup, error) {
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
		return &caSetup{backend: local, caCert: caCert, caKey: caKey, local: local}, nil
	}
}

// newRevocationService sets up CRL/OCSP publishing for cfg.Revocation:
// with the local backend estd signs the CRL (and OCSP, unless a delegated
// responder is configured) with the CA key and stamps CDP/AIA URLs into
// the certificates it issues; with the openssl backend the CRL comes from
// `openssl ca -gencrl`, OCSP needs a delegated responder, and the URLs
// belong in the operator's openssl.cnf extensions section.
func newRevocationService(cfg *config.Config, cas *caSetup, st store.Store) (*revocation.Service, error) {
	r := cfg.Revocation
	if err := revocation.CheckCA(cas.caCert); err != nil {
		return nil, err
	}
	opts := revocation.Options{
		CRLValidity:  time.Duration(r.CRLValidity),
		OCSPValidity: time.Duration(r.OCSPValidity),
		CASigner:     cas.caKey,
	}
	if gen, ok := cas.backend.(ca.CRLGenerator); ok && cas.caKey == nil {
		opts.CRLGenerator = gen
	}
	if r.OCSPResponderCertFile != "" {
		cert, key, err := ca.LoadCAKeyPair(r.OCSPResponderCertFile, r.OCSPResponderKeyFile)
		if err != nil {
			return nil, err
		}
		opts.ResponderCert, opts.ResponderSigner = cert, key
	}
	svc, err := revocation.New(cas.caCert, st, opts)
	if err != nil {
		return nil, err
	}

	base := strings.TrimRight(r.BaseURL, "/")
	if cas.local != nil {
		cas.local.CRLDistributionPoints = []string{base + "/crl"}
		if svc.OCSPEnabled() {
			cas.local.OCSPServers = []string{base + "/ocsp"}
		}
	} else {
		slog.Info("revocation: certificates get their CRL/OCSP URLs from the CA's own extension config",
			"crl_url", base+"/crl", "ocsp_url", base+"/ocsp", "ocsp_enabled", svc.OCSPEnabled())
	}
	return svc, nil
}
