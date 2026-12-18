// Command estd runs an EST (RFC 7030) server backed by a pluggable
// ca.CABackend — a local, crypto/x509-based CA by default, or a real
// `openssl ca` command-line CA when configured (see ca_backend in
// internal/config).
package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	ejbcaca "github.com/ffbarrie/est/internal/ca/ejbca"
	opensslca "github.com/ffbarrie/est/internal/ca/openssl"
	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/csrattrs"
	"github.com/ffbarrie/est/internal/estapi"
	"github.com/ffbarrie/est/internal/revocation"
	"github.com/ffbarrie/est/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "revoke" {
		os.Exit(runRevoke(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}

	configPath := flag.String("config", "", "path to JSON config file")
	flag.Parse()

	if *configPath == "" {
		slog.Error("missing required -config flag")
		os.Exit(1)
	}

	if err := run(*configPath); err != nil {
		slog.Error("estd exiting", "err", err)
		os.Exit(1)
	}
}

func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	var caBackend ca.CABackend
	var localCA *ca.LocalCA
	var localCert *x509.Certificate
	var localKey crypto.Signer
	switch cfg.CABackend {
	case "openssl":
		caCert, err := opensslca.LoadCACertificate(cfg.CACertFile)
		if err != nil {
			return err
		}
		caBackend = opensslca.NewCA(cfg.OpenSSLCA.OpenSSLPath, cfg.OpenSSLCA.ConfigFile, caCert, cfg.OpenSSLCA.ExtensionsSection)
	case "ejbca":
		e := cfg.EJBCACA
		caBackend, err = ejbcaca.NewCA(ejbcaca.Options{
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
			return err
		}
	default: // "local", normalized by cfg.Validate
		caCert, caKey, err := ca.LoadCAKeyPair(cfg.CACertFile, cfg.CAKeyFile)
		if err != nil {
			return err
		}
		localCA = ca.NewLocalCA(caCert, caKey, ca.RandomSerialSource{}, time.Duration(cfg.CertValidity))
		localCert, localKey = caCert, caKey
		caBackend = localCA
	}

	fileStore, err := store.NewFileStore(cfg.StoreDir)
	if err != nil {
		return err
	}

	// Vendor trust anchors join the operational ones in the single TLS
	// ClientCAs pool; srv.Vendors then scopes them to bootstrap enrollment.
	clientCAFiles := append([]string{}, cfg.ClientCAFiles...)
	for _, v := range cfg.Vendors {
		clientCAFiles = append(clientCAFiles, v.TrustAnchorFiles...)
	}
	tlsConfig, err := estapi.BuildTLSConfig(cfg.ServerCertFile, cfg.ServerKeyFile, clientCAFiles)
	if err != nil {
		return err
	}

	csrAttrsDER, err := csrattrs.Encode(csrAttrsOptions(cfg.CSRAttrs))
	if err != nil {
		return err
	}

	srv := estapi.NewServer(caBackend, fileStore, csrAttrsDER)
	if len(cfg.Vendors) > 0 {
		srv.Vendors, srv.Devices, err = loadVendors(cfg)
		if err != nil {
			return err
		}
	}

	httpServer := &http.Server{
		Addr:      cfg.ListenAddr,
		Handler:   srv.Handler(),
		TLSConfig: tlsConfig,
	}

	// Optional plain-HTTP listener publishing the CRL and OCSP responses
	// (local backend only; enforced by cfg.Validate).
	var revServer *http.Server
	if r := cfg.Revocation; r != nil {
		if err := revocation.CheckCA(localCert); err != nil {
			return err
		}
		base := strings.TrimRight(r.BaseURL, "/")
		localCA.CRLDistributionPoints = []string{base + "/crl"}
		localCA.OCSPServers = []string{base + "/ocsp"}
		svc := revocation.New(localCert, localKey, fileStore, revocation.Options{
			CRLValidity:  time.Duration(r.CRLValidity),
			OCSPValidity: time.Duration(r.OCSPValidity),
		})
		revServer = &http.Server{
			Addr:              r.ListenAddr,
			Handler:           svc.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go func() {
		slog.Info("estd listening", "addr", cfg.ListenAddr)
		errCh <- httpServer.ListenAndServeTLS("", "")
	}()
	if revServer != nil {
		go func() {
			slog.Info("revocation (CRL/OCSP) listening", "addr", revServer.Addr, "base_url", cfg.Revocation.BaseURL)
			errCh <- revServer.ListenAndServe()
		}()
	}

	var runErr error
	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			runErr = err
		}
	case <-ctx.Done():
		slog.Info("estd shutting down")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range []*http.Server{httpServer, revServer} {
		if s == nil {
			continue
		}
		if err := s.Shutdown(shutdownCtx); err != nil && runErr == nil {
			runErr = err
		}
	}
	return runErr
}
