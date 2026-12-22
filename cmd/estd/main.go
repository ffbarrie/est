// Command estd runs an EST (RFC 7030) server backed by a pluggable
// ca.CABackend — a local, crypto/x509-based CA by default, or a real
// `openssl ca` command-line CA when configured (see ca_backend in
// internal/config).
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/csrattrs"
	"github.com/ffbarrie/est/internal/estapi"
	"github.com/ffbarrie/est/internal/observe"
	"github.com/ffbarrie/est/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "revoke" {
		os.Exit(runRevoke(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "approve" {
		os.Exit(runApprove(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "fail" {
		os.Exit(runFail(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "clock" {
		os.Exit(runClock(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "reset" {
		os.Exit(runReset(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "watch" {
		os.Exit(runWatch(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "rollover" {
		os.Exit(runRollover(os.Args[2:], os.Stdout, os.Stderr))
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

	// Observation first, so the start-up log (vendor lists, CRLs) is in it.
	var hub *observe.Hub
	if cfg.Observe != nil {
		hub = observe.NewHub(cfg.Observe.Buffer)
		slog.SetDefault(slog.New(observe.LogHandler(newStdHandler(os.Stderr, slog.LevelInfo), hub)))
	}

	cas, err := newCASetup(cfg)
	if err != nil {
		return err
	}
	caBackend := cas.backend

	fileStore, err := store.NewFileStore(cfg.StoreDir)
	if err != nil {
		return err
	}
	// Retiring a rolled-over root too early would leave machines with
	// certificates they can never renew.
	if err := checkNotStranding(context.Background(), cfg, fileStore, cas.caCert); err != nil {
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
	if err := checkGSAServerRole(cfg, tlsConfig); err != nil {
		return err
	}

	csrAttrsDER, err := csrattrs.Encode(csrAttrsOptions(cfg.CSRAttrs))
	if err != nil {
		return err
	}

	srv := estapi.NewServer(caBackend, fileStore, csrAttrsDER)
	if ro := cas.rollover; ro != nil {
		r, phase := ro.r, ro.phase
		srv.RolloverCerts = r.Served(phase)
		if phase == ca.RolloverCutover {
			slog.Info("CA rollover, cutover phase: issuing with the new root; /cacerts serves it with the old root and both link certificates",
				"new_root", r.NewWithNew.Subject.String(), "new_root_sha256", fingerprint(r.NewWithNew), "old_root", r.OldWithNew.Subject.String())
		} else {
			slog.Info("CA rollover, prepare phase: serving the new root and link certificates from /cacerts",
				"new_root", r.NewWithNew.Subject.String(), "new_root_sha256", fingerprint(r.NewWithNew))
		}
	}
	if len(cfg.Vendors) > 0 {
		srv.Vendors, srv.Devices, err = loadVendors(cfg, fileStore)
		if err != nil {
			return err
		}
		srv.Approval = approvalPolicy(cfg)
	}

	srv.Observe = hub
	// Optional plain-HTTP observation listener: the web page and the live
	// event stream. No write timeout: the stream stays open.
	var obsServer *http.Server
	var obsMux *http.ServeMux
	if hub != nil {
		obsMux = http.NewServeMux()
		obsMux.Handle("/", observe.Handler(hub))
		obsServer = &http.Server{
			Addr:              cfg.Observe.ObserveListen(),
			Handler:           obsMux,
			ReadHeaderTimeout: 10 * time.Second,
		}
	}
	// The development build's extras (forced failures); nothing otherwise.
	setupDev(srv, obsMux)
	// Client certificates are checked at the server's time (the real time,
	// unless a development build's fake clock moves it).
	tlsConfig.Time = srv.Now
	httpServer := newESTServer(cfg.ListenAddr, srv.Handler(), tlsConfig)

	// Optional plain-HTTP listener publishing the CRL and OCSP responses
	// (local and openssl backends; enforced by cfg.Validate).
	var revServer *http.Server
	if r := cfg.Revocation; r != nil {
		svc, err := newRevocationService(cfg, cas, fileStore)
		if err != nil {
			return err
		}
		if err := checkGSAOCSP(cfg, svc.Services()); err != nil {
			return err
		}
		// estd's own revocations (re-bootstraps) refresh the CRL at once;
		// estd revoke's, from another process, within a CRL recheck.
		srv.OnRevoke = svc.Invalidate
		revServer = &http.Server{
			Addr:              r.ListenAddr,
			Handler:           svc.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 3)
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
	if obsServer != nil {
		go func() {
			slog.Info("observation page and event stream listening", "url", "http://"+obsServer.Addr+"/")
			errCh <- obsServer.ListenAndServe()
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
	if obsServer != nil {
		// Its event streams never go idle, so Shutdown would wait them out.
		_ = obsServer.Close()
	}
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

// newESTServer builds the EST listener. Timeouts keep slow or idle clients
// from holding connections on the port every machine enrolls through;
// requests are small (a CSR is capped at 64 KiB). The write timeout covers
// the whole handler, so it must outlast the CA backend call
// (estapi.DefaultCATimeout): otherwise a certificate could be issued and
// stored but the response cut off.
func newESTServer(addr string, h http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * estapi.DefaultCATimeout,
		IdleTimeout:       2 * time.Minute,
	}
}
