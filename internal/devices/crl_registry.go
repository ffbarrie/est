package devices

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"
)

// FactoryRevocationChecker is implemented by registries that know the
// vendors' factory CRLs (FileRegistry). estapi checks a bootstrap's factory
// chain with it when the registry has it.
type FactoryRevocationChecker interface {
	// CheckFactoryChains returns a *FactoryRevocation if any certificate
	// of the verified chains (leaf first) is revoked by the vendor's CRLs,
	// nil if none is or the vendor has no CRL file.
	CheckFactoryChains(ctx context.Context, vendorID string, chains [][]*x509.Certificate) (*FactoryRevocation, error)
	// HasFactoryCRL reports whether the vendor has a CRL file at all.
	HasFactoryCRL(vendorID string) bool
}

// HasFactoryCRL implements FactoryRevocationChecker.
func (r *FileRegistry) HasFactoryCRL(vendorID string) bool {
	vf, ok := r.vendors[vendorID]
	return ok && vf.src.CRLPath != ""
}

// CheckFactoryChains implements FactoryRevocationChecker.
func (r *FileRegistry) CheckFactoryChains(ctx context.Context, vendorID string, chains [][]*x509.Certificate) (*FactoryRevocation, error) {
	vf, ok := r.vendors[vendorID]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownVendor, vendorID)
	}
	if vf.src.CRLPath == "" {
		return nil, nil
	}
	vf.crlMu.Lock()
	defer vf.crlMu.Unlock()
	if reloaded, err := vf.reloadCRLsIfChangedLocked(); err != nil {
		slog.Error("devices: CRL reload failed, keeping the previously loaded CRLs",
			"vendor", vf.vendorID, "file", vf.src.CRLPath, "err", err)
	} else if reloaded {
		vf.logCRLs("devices: reloaded factory CRLs")
	}
	now := time.Now()
	for _, chain := range chains {
		if rev := vf.crls.Check(chain, now); rev != nil {
			return rev, nil
		}
	}
	return nil, nil
}

func (vf *vendorFile) reloadCRLsIfChanged() (bool, error) {
	if vf.src.CRLPath == "" {
		return false, nil
	}
	vf.crlMu.Lock()
	defer vf.crlMu.Unlock()
	reloaded, err := vf.reloadCRLsIfChangedLocked()
	if reloaded {
		vf.logCRLs("devices: loaded factory CRLs")
	}
	return reloaded, err
}

func (vf *vendorFile) reloadCRLsIfChangedLocked() (bool, error) {
	path := vf.src.CRLPath
	info, err := os.Stat(path)
	if err != nil {
		return false, fmt.Errorf("devices: %s CRL file: %w", vf.vendorID, err)
	}
	if vf.crlLoaded && info.ModTime().Equal(vf.crlModTime) && info.Size() == vf.crlSize {
		return false, nil
	}
	crls, err := vf.loadCRLs()
	if err != nil {
		if vf.crlLoaded {
			vf.crlModTime, vf.crlSize = info.ModTime(), info.Size()
		}
		return false, fmt.Errorf("devices: %s CRL file %s: %w", vf.vendorID, path, err)
	}
	vf.crls, vf.crlLoaded, vf.crlModTime, vf.crlSize = crls, true, info.ModTime(), info.Size()
	return true, nil
}

// loadCRLs reads and verifies the CRL file, refuses a CRL number below (or
// equal with other content to) the one recorded for its issuer, and then
// records the new numbers.
func (vf *vendorFile) loadCRLs() (*FactoryCRLs, error) {
	data, err := os.ReadFile(vf.src.CRLPath)
	if err != nil {
		return nil, err
	}
	crls, err := ParseFactoryCRLs(data, vf.src.Anchors, time.Now())
	if err != nil {
		return nil, err
	}
	seqs := vf.src.Sequences
	if seqs == nil {
		return crls, nil
	}
	ctx := context.Background()
	for _, c := range crls.CRLs() {
		last, digest, err := seqs.MetadataSequence(ctx, crlSequenceKey(vf.vendorID, c))
		if err != nil {
			return nil, err
		}
		if c.Number < last {
			return nil, fmt.Errorf("%w: CRL from %s has number %d, already accepted %d", ErrCRLRollback, c.Issuer.Subject, c.Number, last)
		}
		if c.Number == last && c.Digest != digest {
			return nil, fmt.Errorf("%w: CRL number %d from %s was already accepted with other content", ErrCRLRollback, c.Number, c.Issuer.Subject)
		}
	}
	for _, c := range crls.CRLs() {
		if err := seqs.SetMetadataSequence(ctx, crlSequenceKey(vf.vendorID, c), c.Number, c.Digest); err != nil {
			return nil, err
		}
	}
	return crls, nil
}

// ErrCRLRollback means a CRL is older than one already accepted from the
// same issuer, or has the same number with different content.
var ErrCRLRollback = errors.New("devices: factory CRL replays or rolls back an accepted CRL")

// crlSequenceKey is the SequenceStore key for an issuer's CRL numbers: a
// separate namespace from the vendor's metadata sequence.
func crlSequenceKey(vendorID string, c *FactoryCRL) string {
	return "crl/" + vendorID + "/" + c.Key[:32]
}

func (vf *vendorFile) logCRLs(msg string) {
	now := time.Now()
	for _, c := range vf.crls.CRLs() {
		attrs := []any{"vendor", vf.vendorID, "issuer", c.Issuer.Subject.String(), "crl_number", c.Number,
			"revoked", len(c.CRL.RevokedCertificateEntries), "next_update", c.CRL.NextUpdate.UTC().Format(time.RFC3339)}
		if !c.CRL.NextUpdate.IsZero() && now.After(c.CRL.NextUpdate) {
			slog.Warn(msg+" (past nextUpdate: still used until the vendor ships a new one)", attrs...)
		} else {
			slog.Info(msg, attrs...)
		}
	}
}
