package main

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"github.com/ffbarrie/est/internal/revocation"
	"log/slog"

	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/estapi"
)

// loadVendors builds the per-vendor trust classification and the device
// metadata registry from cfg.Vendors. Every anchor file and metadata file
// must load, and no anchor may be shared between vendors or with
// client_ca_files, or startup fails.
func loadVendors(cfg *config.Config, seq devices.SequenceStore) (*estapi.VendorAnchors, devices.Registry, error) {
	var operational []*x509.Certificate
	for _, f := range cfg.ClientCAFiles {
		certs, err := estapi.LoadPEMCertificates(f)
		if err != nil {
			return nil, nil, err
		}
		operational = append(operational, certs...)
	}

	anchors, metadataFiles, err := metadataSources(cfg, seq)
	if err != nil {
		return nil, nil, err
	}
	va, err := estapi.NewVendorAnchors(operational, anchors)
	if err != nil {
		return nil, nil, err
	}
	reg, err := devices.NewFileRegistry(metadataFiles)
	if err != nil {
		return nil, nil, err
	}
	for _, v := range cfg.Vendors {
		slog.Info("vendor bootstrap trust enabled", "vendor", v.ID, "name", v.Name,
			"anchors", len(anchors[v.ID]), "metadata", v.DeviceMetadataFile, "require_signed_metadata", v.RequireSignedMetadata, "crl_file", v.CRLFile)
	}
	return va, reg, nil
}

// metadataSources loads each vendor's trust anchors and describes its
// metadata file for devices.NewFileRegistry. seq records signed files'
// sequences; nil for read-only use (no rollback check).
func metadataSources(cfg *config.Config, seq devices.SequenceStore) (map[string][]*x509.Certificate, map[string]devices.Source, error) {
	anchors := make(map[string][]*x509.Certificate, len(cfg.Vendors))
	sources := make(map[string]devices.Source, len(cfg.Vendors))
	for _, v := range cfg.Vendors {
		for _, f := range v.TrustAnchorFiles {
			certs, err := estapi.LoadPEMCertificates(f)
			if err != nil {
				return nil, nil, err
			}
			anchors[v.ID] = append(anchors[v.ID], certs...)
		}
		sources[v.ID] = devices.Source{
			Path: v.DeviceMetadataFile, Profile: v.IdentityProfile, ManufacturerID: v.GSAManufacturerID,
			Anchors: anchors[v.ID], RequireSigned: v.RequireSignedMetadata, Operator: cfg.OperatorID, Sequences: seq,
			CRLPath: v.CRLFile,
		}
	}
	return anchors, sources, nil
}

// usesGSA reports whether any vendor's devices are GSA G2S EGMs.
func usesGSA(cfg *config.Config) bool {
	for _, v := range cfg.Vendors {
		if v.IdentityProfile == devices.ProfileGSAG2S {
			return true
		}
	}
	return false
}

// checkGSAServerRole: where GSA devices enroll (any vendor with the gsa-g2s
// identity profile), estd's own TLS certificate must not carry a GSA role,
// so no EGM can take the certificate service for a G2S host. Deployments
// without GSA vendors aren't subject to GSA rules.
func checkGSAServerRole(cfg *config.Config, tlsConfig *tls.Config) error {
	if !usesGSA(cfg) || len(tlsConfig.Certificates) == 0 || tlsConfig.Certificates[0].Leaf == nil {
		return nil
	}
	return estapi.CheckNotGSAEndEntity(tlsConfig.Certificates[0].Leaf)
}

// checkGSAOCSP: where GSA devices enroll, OCSP responses must be signed so
// that every GSA EGM can verify them. GSA Network & Security Specification
// v2.1 §2.6.1.10 requires EGMs to process only RSA/SHA-1 responses (RSA/
// SHA-256 is recommended, anything else optional), so estd refuses a
// non-RSA OCSP key and warns about SHA-256 unless the operator knows its
// EGMs handle it. Deployments without GSA vendors aren't subject to this.
func checkGSAOCSP(cfg *config.Config, services []*revocation.Service) error {
	if !usesGSA(cfg) {
		return nil
	}
	for _, s := range services {
		pub := s.OCSPSigner()
		if pub == nil {
			continue
		}
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return fmt.Errorf("revocation: OCSP for CA %s is signed with a %T key, but GSA EGMs are only required to verify RSA-signed OCSP responses (GSA §2.6.1.10); use an RSA OCSP responder (ocsp_responder_cert_file/key_file) or CA key", s.ID(), pub)
		}
		if s.OCSPSignatureAlgorithm() != x509.SHA1WithRSA {
			slog.Warn("revocation: OCSP responses are signed RSA/SHA-256; GSA EGMs are only required to verify RSA/SHA-1 (GSA §2.6.1.10). Set revocation.ocsp_signature_algorithm to \"sha1\" unless every EGM handles SHA-256", "ca", s.ID())
		}
	}
	return nil
}
