package main

import (
	"crypto/tls"
	"crypto/x509"
	"log/slog"

	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/estapi"
)

// loadVendors builds the per-vendor trust classification and the device
// metadata registry from cfg.Vendors. Every anchor file and metadata file
// must load, and no anchor may be shared between vendors or with
// client_ca_files, or startup fails.
func loadVendors(cfg *config.Config) (*estapi.VendorAnchors, devices.Registry, error) {
	var operational []*x509.Certificate
	for _, f := range cfg.ClientCAFiles {
		certs, err := estapi.LoadPEMCertificates(f)
		if err != nil {
			return nil, nil, err
		}
		operational = append(operational, certs...)
	}

	anchors := make(map[string][]*x509.Certificate, len(cfg.Vendors))
	metadataFiles := make(map[string]devices.Source, len(cfg.Vendors))
	for _, v := range cfg.Vendors {
		for _, f := range v.TrustAnchorFiles {
			certs, err := estapi.LoadPEMCertificates(f)
			if err != nil {
				return nil, nil, err
			}
			anchors[v.ID] = append(anchors[v.ID], certs...)
		}
		metadataFiles[v.ID] = devices.Source{Path: v.DeviceMetadataFile, Profile: v.IdentityProfile, ManufacturerID: v.GSAManufacturerID}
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
			"anchors", len(anchors[v.ID]), "metadata", v.DeviceMetadataFile)
	}
	return va, reg, nil
}

// checkGSAServerRole: where GSA devices enroll (any vendor with the gsa-g2s
// identity profile), estd's own TLS certificate must not carry a GSA role,
// so no EGM can take the certificate service for a G2S host. Deployments
// without GSA vendors aren't subject to GSA rules.
func checkGSAServerRole(cfg *config.Config, tlsConfig *tls.Config) error {
	gsa := false
	for _, v := range cfg.Vendors {
		gsa = gsa || v.IdentityProfile == devices.ProfileGSAG2S
	}
	if !gsa || len(tlsConfig.Certificates) == 0 || tlsConfig.Certificates[0].Leaf == nil {
		return nil
	}
	return estapi.CheckNotGSAEndEntity(tlsConfig.Certificates[0].Leaf)
}
