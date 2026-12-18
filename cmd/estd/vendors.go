package main

import (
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
	metadataFiles := make(map[string]string, len(cfg.Vendors))
	for _, v := range cfg.Vendors {
		for _, f := range v.TrustAnchorFiles {
			certs, err := estapi.LoadPEMCertificates(f)
			if err != nil {
				return nil, nil, err
			}
			anchors[v.ID] = append(anchors[v.ID], certs...)
		}
		metadataFiles[v.ID] = v.DeviceMetadataFile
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
