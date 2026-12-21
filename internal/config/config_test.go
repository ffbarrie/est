package config

import (
	"crypto"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func TestLoad_ValidConfig(t *testing.T) {
	c, err := Load(writeConfig(t, t.TempDir(), "config.json", `{
		"listen_addr": ":8443",
		"server_cert_file": "server.crt",
		"server_key_file": "server.key",
		"client_ca_files": ["ca.crt"],
		"ca_cert_file": "ca.crt",
		"ca_key_file": "ca.key",
		"store_dir": "./data",
		"cert_validity": "8760h"
	}`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ListenAddr != ":8443" {
		t.Errorf("ListenAddr = %q", c.ListenAddr)
	}
	if time.Duration(c.CertValidity) != 8760*time.Hour {
		t.Errorf("CertValidity = %v, want 8760h", time.Duration(c.CertValidity))
	}
}

func TestLoad_CSRAttrs(t *testing.T) {
	c, err := Load(writeConfig(t, t.TempDir(), "config.json", `{
		"listen_addr": ":8443",
		"server_cert_file": "server.crt",
		"server_key_file": "server.key",
		"client_ca_files": ["ca.crt"],
		"ca_cert_file": "ca.crt",
		"ca_key_file": "ca.key",
		"store_dir": "./data",
		"cert_validity": "8760h",
		"csr_attrs": {
			"challenge_password": true,
			"key_algorithm": {"oid": "1.2.840.10045.2.1", "curve_oid": "1.3.132.0.34"},
			"required_extensions": [
				{"oid": "2.5.29.17", "critical": true, "value_hex": "3009820777772e636f6d"}
			],
			"extra_oids": ["1.2.840.10045.4.3.3"],
			"template": {
				"subject": [
					{"oid": "2.5.4.3"},
					{"oid": "2.5.4.11", "value": "myDept"}
				],
				"key_type": {"oid": "1.2.840.10045.2.1", "curve_oid": "1.2.840.10045.3.1.7"},
				"extensions": [
					{"oid": "2.5.29.17"},
					{"oid": "2.5.29.15", "critical": true, "value_hex": "0500"}
				]
			}
		}
	}`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.CSRAttrs == nil {
		t.Fatal("CSRAttrs is nil")
	}
	if !c.CSRAttrs.ChallengePassword {
		t.Error("ChallengePassword = false, want true")
	}
	if c.CSRAttrs.KeyAlgorithm == nil || c.CSRAttrs.KeyAlgorithm.CurveOID != "1.3.132.0.34" {
		t.Errorf("KeyAlgorithm = %+v", c.CSRAttrs.KeyAlgorithm)
	}
	if len(c.CSRAttrs.RequiredExtensions) != 1 || c.CSRAttrs.RequiredExtensions[0].OID != "2.5.29.17" {
		t.Errorf("RequiredExtensions = %+v", c.CSRAttrs.RequiredExtensions)
	}
	if len(c.CSRAttrs.ExtraOIDs) != 1 || c.CSRAttrs.ExtraOIDs[0] != "1.2.840.10045.4.3.3" {
		t.Errorf("ExtraOIDs = %+v", c.CSRAttrs.ExtraOIDs)
	}
	tmpl := c.CSRAttrs.Template
	if tmpl == nil {
		t.Fatal("Template is nil")
	}
	if len(tmpl.Subject) != 2 {
		t.Fatalf("Template.Subject has %d entries, want 2", len(tmpl.Subject))
	}
	if tmpl.Subject[0].Value != nil {
		t.Errorf("Subject[0].Value = %v, want nil", *tmpl.Subject[0].Value)
	}
	if tmpl.Subject[1].Value == nil || *tmpl.Subject[1].Value != "myDept" {
		t.Errorf("Subject[1].Value = %v, want \"myDept\"", tmpl.Subject[1].Value)
	}
	if len(tmpl.Extensions) != 2 {
		t.Fatalf("Template.Extensions has %d entries, want 2", len(tmpl.Extensions))
	}
	if tmpl.Extensions[0].ValueHex != nil {
		t.Errorf("Extensions[0].ValueHex = %v, want nil", *tmpl.Extensions[0].ValueHex)
	}
	if tmpl.Extensions[1].ValueHex == nil || *tmpl.Extensions[1].ValueHex != "0500" {
		t.Errorf("Extensions[1].ValueHex = %v, want \"0500\"", tmpl.Extensions[1].ValueHex)
	}
}

func TestLoad_CSRAttrsAbsent(t *testing.T) {
	c, err := Load(writeConfig(t, t.TempDir(), "config.json", `{
		"listen_addr": ":8443",
		"cert_validity": "8760h"
	}`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.CSRAttrs != nil {
		t.Errorf("CSRAttrs = %+v, want nil when absent from config", c.CSRAttrs)
	}
}

func TestLoad_MissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.json")); err == nil {
		t.Error("Load: expected error for missing file, got nil")
	}
}

func TestLoad_MalformedDuration(t *testing.T) {
	_, err := Load(writeConfig(t, t.TempDir(), "config.json", `{"cert_validity": "not-a-duration"}`))
	if err == nil {
		t.Error("Load: expected error for malformed duration, got nil")
	}
}

func TestValidate_MissingRequiredField(t *testing.T) {
	c := &Config{
		ServerCertFile: "x",
		ServerKeyFile:  "x",
		ClientCAFiles:  []string{"x"},
		CACertFile:     "x",
		CAKeyFile:      "x",
		StoreDir:       "x",
		CertValidity:   Duration(time.Hour),
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for missing listen_addr, got nil")
	}
}

func TestValidate_NoClientCAFiles(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr:     ":8443",
		ServerCertFile: f,
		ServerKeyFile:  f,
		CACertFile:     f,
		CAKeyFile:      f,
		StoreDir:       dir,
		CertValidity:   Duration(time.Hour),
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for empty client_ca_files, got nil")
	}
}

func TestValidate_NonexistentReferencedFile(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr:     ":8443",
		ServerCertFile: filepath.Join(dir, "missing.crt"),
		ServerKeyFile:  f,
		ClientCAFiles:  []string{f},
		CACertFile:     f,
		CAKeyFile:      f,
		StoreDir:       dir,
		CertValidity:   Duration(time.Hour),
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for nonexistent server_cert_file, got nil")
	}
}

func TestValidate_NonPositiveCertValidity(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr:     ":8443",
		ServerCertFile: f,
		ServerKeyFile:  f,
		ClientCAFiles:  []string{f},
		CACertFile:     f,
		CAKeyFile:      f,
		StoreDir:       dir,
		CertValidity:   Duration(0),
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for zero cert_validity, got nil")
	}
}

func TestValidate_OK(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr:     ":8443",
		ServerCertFile: f,
		ServerKeyFile:  f,
		ClientCAFiles:  []string{f},
		CACertFile:     f,
		CAKeyFile:      f,
		StoreDir:       dir,
		CertValidity:   Duration(time.Hour),
	}
	if err := c.Validate(); err != nil {
		t.Errorf("Validate: unexpected error: %v", err)
	}
	if c.CABackend != "local" {
		t.Errorf("CABackend = %q, want normalized \"local\"", c.CABackend)
	}
}

func TestValidate_InvalidCABackend(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		CACertFile: f, CAKeyFile: f, StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "bogus",
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for invalid ca_backend, got nil")
	}
}

func TestValidate_LocalBackendRequiresCAKeyFile(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		CACertFile: f, StoreDir: dir, CertValidity: Duration(time.Hour),
		// CAKeyFile deliberately omitted; CABackend defaults to "local".
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for missing ca_key_file under local backend, got nil")
	}
}

func TestValidate_OpenSSLBackend_OK(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	cnf := writeConfig(t, dir, "openssl.cnf", "[ca]\n")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		CACertFile: f, StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "openssl",
		OpenSSLCA: &OpenSSLCAConfig{ConfigFile: cnf},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: unexpected error: %v", err)
	}
	if c.OpenSSLCA.OpenSSLPath != "openssl" {
		t.Errorf("OpenSSLPath = %q, want normalized \"openssl\"", c.OpenSSLCA.OpenSSLPath)
	}
	// The issued EKU comes from openssl.cnf, not issued_ext_key_usage.
	c.IssuedExtKeyUsage = []string{"clientAuth", "serverAuth"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "issued_ext_key_usage") {
		t.Errorf("issued_ext_key_usage with openssl: %v", err)
	}
	c.IssuedExtKeyUsage = nil
	if c.OpenSSLCA.ExtensionsSection != "est_extensions" {
		t.Errorf("ExtensionsSection = %q, want normalized \"est_extensions\"", c.OpenSSLCA.ExtensionsSection)
	}
	// ca_key_file is not required (and was never set above) under the
	// openssl backend.
}

func TestValidate_OpenSSLBackend_RequiresOpenSSLCA(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		CACertFile: f, StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "openssl",
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for missing openssl_ca, got nil")
	}
}

func TestValidate_OpenSSLBackend_MissingConfigFile(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		CACertFile: f, StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "openssl",
		OpenSSLCA: &OpenSSLCAConfig{ConfigFile: filepath.Join(dir, "does-not-exist.cnf")},
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for nonexistent openssl_ca.config_file, got nil")
	}
}

func TestValidate_OpenSSLBackend_MissingBinary(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	cnf := writeConfig(t, dir, "openssl.cnf", "[ca]\n")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		CACertFile: f, StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "openssl",
		OpenSSLCA: &OpenSSLCAConfig{ConfigFile: cnf, OpenSSLPath: "/no/such/openssl-binary"},
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for unresolvable openssl_path, got nil")
	}
}

func validEJBCACAConfig(f string) *EJBCACAConfig {
	return &EJBCACAConfig{
		BaseURL:                "https://ejbca.example.test:8443/ejbca/ejbca-rest-api/v1",
		ClientCertFile:         f,
		ClientKeyFile:          f,
		CAName:                 "TestCA",
		CASubjectDN:            "CN=Test Root CA",
		CertificateProfileName: "ENDUSER",
		EndEntityProfileName:   "ExampleEEP",
	}
}

func TestValidate_EJBCABackend_OK(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "ejbca",
		EJBCACA:   validEJBCACAConfig(f),
	}
	if err := c.Validate(); err != nil {
		t.Errorf("Validate: unexpected error: %v", err)
	}
	// ca_cert_file/ca_key_file are not needed under the ejbca backend and
	// were never set above.
}

func TestValidate_EJBCABackend_RequiresEJBCACA(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "ejbca",
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for missing ejbca_ca, got nil")
	}
}

func TestValidate_EJBCABackend_MissingRequiredField(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	e := validEJBCACAConfig(f)
	e.CASubjectDN = ""
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "ejbca",
		EJBCACA:   e,
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for missing ejbca_ca.ca_subject_dn, got nil")
	}
}

func TestValidate_EJBCABackend_MissingClientCertFile(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	e := validEJBCACAConfig(f)
	e.ClientCertFile = filepath.Join(dir, "does-not-exist.crt")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "ejbca",
		EJBCACA:   e,
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for nonexistent ejbca_ca.client_cert_file, got nil")
	}
}

func TestValidate_EJBCABackend_ServerCAFileMustExistIfSet(t *testing.T) {
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	e := validEJBCACAConfig(f)
	e.ServerCAFile = filepath.Join(dir, "does-not-exist.crt")
	c := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		StoreDir: dir, CertValidity: Duration(time.Hour),
		CABackend: "ejbca",
		EJBCACA:   e,
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: expected error for nonexistent ejbca_ca.server_ca_file, got nil")
	}
}

func validLocalConfig(t *testing.T) (*Config, string) {
	t.Helper()
	dir := t.TempDir()
	f := writeConfig(t, dir, "f.pem", "x")
	return &Config{
		ListenAddr:     ":8443",
		ServerCertFile: f,
		ServerKeyFile:  f,
		ClientCAFiles:  []string{f},
		CACertFile:     f,
		CAKeyFile:      f,
		StoreDir:       dir,
		CertValidity:   Duration(time.Hour),
	}, f
}

func TestLoad_Vendors(t *testing.T) {
	c, err := Load(writeConfig(t, t.TempDir(), "config.json", `{
		"listen_addr": ":8443",
		"vendors": [
			{"id": "acme", "name": "Acme Gaming",
			 "trust_anchor_files": ["acme-idevid-ca.pem"],
			 "device_metadata_file": "acme-devices.json"}
		]
	}`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.Vendors) != 1 {
		t.Fatalf("Vendors = %+v", c.Vendors)
	}
	v := c.Vendors[0]
	if v.ID != "acme" || v.Name != "Acme Gaming" || len(v.TrustAnchorFiles) != 1 || v.DeviceMetadataFile != "acme-devices.json" {
		t.Errorf("vendor = %+v", v)
	}
}

func TestValidate_Vendors_OK(t *testing.T) {
	c, f := validLocalConfig(t)
	c.Vendors = []VendorConfig{
		{ID: "acme", IdentityProfile: "gsa-g2s", GSAManufacturerID: "ACM", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f},
		{ID: "big-co-2", IdentityProfile: "gsa-g2s", GSAManufacturerID: "BC2", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f},
		{ID: "kiosks", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f},
		{ID: "printers", IdentityProfile: "generic", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f},
	}
	if err := c.Validate(); err != nil {
		t.Errorf("Validate: unexpected error: %v", err)
	}
}

func TestValidate_Vendors_IdentityProfile(t *testing.T) {
	c, f := validLocalConfig(t)
	for name, v := range map[string]VendorConfig{
		"unknown profile":        {IdentityProfile: "gsa"},
		"GSA ID without profile": {GSAManufacturerID: "ACM"},
		"GSA ID, generic":        {IdentityProfile: "generic", GSAManufacturerID: "ACM"},
	} {
		v.ID, v.TrustAnchorFiles, v.DeviceMetadataFile = "v", []string{f}, f
		c.Vendors = []VendorConfig{v}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "identity_profile") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidate_IssuedExtKeyUsage(t *testing.T) {
	for _, ok := range [][]string{nil, {"clientAuth"}, {"clientAuth", "serverAuth"}, {"serverAuth"}} {
		c, _ := validLocalConfig(t)
		c.IssuedExtKeyUsage = ok
		if err := c.Validate(); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{{"codeSigning"}, {"clientAuth", "clientAuth"}, {"ClientAuth"}} {
		c, _ := validLocalConfig(t)
		c.IssuedExtKeyUsage = bad
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "issued_ext_key_usage") {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func TestValidate_Vendors_GSAManufacturerID(t *testing.T) {
	c, f := validLocalConfig(t)
	for name, ids := range map[string][]string{
		"missing":   {""},
		"too short": {"AC"},
		"lowercase": {"acm"},
		"duplicate": {"ACM", "ACM"},
	} {
		c.Vendors = nil
		for i, id := range ids {
			c.Vendors = append(c.Vendors, VendorConfig{ID: fmt.Sprintf("v%d", i), IdentityProfile: "gsa-g2s", GSAManufacturerID: id, TrustAnchorFiles: []string{f}, DeviceMetadataFile: f})
		}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "gsa_manufacturer_id") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidate_Vendors_Errors(t *testing.T) {
	cases := map[string]func(f string) []VendorConfig{
		"empty id": func(f string) []VendorConfig {
			return []VendorConfig{{ID: "", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f}}
		},
		"uppercase id": func(f string) []VendorConfig {
			return []VendorConfig{{ID: "Acme", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f}}
		},
		"leading hyphen": func(f string) []VendorConfig {
			return []VendorConfig{{ID: "-acme", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f}}
		},
		"duplicate id": func(f string) []VendorConfig {
			return []VendorConfig{
				{ID: "acme", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f},
				{ID: "acme", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f},
			}
		},
		"no trust anchors": func(f string) []VendorConfig {
			return []VendorConfig{{ID: "acme", DeviceMetadataFile: f}}
		},
		"no metadata file": func(f string) []VendorConfig {
			return []VendorConfig{{ID: "acme", TrustAnchorFiles: []string{f}}}
		},
		"missing anchor file": func(f string) []VendorConfig {
			return []VendorConfig{{ID: "acme", TrustAnchorFiles: []string{f + ".missing"}, DeviceMetadataFile: f}}
		},
		"missing metadata file": func(f string) []VendorConfig {
			return []VendorConfig{{ID: "acme", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f + ".missing"}}
		},
	}
	for name, vendors := range cases {
		t.Run(name, func(t *testing.T) {
			c, f := validLocalConfig(t)
			c.Vendors = vendors(f)
			if err := c.Validate(); err == nil {
				t.Error("Validate: expected error, got nil")
			}
		})
	}
}

func TestRevocationConfig_OCSPHash(t *testing.T) {
	for v, want := range map[string]crypto.Hash{"": crypto.SHA256, "sha256": crypto.SHA256, "sha1": crypto.SHA1} {
		c, _ := validLocalConfig(t)
		c.Revocation = &RevocationConfig{ListenAddr: ":8080", BaseURL: "http://est.casino.test:8080", OCSPSignatureAlgorithm: v}
		if err := c.Validate(); err != nil {
			t.Errorf("%q: %v", v, err)
		}
		if got := c.Revocation.OCSPHash(); got != want {
			t.Errorf("%q: OCSPHash %v, want %v", v, got, want)
		}
	}
}

func TestValidate_Revocation(t *testing.T) {
	ok := func() *RevocationConfig {
		return &RevocationConfig{ListenAddr: ":8080", BaseURL: "http://est.casino.test:8080"}
	}
	c, _ := validLocalConfig(t)
	c.Revocation = ok()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid revocation config: %v", err)
	}
	c.Revocation.OCSPResponderCertFile, c.Revocation.OCSPResponderKeyFile = c.CACertFile, c.CAKeyFile
	if err := c.Validate(); err != nil {
		t.Fatalf("valid revocation config with responder: %v", err)
	}

	cases := map[string]func(c *Config){
		"ejbca backend":       func(c *Config) { c.CABackend = "ejbca" },
		"responder cert only": func(c *Config) { c.Revocation.OCSPResponderCertFile = c.CACertFile },
		"responder key only":  func(c *Config) { c.Revocation.OCSPResponderKeyFile = c.CACertFile },
		"missing responder": func(c *Config) {
			c.Revocation.OCSPResponderCertFile, c.Revocation.OCSPResponderKeyFile = "/nope", "/nope"
		},
		"no listen addr":      func(c *Config) { c.Revocation.ListenAddr = "" },
		"bad OCSP sigalg":     func(c *Config) { c.Revocation.OCSPSignatureAlgorithm = "md5" },
		"OCSP sigalg case":    func(c *Config) { c.Revocation.OCSPSignatureAlgorithm = "SHA1" },
		"same listen addr":    func(c *Config) { c.Revocation.ListenAddr = c.ListenAddr },
		"no base url":         func(c *Config) { c.Revocation.BaseURL = "" },
		"ftp base url":        func(c *Config) { c.Revocation.BaseURL = "ftp://x" },
		"base url with path":  func(c *Config) { c.Revocation.BaseURL = "http://x/pki" },
		"base url with query": func(c *Config) { c.Revocation.BaseURL = "http://x?a=b" },
		"negative validity":   func(c *Config) { c.Revocation.CRLValidity = Duration(-time.Hour) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c, _ := validLocalConfig(t)
			c.Revocation = ok()
			mutate(c)
			if err := c.Validate(); err == nil {
				t.Error("expected error, got nil")
			}
		})
	}
}

func TestValidate_CARollover(t *testing.T) {
	c, f := validLocalConfig(t)
	c.CARollover = &CARolloverConfig{NewCACertFile: f, NewWithOldCertFile: f, OldWithNewCertFile: f}
	if err := c.Validate(); err != nil {
		t.Fatalf("complete ca_rollover: %v", err)
	}
	c.CARollover.OldWithNewCertFile = ""
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "old_with_new_cert_file") {
		t.Fatalf("missing file: %v", err)
	}

	e := &Config{
		ListenAddr: ":8443", ServerCertFile: f, ServerKeyFile: f, ClientCAFiles: []string{f},
		StoreDir: t.TempDir(), CertValidity: Duration(time.Hour),
		CABackend: "ejbca", EJBCACA: validEJBCACAConfig(f),
		CARollover: &CARolloverConfig{NewCACertFile: f, NewWithOldCertFile: f, OldWithNewCertFile: f},
	}
	if err := e.Validate(); err == nil || !strings.Contains(err.Error(), "ca_rollover") {
		t.Fatalf("ca_rollover with ejbca: %v", err)
	}
}

func TestValidate_Approval(t *testing.T) {
	c, f := validLocalConfig(t)
	vendor := func(policy string) []VendorConfig {
		return []VendorConfig{{ID: "acme", RequireApproval: policy, TrustAnchorFiles: []string{f}, DeviceMetadataFile: f}}
	}
	for _, p := range []string{"", "none", "rebootstrap", "all"} {
		c.Vendors = vendor(p)
		if err := c.Validate(); err != nil {
			t.Errorf("require_approval %q: %v", p, err)
		}
	}
	for _, p := range []string{"All", "first", "yes"} {
		c.Vendors = vendor(p)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "require_approval") {
			t.Errorf("require_approval %q: %v, want an error", p, err)
		}
	}

	c.Vendors = vendor("all")
	if got := c.ApprovalValidity(); got != 24*time.Hour {
		t.Errorf("default validity = %v, want 24h", got)
	}
	c.Approval = &ApprovalConfig{Validity: Duration(2 * time.Hour)}
	if got := c.ApprovalValidity(); got != 2*time.Hour {
		t.Errorf("validity = %v, want 2h", got)
	}
	for name, a := range map[string]ApprovalConfig{
		"negative retry_after": {RetryAfter: Duration(-time.Second)},
		"negative validity":    {Validity: Duration(-time.Second)},
	} {
		c.Approval = &a
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "approval") {
			t.Errorf("%s: %v, want an error", name, err)
		}
	}
}

func TestLoad_Approval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"approval": {"retry_after": "30s", "validity": "8h"}, "vendors": [{"id": "acme", "require_approval": "rebootstrap"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Approval == nil || time.Duration(c.Approval.RetryAfter) != 30*time.Second || c.ApprovalValidity() != 8*time.Hour || c.Vendors[0].RequireApproval != "rebootstrap" {
		t.Errorf("loaded %+v %+v", c.Approval, c.Vendors)
	}
}

func TestValidate_SignedMetadata(t *testing.T) {
	c, f := validLocalConfig(t)
	c.Vendors = []VendorConfig{{ID: "acme", RequireSignedMetadata: true, TrustAnchorFiles: []string{f}, DeviceMetadataFile: f}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "operator_id") {
		t.Errorf("require_signed_metadata without operator_id: %v", err)
	}
	for _, id := range []string{"dev-casino", "BCLC.casino_12", "a"} {
		c.OperatorID = id
		if err := c.Validate(); err != nil {
			t.Errorf("operator_id %q: %v", id, err)
		}
	}
	for _, id := range []string{"-casino", ".x", "has space", "slash/x", strings.Repeat("a", 65)} {
		c.OperatorID = id
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "operator_id") {
			t.Errorf("operator_id %q: %v, want an error", id, err)
		}
	}
	// operator_id alone (signed files verified if present) is fine.
	c.OperatorID = "dev-casino"
	c.Vendors[0].RequireSignedMetadata = false
	if err := c.Validate(); err != nil {
		t.Errorf("operator_id without required signatures: %v", err)
	}
}

func TestValidate_CRLFile(t *testing.T) {
	c, f := validLocalConfig(t)
	c.Vendors = []VendorConfig{{ID: "acme", TrustAnchorFiles: []string{f}, DeviceMetadataFile: f, CRLFile: f}}
	if err := c.Validate(); err != nil {
		t.Errorf("crl_file present: %v", err)
	}
	c.Vendors[0].CRLFile = filepath.Join(t.TempDir(), "missing-crl.pem")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "missing-crl.pem") {
		t.Errorf("missing crl_file: %v", err)
	}
}

func TestValidate_Observe(t *testing.T) {
	c, _ := validLocalConfig(t)
	c.Observe = &ObserveConfig{}
	if err := c.Validate(); err != nil || c.Observe.ObserveListen() != DefaultObserveListen {
		t.Errorf("defaults: %v %q", err, c.Observe.ObserveListen())
	}
	c.Observe = &ObserveConfig{Listen: "0.0.0.0:9000", Buffer: 100}
	if err := c.Validate(); err != nil {
		t.Errorf("valid: %v", err)
	}
	for name, o := range map[string]ObserveConfig{
		"no port":         {Listen: "localhost"},
		"negative buffer": {Buffer: -1},
		"EST port":        {Listen: c.ListenAddr},
	} {
		c.Observe = &o
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "observe") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
