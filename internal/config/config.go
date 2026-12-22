// Package config loads and validates the JSON configuration file for the
// EST server binary.
package config

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"time"
)

var (
	vendorIDPattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	gsaManufacturerPattern = regexp.MustCompile(`^[A-Z0-9]{3}$`)
	operatorIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Duration wraps time.Duration so it can be read from and written to JSON
// as a string (e.g. "8760h") via encoding/json, without a third-party
// dependency.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// Config is the on-disk JSON configuration for estd.
type Config struct {
	ListenAddr     string   `json:"listen_addr"`
	ServerCertFile string   `json:"server_cert_file"`
	ServerKeyFile  string   `json:"server_key_file"`
	ClientCAFiles  []string `json:"client_ca_files"`
	StoreDir       string   `json:"store_dir"`
	CertValidity   Duration `json:"cert_validity"`

	// CABackend selects which ca.CABackend implementation signs
	// certificates: "local" (default, crypto/x509-based, in-process),
	// "openssl" (shells out to a real `openssl ca`; see OpenSSLCA), or
	// "ejbca" (EJBCA's REST API over HTTPS; see EJBCACA). Validate
	// normalizes "" to "local".
	CABackend string `json:"ca_backend,omitempty"`

	// CACertFile is the issuing CA's certificate. Required for "local" and
	// "openssl" (both need it to serve /cacerts from a local file); not
	// used for "ejbca", which fetches the CA certificate live from EJBCA.
	CACertFile string `json:"ca_cert_file,omitempty"`

	// CAKeyFile is only read/required when CABackend is "local".
	CAKeyFile string `json:"ca_key_file,omitempty"`

	// IssuedExtKeyUsage is the extended key usage of every certificate the
	// local CA issues: "clientAuth" and/or "serverAuth" (default
	// ["clientAuth"]). Devices that are also TLS servers — GSA G2S EGMs,
	// which their hosts call — need both (GSA Network & Security
	// Specification v2.1 §2.5). The openssl backend takes it from its
	// openssl.cnf extensions section instead; EJBCA from its certificate
	// profile.
	IssuedExtKeyUsage []string `json:"issued_ext_key_usage,omitempty"`

	// OpenSSLCA configures the openssl-backed CABackend. Required when
	// CABackend is "openssl"; ignored otherwise.
	OpenSSLCA *OpenSSLCAConfig `json:"openssl_ca,omitempty"`

	// EJBCACA configures the EJBCA-backed CABackend. Required when
	// CABackend is "ejbca"; ignored otherwise.
	EJBCACA *EJBCACAConfig `json:"ejbca_ca,omitempty"`

	// CSRAttrs configures the GET /csrattrs response. Nil means the server
	// has no CSR attribute requirements to advertise (responds 204).
	CSRAttrs *CSRAttrsConfig `json:"csr_attrs,omitempty"`

	// Vendors configures per-manufacturer trust pools for bootstrap
	// enrollment with factory certificates (IDevIDs). Optional; with none
	// configured, only certificates chaining to client_ca_files are
	// accepted, exactly as before.
	Vendors []VendorConfig `json:"vendors,omitempty"`

	// OperatorID is who this estd is to vendors: the operator name a
	// vendor puts in the signed device metadata it ships here (vendorca
	// ship -operator). Required if any vendor's metadata is signed.
	OperatorID string `json:"operator_id,omitempty"`

	// Revocation enables publishing revocations as a CRL and an OCSP
	// responder on a separate plain-HTTP listener. Optional; "local" and
	// "openssl" backends.
	Revocation *RevocationConfig `json:"revocation,omitempty"`

	// Observe turns on the observation listener: a web page and a live
	// event stream of every EST request's steps and estd's log (see
	// internal/observe; `estd watch` reads the stream). Optional.
	Observe *ObserveConfig `json:"observe,omitempty"`

	// CARollover adds root key rollover certificates (RFC 7030 §4.1.3) to
	// /cacerts, so machines can learn the new root before issuance moves
	// to it. Optional; "local" and "openssl" backends. `estd rollover`
	// creates the files.
	CARollover *CARolloverConfig `json:"ca_rollover,omitempty"`

	// Approval tunes operator approval of bootstrap enrollments, for
	// vendors with require_approval. Optional.
	Approval *ApprovalConfig `json:"approval,omitempty"`
}

// CARolloverConfig names the three certificates estd serves alongside the
// current root (ca_cert_file) during a root key rollover. estd checks at
// startup that they link to the current root and refuses to start if not.
type CARolloverConfig struct {
	// NewCACertFile is the new root, self-signed (NewWithNew).
	NewCACertFile string `json:"new_ca_cert_file"`
	// NewWithOldCertFile certifies the new root's key with the current one.
	NewWithOldCertFile string `json:"new_with_old_cert_file"`
	// OldWithNewCertFile certifies the current root's key with the new one.
	OldWithNewCertFile string `json:"old_with_new_cert_file"`

	// The rest is for the cutover phase (ca_cert_file is the new root),
	// and ignored before it.

	// OldCACertFile is the old root's certificate. Required after cutover:
	// /cacerts keeps serving it until it's retired (RFC 7030 §4.1.3), and
	// its revocations are still published under it.
	OldCACertFile string `json:"old_ca_cert_file,omitempty"`
	// OldCAKeyFile is the old root's key (local backend), for signing the
	// old root's CRL and OCSP responses after cutover. Required then when
	// revocation is configured.
	OldCAKeyFile string `json:"old_ca_key_file,omitempty"`
	// OldOpenSSLConfigFile is the old root's openssl CA configuration
	// (openssl backend). Required after cutover: revocations of
	// certificates issued before it go to that CA, which also produces the
	// old root's CRL.
	OldOpenSSLConfigFile string `json:"old_openssl_config_file,omitempty"`
	// OldOCSPResponderCertFile and OldOCSPResponderKeyFile are a delegated
	// OCSP responder issued by the old root (openssl backend; optional).
	// Without one, OCSP about pre-cutover certificates answers unauthorized.
	OldOCSPResponderCertFile string `json:"old_ocsp_responder_cert_file,omitempty"`
	OldOCSPResponderKeyFile  string `json:"old_ocsp_responder_key_file,omitempty"`
}

// RevocationConfig configures CRL and OCSP publishing (internal/revocation).
type RevocationConfig struct {
	// ListenAddr is the plain-HTTP listen address, e.g. ":8080". Plain
	// HTTP is conventional for CRLs and OCSP: the responses are signed,
	// and checking revocation must not itself depend on TLS to the CA.
	ListenAddr string `json:"listen_addr"`

	// BaseURL is how relying parties reach that listener, e.g.
	// "http://est.casino.example:8080". Issued certificates carry
	// <BaseURL>/crl (CRL Distribution Points) and <BaseURL>/ocsp
	// (Authority Information Access, OCSP).
	BaseURL string `json:"base_url"`

	// CRLValidity is the gap between a CRL's thisUpdate and nextUpdate.
	// Default 24h.
	CRLValidity Duration `json:"crl_validity,omitempty"`

	// OCSPValidity is the gap between an OCSP response's thisUpdate and
	// nextUpdate. Default 1h.
	OCSPValidity Duration `json:"ocsp_validity,omitempty"`

	// OCSPResponderCertFile and OCSPResponderKeyFile configure a delegated
	// OCSP responder: a certificate the CA issued with the OCSPSigning
	// extended key usage, and its key (PEM). Both or neither. With the
	// local backend they're optional (the CA key signs OCSP otherwise);
	// with the openssl backend, where estd never holds the CA key, OCSP is
	// off without them.
	OCSPResponderCertFile string `json:"ocsp_responder_cert_file,omitempty"`
	OCSPResponderKeyFile  string `json:"ocsp_responder_key_file,omitempty"`

	// OCSPSignatureAlgorithm is the hash OCSP responses are signed with:
	// "sha256" (default) or "sha1", which needs an RSA OCSP key. GSA EGMs
	// are only required to verify RSA/SHA-1 responses (GSA Network &
	// Security Specification v2.1 §2.6.1.10).
	OCSPSignatureAlgorithm string `json:"ocsp_signature_algorithm,omitempty"`
}

// OCSPHash is the configured OCSP signature hash (SHA-256 by default).
func (r *RevocationConfig) OCSPHash() crypto.Hash {
	if r.OCSPSignatureAlgorithm == "sha1" {
		return crypto.SHA1
	}
	return crypto.SHA256
}

// DefaultObserveListen is the observation listener's default address:
// this machine only. In a container, listen on all of the container's
// interfaces instead ("0.0.0.0:8090") and publish the port to the host's
// localhost only (docker run -p 127.0.0.1:8090:8090).
const DefaultObserveListen = "127.0.0.1:8090"

// ObserveConfig configures the observation listener (plain HTTP, no
// authentication yet: keep it on a trusted interface).
type ObserveConfig struct {
	// Listen is the address, default DefaultObserveListen.
	Listen string `json:"listen,omitempty"`
	// Buffer is how many recent events estd keeps for a page that opens
	// or reconnects; default 5000.
	Buffer int `json:"buffer,omitempty"`
}

// ObserveListen is the observation listener's address.
func (o *ObserveConfig) ObserveListen() string {
	if o.Listen == "" {
		return DefaultObserveListen
	}
	return o.Listen
}

// ApprovalConfig tunes operator approval of bootstrap enrollments.
type ApprovalConfig struct {
	// RetryAfter is how long a held device is told to wait before asking
	// again (Retry-After). Default 1m.
	RetryAfter Duration `json:"retry_after,omitempty"`
	// Validity is how long an approval stays usable if the device doesn't
	// come back for it; after that its next request waits again. Default
	// 24h.
	Validity Duration `json:"validity,omitempty"`
}

// ApprovalValidity is the configured approval validity (default 24h).
func (c *Config) ApprovalValidity() time.Duration {
	if c.Approval != nil && c.Approval.Validity > 0 {
		return time.Duration(c.Approval.Validity)
	}
	return 24 * time.Hour
}

// VendorConfig is one device manufacturer whose factory certificates may
// be used for initial enrollment (/simpleenroll), subject to that
// vendor's device metadata.
type VendorConfig struct {
	// ID is a short, stable identifier ("igt", "aristocrat"): lowercase
	// letters, digits and hyphens. It is recorded with every certificate
	// issued to the vendor's devices.
	ID string `json:"id"`

	// Name is a human-readable name, for logs and documentation only.
	Name string `json:"name,omitempty"`

	// IdentityProfile decides the identity this vendor's devices get at
	// bootstrap: "generic" (default) — CN = the device record's
	// common_name, or its serial number, and no OU; or "gsa-g2s" — GSA
	// G2S EGMs, CN = the record's egm_id, OU = G2S_egm (GSA Network &
	// Security Specification v2.1 §2.6.4).
	IdentityProfile string `json:"identity_profile,omitempty"`

	// GSAManufacturerID is the vendor's GSA-assigned manufacturer prefix
	// exactly as it begins the vendor's EGM IDs: three characters A-Z/0-9
	// (e.g. "ACM" in "ACM_000123"). Required with the gsa-g2s profile, and
	// unique across such vendors; not used otherwise.
	GSAManufacturerID string `json:"gsa_manufacturer_id,omitempty"`

	// RequireApproval says which of the vendor's bootstrap enrollments wait
	// for an operator (`estd approve`; the device gets 202 + Retry-After
	// meanwhile, RFC 7030 §4.2.3): "none" (default), "rebootstrap" (a
	// device that already has certificates: after a RAM clear, or a clone)
	// or "all".
	RequireApproval string `json:"require_approval,omitempty"`

	// RequireSignedMetadata refuses an unsigned device_metadata_file: the
	// file must be signed by a document-signing certificate chaining to
	// trust_anchor_files, name operator_id, and not be older than the last
	// one accepted. A signed file is verified even without this.
	RequireSignedMetadata bool `json:"require_signed_metadata,omitempty"`

	// CRLFile, if set, is the vendor's factory CRL file (a PEM bundle of
	// CRLs and the issuing CA certificates), verified against
	// trust_anchor_files and reloaded when it changes. A bootstrap whose
	// factory chain it revokes is refused. Optional: without it, or while
	// it doesn't change, bootstraps work as before.
	CRLFile string `json:"crl_file,omitempty"`

	// TrustAnchorFiles are PEM bundles of the CA certificate(s) that issue
	// this vendor's factory certificates. Trust in them is scoped: a
	// certificate chaining to one may only be used for initial
	// enrollment, never for /simplereenroll.
	TrustAnchorFiles []string `json:"trust_anchor_files"`

	// DeviceMetadataFile is the JSON file through which this vendor
	// delivers metadata for the devices it ships (see internal/devices
	// for the format). A device may bootstrap only if its serial number
	// appears here. Reloaded automatically when it changes.
	DeviceMetadataFile string `json:"device_metadata_file"`
}

// EJBCACAConfig configures the EJBCA-backed CABackend (internal/ca/ejbca).
// See that package's doc comment and the README for the important caveat
// that this backend is verified against a spec-conformant mock, not a
// real EJBCA instance.
type EJBCACAConfig struct {
	// BaseURL is EJBCA's REST API base, e.g.
	// "https://ejbca.example.com:8443/ejbca/ejbca-rest-api/v1".
	BaseURL string `json:"base_url"`

	// ClientCertFile/ClientKeyFile are estd's own certificate/key, used to
	// authenticate to EJBCA via TLS client certificate.
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`

	// ServerCAFile is a PEM bundle trusted for EJBCA's own TLS server
	// certificate. Optional; defaults to the system trust store.
	ServerCAFile string `json:"server_ca_file,omitempty"`

	// CAName is the EJBCA CA "name" used for enrollment.
	CAName string `json:"ca_name"`

	// CASubjectDN is that CA's Subject DN, used to fetch its certificate
	// (EJBCA identifies CAs differently across these two operations).
	CASubjectDN string `json:"ca_subject_dn"`

	CertificateProfileName string `json:"certificate_profile_name"`
	EndEntityProfileName   string `json:"end_entity_profile_name"`
}

// OpenSSLCAConfig configures the openssl-backed CABackend
// (internal/ca/openssl). See openssl-ca.example.cnf at the repo root for
// the required openssl.cnf shape.
type OpenSSLCAConfig struct {
	// OpenSSLPath is the path to the openssl binary. Defaults to
	// "openssl" (resolved via PATH); Validate resolves it via
	// exec.LookPath so a missing binary fails at startup, not on first
	// enrollment.
	OpenSSLPath string `json:"openssl_path,omitempty"`

	// ConfigFile is the operator's openssl.cnf.
	ConfigFile string `json:"config_file"`

	// ExtensionsSection names the -extensions section within ConfigFile
	// that fixes BasicConstraints/KeyUsage/ExtKeyUsage. Defaults to
	// "est_extensions".
	ExtensionsSection string `json:"extensions_section,omitempty"`
}

// CSRAttrsConfig is the plain-JSON shape of internal/csrattrs.Options — it
// deliberately doesn't import that package (config stays a leaf dependency;
// cmd/estd translates this into csrattrs.Options at startup).
type CSRAttrsConfig struct {
	ChallengePassword  bool                `json:"challenge_password"`
	KeyAlgorithm       *KeyAlgorithmConfig `json:"key_algorithm,omitempty"`
	RequiredExtensions []ExtensionConfig   `json:"required_extensions,omitempty"`
	ExtraOIDs          []string            `json:"extra_oids,omitempty"`
	Template           *TemplateConfig     `json:"template,omitempty"`
}

// KeyAlgorithmConfig requires a specific public key type. Set at most one
// of CurveOID or RSAModulusBits.
type KeyAlgorithmConfig struct {
	OID            string `json:"oid"`
	CurveOID       string `json:"curve_oid,omitempty"`
	RSAModulusBits int    `json:"rsa_modulus_bits,omitempty"`
}

// ExtensionConfig is a fully specified X.509 extension requirement (every
// value mandatory — used for the classic id-ExtensionReq attribute).
type ExtensionConfig struct {
	OID      string `json:"oid"`
	Critical bool   `json:"critical,omitempty"`
	ValueHex string `json:"value_hex"`
}

// TemplateConfig configures a CertificationRequestInfoTemplate attribute
// (RFC 9908 §3.4).
type TemplateConfig struct {
	Subject    []RDNConfig               `json:"subject,omitempty"`
	KeyType    *KeyAlgorithmConfig       `json:"key_type,omitempty"`
	Extensions []TemplateExtensionConfig `json:"extensions,omitempty"`
}

// RDNConfig is one subject RDN in a Template. A null (absent) value means
// the client fills it in; an explicit value (including "") dictates it.
type RDNConfig struct {
	OID   string  `json:"oid"`
	Value *string `json:"value,omitempty"`
}

// TemplateExtensionConfig is an extension requirement inside a
// TemplateConfig, whose value may be left null for the client to fill in.
type TemplateExtensionConfig struct {
	OID      string  `json:"oid"`
	Critical bool    `json:"critical,omitempty"`
	ValueHex *string `json:"value_hex,omitempty"`
}

// Load reads and parses a Config from a JSON file at path. It does not
// validate the result; call Validate separately.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	return &c, nil
}

// Validate checks that required fields are set and that referenced files
// exist, so misconfiguration is caught at startup rather than on first
// request. It also normalizes CABackend ("" becomes "local") and the
// per-backend config's defaults, so callers can rely on those being
// filled in after a successful Validate.
func (c *Config) Validate() error {
	if c.CABackend == "" {
		c.CABackend = "local"
	}
	if c.CABackend != "local" && c.CABackend != "openssl" && c.CABackend != "ejbca" {
		return fmt.Errorf("config: ca_backend must be \"local\", \"openssl\", or \"ejbca\", got %q", c.CABackend)
	}

	required := map[string]string{
		"listen_addr":      c.ListenAddr,
		"server_cert_file": c.ServerCertFile,
		"server_key_file":  c.ServerKeyFile,
		"store_dir":        c.StoreDir,
	}
	for field, value := range required {
		if value == "" {
			return fmt.Errorf("config: %s is required", field)
		}
	}
	if len(c.ClientCAFiles) == 0 {
		return fmt.Errorf("config: client_ca_files must contain at least one CA bundle")
	}
	if time.Duration(c.CertValidity) <= 0 {
		return fmt.Errorf("config: cert_validity must be a positive duration")
	}

	files := append([]string{c.ServerCertFile, c.ServerKeyFile}, c.ClientCAFiles...)

	switch c.CABackend {
	case "local":
		if c.CACertFile == "" {
			return fmt.Errorf("config: ca_cert_file is required when ca_backend is \"local\"")
		}
		if c.CAKeyFile == "" {
			return fmt.Errorf("config: ca_key_file is required when ca_backend is \"local\"")
		}
		files = append(files, c.CACertFile, c.CAKeyFile)
	case "openssl":
		if c.CACertFile == "" {
			return fmt.Errorf("config: ca_cert_file is required when ca_backend is \"openssl\"")
		}
		files = append(files, c.CACertFile)
		if c.OpenSSLCA == nil {
			return fmt.Errorf("config: openssl_ca is required when ca_backend is \"openssl\"")
		}
		if c.OpenSSLCA.ConfigFile == "" {
			return fmt.Errorf("config: openssl_ca.config_file is required")
		}
		if c.OpenSSLCA.OpenSSLPath == "" {
			c.OpenSSLCA.OpenSSLPath = "openssl"
		}
		if c.OpenSSLCA.ExtensionsSection == "" {
			c.OpenSSLCA.ExtensionsSection = "est_extensions"
		}
		if _, err := exec.LookPath(c.OpenSSLCA.OpenSSLPath); err != nil {
			return fmt.Errorf("config: openssl_ca.openssl_path: %w", err)
		}
		files = append(files, c.OpenSSLCA.ConfigFile)
	case "ejbca":
		// ca_cert_file/ca_key_file intentionally not used: the CA
		// certificate is fetched live from EJBCA, same as signing.
		if c.EJBCACA == nil {
			return fmt.Errorf("config: ejbca_ca is required when ca_backend is \"ejbca\"")
		}
		e := c.EJBCACA
		for field, value := range map[string]string{
			"ejbca_ca.base_url":                 e.BaseURL,
			"ejbca_ca.client_cert_file":         e.ClientCertFile,
			"ejbca_ca.client_key_file":          e.ClientKeyFile,
			"ejbca_ca.ca_name":                  e.CAName,
			"ejbca_ca.ca_subject_dn":            e.CASubjectDN,
			"ejbca_ca.certificate_profile_name": e.CertificateProfileName,
			"ejbca_ca.end_entity_profile_name":  e.EndEntityProfileName,
		} {
			if value == "" {
				return fmt.Errorf("config: %s is required", field)
			}
		}
		files = append(files, e.ClientCertFile, e.ClientKeyFile)
		if e.ServerCAFile != "" {
			files = append(files, e.ServerCAFile)
		}
	}

	if r := c.CARollover; r != nil {
		if c.CABackend != "local" && c.CABackend != "openssl" {
			return fmt.Errorf("config: ca_rollover is supported with ca_backend \"local\" and \"openssl\", not %q (EJBCA manages its own CA certificates)", c.CABackend)
		}
		for name, v := range map[string]string{
			"ca_rollover.new_ca_cert_file":       r.NewCACertFile,
			"ca_rollover.new_with_old_cert_file": r.NewWithOldCertFile,
			"ca_rollover.old_with_new_cert_file": r.OldWithNewCertFile,
		} {
			if v == "" {
				return fmt.Errorf("config: %s is required", name)
			}
		}
		if r.OldCAKeyFile != "" && c.CABackend != "local" {
			return errors.New("config: ca_rollover.old_ca_key_file is for the local backend; with openssl use old_openssl_config_file")
		}
		if (r.OldOpenSSLConfigFile != "" || r.OldOCSPResponderCertFile != "" || r.OldOCSPResponderKeyFile != "") && c.CABackend != "openssl" {
			return errors.New("config: ca_rollover.old_openssl_config_file and old_ocsp_responder_* are for the openssl backend")
		}
		if (r.OldOCSPResponderCertFile == "") != (r.OldOCSPResponderKeyFile == "") {
			return errors.New("config: ca_rollover.old_ocsp_responder_cert_file and old_ocsp_responder_key_file must be set together")
		}
	}

	if o := c.Observe; o != nil {
		if o.Buffer < 0 {
			return errors.New("config: observe.buffer must not be negative")
		}
		if _, _, err := net.SplitHostPort(o.ObserveListen()); err != nil {
			return fmt.Errorf("config: observe.listen %q: %w", o.Listen, err)
		}
		if o.ObserveListen() == c.ListenAddr || (c.Revocation != nil && o.ObserveListen() == c.Revocation.ListenAddr) {
			return fmt.Errorf("config: observe.listen %q is already used by another listener", o.ObserveListen())
		}
	}
	if r := c.Revocation; r != nil {
		if c.CABackend != "local" && c.CABackend != "openssl" {
			return fmt.Errorf("config: revocation publishing is supported with ca_backend \"local\" and \"openssl\", not %q", c.CABackend)
		}
		if (r.OCSPResponderCertFile == "") != (r.OCSPResponderKeyFile == "") {
			return errors.New("config: revocation.ocsp_responder_cert_file and ocsp_responder_key_file must be set together")
		}
		for _, f := range []string{r.OCSPResponderCertFile, r.OCSPResponderKeyFile} {
			if f == "" {
				continue
			}
			if _, err := os.Stat(f); err != nil {
				return fmt.Errorf("config: %w", err)
			}
		}
		if r.ListenAddr == "" {
			return errors.New("config: revocation.listen_addr is required")
		}
		if r.ListenAddr == c.ListenAddr {
			return errors.New("config: revocation.listen_addr must differ from listen_addr (it is a separate plain-HTTP listener)")
		}
		u, err := url.Parse(r.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return fmt.Errorf("config: revocation.base_url must be http(s)://host[:port], got %q", r.BaseURL)
		}
		if time.Duration(r.CRLValidity) < 0 || time.Duration(r.OCSPValidity) < 0 {
			return errors.New("config: revocation validities must not be negative")
		}
		switch r.OCSPSignatureAlgorithm {
		case "", "sha256", "sha1":
		default:
			return fmt.Errorf("config: revocation.ocsp_signature_algorithm %q must be \"sha256\" or \"sha1\"", r.OCSPSignatureAlgorithm)
		}
	}

	seenEKU := map[string]bool{}
	for _, u := range c.IssuedExtKeyUsage {
		if u != "clientAuth" && u != "serverAuth" {
			return fmt.Errorf("config: issued_ext_key_usage %q: must be \"clientAuth\" or \"serverAuth\"", u)
		}
		if seenEKU[u] {
			return fmt.Errorf("config: issued_ext_key_usage lists %q twice", u)
		}
		seenEKU[u] = true
	}
	if len(c.IssuedExtKeyUsage) > 0 && c.CABackend != "local" {
		return fmt.Errorf("config: issued_ext_key_usage applies to the local CA; with %q set it in the CA's own profile", c.CABackend)
	}

	if a := c.Approval; a != nil && (time.Duration(a.RetryAfter) < 0 || time.Duration(a.Validity) < 0) {
		return errors.New("config: approval durations must not be negative")
	}

	if c.OperatorID != "" && !operatorIDPattern.MatchString(c.OperatorID) {
		return fmt.Errorf("config: operator_id %q: use 1-64 letters, digits, '.', '_' and '-', starting with a letter or digit", c.OperatorID)
	}

	vendorIDs := make(map[string]bool, len(c.Vendors))
	gsaIDs := make(map[string]string, len(c.Vendors))
	for i, v := range c.Vendors {
		if !vendorIDPattern.MatchString(v.ID) {
			return fmt.Errorf("config: vendors[%d].id %q must be lowercase letters, digits and hyphens, starting with a letter or digit", i, v.ID)
		}
		if vendorIDs[v.ID] {
			return fmt.Errorf("config: duplicate vendor id %q", v.ID)
		}
		vendorIDs[v.ID] = true
		switch v.RequireApproval {
		case "", "none", "rebootstrap", "all":
		default:
			return fmt.Errorf("config: vendors[%q].require_approval %q must be \"none\", \"rebootstrap\" or \"all\"", v.ID, v.RequireApproval)
		}
		switch v.IdentityProfile {
		case "", "generic":
			if v.GSAManufacturerID != "" {
				return fmt.Errorf("config: vendors[%q].gsa_manufacturer_id is only used with \"identity_profile\": \"gsa-g2s\"", v.ID)
			}
		case "gsa-g2s":
			if !gsaManufacturerPattern.MatchString(v.GSAManufacturerID) {
				return fmt.Errorf("config: vendors[%q].gsa_manufacturer_id %q must be the 3-character prefix of its EGM IDs (A-Z, 0-9)", v.ID, v.GSAManufacturerID)
			}
			if other, dup := gsaIDs[v.GSAManufacturerID]; dup {
				return fmt.Errorf("config: vendors %q and %q have the same gsa_manufacturer_id %q", other, v.ID, v.GSAManufacturerID)
			}
			gsaIDs[v.GSAManufacturerID] = v.ID
		default:
			return fmt.Errorf("config: vendors[%q].identity_profile %q must be \"generic\" or \"gsa-g2s\"", v.ID, v.IdentityProfile)
		}
		if v.RequireSignedMetadata && c.OperatorID == "" {
			return fmt.Errorf("config: vendors[%q].require_signed_metadata needs operator_id: the operator name the vendor's signed metadata must carry", v.ID)
		}
		if len(v.TrustAnchorFiles) == 0 {
			return fmt.Errorf("config: vendors[%q].trust_anchor_files must contain at least one CA bundle", v.ID)
		}
		if v.DeviceMetadataFile == "" {
			return fmt.Errorf("config: vendors[%q].device_metadata_file is required", v.ID)
		}
		files = append(files, v.TrustAnchorFiles...)
		files = append(files, v.DeviceMetadataFile)
		if v.CRLFile != "" {
			files = append(files, v.CRLFile)
		}
	}

	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			return fmt.Errorf("config: %s: %w", f, err)
		}
	}
	return nil
}
