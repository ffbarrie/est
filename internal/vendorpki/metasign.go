package vendorpki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Signed device metadata.
//
// A vendor signs the metadata it ships to an operator so the operator can
// tell the list really came from the vendor, is meant for it, and is the
// newest: a JSON Web Signature (RFC 7515, flattened JSON serialization) by
// a metadata-signing certificate issued by the vendor root, carrying the
// signer's certificate in x5c. The payload is
//
//	{"operator": "...", "sequence": N, "issued_at": "...", "devices": [...]}
//
// where the sequence goes up by one with every file written for that
// operator (ledger <pkiDir>/metadata-sequences.json). The signer has the
// document-signing extended key usage (RFC 9336) and no TLS usage, so the
// operator can tell it from a factory certificate. This is the vendor's own
// copy of the format; estd verifies it in internal/devices.

const (
	metadataSignerCertFile = "metadata-signer.crt"
	metadataSignerKeyFile  = "metadata-signer.key"
	retiredSignersDir      = "retired-signers"
	metadataSequencesFile  = "metadata-sequences.json"
	signedMetadataType     = "device-metadata+jws"

	// MetadataSignerValidity is how long a metadata-signing certificate
	// is valid. Operators stop accepting a list once its signer expires,
	// so ship again (with a renewed signer) before then.
	MetadataSignerValidity = 3 * 365 * 24 * time.Hour
)

// oidDocumentSigning is id-kp-documentSigning (RFC 9336).
var oidDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}

// IssueMetadataSigner issues the PKI's metadata-signing certificate and
// key, signed by the root. With renew false it refuses (ErrExists) if the
// PKI already has one; with renew the old certificate moves to
// retired-signers/ and its key is deleted.
func IssueMetadataSigner(pkiDir string, renew bool) (*x509.Certificate, error) {
	info, err := readVendorInfo(pkiDir)
	if err != nil {
		return nil, err
	}
	certPath := filepath.Join(pkiDir, metadataSignerCertFile)
	keyPath := filepath.Join(pkiDir, metadataSignerKeyFile)
	if _, err := os.Stat(certPath); err == nil {
		if !renew {
			return nil, fmt.Errorf("%w: metadata signer in %s (renew it instead)", ErrExists, pkiDir)
		}
		old, _, err := loadCA(pkiDir, metadataSignerCertFile, metadataSignerKeyFile)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Join(pkiDir, retiredSignersDir), 0o750); err != nil {
			return nil, err
		}
		retired := filepath.Join(pkiDir, retiredSignersDir, "metadata-signer-"+old.SerialNumber.Text(16)+".crt")
		if err := os.Rename(certPath, retired); err != nil {
			return nil, fmt.Errorf("vendorpki: retire metadata signer: %w", err)
		}
		if err := os.Remove(keyPath); err != nil {
			return nil, fmt.Errorf("vendorpki: delete the retired signer's key: %w", err)
		}
	}

	rootCert, rootKey, err := loadCA(pkiDir, rootCertFile, rootKeyFile)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("vendorpki: generate metadata signer key: %w", err)
	}
	now := time.Now().UTC()
	notAfter := now.Add(MetadataSignerValidity)
	if notAfter.After(rootCert.NotAfter) {
		notAfter = rootCert.NotAfter
	}
	cert, err := sign(&x509.Certificate{
		Subject:               pkix.Name{Organization: []string{info.Name}, CommonName: info.Name + " Device Metadata Signer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidDocumentSigning},
		BasicConstraintsValid: true,
	}, rootCert, key.Public(), rootKey)
	if err != nil {
		return nil, fmt.Errorf("vendorpki: metadata signer: %w", err)
	}
	if err := writeNew(keyPath, mustKeyPEM(key), 0o600); err != nil {
		return nil, err
	}
	if err := writeNew(certPath, certPEM(cert), 0o644); err != nil {
		return nil, err
	}
	return cert, nil
}

// MetadataSigner returns the PKI's metadata-signing certificate, or nil if
// it has none (a PKI made before signing existed: its lists ship unsigned
// until IssueMetadataSigner).
func MetadataSigner(pkiDir string) (*x509.Certificate, error) {
	if _, err := os.Stat(filepath.Join(pkiDir, metadataSignerCertFile)); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	cert, _, err := loadCA(pkiDir, metadataSignerCertFile, metadataSignerKeyFile)
	return cert, err
}

func readVendorInfo(pkiDir string) (*vendorInfo, error) {
	data, err := os.ReadFile(filepath.Join(pkiDir, vendorFile))
	if err != nil {
		return nil, fmt.Errorf("vendorpki: not a factory PKI (run init first?): %w", err)
	}
	var info vendorInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("vendorpki: parse %s: %w", vendorFile, err)
	}
	return &info, nil
}

type signedPayload struct {
	Operator string          `json:"operator"`
	Sequence uint64          `json:"sequence"`
	IssuedAt time.Time       `json:"issued_at"`
	Devices  []ShippedDevice `json:"devices"`
}

type jwsFlattened struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// signMetadata makes the signed file for operator's devices.
func signMetadata(pkiDir string, p signedPayload) ([]byte, error) {
	cert, key, err := loadCA(pkiDir, metadataSignerCertFile, metadataSignerKeyFile)
	if err != nil {
		return nil, err
	}
	ek, ok := key.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("vendorpki: the metadata signer key must be ECDSA P-256")
	}
	if time.Now().After(cert.NotAfter) {
		return nil, fmt.Errorf("vendorpki: the metadata signer expired %s; renew it (vendorca metadata-signer -renew)", cert.NotAfter.Format(time.DateOnly))
	}
	header, err := json.Marshal(map[string]any{"alg": "ES256", "typ": signedMetadataType,
		"x5c": []string{base64.StdEncoding.EncodeToString(cert.Raw)}})
	if err != nil {
		return nil, err
	}
	payload, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	b64 := base64.RawURLEncoding
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, ek, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	out, err := json.MarshalIndent(jwsFlattened{Protected: b64.EncodeToString(header), Payload: b64.EncodeToString(payload),
		Signature: b64.EncodeToString(sig)}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// readSignedMetadata reads the payload of a signed file this vendor wrote
// earlier (to merge a new shipment into it). The signature isn't
// re-checked: the vendor rewrites the whole list, signing it afresh.
func readSignedMetadata(data []byte) (*signedPayload, error) {
	var jws jwsFlattened
	if err := strictJSON(data, &jws); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(jws.Payload)
	if err != nil {
		return nil, errors.New("payload is not base64url")
	}
	var p signedPayload
	if err := strictJSON(raw, &p); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	return &p, nil
}

func isSignedMetadata(data []byte) bool {
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) != nil {
		return false
	}
	_, ok := probe["payload"]
	return ok
}

func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func readSequences(pkiDir string) (map[string]uint64, error) {
	seqs := map[string]uint64{}
	data, err := os.ReadFile(filepath.Join(pkiDir, metadataSequencesFile))
	if errors.Is(err, os.ErrNotExist) {
		return seqs, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vendorpki: read %s: %w", metadataSequencesFile, err)
	}
	if err := json.Unmarshal(data, &seqs); err != nil {
		return nil, fmt.Errorf("vendorpki: parse %s: %w", metadataSequencesFile, err)
	}
	return seqs, nil
}

func writeSequences(pkiDir string, seqs map[string]uint64) error {
	data, err := json.MarshalIndent(seqs, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(pkiDir, metadataSequencesFile), append(data, '\n'), 0o644)
}
