package devices

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Signed vendor metadata.
//
// A vendor can sign the metadata it ships as a JSON Web Signature (RFC
// 7515, flattened JSON serialization) — one file, so an atomic replace
// never pairs a new list with an old signature:
//
//	{"protected": "<base64url header>", "payload": "<base64url payload>", "signature": "<base64url>"}
//
// The protected header names the algorithm and carries the signer's
// certificate chain, leaf first (x5c, standard base64 DER):
//
//	{"alg": "ES256", "typ": "device-metadata+jws", "x5c": ["MIIB...", ...]}
//
// The payload is the device list plus what makes it this operator's
// current list:
//
//	{"operator": "dev-casino", "sequence": 7, "issued_at": "2026-12-20T...Z", "devices": [...]}
//
// The signer must chain to one of the vendor's trust anchors (the roots
// that also anchor its factory certificates) and carry the document-signing
// extended key usage (RFC 9336) and no TLS one, so a device's factory key —
// which chains to the same root — can never sign a list. The operator must
// be the one estd is configured as; the sequence lets estd refuse an older
// list put back in place (see SequenceStore).

// OIDDocumentSigning is id-kp-documentSigning (RFC 9336), required in the
// signer's extended key usage.
var OIDDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}

// SignedMetadataType is the "typ" of a signed metadata file's header.
const SignedMetadataType = "device-metadata+jws"

// Limits for signed files, well above real use.
const (
	maxSignedMetadataSize = 32 << 20
	maxX5C                = 4
	maxClockSkew          = 5 * time.Minute
)

// SignedMetadata is a verified signed metadata file.
type SignedMetadata struct {
	Operator string
	Sequence uint64
	IssuedAt time.Time
	Devices  []Device
	// Digest is the hex SHA-256 of the signed payload: a list with the
	// same sequence must have the same digest.
	Digest string
	// Signer is the verified signing certificate.
	Signer *x509.Certificate
}

type jwsFlattened struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type jwsHeader struct {
	Alg string   `json:"alg"`
	Typ string   `json:"typ,omitempty"`
	X5C []string `json:"x5c"`
}

type signedPayload struct {
	Operator string    `json:"operator"`
	Sequence uint64    `json:"sequence"`
	IssuedAt time.Time `json:"issued_at"`
	Devices  []Device  `json:"devices"`
}

// isSigned reports whether a metadata file is a JWS rather than a plain
// device list (whose only member is "devices").
func isSigned(data []byte) bool {
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) != nil {
		return false
	}
	_, ok := probe["payload"]
	return ok
}

// VerifySignedMetadata checks a signed metadata file: the JWS signature,
// the signer's chain to anchors and its key usages, all valid at now, then
// the payload's form and that it is for operator. It does not check the
// sequence against earlier lists (the registry does, with its store) or
// the devices (parseMetadata's rules, applied by the registry).
func VerifySignedMetadata(data []byte, anchors []*x509.Certificate, operator string, now time.Time) (*SignedMetadata, error) {
	if len(data) > maxSignedMetadataSize {
		return nil, errors.New("signed metadata: file too large")
	}
	if len(anchors) == 0 {
		return nil, errors.New("signed metadata: no trust anchors to verify against")
	}
	var jws jwsFlattened
	if err := strictUnmarshal(data, &jws); err != nil {
		return nil, fmt.Errorf("signed metadata: %w", err)
	}
	b64 := base64.RawURLEncoding.Strict()
	headerJSON, err := b64.DecodeString(jws.Protected)
	if err != nil {
		return nil, errors.New("signed metadata: protected header is not base64url")
	}
	payloadJSON, err := b64.DecodeString(jws.Payload)
	if err != nil {
		return nil, errors.New("signed metadata: payload is not base64url")
	}
	sig, err := b64.DecodeString(jws.Signature)
	if err != nil {
		return nil, errors.New("signed metadata: signature is not base64url")
	}
	var hdr jwsHeader
	if err := strictUnmarshal(headerJSON, &hdr); err != nil {
		return nil, fmt.Errorf("signed metadata: header: %w", err)
	}
	if hdr.Typ != "" && hdr.Typ != SignedMetadataType {
		return nil, fmt.Errorf("signed metadata: header typ %q, want %q", hdr.Typ, SignedMetadataType)
	}

	signer, err := verifySigner(hdr.X5C, anchors, now)
	if err != nil {
		return nil, fmt.Errorf("signed metadata: signer: %w", err)
	}
	signingInput := []byte(jws.Protected + "." + jws.Payload)
	if err := verifyJWSSignature(hdr.Alg, signer.PublicKey, signingInput, sig); err != nil {
		return nil, fmt.Errorf("signed metadata: %w", err)
	}

	var p signedPayload
	if err := strictUnmarshal(payloadJSON, &p); err != nil {
		return nil, fmt.Errorf("signed metadata: payload: %w", err)
	}
	switch {
	case p.Operator == "":
		return nil, errors.New("signed metadata: payload names no operator")
	case p.Operator != operator:
		return nil, fmt.Errorf("signed metadata: the list is for operator %q, not %q", p.Operator, operator)
	case p.Sequence == 0:
		return nil, errors.New("signed metadata: payload has no sequence (must be 1 or more)")
	case p.IssuedAt.IsZero():
		return nil, errors.New("signed metadata: payload has no issued_at")
	case p.IssuedAt.After(now.Add(maxClockSkew)):
		return nil, fmt.Errorf("signed metadata: issued_at %s is in the future", p.IssuedAt.Format(time.RFC3339))
	case p.Devices == nil:
		return nil, errors.New("signed metadata: payload has no devices list")
	}
	sum := sha256.Sum256(payloadJSON)
	return &SignedMetadata{
		Operator: p.Operator, Sequence: p.Sequence, IssuedAt: p.IssuedAt, Devices: p.Devices,
		Digest: hex.EncodeToString(sum[:]), Signer: signer,
	}, nil
}

// verifySigner parses x5c and checks the leaf: chains to anchors at now,
// is not a CA, may sign (digitalSignature) and is for document signing
// only — no TLS usage, so no device or server key qualifies.
func verifySigner(x5c []string, anchors []*x509.Certificate, now time.Time) (*x509.Certificate, error) {
	if len(x5c) == 0 || len(x5c) > maxX5C {
		return nil, fmt.Errorf("x5c must hold 1 to %d certificates", maxX5C)
	}
	certs := make([]*x509.Certificate, len(x5c))
	for i, s := range x5c {
		der, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("x5c[%d] is not base64", i)
		}
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return nil, fmt.Errorf("x5c[%d]: %w", i, err)
		}
	}
	leaf := certs[0]
	if leaf.IsCA {
		return nil, errors.New("the signing certificate is a CA")
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("the signing certificate lacks the digitalSignature key usage")
	}
	docSigning := false
	for _, oid := range leaf.UnknownExtKeyUsage {
		if oid.Equal(OIDDocumentSigning) {
			docSigning = true
		}
	}
	if !docSigning {
		return nil, errors.New("the signing certificate lacks the documentSigning extended key usage (RFC 9336)")
	}
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageAny || eku == x509.ExtKeyUsageClientAuth || eku == x509.ExtKeyUsageServerAuth {
			return nil, errors.New("the signing certificate is also for TLS; a metadata signer must be for document signing only")
		}
	}
	roots := x509.NewCertPool()
	for _, a := range anchors {
		roots.AddCert(a)
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	// ExtKeyUsageAny: documentSigning is checked above; Go doesn't know it.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("does not chain to the vendor's trust anchors: %w", err)
	}
	return leaf, nil
}

// verifyJWSSignature checks a JWS signature (RFC 7518 §3) with an
// algorithm that must match the key: ES256/384/512 for P-256/384/521,
// RS256 or PS256 for RSA of at least 2048 bits.
func verifyJWSSignature(alg string, pub crypto.PublicKey, input, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var h crypto.Hash
		var curve elliptic.Curve
		switch alg {
		case "ES256":
			h, curve = crypto.SHA256, elliptic.P256()
		case "ES384":
			h, curve = crypto.SHA384, elliptic.P384()
		case "ES512":
			h, curve = crypto.SHA512, elliptic.P521()
		default:
			return fmt.Errorf("algorithm %q doesn't fit the signer's ECDSA key", alg)
		}
		if k.Curve != curve {
			return fmt.Errorf("algorithm %s doesn't fit the signer's %s key", alg, k.Curve.Params().Name)
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return errors.New("bad signature")
		}
		d := h.New()
		d.Write(input)
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(k, d.Sum(nil), r, s) {
			return errors.New("bad signature")
		}
		return nil
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return errors.New("the signer's RSA key is under 2048 bits")
		}
		sum := sha256.Sum256(input)
		var err error
		switch alg {
		case "RS256":
			err = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig)
		case "PS256":
			err = rsa.VerifyPSS(k, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		default:
			return fmt.Errorf("algorithm %q doesn't fit the signer's RSA key", alg)
		}
		if err != nil {
			return errors.New("bad signature")
		}
		return nil
	}
	return fmt.Errorf("unsupported signer key type %T", pub)
}

// strictUnmarshal decodes exactly one JSON value, refusing unknown fields
// and trailing data.
func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}
