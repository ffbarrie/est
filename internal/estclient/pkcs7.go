package estclient

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// decodeCertsOnly parses the degenerate ("certs-only") PKCS#7 SignedData
// that EST uses for /cacerts and enrollment responses (RFC 7030 §4.1.3,
// §4.2.3) and returns the certificates it carries.
//
// This is the device's own decoder: estd has one too (internal/pkcs7),
// but the device is a separate party and shares only the wire format
// with the server, not its code.
func decodeCertsOnly(der []byte) ([]*x509.Certificate, error) {
	oidSignedData := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	input := cryptobyte.String(der)

	var contentInfo, explicit, signedData, skip, certs cryptobyte.String
	var contentType asn1.ObjectIdentifier
	var version int64
	var hasCerts bool
	switch {
	case !input.ReadASN1(&contentInfo, casn1.SEQUENCE) || !input.Empty():
		return nil, errors.New("pkcs7: invalid ContentInfo")
	case !contentInfo.ReadASN1ObjectIdentifier(&contentType):
		return nil, errors.New("pkcs7: invalid contentType")
	case !contentType.Equal(oidSignedData):
		return nil, fmt.Errorf("pkcs7: content type %v is not signedData", contentType)
	case !contentInfo.ReadASN1(&explicit, casn1.Tag(0).ContextSpecific().Constructed()):
		return nil, errors.New("pkcs7: missing content")
	case !explicit.ReadASN1(&signedData, casn1.SEQUENCE):
		return nil, errors.New("pkcs7: invalid SignedData")
	case !signedData.ReadASN1Int64WithTag(&version, casn1.INTEGER):
		return nil, errors.New("pkcs7: invalid version")
	case !signedData.ReadASN1(&skip, casn1.SET): // digestAlgorithms
		return nil, errors.New("pkcs7: invalid digestAlgorithms")
	case !signedData.ReadASN1(&skip, casn1.SEQUENCE): // encapContentInfo
		return nil, errors.New("pkcs7: invalid encapContentInfo")
	case !signedData.ReadOptionalASN1(&certs, &hasCerts, casn1.Tag(0).ContextSpecific().Constructed()):
		return nil, errors.New("pkcs7: invalid certificates")
	case !hasCerts:
		return nil, errors.New("pkcs7: no certificates")
	}

	var out []*x509.Certificate
	for !certs.Empty() {
		var el cryptobyte.String
		if !certs.ReadASN1Element(&el, casn1.SEQUENCE) {
			return nil, errors.New("pkcs7: malformed certificate")
		}
		c, err := x509.ParseCertificate(el)
		if err != nil {
			return nil, fmt.Errorf("pkcs7: parse certificate: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("pkcs7: no certificates")
	}
	return out, nil
}
