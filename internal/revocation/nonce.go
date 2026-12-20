package revocation

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// OCSP nonces (RFC 6960 §4.4.1, RFC 8954): a client may put a random nonce
// in its request; the responder echoes it in the signed response, so the
// client knows the answer is fresh rather than replayed. GSA Network &
// Security Specification v2.1 calls nonces highly recommended and lets
// EGMs be configured to reject responses without a matching one.
//
// x/crypto/ocsp neither returns request extensions nor writes response
// extensions, so this file does both with cryptobyte.

// oidOCSPNonce is id-pkix-ocsp-nonce.
var oidOCSPNonce = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}

// maxNonceLength is RFC 8954 §2.1's limit: a request whose nonce is empty
// or longer than 32 octets is rejected as malformed.
const maxNonceLength = 32

var errMalformedNonce = errors.New("revocation: malformed OCSP nonce")

// requestNonce returns the nonce extension of a DER OCSP request, exactly as
// sent (extnValue: a DER OCTET STRING of 1-32 octets), or nil if it has
// none. A nonce that breaks RFC 8954's rules, or a second one, is
// errMalformedNonce; so is a request this parser can't read.
//
//	OCSPRequest ::= SEQUENCE { tbsRequest TBSRequest, optionalSignature [0] EXPLICIT ... OPTIONAL }
//	TBSRequest  ::= SEQUENCE { version [0] EXPLICIT ... DEFAULT v1, requestorName [1] EXPLICIT ... OPTIONAL,
//	                           requestList SEQUENCE OF Request, requestExtensions [2] EXPLICIT Extensions OPTIONAL }
func requestNonce(der []byte) ([]byte, error) {
	input := cryptobyte.String(der)
	var req, tbs cryptobyte.String
	if !input.ReadASN1(&req, cbasn1.SEQUENCE) || !req.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		return nil, errMalformedNonce
	}
	if !tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.SkipOptionalASN1(cbasn1.Tag(1).Constructed().ContextSpecific()) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) {
		return nil, errMalformedNonce
	}
	var exts cryptobyte.String
	var present bool
	if !tbs.ReadOptionalASN1(&exts, &present, cbasn1.Tag(2).Constructed().ContextSpecific()) || !tbs.Empty() {
		return nil, errMalformedNonce
	}
	if !present {
		return nil, nil
	}
	var list cryptobyte.String
	if !exts.ReadASN1(&list, cbasn1.SEQUENCE) || !exts.Empty() {
		return nil, errMalformedNonce
	}
	var nonce []byte
	for !list.Empty() {
		var ext cryptobyte.String
		var id asn1.ObjectIdentifier
		var value []byte
		if !list.ReadASN1(&ext, cbasn1.SEQUENCE) || !ext.ReadASN1ObjectIdentifier(&id) ||
			!ext.SkipOptionalASN1(cbasn1.BOOLEAN) || !ext.ReadASN1Bytes(&value, cbasn1.OCTET_STRING) || !ext.Empty() {
			return nil, errMalformedNonce
		}
		if !id.Equal(oidOCSPNonce) {
			continue // other request extensions are ignored
		}
		if nonce != nil {
			return nil, errMalformedNonce // two nonces
		}
		inner := cryptobyte.String(value)
		var n cryptobyte.String
		if !inner.ReadASN1(&n, cbasn1.OCTET_STRING) || !inner.Empty() || len(n) == 0 || len(n) > maxNonceLength {
			return nil, errMalformedNonce
		}
		nonce = value
	}
	return nonce, nil
}

// addResponseNonce returns respDER — a successful OCSP response just signed
// by signer with alg — with the nonce added to its responseExtensions and
// signed again the same way.
//
//	OCSPResponse      ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0] EXPLICIT SEQUENCE {
//	                                   responseType OID, response OCTET STRING } }
//	BasicOCSPResponse ::= SEQUENCE { tbsResponseData ResponseData, signatureAlgorithm AlgorithmIdentifier,
//	                                 signature BIT STRING, certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
//	ResponseData      ::= SEQUENCE { version [0] EXPLICIT DEFAULT v1, responderID, producedAt, responses,
//	                                 responseExtensions [1] EXPLICIT Extensions OPTIONAL }
func addResponseNonce(respDER, nonce []byte, signer crypto.Signer, alg x509.SignatureAlgorithm) ([]byte, error) {
	input := cryptobyte.String(respDER)
	var outer, rb, basicDER, basic, tbs, sigAlg cryptobyte.String
	var status int
	var respType asn1.ObjectIdentifier
	if !input.ReadASN1(&outer, cbasn1.SEQUENCE) || !input.Empty() ||
		!outer.ReadASN1Enum(&status) ||
		!outer.ReadASN1(&rb, cbasn1.Tag(0).Constructed().ContextSpecific()) || !outer.Empty() ||
		!rb.ReadASN1(&rb, cbasn1.SEQUENCE) ||
		!rb.ReadASN1ObjectIdentifier(&respType) ||
		!rb.ReadASN1(&basicDER, cbasn1.OCTET_STRING) || !rb.Empty() ||
		!basicDER.ReadASN1(&basic, cbasn1.SEQUENCE) || !basicDER.Empty() ||
		!basic.ReadASN1(&tbs, cbasn1.SEQUENCE) ||
		!basic.ReadASN1Element(&sigAlg, cbasn1.SEQUENCE) ||
		!basic.SkipASN1(cbasn1.BIT_STRING) {
		return nil, errors.New("revocation: unexpected OCSP response structure")
	}
	// Walk ResponseData to its end: version [0]? responderID ([1] byName or
	// [2] byKey), producedAt, responses; anything after that would already
	// be responseExtensions.
	rest := tbs
	if !rest.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, errors.New("revocation: unexpected OCSP response structure")
	}
	var responderID cryptobyte.String
	var idTag cbasn1.Tag
	if !rest.ReadAnyASN1(&responderID, &idTag) ||
		(idTag != cbasn1.Tag(1).Constructed().ContextSpecific() && idTag != cbasn1.Tag(2).Constructed().ContextSpecific()) ||
		!rest.SkipASN1(cbasn1.GeneralizedTime) || !rest.SkipASN1(cbasn1.SEQUENCE) {
		return nil, errors.New("revocation: unexpected OCSP response structure")
	}
	if !rest.Empty() {
		return nil, errors.New("revocation: OCSP response already has extensions")
	}
	certs := []byte(basic) // [0] certs, if any, unchanged

	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(tbs)
		b.AddASN1(cbasn1.Tag(1).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidOCSPNonce)
					b.AddASN1OctetString(nonce)
				})
			})
		})
	})
	newTBS, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	sig, err := signTBS(signer, alg, newTBS)
	if err != nil {
		return nil, err
	}

	var nb cryptobyte.Builder
	nb.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Enum(int64(status))
		b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(respType)
				b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddBytes(newTBS)
						b.AddBytes(sigAlg)
						b.AddASN1BitString(sig)
						b.AddBytes(certs)
					})
				})
			})
		})
	})
	return nb.Bytes()
}

// signTBS signs data the way x/crypto/ocsp does for alg.
func signTBS(signer crypto.Signer, alg x509.SignatureAlgorithm, data []byte) ([]byte, error) {
	var h crypto.Hash
	switch alg {
	case x509.SHA1WithRSA:
		h = crypto.SHA1
	case x509.SHA256WithRSA, x509.ECDSAWithSHA256:
		h = crypto.SHA256
	default:
		return nil, fmt.Errorf("revocation: can't add a nonce to an OCSP response signed with %v", alg)
	}
	d := h.New()
	d.Write(data)
	return signer.Sign(rand.Reader, d.Sum(nil), h)
}
