package estapi

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	contentTypePKCS10    = "application/pkcs10"
	contentTypePKCS7Mime = "application/pkcs7-mime; smime-type=certs-only"
	contentTypeCSRAttrs  = "application/csrattrs"

	// maxCSRBodyBytes caps the base64-encoded request body EST clients may
	// send to /simpleenroll and /simplereenroll.
	maxCSRBodyBytes = 64 * 1024
)

// decodeCSRBody reads a base64-encoded, DER-encoded PKCS#10 CSR from an EST
// request body (Content-Type: application/pkcs10). Per RFC 8951 §3, the
// body is base64 [RFC4648] regardless of any Content-Transfer-Encoding
// header, so no such header is inspected here.
func decodeCSRBody(r *http.Request) (*x509.CertificateRequest, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxCSRBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	if len(body) > maxCSRBodyBytes {
		return nil, fmt.Errorf("request body exceeds %d bytes", maxCSRBodyBytes)
	}

	return decodeCSRBytes(body)
}

// decodeCSRBytes decodes a size-checked request body: base64 (whitespace
// allowed, RFC 8951) wrapping a DER PKCS#10 CSR. The bytes come straight
// from a client; FuzzDecodeCSRBytes exercises this path.
func decodeCSRBytes(body []byte) (*x509.CertificateRequest, error) {
	der, err := base64.StdEncoding.DecodeString(stripWhitespace(string(body)))
	if err != nil {
		return nil, fmt.Errorf("base64-decode request body: %w", err)
	}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	return csr, nil
}

func stripWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// writePKCS7Response writes der as a base64-encoded application/pkcs7-mime
// response body, per RFC 7030's certs-only response format.
func writePKCS7Response(w http.ResponseWriter, der []byte) {
	writeBase64Response(w, contentTypePKCS7Mime, der)
}

// writeBase64Response writes der as a single line of base64 (RFC 4648 §4,
// no line breaks, no trailing newline) with the given content-type.
//
// RFC 8951 §3 makes the payload plain RFC 4648 base64 and retires
// Content-Transfer-Encoding (any value MUST be ignored, so none is sent).
// RFC 4648 §3.1 forbids line feeds unless the referring spec asks for
// them, and RFC 8951 §3.1 only asks receivers to tolerate whitespace —
// senders needn't add any. MIME-style 76-column CRLF wrapping (what this
// server used to send) broke strict decoders such as GNU `base64 -d`;
// unwrapped output is accepted by strict and tolerant clients alike.
func writeBase64Response(w http.ResponseWriter, contentType string, der []byte) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, base64.StdEncoding.EncodeToString(der))
}
