package estapi

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
)

// errNoPeerCertificate indicates the request arrived over TLS without a
// client certificate, which /simpleenroll and /simplereenroll require.
var errNoPeerCertificate = errors.New("estapi: no client certificate presented")

// peerCertificate returns the authenticated client certificate for r, or
// errNoPeerCertificate if none was presented. Presented certificates have
// already been chain-verified by the TLS layer (BuildTLSConfig sets
// ClientCAs and VerifyClientCertIfGiven), so its mere presence here means
// it is trusted.
func peerCertificate(r *http.Request) (*x509.Certificate, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, errNoPeerCertificate
	}
	return r.TLS.PeerCertificates[0], nil
}

// identitiesMatch reports whether csr requests the same identity as peer:
// the same subject attributes (every attribute type and value, as a
// multiset — CommonName, the device serialNumber bound in at bootstrap,
// and the OU, which is the GSA application-layer role a peer accepts or
// refuses a connection on), and an identical SAN set (DNSNames,
// IPAddresses, EmailAddresses and URIs). This is the deliberately simple
// v1 policy for operational clients on both /simpleenroll and
// /simplereenroll — anything else is rejected rather than partially
// honored. In particular a renewal can never change a certificate's role.
func identitiesMatch(peer *x509.Certificate, csr *x509.CertificateRequest) bool {
	if !slices.Equal(subjectAttrs(peer.Subject), subjectAttrs(csr.Subject)) {
		return false
	}
	return slices.Equal(
		sanSet(peer.DNSNames, peer.IPAddresses, peer.EmailAddresses, peer.URIs),
		sanSet(csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs))
}

// subjectAttrs returns a name's attributes as sorted "OID=value" strings,
// compared element by element (no joined string, so no separator to
// smuggle). Attribute order and encoding (PrintableString vs UTF8String)
// don't matter; types, values and how many of each do.
func subjectAttrs(n pkix.Name) []string {
	// A parsed name lists every attribute in Names, including types with
	// no pkix.Name field; a name built in code has only its fields.
	attrs := n.Names
	if len(attrs) == 0 {
		for _, rdn := range n.ToRDNSequence() {
			attrs = append(attrs, rdn...)
		}
	}
	out := make([]string, 0, len(attrs))
	for _, a := range attrs {
		out = append(out, a.Type.String()+"="+fmt.Sprint(a.Value))
	}
	sort.Strings(out)
	return out
}

// sanSet returns a certificate's/CSR's SAN entries, each tagged with its
// type, sorted so that comparison is order-insensitive. Duplicates are
// kept, so they count: {a, a} does not equal {a}.
//
// Compare the results with slices.Equal, element by element. Joining the
// entries into one string with a separator would be ambiguous: crypto/x509
// accepts control characters such as a newline inside a dNSName, so one
// crafted entry could render the same as two genuine ones (see
// TestIdentitiesMatch_SANEntriesNotConfusable).
func sanSet(dnsNames []string, ips []net.IP, emails []string, uris []*url.URL) []string {
	var items []string
	for _, d := range dnsNames {
		items = append(items, "dns:"+d)
	}
	for _, ip := range ips {
		items = append(items, "ip:"+ip.String())
	}
	for _, e := range emails {
		items = append(items, "email:"+e)
	}
	for _, u := range uris {
		items = append(items, "uri:"+u.String())
	}
	sort.Strings(items)
	return items
}
