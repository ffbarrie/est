package vendorpki

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// checkSigned verifies a signed metadata file independently of estd: the
// JWS signature with the x5c certificate, which must be a document signer
// under the PKI's root. It returns the payload.
func checkSigned(t *testing.T, pki, path string) signedPayload {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var jws jwsFlattened
	if err := json.Unmarshal(data, &jws); err != nil {
		t.Fatalf("not a JWS: %v\n%s", err, data)
	}
	b64 := base64.RawURLEncoding
	hdrJSON, _ := b64.DecodeString(jws.Protected)
	var hdr struct {
		Alg, Typ string
		X5C      []string
	}
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil || hdr.Alg != "ES256" || hdr.Typ != signedMetadataType || len(hdr.X5C) != 1 {
		t.Fatalf("header %s: %v", hdrJSON, err)
	}
	der, _ := base64.StdEncoding.DecodeString(hdr.X5C[0])
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	root := readRootCert(t, pki)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("signer doesn't chain to the root: %v", err)
	}
	if cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 0 ||
		len(cert.UnknownExtKeyUsage) != 1 || !cert.UnknownExtKeyUsage[0].Equal(oidDocumentSigning) {
		t.Fatalf("signer usages: CA %v KU %v EKU %v %v", cert.IsCA, cert.KeyUsage, cert.ExtKeyUsage, cert.UnknownExtKeyUsage)
	}
	sig, _ := b64.DecodeString(jws.Signature)
	digest := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	if len(sig) != 64 || !ecdsa.Verify(cert.PublicKey.(*ecdsa.PublicKey), digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("signature doesn't verify")
	}
	payloadJSON, _ := b64.DecodeString(jws.Payload)
	var p signedPayload
	if err := strictJSON(payloadJSON, &p); err != nil {
		t.Fatalf("payload: %v", err)
	}
	return p
}

func readRootCert(t *testing.T, pki string) *x509.Certificate {
	t.Helper()
	c, _, err := loadCA(pki, rootCertFile, rootKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func serialsOf(p signedPayload) string {
	var s []string
	for _, d := range p.Devices {
		s = append(s, d.SerialNumber)
	}
	return strings.Join(s, ",")
}

func TestInit_MetadataSigner(t *testing.T) {
	pki := initPKI(t)
	signer, err := MetadataSigner(pki)
	if err != nil || signer == nil {
		t.Fatalf("MetadataSigner: %v %v", signer, err)
	}
	if !strings.Contains(signer.Subject.CommonName, "Metadata Signer") || signer.NotAfter.After(time.Now().Add(MetadataSignerValidity)) {
		t.Errorf("signer %s until %s", signer.Subject, signer.NotAfter)
	}
	if info, _ := os.Stat(filepath.Join(pki, metadataSignerKeyFile)); info.Mode().Perm() != 0o600 {
		t.Errorf("signer key mode %v", info.Mode().Perm())
	}
	if _, err := IssueMetadataSigner(pki, false); err == nil {
		t.Error("a second signer without renew was issued")
	}
}

func TestShip_Signed(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1", "AG-2", "AG-3", "AG-4")
	dir := t.TempDir()
	metaA, metaB := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")

	w, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"AG-2", "AG-1"}})
	if err != nil || !w.Signed || w.Sequence != 1 || w.Devices != 2 {
		t.Fatalf("first ship: %+v %v", w, err)
	}
	p := checkSigned(t, pki, metaA)
	if p.Operator != "casino-a" || p.Sequence != 1 || serialsOf(p) != "AG-1,AG-2" || p.Devices[0].EGMID != "ACM_AG-1" ||
		time.Since(p.IssuedAt) > time.Minute {
		t.Errorf("payload %+v", p)
	}

	// Every write for the operator gets the next sequence; others count apart.
	if w, err := Unship(pki, "casino-a", metaA, []string{"AG-1"}); err != nil || w.Sequence != 2 || w.Devices != 1 {
		t.Fatalf("unship: %+v %v", w, err)
	}
	if w, err := Ship(pki, ShipOptions{Operator: "casino-b", MetadataFile: metaB, Serials: []string{"AG-1"}}); err != nil || w.Sequence != 1 {
		t.Fatalf("ship to casino-b: %+v %v", w, err)
	}
	if w, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"AG-3"}}); err != nil || w.Sequence != 3 {
		t.Fatalf("third write for casino-a: %+v %v", w, err)
	}
	if p := checkSigned(t, pki, metaA); p.Sequence != 3 || serialsOf(p) != "AG-2,AG-3" {
		t.Errorf("casino-a now %+v", p)
	}
	seqs, _ := readSequences(pki)
	if seqs["casino-a"] != 3 || seqs["casino-b"] != 1 {
		t.Errorf("sequence ledger %v", seqs)
	}

	// The sequence stays above the file's even if the ledger is lost.
	if err := os.Remove(filepath.Join(pki, metadataSequencesFile)); err != nil {
		t.Fatal(err)
	}
	if w, err := Unship(pki, "casino-a", metaA, []string{"AG-3"}); err != nil || w.Sequence != 4 {
		t.Errorf("after losing the ledger: %+v %v", w, err)
	}

	// ...and above the ledger's if the operator's file is lost.
	if err := os.Remove(metaA); err != nil {
		t.Fatal(err)
	}
	if w, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: metaA, Serials: []string{"AG-3"}}); err != nil || w.Sequence != 5 {
		t.Errorf("after losing the file: %+v %v", w, err)
	}

	// Writing into another operator's file is refused.
	if _, err := Ship(pki, ShipOptions{Operator: "casino-c", MetadataFile: metaA, Serials: []string{"AG-4"}}); err == nil || !strings.Contains(err.Error(), `"casino-a"'s list`) {
		t.Errorf("ship into casino-a's file as casino-c: %v", err)
	}
}

func TestShip_UnsignedPKIThenSigner(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1", "AG-2")
	// A PKI from before signing: no signer.
	for _, f := range []string{metadataSignerCertFile, metadataSignerKeyFile} {
		if err := os.Remove(filepath.Join(pki, f)); err != nil {
			t.Fatal(err)
		}
	}
	meta := filepath.Join(t.TempDir(), "a.json")
	w, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"AG-1"}})
	if err != nil || w.Signed || w.Sequence != 0 {
		t.Fatalf("unsigned ship: %+v %v", w, err)
	}
	if data, _ := os.ReadFile(meta); isSignedMetadata(data) || !strings.Contains(string(data), `"devices"`) {
		t.Errorf("unsigned file: %s", data)
	}
	// Adding a signer: the next write merges the plain list and signs it.
	if _, err := IssueMetadataSigner(pki, false); err != nil {
		t.Fatal(err)
	}
	if w, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"AG-2"}}); err != nil || !w.Signed || w.Sequence != 1 {
		t.Fatalf("first signed ship: %+v %v", w, err)
	}
	if p := checkSigned(t, pki, meta); serialsOf(p) != "AG-1,AG-2" {
		t.Errorf("merged %+v", p)
	}
}

func TestMetadataSigner_Renew(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1")
	old, _ := MetadataSigner(pki)
	renewed, err := IssueMetadataSigner(pki, true)
	if err != nil || renewed.Equal(old) {
		t.Fatalf("renew: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pki, retiredSignersDir, "metadata-signer-"+old.SerialNumber.Text(16)+".crt")); err != nil {
		t.Errorf("old signer not archived: %v", err)
	}
	cur, _ := MetadataSigner(pki)
	if !cur.Equal(renewed) {
		t.Error("MetadataSigner isn't the renewed one")
	}
	meta := filepath.Join(t.TempDir(), "a.json")
	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"AG-1"}}); err != nil {
		t.Fatal(err)
	}
	checkSigned(t, pki, meta)
	data, _ := os.ReadFile(meta)
	if !strings.Contains(string(data), "protected") {
		t.Fatal("not signed")
	}
}

// TestMetadataSigner_NotPastRoot: the signer never outlives the root.
func TestMetadataSigner_NotPastRoot(t *testing.T) {
	pki := initPKI(t)
	root, rootKey, err := loadCA(pki, rootCertFile, rootKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	// The same root key, re-certified to expire in a year.
	short := *root
	short.NotAfter = time.Now().Add(365 * 24 * time.Hour)
	reissued, err := sign(&short, &short, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pki, rootCertFile), certPEM(reissued), 0o644); err != nil {
		t.Fatal(err)
	}
	signer, err := IssueMetadataSigner(pki, true)
	if err != nil {
		t.Fatal(err)
	}
	if signer.NotAfter.After(reissued.NotAfter) {
		t.Errorf("signer until %s, past the root's %s", signer.NotAfter, reissued.NotAfter)
	}
}

func TestShip_ExpiredSignerRefused(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1")
	// Replace the signer certificate with an expired one for the same key.
	_, key, err := loadCA(pki, metadataSignerCertFile, metadataSignerKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	root, rootKey, _ := loadCA(pki, rootCertFile, rootKeyFile)
	expired, err := sign(&x509.Certificate{Subject: pkix.Name{CommonName: "expired signer"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidDocumentSigning}}, root, key.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pki, metadataSignerCertFile), certPEM(expired), 0o644); err != nil {
		t.Fatal(err)
	}
	meta := filepath.Join(t.TempDir(), "a.json")
	if _, err := Ship(pki, ShipOptions{Operator: "casino-a", MetadataFile: meta, Serials: []string{"AG-1"}}); err == nil || !strings.Contains(err.Error(), "renew") {
		t.Errorf("expired signer: %v", err)
	}
	if _, err := os.Stat(meta); err == nil {
		t.Error("a file was written with an expired signer")
	}
}
