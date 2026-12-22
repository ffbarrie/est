#!/usr/bin/env bash
# Generates a throwaway test CA, server cert, and client cert for local
# testing of estd (including the Docker image) — the same recipe used by
# hand for every manual end-to-end verification pass of this server.
#
# Usage: scripts/gen-dev-certs.sh [output-dir]
#   output-dir defaults to ./.devcerts (gitignored).
#
# Writes ca.{key,crt}, server.{key,crt}, client.{key,crt}, and a matching
# config.json (with store_dir under <output-dir>/data) into output-dir, plus
# a simulated vendor, two machines and an openssl-ca directory (see below).
# Requires openssl and Go (the vendor and machines are built with the repo's
# cmd/vendorca and cmd/egm).

set -euo pipefail

OUT_DIR="${1:-./.devcerts}"
mkdir -p "$OUT_DIR/data"
OUT_DIR="$(cd "$OUT_DIR" && pwd)" # absolute path, needed for config.json

echo "Generating dev certs in $OUT_DIR ..."

# Root CA — signs both the server cert and the client cert, and doubles as
# the issuing CA estd uses to sign certificates it enrolls.
# keyCertSign + cRLSign: the CA signs certificates and, with "revocation"
# configured, the CRL (estd refuses to start if cRLSign is missing).
openssl req -x509 -newkey rsa:3072 -nodes \
  -keyout "$OUT_DIR/ca.key" -out "$OUT_DIR/ca.crt" \
  -days 3650 -subj "/CN=estd Dev Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" 2>/dev/null

# Server TLS cert (SAN'd for localhost, since that's what dev clients connect to).
openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/server.key" -out "$OUT_DIR/server.csr" \
  -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$OUT_DIR/server.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/server.crt" -days 825 \
  -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1") 2>/dev/null
rm -f "$OUT_DIR/server.csr"

# Client cert for mTLS-authenticated /simpleenroll and /simplereenroll.
openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/client.key" -out "$OUT_DIR/client.csr" \
  -subj "/CN=dev-client.example.test" 2>/dev/null
openssl x509 -req -in "$OUT_DIR/client.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/client.crt" -days 365 2>/dev/null
rm -f "$OUT_DIR/client.csr"

# A simulated device manufacturer ("Acme Gaming") and its production line,
# built with the repo's own simulators (cmd/vendorca, cmd/egm) — the same
# flow a real vendor and machine would follow:
#   vendor-pki/acme/                two-tier factory CA (root + issuing CA);
#                                   the vendor's side, never mounted into estd's view
#   machines/AG-000123/factory/     a machine shipped to this operator
#   machines/AG-999999/factory/     a genuine Acme machine NOT shipped here
#   vendors/acme-root.crt           the vendor root, as delivered to the operator
#   vendors/acme-devices.json       Acme's device metadata for this operator (signed)
#   vendors/acme-crl.pem            Acme's CRL file for its factory certificates
# and a second manufacturer of generic devices ("Kiosk Co", cmd/device),
# whose devices aren't slot machines: estd's "generic" identity profile,
# CN = the device's serial:
#   vendor-pki/kiosk/, devices/K-000001/factory/,
#   vendors/kiosk-root.crt, vendors/kiosk-devices.json, vendors/kiosk-crl.pem
# Each machine generates its own key and CSR; the factory CA signs it with a
# strict serial check; the machine installs the chain. Requires Go.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS_DIR="$(mktemp -d)"
trap 'rm -rf "$TOOLS_DIR"' EXIT
(cd "$REPO_ROOT" && go build -o "$TOOLS_DIR/vendorca" ./cmd/vendorca && go build -o "$TOOLS_DIR/egm" ./cmd/egm &&
  go build -o "$TOOLS_DIR/device" ./cmd/device)
VENDORCA="$TOOLS_DIR/vendorca"
EGM="$TOOLS_DIR/egm"
DEVICE="$TOOLS_DIR/device"

mkdir -p "$OUT_DIR/vendors" "$OUT_DIR/machines"
# "ACM" is the dev vendor's GSA manufacturer ID; each machine's EGM ID is
# ACM_ plus its serial digits (a vendor may use any scheme after the prefix).
"$VENDORCA" init -dir "$OUT_DIR/vendor-pki/acme" -vendor "Acme Gaming" -gsa-id ACM >/dev/null
for serial in AG-000123 AG-999999; do
  egm_id="ACM_${serial#AG-}"
  "$EGM" factory-csr -dir "$OUT_DIR/machines/$serial" -serial "$serial" -egm-id "$egm_id" -out "$TOOLS_DIR/$serial.csr" >/dev/null
  "$VENDORCA" sign -dir "$OUT_DIR/vendor-pki/acme" -csr "$TOOLS_DIR/$serial.csr" -serial "$serial" -egm-id "$egm_id" \
    -cn "Phoenix 27" -out "$TOOLS_DIR/$serial-chain.pem" >/dev/null
  "$EGM" factory-install -dir "$OUT_DIR/machines/$serial" -chain "$TOOLS_DIR/$serial-chain.pem" \
    -root "$OUT_DIR/vendor-pki/acme/root.crt" >/dev/null
done
# The operator receives the vendor root out of band, and the metadata for
# the machines shipped to it. AG-999999 is never shipped here.
cp "$OUT_DIR/vendor-pki/acme/root.crt" "$OUT_DIR/vendors/acme-root.crt"
chmod 0644 "$OUT_DIR/vendors/acme-root.crt"
"$VENDORCA" ship -dir "$OUT_DIR/vendor-pki/acme" -operator dev-casino -out "$OUT_DIR/vendors/acme-devices.json" \
  -serial AG-000123 -model "Phoenix 27" -attr cabinet=upright >/dev/null

# Kiosk Co: no GSA manufacturer ID, no EGM IDs; its device asks for
# CN = its serial.
mkdir -p "$OUT_DIR/devices"
"$VENDORCA" init -dir "$OUT_DIR/vendor-pki/kiosk" -vendor "Kiosk Co" >/dev/null
"$DEVICE" factory-csr -dir "$OUT_DIR/devices/K-000001" -serial K-000001 -out "$TOOLS_DIR/K-000001.csr" >/dev/null
"$VENDORCA" sign -dir "$OUT_DIR/vendor-pki/kiosk" -csr "$TOOLS_DIR/K-000001.csr" -serial K-000001 \
  -cn "Cashier Kiosk" -out "$TOOLS_DIR/K-000001-chain.pem" >/dev/null
"$DEVICE" factory-install -dir "$OUT_DIR/devices/K-000001" -chain "$TOOLS_DIR/K-000001-chain.pem" \
  -root "$OUT_DIR/vendor-pki/kiosk/root.crt" >/dev/null
cp "$OUT_DIR/vendor-pki/kiosk/root.crt" "$OUT_DIR/vendors/kiosk-root.crt"
chmod 0644 "$OUT_DIR/vendors/kiosk-root.crt"
"$VENDORCA" ship -dir "$OUT_DIR/vendor-pki/kiosk" -operator dev-casino -out "$OUT_DIR/vendors/kiosk-devices.json" \
  -serial K-000001 -model "Cashier Kiosk" >/dev/null

# Each vendor also ships a CRL file for its factory certificates (nothing
# revoked yet; vendorca revoke + vendorca crl to change that).
"$VENDORCA" crl -dir "$OUT_DIR/vendor-pki/acme" -out "$OUT_DIR/vendors/acme-crl.pem" >/dev/null
"$VENDORCA" crl -dir "$OUT_DIR/vendor-pki/kiosk" -out "$OUT_DIR/vendors/kiosk-crl.pem" >/dev/null
chmod 0644 "$OUT_DIR/vendors/acme-crl.pem" "$OUT_DIR/vendors/kiosk-crl.pem"

# Both vendors sign the lists they ship to "dev-casino" (vendorca init
# creates the signer), and estd insists on it.
VENDORS_JSON='"operator_id": "dev-casino",
  "vendors": [
    {
      "id": "acme",
      "name": "Acme Gaming",
      "identity_profile": "gsa-g2s",
      "gsa_manufacturer_id": "ACM",
      "require_signed_metadata": true,
      "trust_anchor_files": ["/etc/estd/vendors/acme-root.crt"],
      "device_metadata_file": "/etc/estd/vendors/acme-devices.json",
      "crl_file": "/etc/estd/vendors/acme-crl.pem"
    },
    {
      "id": "kiosk",
      "name": "Kiosk Co",
      "require_signed_metadata": true,
      "trust_anchor_files": ["/etc/estd/vendors/kiosk-root.crt"],
      "device_metadata_file": "/etc/estd/vendors/kiosk-devices.json",
      "crl_file": "/etc/estd/vendors/kiosk-crl.pem"
    }
  ]'

cat > "$OUT_DIR/config.json" <<EOF
{
  "listen_addr": "0.0.0.0:8443",
  "server_cert_file": "/etc/estd/server.crt",
  "server_key_file": "/etc/estd/server.key",
  "client_ca_files": ["/etc/estd/ca.crt"],
  "ca_cert_file": "/etc/estd/ca.crt",
  "ca_key_file": "/etc/estd/ca.key",
  "issued_ext_key_usage": ["clientAuth", "serverAuth"],
  "store_dir": "/var/lib/estd",
  "cert_validity": "8760h",
  "revocation": {
    "listen_addr": "0.0.0.0:8080",
    "base_url": "http://localhost:8080",
    "ocsp_signature_algorithm": "sha1"
  },
  "observe": {
    "listen": "0.0.0.0:8090"
  },
  $VENDORS_JSON
}
EOF

# A second, throwaway openssl-ca(1) CA directory (index.txt/serial/newcerts),
# reusing the same root CA key/cert generated above, for testing
# "ca_backend": "openssl" (internal/ca/openssl) locally. The est_extensions
# shape here (copy_extensions=copy + a fixed extensions section) is the same
# one verified in internal/ca/openssl's tests and documented in
# openssl-ca.example.cnf at the repo root — see that file for why it's safe.
OPENSSL_CA_DIR="$OUT_DIR/openssl-ca"
mkdir -p "$OPENSSL_CA_DIR/newcerts"
touch "$OPENSSL_CA_DIR/index.txt"
echo "unique_subject = no" > "$OPENSSL_CA_DIR/index.txt.attr"
echo 1000 > "$OPENSSL_CA_DIR/serial"
echo 01 > "$OPENSSL_CA_DIR/crlnumber"
cp "$OUT_DIR/ca.crt" "$OPENSSL_CA_DIR/ca.crt"
cp "$OUT_DIR/ca.key" "$OPENSSL_CA_DIR/ca.key"

cat > "$OPENSSL_CA_DIR/openssl.cnf" <<EOF
[ca]
default_ca = est_ca

[est_ca]
# Where the CA directory is inside the container (mounted read-write
# there: openssl ca updates it). To run estd outside Docker, change it to
# $OPENSSL_CA_DIR.
dir             = /var/lib/estd-ca
database        = \$dir/index.txt
serial          = \$dir/serial
crlnumber       = \$dir/crlnumber
new_certs_dir   = \$dir/newcerts
certificate     = \$dir/ca.crt
private_key     = \$dir/ca.key
default_md      = sha256
default_days    = 365
policy          = est_policy
copy_extensions = copy
x509_extensions = est_extensions

[est_policy]
# The dev vendor's machines are GSA G2S EGMs ("identity_profile":
# "gsa-g2s"): CN=<EGM ID>, OU=G2S_egm, plus the device serialNumber; openssl
# drops fields its policy doesn't list, and GSA forbids the CA to change CN
# or OU. EGMs are TLS servers too (hosts call them), hence serverAuth.
commonName             = supplied
organizationalUnitName = optional
serialNumber           = optional

[est_extensions]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth, serverAuth
# Where relying parties check revocation: estd's revocation listener
# (config-openssl.json "revocation"). openssl builds these certificates, so
# the URLs are configured here rather than in estd.
crlDistributionPoints = URI:http://localhost:8080/crl
authorityInfoAccess = OCSP;URI:http://localhost:8080/ocsp
EOF

# A delegated OCSP responder for the openssl backend: estd never holds the
# CA key there, so OCSP responses are signed by this certificate, which the
# CA issues for that purpose only (EKU OCSPSigning). RSA, because the dev
# vendor's machines are GSA EGMs, which are only required to verify RSA/SHA-1
# OCSP responses (hence "ocsp_signature_algorithm": "sha1" in both configs).
openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/ocsp-responder.key" -out "$OUT_DIR/ocsp-responder.csr" \
  -subj "/CN=estd Dev OCSP Responder" 2>/dev/null
openssl x509 -req -in "$OUT_DIR/ocsp-responder.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/ocsp-responder.crt" -days 365 \
  -extfile <(printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=OCSPSigning\nnoCheck=ignored") 2>/dev/null
rm -f "$OUT_DIR/ocsp-responder.csr"

cat > "$OUT_DIR/config-openssl.json" <<EOF
{
  "listen_addr": "0.0.0.0:8443",
  "server_cert_file": "/etc/estd/server.crt",
  "server_key_file": "/etc/estd/server.key",
  "client_ca_files": ["/etc/estd/ca.crt"],
  "ca_cert_file": "/etc/estd/ca.crt",
  "store_dir": "/var/lib/estd",
  "cert_validity": "8760h",
  "ca_backend": "openssl",
  "openssl_ca": {
    "config_file": "/var/lib/estd-ca/openssl.cnf"
  },
  "revocation": {
    "listen_addr": "0.0.0.0:8080",
    "base_url": "http://localhost:8080",
    "ocsp_responder_cert_file": "/etc/estd/ocsp-responder.crt",
    "ocsp_responder_key_file": "/etc/estd/ocsp-responder.key",
    "ocsp_signature_algorithm": "sha1"
  },
  "observe": {
    "listen": "0.0.0.0:8090"
  },
  $VENDORS_JSON
}
EOF

echo "Done. Try it with Docker (default local, crypto/x509-based CA backend; port 8080 serves"
echo "the CRL and OCSP responder; port 8090, published to this machine only, the observation page)."
echo "--user runs estd as you, so it can read the private keys above (readable by you only) and"
echo "write $OUT_DIR/data:"
echo
echo "  docker run --rm --name estd -p 8443:8443 -p 8080:8080 -p 127.0.0.1:8090:8090 \\"
echo '    --user "$(id -u):$(id -g)" \'
echo "    -v $OUT_DIR:/etc/estd:ro \\"
echo "    -v $OUT_DIR/data:/var/lib/estd:rw \\"
echo "    ghcr.io/ffbarrie/est:develop"
echo
echo "...or with the openssl-backed CA (config-openssl.json + openssl-ca/, generated alongside"
echo "config.json above): the openssl image, the CA directory mounted read-write (openssl ca"
echo "updates it), and the other config file:"
echo
echo "  docker run --rm --name estd -p 8443:8443 -p 8080:8080 -p 127.0.0.1:8090:8090 \\"
echo '    --user "$(id -u):$(id -g)" \'
echo "    -v $OUT_DIR:/etc/estd:ro \\"
echo "    -v $OUT_DIR/data:/var/lib/estd:rw \\"
echo "    -v $OPENSSL_CA_DIR:/var/lib/estd-ca:rw \\"
echo "    ghcr.io/ffbarrie/est:develop-openssl -config /etc/estd/config-openssl.json"
echo
echo "To force failures, reset devices or move the clock (README), build the development image and run it in"
echo "place of ghcr.io/ffbarrie/est:develop:"
echo
echo "  docker build --build-arg BUILD_TAGS=estddev -t estd:dev ."
echo "  docker build --build-arg BUILD_TAGS=estddev --target openssl -t estd:dev-openssl ."
echo
echo "Then, from another terminal, either way:"
echo
echo "  curl --cacert $OUT_DIR/server.crt https://localhost:8443/.well-known/est/cacerts"
echo
echo "and watch every request at http://localhost:8090/, or in a terminal:"
echo
echo "  docker exec estd /usr/local/bin/estd watch"
