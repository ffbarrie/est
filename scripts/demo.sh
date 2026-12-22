#!/usr/bin/env bash
# A guided tour of EST (RFC 7030) with estd and a simulated slot machine.
#
# It builds the development build of estd and the egm simulator, generates
# a throwaway setup with gen-dev-certs.sh, starts estd on this machine and
# then plays a slot machine's life one step at a time: what is about to
# happen, which part of EST it is, and what to look for on the observation
# page. It waits for Enter before each step (Ctrl-C stops it at any time).
#
#   scripts/demo.sh [-dir DIR] [-backend local|openssl] [-auto]
#
#   -dir      where to put the setup (default ./.demo; replaced each run)
#   -backend  estd's CA: local (default) or openssl (needs the openssl binary)
#   -auto     don't wait for Enter (for a quick run-through, and CI)
#
# Ports, all on 127.0.0.1: EST_PORT (default 8443), CRL_PORT (8080) and
# OBSERVE_PORT (8090); set them if those are taken.
#
# Needs Go, openssl and curl. Nothing runs in Docker; estd stops when the
# tour ends.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DIR=$ROOT/.demo
BACKEND=local
AUTO=${DEMO_AUTO:-}
while [ $# -gt 0 ]; do
  case $1 in
    -dir) DIR=$2; shift 2 ;;
    -backend) BACKEND=$2; shift 2 ;;
    -auto) AUTO=1; shift ;;
    -h|-help|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "demo: unknown option $1 (try -help)" >&2; exit 2 ;;
  esac
done
case $BACKEND in local|openssl) ;; *) echo "demo: -backend is local or openssl" >&2; exit 2 ;; esac
# Without a terminal to press Enter in (e.g. run from a script), don't pause.
if [ -z "$AUTO" ] && ! { : </dev/tty; } 2>/dev/null; then AUTO=1; fi
EST_PORT=${EST_PORT:-8443}
CRL_PORT=${CRL_PORT:-8080}
OBSERVE_PORT=${OBSERVE_PORT:-8090}
DIR=$(mkdir -p "$DIR" && cd "$DIR" && pwd)
BIN=$DIR/bin
SERVER=https://localhost:$EST_PORT
PAGE=http://127.0.0.1:$OBSERVE_PORT
M=$DIR/machines/AG-000123        # shipped to this casino
STRAY=$DIR/machines/AG-999999    # a genuine Acme machine, shipped elsewhere

if [ -t 1 ]; then B=$'\e[1m'; D=$'\e[2m'; C=$'\e[36m'; Y=$'\e[33m'; R=$'\e[0m'; else B=; D=; C=; Y=; R=; fi
ESTD_PID=
cleanup() { [ -n "$ESTD_PID" ] && kill "$ESTD_PID" 2>/dev/null && wait "$ESTD_PID" 2>/dev/null; true; }
trap cleanup EXIT

STEP=0
step() { # title, then the explanation on stdin
  STEP=$((STEP + 1))
  echo
  echo "${B}${C}── $STEP. $1 ──${R}"
  cat
  if [ -z "$AUTO" ]; then read -r -p "${D}Enter to run it…${R}" _ </dev/tty; fi
}
look() { echo "${Y}On the page:${R} $*"; }
run() { # shows and runs a command; a refusal is part of the story, not an error
  local shown="" a
  for a in "$@"; do case $a in *" "*) shown+="\"$a\" " ;; *) shown+="$a " ;; esac; done
  echo "${D}\$ ${shown% }${R}" | sed -e "s#$BIN/##g" -e "s#$DIR/##g"
  set +e; "$@" >"$DIR/last.out" 2>&1; local rc=$?; set -e
  sed 's/^/    /' "$DIR/last.out"
  [ "$rc" = 0 ] || echo "    ${D}(exit $rc)${R}"
  return 0
}
want() { # the outcome the step promised, in the last command's output
  grep -q -- "$1" "$DIR/last.out" && return 0
  echo "demo: step $STEP didn't turn out as described: expected \"$1\" (estd's log: $DIR/estd.log)" >&2
  exit 1
}
egm() { run "$BIN/egm" "$@"; }
estdc() { run "$BIN/estd" "$@" -url "$PAGE"; }
crl() { # what the published CRL lists now
  echo "${D}\$ curl http://localhost:$CRL_PORT/crl | openssl crl -inform DER -noout -text${R}"
  sleep 1
  curl -s "http://localhost:$CRL_PORT/crl" | openssl crl -inform DER -noout -text 2>/dev/null |
    grep -A1 "Serial Number" | grep -v "^--" | paste - - | sed 's/^ */    revoked /; s/ \{2,\}/ /g' >"$DIR/last.out" || true
  cat "$DIR/last.out"
}
approve_held() { # approves the one request waiting for AG-000123, with a reason
  local key
  key=$("$BIN/estd" approve -config "$DIR/estd.json" -list 2>/dev/null | awk '$1 == "key:" { print substr($2, 1, 16); exit }' || true)
  if [ -z "$key" ]; then echo "    (no request is waiting)"; return; fi
  run "$BIN/estd" approve -config "$DIR/estd.json" -device acme/AG-000123 -key "$key" -by demo -comment "$1" -yes
  want "Approved until"
}

echo "${B}Setting up${R} in $DIR (estd's CA: $BACKEND) …"
rm -rf "$DIR" && mkdir -p "$BIN"
(cd "$ROOT" && go build -tags estddev -o "$BIN/estd" ./cmd/estd && go build -o "$BIN/egm" ./cmd/egm)
"$ROOT/scripts/gen-dev-certs.sh" "$DIR" >/dev/null 2>&1

# gen-dev-certs.sh writes paths for its Docker container; run it here
# instead, on localhost, with re-bootstraps held for operator approval.
src=config.json; [ "$BACKEND" = openssl ] && src=config-openssl.json
sed -e "s#/etc/estd/#$DIR/#g" -e "s#/var/lib/estd-ca#$DIR/openssl-ca#g" -e "s#/var/lib/estd#$DIR/data#g" \
    -e "s#0.0.0.0:8443#127.0.0.1:$EST_PORT#" -e "s#0.0.0.0:8080#127.0.0.1:$CRL_PORT#" \
    -e "s#0.0.0.0:8090#127.0.0.1:$OBSERVE_PORT#" -e "s#http://localhost:8080#http://localhost:$CRL_PORT#" \
    -e 's#"identity_profile": "gsa-g2s",#"identity_profile": "gsa-g2s", "require_approval": "rebootstrap",#' \
    -e 's#"operator_id": "dev-casino",#"operator_id": "dev-casino", "approval": {"retry_after": "2s"},#' \
    "$DIR/$src" >"$DIR/estd.json"
sed -i.bak "s#^dir *= *.*#dir             = $DIR/openssl-ca#" "$DIR/openssl-ca/openssl.cnf" && rm -f "$DIR/openssl-ca/openssl.cnf.bak"

"$BIN/estd" -config "$DIR/estd.json" >"$DIR/estd.log" 2>&1 &
ESTD_PID=$!
for _ in $(seq 1 30); do curl -sf "$PAGE/" -o /dev/null && break; sleep 0.5; done
if ! curl -sf "$PAGE/" -o /dev/null; then echo "estd didn't start:"; cat "$DIR/estd.log"; exit 1; fi
FP=$(openssl x509 -in "$DIR/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)

cat <<EOF

estd is running (log: ${DIR#$ROOT/}/estd.log). ${B}Open $PAGE${R} in a browser and keep it beside
this terminal: every step below appears there as a request, with each check estd made.
(Or, in another terminal: ${DIR#$ROOT/}/bin/estd watch -url $PAGE)

The cast: ${B}estd${R} is the casino's EST server and CA. ${B}Acme Gaming${R} built the slot machines
and gave each a factory certificate (an IDevID) at the factory, then shipped this casino a
signed list of the machines it sent. ${B}AG-000123${R} is one of them; ${B}AG-999999${R} is a real Acme
machine that went to another casino.
EOF

step "Commissioning: whom should the machine trust? (RFC 7030 §4.1.1)" <<EOF
A new machine has no idea which EST server is the casino's. It fetches the CA certificates
from /cacerts over a TLS connection it can't verify yet, then a technician confirms the CA's
fingerprint (here, passed with -fingerprint). Only then does the machine store it as its trust
anchor; from now on it talks only to a server that proves itself with that CA.
EOF
egm cacerts -dir "$M" -server "$SERVER" -fingerprint "$FP"; want "Commissioned"
look "a GET /cacerts with no client certificate, answered 200."

step "A genuine machine that isn't ours (vendor bootstrap)" <<EOF
AG-999999 has a real Acme factory certificate, so its TLS handshake succeeds. But estd only
enrolls machines the vendor said it shipped to this casino.
EOF
egm cacerts -dir "$STRAY" -server "$SERVER" -fingerprint "$FP" >/dev/null
egm enroll -dir "$STRAY"; want "HTTP 403"
look "POST /simpleenroll answered 403: the factory chain verifies, then the device isn't in Acme's list."

step "Bootstrap: factory identity in, casino identity out (§4.2.1)" <<EOF
AG-000123 makes a new key, puts its identity in a CSR and authenticates with its factory
certificate. estd checks the factory chain, the vendor's signed list, the factory CRL and the
CSR's subject, then issues the casino's certificate (an LDevID): CN = its EGM ID, OU = G2S_egm.
EOF
egm enroll -dir "$M"; want "Enrolled:"
look "the ladder of checks under POST /simpleenroll, each with a ✓, and the certificates on the right."

step "Renewal (§4.2.2)" <<EOF
Before its certificate expires, the machine renews with /simplereenroll, authenticating with
the casino certificate it has now, and always with a new key. estd checks that it asks for
exactly the same identity.
EOF
egm reenroll -dir "$M"; want "Renewed:"
look "POST /simplereenroll: authenticated by the operational certificate, no vendor checks."

step "The CA is down: a refusal with Retry-After" <<EOF
What does the machine do when the server can't help? This forces one 503 with Retry-After on
the next renewal (development build only). The machine keeps its current certificate and key.
EOF
estdc fail add -action status -status 503 -message "CA maintenance" -retry-after 2m -endpoint simplereenroll -times 1
egm reenroll -dir "$M"; want "HTTP 503"
egm status -dir "$M"; want "operator identity: SERIALNUMBER=AG-000123"
echo "${D}… and the next renewal goes through:${R}"
egm reenroll -dir "$M"; want "Renewed:"
look "a ✗ forced failure step naming the rule, then a normal renewal."

step "The answer is lost after the certificate was issued" <<EOF
The worst moment to lose a connection: estd has issued and stored the new certificate, but the
machine never hears back. Its new key is still waiting, so it simply asks again.
EOF
estdc fail add -action drop_after -endpoint simplereenroll -times 1
egm reenroll -dir "$M"; want "exit\|EOF\|reset"
echo "${D}… the retry:${R}"
egm reenroll -dir "$M"; want "Renewed:"
look "a request handled, then \"connection dropped\", then a second renewal."

step "RAM clear: the machine forgets everything but its factory identity" <<EOF
A RAM clear wipes the casino trust and certificate. The machine must commission and bootstrap
again, and estd treats a second bootstrap of the same machine as suspicious: this casino holds
it until an operator approves (RFC 7030 §4.2.3: 202 Accepted with Retry-After). When it goes
through, estd revokes the machine's earlier certificates, so a copy of the old one is useless.
EOF
egm ram-clear -dir "$M" -yes
egm cacerts -dir "$M" -server "$SERVER" -fingerprint "$FP"
egm enroll -dir "$M"; want "pending approval"
look "POST /simpleenroll answered 202: held for approval."
echo "${D}The operator approves exactly this machine and key:${R}"
run "$BIN/estd" approve -config "$DIR/estd.json" -list
approve_held "RAM clear, checked on the floor"
echo "${D}The machine asks again, as Retry-After says (-wait keeps asking for up to 30s):${R}"
egm enroll -dir "$M" -wait 30s; want "Enrolled:"
look "the re-bootstrap, then \"revoke earlier\" for the old certificates."
crl; want "revoked"

step "A year later: the certificate expired before it was renewed" <<EOF
Certificates here last a year. This moves estd's clock 400 days ahead (development build only).
The machine's certificate is now expired in estd's eyes, so estd refuses it at the TLS
handshake, before any EST request exists. The machine (whose own clock we move with -clock)
sees why, and recovers the only way it can: bootstrapping again with its factory identity.
EOF
estdc clock -advance 400d; want "offset 400d"
egm reenroll -dir "$M"; want "expired certificate"
egm -clock 400d status -dir "$M"; want "(EXPIRED)"
egm ram-clear -dir "$M" -yes
egm -clock 400d cacerts -dir "$M" -server "$SERVER" -fingerprint "$FP"
egm -clock 400d enroll -dir "$M"; want "pending approval"
approve_held "certificate expired, machine checked on the floor"
egm -clock 400d enroll -dir "$M" -wait 30s; want "Enrolled:"
look "no request for the refused renewal (it never got past TLS; estd's log says why), the CLOCK badge, then the bootstrap."
estdc clock -reset; want "the real time"

step "Clean slate: reset the machine (development build only)" <<EOF
To try a first bootstrap again, estd can forget a device entirely: certificates, revocations,
approvals. The machine stays on Acme's list, so it bootstraps as if new, with no approval.
EOF
estdc reset -device AG-000123 -yes; want "Removed for acme/AG-000123"
egm ram-clear -dir "$M" -yes
egm cacerts -dir "$M" -server "$SERVER" -fingerprint "$FP"
egm enroll -dir "$M"; want "Enrolled:"
look "\"earlier certificates: none: a first bootstrap\"."

cat <<EOF

${B}That's the tour.${R} estd stops now; the setup stays in ${DIR#$ROOT/} (run again to start over).
To try things yourself, start estd again and drive the machine by hand:
  ${DIR#$ROOT/}/bin/estd -config ${DIR#$ROOT/}/estd.json
  ${DIR#$ROOT/}/bin/egm status -dir ${M#$ROOT/}
The README explains each part: README.md#development-build-forcing-failures-resetting-devices-moving-the-clock
EOF
