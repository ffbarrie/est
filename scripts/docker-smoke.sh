#!/usr/bin/env bash
# Smoke-tests the estd images with the dev setup from gen-dev-certs.sh, run
# exactly as its docker run hints say: the default image with the local CA,
# the openssl image with the openssl CA. For each, a simulated slot machine
# (cmd/egm) commissions, enrolls, renews, and re-bootstraps after a RAM
# clear, and the CRL must list the two superseded certificates.
#
#   scripts/docker-smoke.sh [DEFAULT_IMAGE] [OPENSSL_IMAGE]
#
# Defaults: estd:smoke and estd:smoke-openssl, e.g. built with
#   docker build -t estd:smoke . && docker build --target openssl -t estd:smoke-openssl .
# Needs Go, openssl and curl on the host. Publishes estd's ports on the
# host as EST_PORT (default 8443), CRL_PORT (8080) and OBSERVE_PORT (8090,
# localhost only); set them if those are taken, e.g.
#   EST_PORT=18443 CRL_PORT=18080 OBSERVE_PORT=18090 scripts/docker-smoke.sh
set -euo pipefail

EST_PORT=${EST_PORT:-8443}
CRL_PORT=${CRL_PORT:-8080}
OBSERVE_PORT=${OBSERVE_PORT:-8090}

DEFAULT_IMAGE=${1:-estd:smoke}
OPENSSL_IMAGE=${2:-estd:smoke-openssl}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'docker rm -f estd-smoke >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

go build -o "$WORK/egm" "$ROOT/cmd/egm"

egm() { # runs egm, printing only its first line (the outcome)
  "$WORK/egm" "$@" >"$WORK/egm.out" 2>&1 || { cat "$WORK/egm.out"; return 1; }
  head -1 "$WORK/egm.out"
}

run_case() { # name image config [extra docker args...]
  local name=$1 image=$2 config=$3; shift 3
  local dir="$WORK/$name"
  echo "=== $name: $image ($config)"
  "$ROOT/scripts/gen-dev-certs.sh" "$dir" >/dev/null 2>&1
  docker rm -f estd-smoke >/dev/null 2>&1 || true
  docker run -d --name estd-smoke -p "$EST_PORT:8443" -p "$CRL_PORT:8080" -p "127.0.0.1:$OBSERVE_PORT:8090" \
    --user "$(id -u):$(id -g)" \
    -v "$dir:/etc/estd:ro" \
    -v "$dir/data:/var/lib/estd:rw" \
    "$@" "$image" -config "/etc/estd/$config" >/dev/null
  for _ in $(seq 1 30); do
    curl -sf --cacert "$dir/server.crt" https://localhost:$EST_PORT/.well-known/est/cacerts -o /dev/null && break
    sleep 1
  done
  if ! curl -sf --cacert "$dir/server.crt" https://localhost:$EST_PORT/.well-known/est/cacerts -o /dev/null; then
    echo "estd didn't come up:"; docker logs estd-smoke; return 1
  fi
  local m="$dir/machines/AG-000123" fp
  fp=$(openssl x509 -in "$dir/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)
  egm cacerts -dir "$m" -server https://localhost:$EST_PORT -fingerprint "$fp"
  egm enroll -dir "$m"
  egm reenroll -dir "$m"
  egm ram-clear -dir "$m" -yes
  egm cacerts -dir "$m" -server https://localhost:$EST_PORT -fingerprint "$fp"
  egm enroll -dir "$m"
  local n=0
  for _ in $(seq 1 15); do # the CRL is rebuilt at most every 10 s
    curl -sf http://localhost:$CRL_PORT/crl -o "$WORK/crl.der" || true
    n=$(openssl crl -inform DER -in "$WORK/crl.der" -noout -text 2>/dev/null | grep -c "Serial Number" || true)
    [ "$n" = 2 ] && break
    sleep 1
  done
  curl -sf http://localhost:$OBSERVE_PORT/ -o /dev/null || { echo "no observation page"; return 1; }
  if [ "$n" != 2 ]; then echo "CRL lists $n certificates, want 2"; docker logs estd-smoke; return 1; fi
  echo "CRL lists the 2 superseded certificates; observation page up"
  docker rm -f estd-smoke >/dev/null
}

run_case local "$DEFAULT_IMAGE" config.json
run_case openssl "$OPENSSL_IMAGE" config-openssl.json -v "$WORK/openssl/openssl-ca:/var/lib/estd-ca:rw"
echo "OK"
