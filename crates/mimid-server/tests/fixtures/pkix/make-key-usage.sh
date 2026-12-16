#!/bin/sh
# KeyUsage fixtures for provider PKIX/DANE path checks (bead mimid-t9ov).
# Run from this directory: sh make-key-usage.sh
#
# The root is ../tls/ca.pem (keyCertSign). The two intermediates are:
#   ku-int-no-cert-sign.pem  CA with critical KeyUsage digitalSignature only
#   ku-int-no-ku.pem         CA with no KeyUsage extension
# Each leaf is signed by its intermediate and has a KeyUsage without
# keyCertSign, EKU clientAuth, and SAN DNS:a.example. MIMI's CA rule must
# apply to the intermediate on the validated path and not to the leaf.
set -eu
cd "$(dirname "$0")"
days=36500
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

new_key() { # name
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$1" -keyout "$tmp/$1.key" -out "$tmp/$1.csr" 2>/dev/null
}

issue_ca() { # name serial key-usage-line
  name=$1; serial=$2; ku=$3
  new_key "$name"
  {
    echo "basicConstraints=critical,CA:true"
    if [ -n "$ku" ]; then echo "keyUsage=critical,$ku"; fi
    echo "subjectKeyIdentifier=hash"
    echo "authorityKeyIdentifier=keyid,issuer"
  } > "$tmp/$name.ext"
  openssl x509 -req -in "$tmp/$name.csr" -CA ../tls/ca.pem -CAkey ../tls/ca.key \
    -set_serial "$serial" -days "$days" -extfile "$tmp/$name.ext" \
    -out "$name.pem" 2>/dev/null
}

issue_leaf() { # name serial issuer-name issuer-key
  name=$1; serial=$2; issuer=$3; issuer_key=$4
  new_key "$name"
  cat > "$tmp/$name.ext" <<EOF
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:a.example
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  openssl x509 -req -in "$tmp/$name.csr" -CA "$issuer.pem" -CAkey "$issuer_key" \
    -set_serial "$serial" -days "$days" -extfile "$tmp/$name.ext" \
    -out "$name.pem" 2>/dev/null
}

issue_ca ku-int-no-cert-sign 2001 digitalSignature
issue_ca ku-int-no-ku 2002 ""
issue_leaf ku-leaf-no-cert-sign 2003 ku-int-no-cert-sign "$tmp/ku-int-no-cert-sign.key"
issue_leaf ku-leaf-no-ku 2004 ku-int-no-ku "$tmp/ku-int-no-ku.key"