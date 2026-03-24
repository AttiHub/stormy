#!/usr/bin/env bash
set -euo pipefail

OUTDIR="${1:-/etc/stormvault/enclave}"
DAYS="${2:-365}"
CA_DAYS="${3:-3650}"

mkdir -p "$OUTDIR"

echo "Generating Enclave CA..."
openssl req -x509 -newkey rsa:4096 -sha256 \
    -days "$CA_DAYS" -nodes \
    -keyout "$OUTDIR/ca.key" \
    -out "$OUTDIR/ca.crt" \
    -subj "/C=US/O=Meridian Defense Systems/CN=StormVault Enclave CA"

echo "Generating gateway client certificate..."
openssl req -newkey rsa:2048 -nodes \
    -keyout "$OUTDIR/client.key" \
    -out "$OUTDIR/client.csr" \
    -subj "/C=US/O=Meridian Defense Systems/CN=stormvault-gw-client"

openssl x509 -req -in "$OUTDIR/client.csr" \
    -CA "$OUTDIR/ca.crt" -CAkey "$OUTDIR/ca.key" \
    -CAcreateserial -days "$DAYS" -sha256 \
    -out "$OUTDIR/client.crt"

rm -f "$OUTDIR/client.csr" "$OUTDIR/ca.srl"

chmod 600 "$OUTDIR/ca.key" "$OUTDIR/client.key"
chmod 644 "$OUTDIR/ca.crt" "$OUTDIR/client.crt"

echo "Certificates written to $OUTDIR"
echo "  CA:     $OUTDIR/ca.crt"
echo "  Client: $OUTDIR/client.crt"
