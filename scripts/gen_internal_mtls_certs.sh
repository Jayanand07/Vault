#!/usr/bin/env bash
set -euo pipefail

# Generates a local cluster CA, shared truststore, and per-node PKCS12 keystores for Vault internal mTLS.
# Usage: ./scripts/gen_internal_mtls_certs.sh [output-dir] [node1 node2 node3]
# Output defaults to ./secrets/mtls (gitignored). Requires keytool (from JDK 17+).

OUT_DIR="${1:-./secrets/mtls}"
shift || true
NODES=("$@")
if [ ${#NODES[@]} -eq 0 ]; then
  NODES=("vault-node-1" "vault-node-2" "vault-node-3")
fi

STORE_PASS="${VAULT_MTLS_STORE_PASSWORD:-}"
if [ -z "$STORE_PASS" ]; then
  echo "ERROR: Set VAULT_MTLS_STORE_PASSWORD (>= 16 chars) before generating mTLS keystores." >&2
  exit 1
fi
if [ ${#STORE_PASS} -lt 16 ]; then
  echo "ERROR: VAULT_MTLS_STORE_PASSWORD must be at least 16 characters." >&2
  exit 1
fi

command -v keytool >/dev/null 2>&1 || { echo "ERROR: keytool not found on PATH." >&2; exit 1; }

umask 077
mkdir -p "$OUT_DIR"

CA_KS="$OUT_DIR/ca.p12"
TRUSTSTORE="$OUT_DIR/truststore.p12"
CA_CERT="$OUT_DIR/ca.crt"

if [ ! -f "$CA_KS" ]; then
  keytool -genkeypair -alias vault-internal-ca \
    -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
    -dname "CN=Vault Internal Cluster CA" \
    -ext bc:c=ca:true,pathlen:0 \
    -ext ku:c=keyCertSign,cRLSign \
    -validity 3650 \
    -storetype PKCS12 -keystore "$CA_KS" -storepass "$STORE_PASS" -keypass "$STORE_PASS"
fi

keytool -exportcert -rfc -alias vault-internal-ca \
  -keystore "$CA_KS" -storepass "$STORE_PASS" -file "$CA_CERT"

rm -f "$TRUSTSTORE"
keytool -importcert -noprompt -alias vault-internal-ca \
  -file "$CA_CERT" -storetype PKCS12 -keystore "$TRUSTSTORE" -storepass "$STORE_PASS"

for NODE in "${NODES[@]}"; do
  NODE_KS="$OUT_DIR/${NODE}.p12"
  CSR="$OUT_DIR/${NODE}.csr"
  CRT="$OUT_DIR/${NODE}.crt"
  rm -f "$NODE_KS" "$CSR" "$CRT"

  keytool -genkeypair -alias "$NODE" \
    -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
    -dname "CN=${NODE}" \
    -validity 365 \
    -storetype PKCS12 -keystore "$NODE_KS" -storepass "$STORE_PASS" -keypass "$STORE_PASS"

  keytool -certreq -alias "$NODE" \
    -keystore "$NODE_KS" -storepass "$STORE_PASS" -file "$CSR"

  keytool -gencert -rfc -alias vault-internal-ca \
    -keystore "$CA_KS" -storepass "$STORE_PASS" \
    -infile "$CSR" -outfile "$CRT" -validity 365 \
    -ext "san=dns:${NODE},dns:localhost,ip:127.0.0.1,uri:spiffe://vault.internal/node/${NODE}" \
    -ext "eku=serverAuth,clientAuth"

  keytool -importcert -noprompt -alias vault-internal-ca \
    -file "$CA_CERT" -keystore "$NODE_KS" -storepass "$STORE_PASS"
  keytool -importcert -noprompt -alias "$NODE" \
    -file "$CRT" -keystore "$NODE_KS" -storepass "$STORE_PASS"

  rm -f "$CSR" "$CRT"
  echo "Generated $NODE_KS"
done

echo "Generated shared truststore: $TRUSTSTORE"

# Also generate a dedicated client certificate + PEM files for Prometheus mTLS scraping
PROM_KS="$OUT_DIR/prometheus.p12"
PROM_CSR="$OUT_DIR/prometheus.csr"
PROM_CRT="$OUT_DIR/prometheus.crt"
PROM_KEY="$OUT_DIR/prometheus.key"
rm -f "$PROM_KS" "$PROM_CSR" "$PROM_CRT" "$PROM_KEY"

keytool -genkeypair -alias prometheus \
  -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
  -dname "CN=prometheus-scraper" \
  -validity 365 \
  -storetype PKCS12 -keystore "$PROM_KS" -storepass "$STORE_PASS" -keypass "$STORE_PASS"

keytool -certreq -alias prometheus \
  -keystore "$PROM_KS" -storepass "$STORE_PASS" -file "$PROM_CSR"

keytool -gencert -rfc -alias vault-internal-ca \
  -keystore "$CA_KS" -storepass "$STORE_PASS" \
  -infile "$PROM_CSR" -outfile "$PROM_CRT" -validity 365 \
  -ext "san=dns:prometheus,dns:localhost,ip:127.0.0.1,uri:spiffe://vault.internal/scraper/prometheus" \
  -ext "eku=clientAuth"

keytool -importcert -noprompt -alias vault-internal-ca \
  -file "$CA_CERT" -keystore "$PROM_KS" -storepass "$STORE_PASS"
keytool -importcert -noprompt -alias prometheus \
  -file "$PROM_CRT" -keystore "$PROM_KS" -storepass "$STORE_PASS"
rm -f "$PROM_CSR"

if command -v openssl >/dev/null 2>&1; then
  openssl pkcs12 -in "$PROM_KS" -nocerts -nodes -passin "pass:${STORE_PASS}" -out "$PROM_KEY" >/dev/null 2>&1
  chmod 644 "$CA_CERT" "$PROM_CRT"
  chmod 600 "$PROM_KEY"
  echo "Generated Prometheus mTLS PEM files: $CA_CERT, $PROM_CRT, $PROM_KEY"
  echo "In production, chown 65534:65534 $PROM_KEY (Prometheus runs as UID 65534) while keeping mode 600."
else
  echo "WARN: openssl not found; install openssl to export $PROM_KEY for prometheus-mtls.yml." >&2
fi

echo "Keep $CA_KS offline; mount only <node>.p12 and truststore.p12 into each container."
