#!/usr/bin/env bash
# Step 3: build a three-tier ML-DSA-65 PKI (root CA -> intermediate CA ->
# server and client certs), verify the chains, then run TLS 1.3 with the
# ML-DSA certs and X25519MLKEM768 key exchange, including mutual TLS.
# Lab use only: throwaway keys on localhost.
set -uo pipefail

PORT="${PORT:-4443}"       # server-auth only
MPORT="${MPORT:-4444}"     # mutual TLS
ALG="${ALG:-ML-DSA-65}"
here=$(cd "$(dirname "$0")/.." && pwd)
ext="$here/configs/step3-ext.cnf"
work=$(mktemp -d)
fail=0
ok()  { echo "  [OK]   $1"; }
bad() { echo "  [FAIL] $1"; fail=1; }

cleanup() { for p in ${srv:-} ${msrv:-}; do kill "$p" 2>/dev/null; done; rm -rf "$work"; }
trap cleanup EXIT
cd "$work" || exit 1

issue() { # $1=name $2=CN $3=profile $4=days $5=issuer name (empty = self-signed)
  openssl genpkey -algorithm "$ALG" -out "$1.key" 2>/dev/null
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr" 2>/dev/null
  if [ -z "$5" ]; then
    openssl x509 -req -in "$1.csr" -signkey "$1.key" -days "$4" \
      -extfile "$ext" -extensions "$3" -out "$1.crt" 2>/dev/null
  else
    openssl x509 -req -in "$1.csr" -CA "$5.crt" -CAkey "$5.key" -CAcreateserial \
      -days "$4" -extfile "$ext" -extensions "$3" -out "$1.crt" 2>/dev/null
  fi
}

echo "== Build the PKI with $ALG"
issue root   "PQC Lab Root CA"         root_ca 3650 ""
issue int    "PQC Lab Intermediate CA" int_ca  1825 root
issue server "localhost"               server  90   int
issue client "lab-client"              client  90   int
for c in root int server client; do
  if [ -s "$c.crt" ] && openssl x509 -in "$c.crt" -noout -text | grep -q "Signature Algorithm: $ALG"; then
    ok "$c.crt signed with $ALG"
  else
    bad "$c.crt missing or not signed with $ALG"
  fi
done

echo "== Chain verification"
for c in server client; do
  openssl verify -CAfile root.crt -untrusted int.crt "$c.crt" >/dev/null 2>&1 \
    && ok "$c.crt verifies to the root via the intermediate" || bad "$c.crt chain does not verify"
done
out=$(openssl verify -CAfile root.crt server.crt 2>&1)
grep -q "unable to get local issuer certificate" <<<"$out" \
  && ok "negative: without the intermediate, verify fails (error 20)" || bad "expected error 20 without intermediate"

echo "== Sizes (bytes, DER)"
printf "  %-12s %8s\n" "root cert" "$(openssl x509 -in root.crt -outform DER | wc -c)"
printf "  %-12s %8s\n" "server cert" "$(openssl x509 -in server.crt -outform DER | wc -c)"
printf "  %-12s %8s\n" "public key" "$(openssl pkey -in server.key -pubout -outform DER | wc -c)"

echo "== TLS 1.3: ML-DSA server cert + X25519MLKEM768"
openssl s_server -accept "$PORT" -cert server.crt -key server.key -cert_chain int.crt \
  -tls1_3 -groups X25519MLKEM768 -www >srv.log 2>&1 &
srv=$!
openssl s_server -accept "$MPORT" -cert server.crt -key server.key -cert_chain int.crt \
  -CAfile root.crt -Verify 1 -verify_return_error -tls1_3 -groups X25519MLKEM768 -www >msrv.log 2>&1 &
msrv=$!
sleep 1

out=$(openssl s_client -connect "localhost:$PORT" -CAfile root.crt -verify_hostname localhost \
  -verify_return_error -groups X25519MLKEM768 -brief </dev/null 2>&1)
grep -q "Verification: OK" <<<"$out" && ok "client verified the ML-DSA chain" || bad "server chain not verified"
grep -q "Negotiated TLS1.3 group: X25519MLKEM768" <<<"$out" && ok "negotiated X25519MLKEM768" || bad "hybrid group not negotiated"
grep -i "signature type" <<<"$out" | sed 's/^/  info:  /'

echo "== Mutual TLS"
out=$(openssl s_client -connect "localhost:$MPORT" -CAfile root.crt -verify_hostname localhost \
  -cert client.crt -key client.key -cert_chain int.crt -groups X25519MLKEM768 -brief </dev/null 2>&1)
sleep 0.5
if grep -q "CONNECTION ESTABLISHED" <<<"$out" && ! grep -q "alert" <<<"$out" && grep -Eq "depth=0 CN ?= ?lab-client" msrv.log; then
  ok "mTLS: server verified the ML-DSA client chain"
else
  bad "mTLS failed"
fi
# TLS 1.3: the client prints CONNECTION ESTABLISHED before the server's
# rejection arrives, so check for alert 116 / the server log, not that line.
out=$(openssl s_client -connect "localhost:$MPORT" -CAfile root.crt -groups X25519MLKEM768 -brief </dev/null 2>&1)
sleep 0.5
if grep -q "peer did not return a certificate" msrv.log || grep -q "alert certificate required" <<<"$out"; then
  ok "negative: client with no cert was rejected (alert 116)"
else
  bad "server did not reject a client without a cert"
fi

echo
[ "$fail" -eq 0 ] && echo "All step 3 checks passed." || echo "Some step 3 checks failed."
exit "$fail"
