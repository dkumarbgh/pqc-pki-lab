#!/usr/bin/env bash
# Step 4: one TLS 1.3 server holding two certificate chains, an ML-DSA-65
# chain (post-quantum) and an RSA-3072 chain (classical). Shows which chain
# a client gets depending on the signature algorithms it offers, and two
# negative cases. Lab use only: throwaway keys on localhost.
set -uo pipefail

PORT="${PORT:-4445}"
PQ_ALG="${PQ_ALG:-ML-DSA-65}"          # key type for the PQ chain
PQ_GENOPTS="${PQ_GENOPTS:-}"           # extra genpkey options (not needed for ML-DSA)
PQ_SIGALG="${PQ_SIGALG:-mldsa65}"      # TLS name of the PQ signature scheme (for -sigalgs)
PQ_NAME="${PQ_NAME:-mldsa65|ML-DSA-65}"     # how s_client prints it after "Peer signature type:"
PQ_CERTSIG="${PQ_CERTSIG:-ML-DSA-65}"  # how "openssl x509 -text" names it
RSA_BITS="${RSA_BITS:-3072}"
KEX="${KEX:-X25519MLKEM768}"
RSA_SIGALGS="rsa_pss_rsae_sha256:rsa_pkcs1_sha256"
RSA_NAME="${RSA_NAME:-rsa_pss_rsae_sha256|RSA-PSS}"   # how s_client names the RSA handshake signature
NONE_SIGALGS="${NONE_SIGALGS:-ecdsa_secp256r1_sha256}"  # a scheme neither chain can serve
here=$(cd "$(dirname "$0")/.." && pwd)
ext="$here/configs/step3-ext.cnf"
work=$(mktemp -d)
fail=0
ok()  { echo "  [OK]   $1"; }
bad() { echo "  [FAIL] $1"; fail=1; }

cleanup() { [ -n "${srv:-}" ] && kill "$srv" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT
cd "$work" || exit 1

# $1=prefix $2=name $3=CN $4=profile $5=days $6=issuer (empty = self-signed)
issue() {
  local k="$1-$2"
  if [ "$1" = rsa ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:"$RSA_BITS" -out "$k.key" 2>/dev/null
  else
    # shellcheck disable=SC2086
    openssl genpkey -algorithm "$PQ_ALG" $PQ_GENOPTS -out "$k.key" 2>/dev/null
  fi
  openssl req -new -key "$k.key" -subj "/CN=$3" -out "$k.csr" 2>/dev/null
  if [ -z "$6" ]; then
    openssl x509 -req -in "$k.csr" -signkey "$k.key" -days "$5" -sha256 \
      -extfile "$ext" -extensions "$4" -out "$k.crt" 2>/dev/null
  else
    openssl x509 -req -in "$k.csr" -CA "$1-$6.crt" -CAkey "$1-$6.key" -CAcreateserial \
      -days "$5" -sha256 -extfile "$ext" -extensions "$4" -out "$k.crt" 2>/dev/null
  fi
}
# -sha256 is ignored for ML-DSA (it hashes internally) and picks SHA-256 for RSA.

echo "== Build two chains: $PQ_ALG and RSA-$RSA_BITS"
issue pq  root   "PQC Lab Root CA"             root_ca 3650 ""
issue pq  int    "PQC Lab Intermediate CA"     int_ca  1825 root
issue pq  server "localhost"                   server  90   int
issue rsa root   "Classic Lab Root CA"         root_ca 3650 ""
issue rsa int    "Classic Lab Intermediate CA" int_ca  1825 root
issue rsa server "localhost"                   server  90   int
for p in pq rsa; do
  openssl verify -CAfile "$p-root.crt" -untrusted "$p-int.crt" "$p-server.crt" >/dev/null 2>&1 \
    && ok "$p chain verifies" || bad "$p chain does not verify"
done
openssl x509 -in pq-server.crt -noout -text | grep -q "Signature Algorithm: $PQ_CERTSIG" \
  && ok "pq server cert signed with $PQ_CERTSIG" || bad "pq server cert not signed with $PQ_CERTSIG"
openssl x509 -in rsa-server.crt -noout -text | grep -q "Signature Algorithm: sha256WithRSAEncryption" \
  && ok "rsa server cert signed with sha256WithRSAEncryption" || bad "rsa server cert has wrong signature"
cat pq-root.crt rsa-root.crt > both-roots.crt
printf "  %-22s %6s bytes\n" "pq server cert (DER)" "$(openssl x509 -in pq-server.crt -outform DER | wc -c)"
printf "  %-22s %6s bytes\n" "rsa server cert (DER)" "$(openssl x509 -in rsa-server.crt -outform DER | wc -c)"

echo "== Start one server with both chains on port $PORT"
openssl s_server -accept "$PORT" \
  -cert pq-server.crt -key pq-server.key -cert_chain pq-int.crt \
  -dcert rsa-server.crt -dkey rsa-server.key -dcert_chain rsa-int.crt \
  -tls1_3 -groups "$KEX" -www >srv.log 2>&1 &
srv=$!
sleep 1

# $1=CA file, rest = extra s_client options. Prints the full s_client output.
hs() {
  local ca="$1"; shift
  openssl s_client -connect "localhost:$PORT" -CAfile "$ca" -verify_hostname localhost \
    -verify_return_error -groups "$KEX" "$@" </dev/null 2>&1
}

echo "== Selection by offered signature algorithms"
out=$(hs both-roots.crt)
grep -Eq "Peer signature type: ($PQ_NAME)" <<<"$out" && grep -q "i:CN *= *PQC Lab Intermediate CA" <<<"$out" \
  && grep -q "Verify return code: 0 (ok)" <<<"$out" \
  && ok "default client (PQC-capable) got the $PQ_ALG chain" || bad "default client did not get the PQ chain"

out=$(hs both-roots.crt -sigalgs "$RSA_SIGALGS")
grep -Eq "Peer signature type: ($RSA_NAME)" <<<"$out" && grep -q "i:CN *= *Classic Lab Intermediate CA" <<<"$out" \
  && grep -q "Verify return code: 0 (ok)" <<<"$out" \
  && ok "classical-only client got the RSA chain" || bad "classical-only client did not get the RSA chain"

out=$(hs both-roots.crt -sigalgs "$RSA_SIGALGS:$PQ_SIGALG")
grep -Eq "Peer signature type: ($RSA_NAME)" <<<"$out" \
  && ok "client listing RSA before $PQ_SIGALG got RSA (client order wins by default)" \
  || bad "client order was not honoured"

echo "== Negative tests"
out=$(hs both-roots.crt -sigalgs "$NONE_SIGALGS")
if grep -q "alert handshake failure" <<<"$out"; then
  ok "client offering only $NONE_SIGALGS was refused (alert 40)"
else
  bad "expected handshake failure for $NONE_SIGALGS"
fi
out=$(hs rsa-root.crt)
# The handshake stops at the Certificate message, so there is no
# "Peer signature type" line: check which chain arrived and the verify error.
if grep -q "i:CN *= *PQC Lab Intermediate CA" <<<"$out" && grep -q "unable to get local issuer certificate" <<<"$out"; then
  ok "PQC-capable client trusting only the RSA root got the PQ chain and failed (no fallback)"
else
  bad "expected a verify failure for a PQC-capable client without the PQ root"
fi
grep -i "no suitable signature algorithm" srv.log | head -1 | sed 's/^/  info:  server log: /'

echo
[ "$fail" -eq 0 ] && echo "All step 4 checks passed." || echo "Some step 4 checks failed."
exit "$fail"
