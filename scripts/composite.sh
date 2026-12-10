#!/usr/bin/env bash
# Step 5: composite certificates (RFC 10073). Builds a root, intermediate
# and server cert where every key is ML-DSA-65 + RSA-3072 and every signature
# is ML-DSA-65 || RSA-PSS. Checks that both halves must verify, that stock
# OpenSSL cannot use the certs, and runs TLS 1.3 between two peers that load
# the provider. Lab use only: throwaway keys on localhost.
#
# Needs OpenSSL 3.5+ and hybrid-provider (github.com/baentsch/hybrid-provider)
# built from source, with OPENSSL_MODULES set to the folder holding hybrid.so.
set -uo pipefail

PORT="${PORT:-4446}"
COMP_ALG="${COMP_ALG:-mldsa65_rsa3072_pss}"   # composite algorithm name in the provider
COMP_OID="${COMP_OID:-1.3.6.1.5.5.7.6.41}"     # its RFC 10073 OID
TRAD_SIG_LEN="${TRAD_SIG_LEN:-384}"            # bytes of the traditional signature (RSA-3072)
KEX="${KEX:-X25519MLKEM768}"
PROV="${PROV:--provider default -provider hybrid}"
read -r -a P <<<"$PROV"
here=$(cd "$(dirname "$0")/.." && pwd)
ext="$here/configs/step3-ext.cnf"
work=$(mktemp -d)
fail=0
ok()  { echo "  [OK]   $1"; }
bad() { echo "  [FAIL] $1"; fail=1; }

cleanup() { [ -n "${srv:-}" ] && kill "$srv" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT
cd "$work" || exit 1

echo "== Provider"
if [ -z "${OPENSSL_MODULES:-}" ]; then
  echo "  OPENSSL_MODULES is not set (point it at the hybrid-provider build folder)."; exit 2
fi
openssl version
if openssl list -signature-algorithms "${P[@]}" 2>/dev/null | grep -q "$COMP_ALG"; then
  ok "$COMP_ALG available with the provider"
else
  bad "$COMP_ALG not available (provider not loaded?)"; exit 1
fi
openssl list -signature-algorithms 2>/dev/null | grep -q "$COMP_ALG" \
  && echo "  info:  stock OpenSSL also lists $COMP_ALG (native support?)" \
  || ok "stock OpenSSL (no provider) does not know $COMP_ALG"

# $1=name $2=CN $3=profile $4=days $5=issuer (empty = self-signed)
# No -sha256: a composite fixes its own pre-hash and refuses other digests.
issue() {
  openssl genpkey "${P[@]}" -algorithm "$COMP_ALG" -out "$1.key" 2>/dev/null
  openssl req "${P[@]}" -new -key "$1.key" -subj "/CN=$2" -out "$1.csr" 2>/dev/null
  if [ -z "$5" ]; then
    openssl x509 "${P[@]}" -req -in "$1.csr" -signkey "$1.key" -days "$4" \
      -extfile "$ext" -extensions "$3" -out "$1.crt" 2>/dev/null
  else
    openssl x509 "${P[@]}" -req -in "$1.csr" -CA "$5.crt" -CAkey "$5.key" -CAcreateserial \
      -days "$4" -extfile "$ext" -extensions "$3" -out "$1.crt" 2>/dev/null
  fi
  [ -s "$1.crt" ] || { bad "could not issue $1.crt"; exit 1; }
}

echo "== Build a composite chain ($COMP_ALG)"
issue root   "Composite Lab Root CA"         root_ca 3650 ""
issue int    "Composite Lab Intermediate CA" int_ca  1825 root
issue server "localhost"                     server  90   int
# openssl verify treats everything after the first file name as more files,
# so the options (provider flags, -CAfile, -untrusted) must come before the cert.
vfy() { local cert="${*: -1}"; openssl verify "${@:1:$#-1}" -CAfile root.crt -untrusted int.crt "$cert" 2>&1; }

out=$(vfy "${P[@]}" server.crt)
grep -q "server.crt: OK" <<<"$out" && ok "chain verifies with the provider" || bad "chain does not verify: $out"

n=$(openssl asn1parse -in server.crt | grep -c ":$COMP_OID\b")
# Expect 3: TBS signature field, SPKI algorithm, outer signatureAlgorithm
[ "$n" -ge 2 ] && ok "OID $COMP_OID appears $n times (key + signature)" || bad "OID $COMP_OID not found"
openssl x509 -in server.crt -outform DER -out server.der
printf "  %-30s %6s bytes\n" "composite server cert (DER)" "$(wc -c <server.der)"
openssl asn1parse -inform DER -in server.der | grep "BIT STRING" | sed 's/^/  info:  /'

echo "== Negative tests"
out=$(vfy server.crt)
grep -q "server.crt: OK" <<<"$out" \
  && bad "stock OpenSSL verified a composite chain (unexpected)" \
  || ok "stock OpenSSL cannot verify the composite chain: $(grep -m1 -iE "error|unsupported|unknown" <<<"$out")"

# $1=offset from end, $2=out name. Flip one bit and re-encode as PEM.
tamper() {
  python3 -c "import sys; d=bytearray(open('server.der','rb').read()); d[-int(sys.argv[1])]^=1; open(sys.argv[2]+'.der','wb').write(d)" "$1" "$2"
  openssl x509 "${P[@]}" -inform DER -in "$2.der" -out "$2.pem" 2>/dev/null
}
tamper 1 bad-trad                          # last byte: inside the traditional signature
tamper $((TRAD_SIG_LEN + 600)) bad-mldsa   # before the traditional part: inside ML-DSA sig
for t in bad-trad bad-mldsa; do
  out=$(vfy "${P[@]}" "$t.pem")
  grep -q "signature failure" <<<"$out" && ! grep -q "$t.pem: OK" <<<"$out" \
    && ok "$t: rejected (certificate signature failure), so both halves must verify" \
    || bad "$t: not rejected as expected: $out"
done

echo "== TLS 1.3 with the composite cert on port $PORT"
openssl s_server "${P[@]}" -accept "$PORT" -cert server.crt -key server.key -cert_chain int.crt \
  -tls1_3 -groups "$KEX" -www >srv.log 2>&1 &
srv=$!
sleep 1
out=$(openssl s_client "${P[@]}" -connect "localhost:$PORT" -CAfile root.crt -verify_hostname localhost \
  -verify_return_error -groups "$KEX" </dev/null 2>&1)
grep -q "Peer signature type: $COMP_ALG" <<<"$out" && grep -q "Verify return code: 0 (ok)" <<<"$out" \
  && ok "client with provider: $COMP_ALG handshake, chain verified" \
  || bad "client with provider failed: $(grep -m3 -E "signature type|return code|error" <<<"$out" | tr '\n' ' ')"
grep -q "Negotiated TLS1.3 group: $KEX" <<<"$out" && ok "key exchange $KEX" || bad "group $KEX not negotiated"

out=$(openssl s_client -connect "localhost:$PORT" -CAfile root.crt -groups "$KEX" -brief </dev/null 2>&1)
grep -qE "alert handshake failure|alert number 40" <<<"$out" \
  && ok "client without provider refused (alert 40)" \
  || bad "client without provider: unexpected result: $(head -3 <<<"$out" | tr '\n' ' ')"
grep -i "no suitable signature algorithm" srv.log | head -1 | sed 's/^/  info:  server log: /'

echo
[ "$fail" -eq 0 ] && echo "All step 5 checks passed." || echo "Some step 5 checks failed."
exit "$fail"
