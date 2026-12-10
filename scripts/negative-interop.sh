#!/usr/bin/env bash
# Step 6: negative and interop tests.
#  Part A  bad certificates (wrong hostname, expired, self-signed/unknown CA,
#          wrong EKU, pathlen violation) against an ML-DSA-65 PKI.
#  Part B  protocol mismatches: TLS 1.2 client vs ML-DSA server, TLS 1.2
#          client vs dual-cert server, HelloRetryRequest for the hybrid group.
#  Part C  Java (JSSE) client vs the same servers (skipped if no java).
#  Part D  OpenSSL client vs public PQ-enabled sites (only with NET=1).
# Lab use only: throwaway keys on localhost. PASS/FAIL per check, exit code
# non-zero on any failure, so CI can use it.
set -uo pipefail

PQ_ALG="${PQ_ALG:-ML-DSA-65}"        # key type for the PQ chain
PQ_GENOPTS="${PQ_GENOPTS:-}"         # extra genpkey options (not needed for ML-DSA)
PQ_TLS13_ONLY="${PQ_TLS13_ONLY:-1}"  # 1: the PQ cert cannot be used in TLS 1.2 (true for ML-DSA)
KEX="${KEX:-X25519MLKEM768}"         # PQ hybrid group
CLASSIC="${CLASSIC:-X25519}"         # classical group
NET="${NET:-0}"                      # 1 = also run part D against public sites
PUBLIC_SITES="${PUBLIC_SITES:-www.cloudflare.com www.google.com}"
P_A="${P_A:-4447}"   # ML-DSA cert, TLS 1.3, hybrid group only
P_B="${P_B:-4448}"   # expired ML-DSA cert
P_C="${P_C:-4449}"   # dual cert (ML-DSA + RSA), TLS 1.2 and 1.3, hybrid + classical group
P_D="${P_D:-4450}"   # ML-DSA cert only, TLS 1.2 and 1.3, hybrid + classical group
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
fail=0
pids=()
ok()   { echo "  [OK]   $1"; }
bad()  { echo "  [FAIL] $1"; fail=1; }
info() { echo "  info:  $1"; }

cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$work"; }
trap cleanup EXIT
cd "$work" || exit 1
cat "$here/configs/step3-ext.cnf" "$here/configs/step6-ext.cnf" > ext.cnf

# $1=prefix $2=name $3=CN $4=profile $5=days $6=issuer (empty = self-signed) [$7.. extra x509 opts]
issue() {
  local k="$1-$2"
  if [ "$1" = rsa ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$k.key" 2>/dev/null
  else
    # shellcheck disable=SC2086
    openssl genpkey -algorithm "$PQ_ALG" $PQ_GENOPTS -out "$k.key" 2>/dev/null
  fi
  openssl req -new -key "$k.key" -subj "/CN=$3" -out "$k.csr" 2>/dev/null
  if [ -z "$6" ]; then
    openssl x509 -req -in "$k.csr" -signkey "$k.key" -days "$5" -sha256 \
      -extfile ext.cnf -extensions "$4" "${@:7}" -out "$k.crt" 2>/dev/null
  else
    openssl x509 -req -in "$k.csr" -CA "$1-$6.crt" -CAkey "$1-$6.key" -CAcreateserial \
      -days "$5" -sha256 -extfile ext.cnf -extensions "$4" "${@:7}" -out "$k.crt" 2>/dev/null
  fi
}
serve() { # $1=port, rest = s_server options
  local port="$1"; shift
  openssl s_server -accept "$port" "$@" -www >"srv-$port.log" 2>&1 &
  pids+=("$!")
}
verify() { openssl verify -CAfile pq-root.crt "$@" 2>&1; }

echo "== Build the lab PKIs ($PQ_ALG and RSA-3072)"
issue pq  root    "PQC Lab Root CA"             root_ca 3650 ""
issue pq  int     "PQC Lab Intermediate CA"     int_ca  1825 root
issue pq  server  "localhost"                   server  90   int
issue pq  client  "lab-client"                  client  90   int
issue pq  rogue   "localhost"                   server  90   ""
issue pq  subca   "PQC Lab Sub CA"              sub_ca  365  int
issue pq  deep    "localhost"                   server  90   subca
issue rsa root    "Classic Lab Root CA"         root_ca 3650 ""
issue rsa int     "Classic Lab Intermediate CA" int_ca  1825 root
issue rsa server  "localhost"                   server  90   int
if issue pq expired "localhost" server 1 int -not_before 20250101000000Z -not_after 20250201000000Z \
   && [ -s pq-expired.crt ]; then
  expired_real=1
else
  expired_real=0   # OpenSSL < 3.4 has no -not_after; fall back to -attime below
  issue pq expired "localhost" server 90 int
fi
verify -untrusted pq-int.crt pq-server.crt | grep -q ": OK" && ok "baseline: server cert verifies" || bad "baseline chain broken"
cat pq-root.crt rsa-root.crt > both-roots.crt

echo "== Part A: bad certificates (openssl verify)"
out=$(verify -untrusted pq-int.crt -verify_hostname wrong.example pq-server.crt)
grep -q "error 62" <<<"$out" && ok "A1 wrong hostname -> error 62 hostname mismatch" || bad "A1 expected error 62: $out"
out=$(verify -untrusted pq-int.crt -verify_ip 127.0.0.1 pq-server.crt)
grep -q ": OK" <<<"$out" && ok "A2 IP SAN 127.0.0.1 matches" || bad "A2 expected OK for IP SAN: $out"
if [ "$expired_real" = 1 ]; then
  out=$(verify -untrusted pq-int.crt pq-expired.crt)
else
  out=$(verify -untrusted pq-int.crt -attime 4102444800 pq-expired.crt)  # 2100-01-01
  info "A3 used -attime (this OpenSSL has no -not_after)"
fi
grep -q "error 10" <<<"$out" && ok "A3 expired cert -> error 10 certificate has expired" || bad "A3 expected error 10: $out"
out=$(verify pq-rogue.crt)
grep -q "error 18" <<<"$out" && ok "A4 self-signed cert from unknown CA -> error 18" || bad "A4 expected error 18: $out"
out=$(verify -untrusted pq-int.crt -purpose sslserver pq-client.crt)
grep -q "error 26" <<<"$out" && ok "A5 clientAuth-only cert used as server -> error 26 unsupported purpose" || bad "A5 expected error 26: $out"
cat pq-int.crt pq-subca.crt > int-subca.crt
out=$(verify -untrusted int-subca.crt pq-deep.crt)
grep -q "error 25" <<<"$out" && ok "A6 CA below a pathlen:0 intermediate -> error 25 path length exceeded" || bad "A6 expected error 25: $out"

echo "== Start test servers"
serve "$P_A" -cert pq-server.crt -key pq-server.key -cert_chain pq-int.crt -tls1_3 -groups "$KEX"
serve "$P_B" -cert pq-expired.crt -key pq-expired.key -cert_chain pq-int.crt -tls1_3 -groups "$KEX"
serve "$P_C" -cert pq-server.crt -key pq-server.key -cert_chain pq-int.crt \
  -dcert rsa-server.crt -dkey rsa-server.key -dcert_chain rsa-int.crt -groups "$KEX:$CLASSIC"
serve "$P_D" -cert pq-server.crt -key pq-server.key -cert_chain pq-int.crt -groups "$KEX:$CLASSIC"
sleep 1
cli() { local port="$1"; shift; openssl s_client -connect "localhost:$port" "$@" </dev/null 2>&1; }

echo "== Part A over TLS: what a client sees"
out=$(cli "$P_A" -CAfile pq-root.crt -verify_hostname wrong.example -verify_return_error -groups "$KEX")
grep -q "hostname mismatch" <<<"$out" && ok "A1-TLS client aborts on hostname mismatch" || bad "A1-TLS expected hostname mismatch"
if [ "$expired_real" = 1 ]; then
  out=$(cli "$P_B" -CAfile pq-root.crt -verify_hostname localhost -verify_return_error -groups "$KEX")
  grep -q "certificate has expired" <<<"$out" && ok "A3-TLS client aborts on expired cert" || bad "A3-TLS expected 'certificate has expired'"
fi

echo "== Part B: protocol mismatches"
out=$(cli "$P_C" -CAfile both-roots.crt -verify_hostname localhost -verify_return_error -tls1_2)
if grep -q "Protocol *: *TLSv1.2" <<<"$out" && grep -q "i:CN *= *Classic Lab Intermediate CA" <<<"$out" \
   && grep -q "Verify return code: 0 (ok)" <<<"$out"; then
  ok "B1 TLS 1.2 client vs dual-cert server -> TLS 1.2 with the RSA chain"
else
  bad "B1 expected TLS 1.2 + RSA chain"
fi
grep -Eq "(Server|Peer) Temp Key: $CLASSIC" <<<"$out" && ok "B1 key exchange is classical $CLASSIC (no PQ in TLS 1.2)" \
  || info "B1 key exchange: $(grep -m1 'Temp Key' <<<"$out")"
out=$(cli "$P_D" -CAfile pq-root.crt -tls1_2)
if [ "$PQ_TLS13_ONLY" = 1 ]; then
  grep -q "alert handshake failure" <<<"$out" && ok "B2 TLS 1.2 client vs ML-DSA-only server -> alert 40" \
    || bad "B2 expected handshake failure"
  grep -m1 -iE "no shared cipher|no suitable" "srv-$P_D.log" | sed 's/^/  info:  server log: /'
else
  info "B2 skipped: $PQ_ALG also works in TLS 1.2"
fi
out=$(cli "$P_A" -CAfile pq-root.crt -groups "$CLASSIC:$KEX" -msg)
n=$(grep -c ">>> .*ClientHello" <<<"$out")
grep -q "Verify return code: 0" <<<"$out" && [ "$n" = 2 ] \
  && ok "B3 key share only for $CLASSIC -> HelloRetryRequest, 2 ClientHellos, then $KEX" \
  || bad "B3 expected 2 ClientHellos (got $n)"
out=$(cli "$P_A" -CAfile pq-root.crt -groups "$KEX" -msg)
n=$(grep -c ">>> .*ClientHello" <<<"$out")
[ "$n" = 1 ] && ok "B3 control: key share for $KEX -> 1 ClientHello" || bad "B3 control expected 1 ClientHello (got $n)"

echo "== Part C: Java client"
if command -v java >/dev/null && command -v keytool >/dev/null; then
  info "$(java -version 2>&1 | grep -m1 version)"
  keytool -importcert -noprompt -alias pq-root  -file pq-root.crt  -keystore lab-trust.p12 -storepass changeit >/dev/null 2>&1 \
    && ok "C0 keytool imported the $PQ_ALG root" || info "C0 keytool could not import the $PQ_ALG root"
  keytool -importcert -noprompt -alias rsa-root -file rsa-root.crt -keystore lab-trust.p12 -storepass changeit >/dev/null 2>&1
  jprobe() { java -Djavax.net.ssl.trustStore=lab-trust.p12 -Djavax.net.ssl.trustStorePassword=changeit \
    "$here/scripts/TlsProbe.java" localhost "$1" 2>&1 | grep -v "^Picked up"; }
  out=$(jprobe "$P_C")
  grep -q "issuer: CN=Classic Lab Intermediate CA" <<<"$out" && ok "C1 Java vs dual-cert server -> RSA chain" \
    || bad "C1 expected RSA chain: $out"
  grep -m1 Protocol <<<"$out" | sed 's/^/  info:  /'
  out=$(jprobe "$P_D")
  if grep -q "FAILED" <<<"$out"; then ok "C2 Java vs ML-DSA-only server -> fails"; else info "C2 Java connected: $out"; fi
  grep -m1 FAILED <<<"$out" | sed 's/^/  info:  /'
  out=$(jprobe "$P_A")
  if grep -q "FAILED" <<<"$out"; then ok "C3 Java vs hybrid-group-only server -> fails"; else info "C3 Java connected (JDK has PQ groups?): $out"; fi
  grep -m1 FAILED <<<"$out" | sed 's/^/  info:  /'
else
  info "Part C skipped: no java/keytool"
fi

echo "== Part D: public PQ-enabled sites"
if [ "$NET" = 1 ]; then
  for h in $PUBLIC_SITES; do
    out=$(timeout 15 openssl s_client -connect "$h:443" -servername "$h" -groups "$KEX" \
      -verify_return_error -brief </dev/null 2>&1)
    grep -q "group: $KEX" <<<"$out" && ok "D $h negotiated $KEX" || bad "D $h did not negotiate $KEX"
    grep -m1 "Peer signature type" <<<"$out" | sed "s/^/  info:  $h /"
  done
else
  info "Part D skipped (set NET=1 to run it)"
fi

echo
[ "$fail" -eq 0 ] && echo "All step 6 checks passed." || echo "Some step 6 checks failed."
exit "$fail"
