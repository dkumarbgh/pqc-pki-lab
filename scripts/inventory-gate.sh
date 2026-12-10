#!/usr/bin/env bash
# Step 8: use the step 7 inventory as a CI gate ("policy as a test").
# Policy: every cert and every TLS endpoint in scope must be fully
# post-quantum (label PQC). Anything else fails the build:
#   CLASSICAL, PQ-KEX (hybrid key exchange but classical cert), MIXED,
#   UNKNOWN, FAILED.
# The script also proves the gate can fail: it scans a PQ-KEX server and a
# classical server and expects exit code 3 from both. A gate that never
# fails is not a gate.
# Lab use only: throwaway keys on localhost.
set -uo pipefail

P_PQ="${P_PQ:-4451}"        # ML-DSA-65 cert + X25519MLKEM768 (should pass)
P_KEX="${P_KEX:-4452}"      # ECDSA P-256 cert + X25519MLKEM768 (PQ-KEX, should fail)
P_OLD="${P_OLD:-4453}"      # RSA-3072 cert + X25519 (CLASSICAL, should fail)
POLICY="${POLICY:-CLASSICAL,PQ-KEX,MIXED,UNKNOWN,FAILED}"
here=$(cd "$(dirname "$0")/.." && pwd)
inv="$here/scripts/pqc-inventory.py"
OUT="${OUT:-$PWD/inventory-out}"   # CSV/JSON reports land here (CI uploads them)
mkdir -p "$OUT"
work=$(mktemp -d)
fail=0
pids=()
ok()  { echo "  [OK]   $1"; }
bad() { echo "  [FAIL] $1"; fail=1; }

cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$work"; }
trap cleanup EXIT
cd "$work" || exit 1
mkdir pq

echo "== Build an ML-DSA-65 chain (in ./pq) and two classical server certs"
gen() { # $1=out prefix $2=CN $3=profile $4=days $5=issuer prefix ("" = self-signed) $6..=genpkey args
  openssl genpkey "${@:6}" -out "$1.key" 2>/dev/null
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr" 2>/dev/null
  if [ -z "$5" ]; then
    openssl x509 -req -in "$1.csr" -signkey "$1.key" -days "$4" \
      -extfile "$here/configs/step3-ext.cnf" -extensions "$3" -out "$1.crt" 2>/dev/null
  else
    openssl x509 -req -in "$1.csr" -CA "$5.crt" -CAkey "$5.key" -CAcreateserial -days "$4" \
      -extfile "$here/configs/step3-ext.cnf" -extensions "$3" -out "$1.crt" 2>/dev/null
  fi
}
gen pq/root   "Gate Root CA"         root_ca 3650 ""      -algorithm ML-DSA-65
gen pq/int    "Gate Intermediate CA" int_ca  1825 pq/root -algorithm ML-DSA-65
gen pq/server "localhost"            server  90   pq/int  -algorithm ML-DSA-65
gen ec-server  "localhost" server 90 pq/int -algorithm EC -pkeyopt ec_paramgen_curve:P-256
gen rsa-server "localhost" server 90 pq/int -algorithm RSA -pkeyopt rsa_keygen_bits:3072
# The two classical leaves are signed by the ML-DSA intermediate, so they
# verify against the same root. Only the leaf key decides their label.
for c in pq/server ec-server rsa-server; do
  [ -s "$c.crt" ] && ok "issued $c.crt" || bad "could not issue $c.crt"
done

serve() { # $1=port, rest = s_server options
  local port="$1"; shift
  openssl s_server -accept "$port" "$@" -www >"srv-$port.log" 2>&1 &
  pids+=("$!")
}
serve "$P_PQ"  -cert pq/server.crt  -key pq/server.key  -cert_chain pq/int.crt -tls1_3 -groups X25519MLKEM768
serve "$P_KEX" -cert ec-server.crt  -key ec-server.key  -cert_chain pq/int.crt -tls1_3 -groups X25519MLKEM768
serve "$P_OLD" -cert rsa-server.crt -key rsa-server.key -cert_chain pq/int.crt -groups X25519
sleep 1

# $1=expected exit code $2=report name, rest = inventory args
gate() {
  local want="$1" name="$2"; shift 2
  echo "-- pqc-inventory.py $* --fail-on $POLICY"
  python3 "$inv" "$@" --cafile pq/root.crt --fail-on "$POLICY" \
    --csv "$OUT/$name.csv" --json "$OUT/$name.json" | sed 's/^/     /'
  local got=${PIPESTATUS[0]}
  [ "$got" = "$want" ] && ok "$name: exit $got (expected $want)" || bad "$name: exit $got, expected $want"
}

echo "== Gate on the PQ estate (should pass)"
gate 0 pq-estate pq --host "localhost:$P_PQ"

echo "== Gate self-test: PQ key exchange but classical cert (should fail)"
gate 3 pq-kex-only --host "localhost:$P_KEX"

echo "== Gate self-test: fully classical server (should fail)"
gate 3 classical --host "localhost:$P_OLD"

echo
echo "Reports: $OUT"
[ "$fail" -eq 0 ] && echo "All step 8 gate checks passed." || echo "Some step 8 gate checks failed."
exit "$fail"
