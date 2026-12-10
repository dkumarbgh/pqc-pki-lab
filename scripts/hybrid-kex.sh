#!/usr/bin/env bash
# Step 2: show a TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768)
# next to classical X25519, measure handshake message sizes, and check
# that a client sharing no group with the server is refused.
# Lab use only: throwaway self-signed cert on localhost.
set -uo pipefail

PORT="${PORT:-4433}"
work=$(mktemp -d)
fail=0
ok()  { echo "  [OK]   $1"; }
bad() { echo "  [FAIL] $1"; fail=1; }

cleanup() { [ -n "${srv:-}" ] && kill "$srv" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$work/server.key" -out "$work/server.crt" -days 1 \
  -subj "/CN=localhost" 2>/dev/null

openssl s_server -accept "$PORT" -cert "$work/server.crt" -key "$work/server.key" \
  -tls1_3 -groups X25519MLKEM768:X25519 -www >"$work/server.log" 2>&1 &
srv=$!
sleep 1

client() { openssl s_client -connect "localhost:$PORT" -groups "$1" "${@:2}" </dev/null 2>&1; }
hello_len() { # $1=group $2=ClientHello|ServerHello -> decimal length
  local hex
  hex=$(client "$1" -msg | grep -m1 "$2" | sed -n 's/.*length \([0-9a-f]*\).*/\1/p')
  [ -n "$hex" ] && echo $((16#$hex)) || echo "?"
}

echo "== Hybrid: client offers X25519MLKEM768 only"
out=$(client X25519MLKEM768 -brief)
grep -q "Negotiated TLS1.3 group: X25519MLKEM768" <<<"$out" \
  && ok "negotiated X25519MLKEM768" || bad "hybrid group not negotiated"

echo "== Classical: client offers X25519 only"
out=$(client X25519 -brief)
grep -Eq "Temp Key: X25519,|Negotiated TLS1.3 group: X25519$" <<<"$out" \
  && ok "negotiated X25519" || bad "X25519 not negotiated"

echo "== Negative: client offers secp256r1 only (server does not accept it)"
out=$(client secp256r1 -brief)
grep -q "handshake failure" <<<"$out" \
  && ok "refused with handshake_failure alert (40)" || bad "expected handshake failure"

echo "== Handshake message sizes (bytes)"
printf "  %-16s %12s %12s\n" group ClientHello ServerHello
for g in X25519 X25519MLKEM768; do
  printf "  %-16s %12s %12s\n" "$g" "$(hello_len "$g" ClientHello)" "$(hello_len "$g" ServerHello)"
done

echo
[ "$fail" -eq 0 ] && echo "All step 2 checks passed." || echo "Some step 2 checks failed."
exit "$fail"
