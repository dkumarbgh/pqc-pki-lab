#!/usr/bin/env bash
# Check that the installed OpenSSL supports the post-quantum algorithms the lab needs.
# Exits non-zero if anything is missing, so it can run in CI.
set -uo pipefail

fail=0
ok()  { echo "  [OK]   $1"; }
bad() { echo "  [FAIL] $1"; fail=1; }

echo "== OpenSSL version"
openssl version
ver=$(openssl version | awk '{print $2}')
major=${ver%%.*}; rest=${ver#*.}; minor=${rest%%.*}
if [ "$major" -gt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -ge 5 ]; }; then
  ok "OpenSSL $ver is 3.5 or newer"
else
  bad "OpenSSL $ver is older than 3.5"
fi

kems=$(openssl list -kem-algorithms 2>/dev/null)
sigs=$(openssl list -signature-algorithms 2>/dev/null)

echo "== KEM algorithms (FIPS 203 ML-KEM + hybrids)"
for a in ML-KEM-512 ML-KEM-768 ML-KEM-1024 X25519MLKEM768 SecP256r1MLKEM768; do
  grep -qiF "$a" <<<"$kems" && ok "$a" || bad "$a"
done

echo "== Signature algorithms (FIPS 204 ML-DSA, FIPS 205 SLH-DSA)"
for a in ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128s SLH-DSA-SHAKE-256f; do
  grep -qiF "$a" <<<"$sigs" && ok "$a" || bad "$a"
done

echo
if [ "$fail" -eq 0 ]; then echo "All PQC checks passed."; else echo "Some PQC checks failed."; fi
exit "$fail"
