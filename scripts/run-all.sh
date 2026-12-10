#!/usr/bin/env bash
# Run every lab check in order and print one summary table.
# Exit code: number of steps that failed (0 = all green), so CI can use it.
# Step 5 (composite) runs only when OPENSSL_MODULES points at a built
# hybrid-provider; step 6 part C runs only if java is installed.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
steps=(
  "1 setup:verify-openssl.sh"
  "2 hybrid KEX:hybrid-kex.sh"
  "3 ML-DSA PKI + mTLS:ml-dsa-pki.sh"
  "4 dual cert:dual-cert.sh"
  "5 composite:composite.sh"
  "6 negative + interop:negative-interop.sh"
  "8 inventory gate:inventory-gate.sh"
)
results=()
failed=0
for s in "${steps[@]}"; do
  name=${s%%:*}; script=${s#*:}
  if [ "$script" = composite.sh ] && [ -z "${OPENSSL_MODULES:-}" ]; then
    results+=("$(printf '%-24s SKIP (OPENSSL_MODULES not set)' "$name")")
    continue
  fi
  echo
  echo "################ Step $name ($script)"
  if bash "$here/$script"; then
    results+=("$(printf '%-24s PASS' "$name")")
  else
    results+=("$(printf '%-24s FAIL' "$name")")
    failed=$((failed + 1))
  fi
done

echo
echo "################ Summary ($(openssl version))"
printf '%s\n' "${results[@]}"
exit "$failed"
