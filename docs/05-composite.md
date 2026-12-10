# Step 5: Composite certificates (ML-DSA-65 + RSA-3072 in one cert)

Personal lab project. Nothing here is production. Throwaway keys, localhost only, and the composite support comes from an experimental third-party OpenSSL provider built from source.

## Goal

Build a three-tier PKI where every key and signature is a **composite**: one ML-DSA-65 key and one RSA-3072 key glued into a single public key, and every signature is an ML-DSA-65 signature plus an RSA-PSS signature over the same data. Then:

- verify the chain, and look inside a composite cert to see the two halves,
- show that a signature is only valid if **both** halves verify (tamper each half separately),
- show that a stock OpenSSL 3.5.5 cannot use the cert at all (no backward compatibility), and
- run a TLS 1.3 handshake with the composite cert between two peers that load the provider.

## Where composites stand (checked 2026-12-10)

| Item | State |
|---|---|
| Standard | **RFC 10073** (Proposed Standard, Nov 2026), formerly draft-ietf-lamps-pq-composite-sigs-19. OIDs are final, under `1.3.6.1.5.5.7.6.x`. |
| Our algorithm | `id-MLDSA65-RSA3072-PSS-SHA512`, OID **1.3.6.1.5.5.7.6.41** |
| Native OpenSSL 3.5.5 | **No composite support.** Two OpenSSL pull requests add some RFC 10073 combinations; neither is merged. |
| oqs-provider | **Removed composite support in 0.10.0**, and disables its own ML-DSA when loaded on OpenSSL 3.5+. So the original plan ("via oqs-provider") no longer works. |
| What we use | [hybrid-provider](https://github.com/baentsch/hybrid-provider), an OpenSSL provider that implements all 18 RFC 10073 combinations on top of OpenSSL 3.5's native ML-DSA. Main branch only, no tagged release. Its README says "Experimental and AI-generated; not for production use", tested in CI but not independently audited. We pin commit `0f126b9` (2026-12-10). |
| Composite in TLS | **Not standardized.** An individual draft (draft-reddy-tls-composite-mldsa, not adopted by the WG) proposes TLS code points. hybrid-provider deliberately uses a **private-use** code point instead (0xFFE1 for `mldsa65_rsa3072_pss`). So our TLS test only proves that two copies of this provider can talk to each other. |

How a composite works (RFC 10073):

- **Public key** = `mldsaPK || rsaPK`: the 1,952-byte ML-DSA-65 public key followed by the RSA public key (RSAPublicKey DER), as raw bytes in the SubjectPublicKeyInfo BIT STRING. No parameters.
- **Signature** = `mldsaSig || rsaSig`: the 3,309-byte ML-DSA-65 signature followed by the 384-byte RSA-PSS signature.
- Both halves sign the same `M' = "CompositeAlgorithmSignatures2025" || label || len(ctx) || ctx || SHA-512(M)`. The label (`COMPSIG-MLDSA65-RSA3072-PSS-SHA512`) binds each half to this exact combination, so you cannot strip one half off and pass the other off as a plain ML-DSA or RSA signature.
- **Verification succeeds only if both halves verify.** That is the security argument: an attacker must break ML-DSA *and* RSA.
- Key usage: signature-only bits (digitalSignature, keyCertSign, cRLSign). Our step 3 profiles already comply.

## Composite vs dual certificate (step 4)

| | Dual cert (step 4) | Composite (step 5) |
|---|---|---|
| Certs per endpoint | two chains (RSA, ML-DSA) | one chain |
| Who picks | client's `signature_algorithms` picks one chain | no choice: client must handle the composite |
| Old (classical-only) clients | still work (get RSA) | **break**: they don't know the OID |
| Security if one algorithm breaks | depends which chain the client got | still secure while either half holds |
| Standards status | uses only standard algorithms | X.509 standard (RFC 10073), TLS use not standard yet |

## Flow (for the diagram)

```
 BUILD (openssl + hybrid provider)
  ┌────────────────────────┐  signs   ┌──────────────────────────────┐  signs   ┌───────────────────────────┐
  │ Composite Lab Root CA  │ ───────► │ Composite Lab Intermediate CA│ ───────► │ localhost (server cert)   │
  │ key: ML-DSA-65+RSA-3072│          │ key: ML-DSA-65+RSA-3072      │          │ key: ML-DSA-65+RSA-3072   │
  │ self-signed            │          │ sig: ML-DSA sig ‖ RSA-PSS sig│          │ sig: ML-DSA sig ‖ RSA sig │
  └────────────────────────┘          └──────────────────────────────┘          └───────────────────────────┘
  Inside each cert: one SubjectPublicKeyInfo = [ML-DSA-65 pk 1952 B ‖ RSA pk] ; OID 1.3.6.1.5.5.7.6.41

 CHECKS
  A  verify (with provider)            : ML-DSA half ✔ AND RSA half ✔  ──► OK
  B  verify, RSA half tampered         : ML-DSA ✔, RSA ✘               ──► FAIL (expected)
  C  verify, ML-DSA half tampered      : ML-DSA ✘ (stops there)        ──► FAIL (expected)
  D  verify with stock OpenSSL 3.5.5   : unknown OID                   ──► FAIL (expected, no backward compat)

 TLS 1.3 on :4446   (key exchange X25519MLKEM768, as in steps 2-4)
  s_server + provider (composite chain)
     ◄── s_client + provider     : sigalg mldsa65_rsa3072_pss (private code point 0xFFE1) ──► OK
     ◄── s_client without provider: does not offer that sigalg                             ──► alert 40 (expected)
```

## Commands (one at a time)

### Part 1: build the provider (once)

Build tools and the OpenSSL headers (Ubuntu 26.04's libssl-dev is 3.5.5, the same version as the `openssl` command):
```
sudo apt update
sudo apt install -y build-essential cmake libssl-dev git python3
```
Get the provider source and pin the commit we tested against:
```
mkdir -p ~/src
git clone https://github.com/baentsch/hybrid-provider ~/src/hybrid-provider
git -C ~/src/hybrid-provider checkout 0f126b9
```
Configure and compile (produces `hybrid.so`):
```
cmake -S ~/src/hybrid-provider -B ~/src/hybrid-provider/build
cmake --build ~/src/hybrid-provider/build -j4
ls -l ~/src/hybrid-provider/build/hybrid.so
```
Optional: run the provider's own RFC 10073 test-vector check:
```
ctest --test-dir ~/src/hybrid-provider/build -R composite_sig_kat --output-on-failure
```
Tell OpenSSL where the module is, and keep the provider flags in a variable `P` (run both again in every new terminal):
```
export OPENSSL_MODULES=$HOME/src/hybrid-provider/build
export P="-provider default -provider hybrid"
```
Check the composite algorithm is now listed (and was not before):
```
openssl list -signature-algorithms | grep -c mldsa65_rsa3072
openssl list -signature-algorithms $P | grep -i mldsa65_rsa3072
```

### Part 2: composite PKI

```
mkdir -p ~/pqc-pki-lab/step5
cd ~/pqc-pki-lab/step5
cp ../step3/ext.cnf .
```
Root CA (no `-sha256` this time: a composite fixes its own pre-hash, SHA-512, and refuses any other digest):
```
openssl genpkey $P -algorithm mldsa65_rsa3072_pss -out root.key
openssl req $P -new -key root.key -subj "/CN=Composite Lab Root CA" -out root.csr
openssl x509 $P -req -in root.csr -signkey root.key -days 3650 -extfile ext.cnf -extensions root_ca -out root.crt
```
Intermediate CA:
```
openssl genpkey $P -algorithm mldsa65_rsa3072_pss -out int.key
openssl req $P -new -key int.key -subj "/CN=Composite Lab Intermediate CA" -out int.csr
openssl x509 $P -req -in int.csr -CA root.crt -CAkey root.key -CAcreateserial -days 1825 -extfile ext.cnf -extensions int_ca -out int.crt
```
Server cert:
```
openssl genpkey $P -algorithm mldsa65_rsa3072_pss -out server.key
openssl req $P -new -key server.key -subj "/CN=localhost" -out server.csr
openssl x509 $P -req -in server.csr -CA int.crt -CAkey int.key -CAcreateserial -days 90 -extfile ext.cnf -extensions server -out server.crt
```

### Part 3: look inside and verify

```
openssl x509 $P -in server.crt -noout -text | grep -E "Issuer:|Subject:|Algorithm"
openssl asn1parse -in server.crt | grep -E "OBJECT|BIT STRING"
openssl verify $P -CAfile root.crt -untrusted int.crt server.crt
openssl x509 -in server.crt -outform DER -out server.der
wc -c server.der
```
`asn1parse` needs no provider: it just prints the raw structure. Expect the OID `1.3.6.1.5.5.7.6.41` three times (the signature algorithm inside the signed part, the public key, and the outer signature algorithm), a public-key BIT STRING of about 2,350 bytes (1,952 ML-DSA + ~398 RSA) and a signature BIT STRING of 3,694 bytes (3,309 + 384 + 1 padding byte).

### Part 4: negative tests

D. Stock OpenSSL (no `$P`) cannot verify the composite chain:
```
openssl verify -CAfile root.crt -untrusted int.crt server.crt
```
B. Flip one bit in the **last** byte of the cert. The signature is the last field and the RSA signature is the last 384 bytes of it, so this damages only the RSA half:
```
python3 -c "d=bytearray(open('server.der','rb').read()); d[-1]^=1; open('bad-rsa.der','wb').write(d)"
openssl x509 $P -inform DER -in bad-rsa.der -out bad-rsa.pem
openssl verify $P -CAfile root.crt -untrusted int.crt bad-rsa.pem
```
C. Flip one bit 1,000 bytes from the end, which lands inside the 3,309-byte ML-DSA signature, so the RSA half is intact:
```
python3 -c "d=bytearray(open('server.der','rb').read()); d[-1000]^=1; open('bad-mldsa.der','wb').write(d)"
openssl x509 $P -inform DER -in bad-mldsa.der -out bad-mldsa.pem
openssl verify $P -CAfile root.crt -untrusted int.crt bad-mldsa.pem
```
Both B and C should fail with `certificate signature failure`: one good half is not enough.

### Part 5: TLS 1.3 with the composite cert (port 4446)

```
openssl s_server $P -accept 4446 -cert server.crt -key server.key -cert_chain int.crt -tls1_3 -groups X25519MLKEM768 -www > comp.log 2>&1 &
openssl s_client $P -connect localhost:4446 -CAfile root.crt -verify_hostname localhost -verify_return_error -groups X25519MLKEM768 < /dev/null 2>&1 | grep -E "i:|signature type|group|return code"
```
Client without the provider (a "normal" OpenSSL 3.5.5 client):
```
openssl s_client -connect localhost:4446 -CAfile root.crt -groups X25519MLKEM768 -brief < /dev/null
grep -i "suitable" comp.log
pkill -f "accept 4446"
```

Or run everything at once: `bash scripts/composite.sh` (needs `OPENSSL_MODULES` pointing at the build folder; PASS/FAIL per check, non-zero exit on failure).

## Results (2026-12-10, OpenSSL 3.5.5 + hybrid-provider 0f126b9, run by hand)

| Check | Expected | Got |
|---|---|---|
| `list` without / with provider | `0` / `mldsa65_rsa3072_pss` listed | `0` / `mldsa65_rsa3072_pss @ hybrid` and `mldsa65_rsa3072_pkcs15 @ hybrid` |
| Chain verify (provider) | `server.crt: OK` | `server.crt: OK`; `x509 -text` shows `mldsa65_rsa3072_pss` as signature and public key algorithm |
| OIDs in asn1parse | `1.3.6.1.5.5.7.6.41` x3 | x3 (offsets 37, 149, 2665); public key BIT STRING l=2351, signature BIT STRING l=3694 |
| D: stock OpenSSL verify | fails (unknown/unsupported algorithm) | `error 20 at 0 depth lookup: unable to get local issuer certificate`; underneath: `X509_PUBKEY_get0:decode error` and `X509_self_signed:unable to get certs public key` |
| B: RSA half tampered | `certificate signature failure` | `error 7 at 0 depth lookup: certificate signature failure`; RSA: `ossl_rsa_verify_PKCS1_PSS_mgf1:last octet invalid`; provider: `composite verify: classical component verification failed` |
| C: ML-DSA half tampered | `certificate signature failure` | `error 7 at 0 depth lookup: certificate signature failure`; `ML-DSA-65 digest_verify` failure; provider: `composite verify: PQ component verification failed` |
| TLS, both with provider | `Peer signature type: mldsa65_rsa3072_pss`, `X25519MLKEM768`, `Verify return code: 0 (ok)` | Chain `i:CN=Composite Lab Intermediate CA`, `i:CN=Composite Lab Root CA`; `Peer signature type: mldsa65_rsa3072_pss`; `Negotiated TLS1.3 group: X25519MLKEM768`; `Verify return code: 0 (ok)` |
| TLS, client without provider | handshake failure (alert 40) | Client: `ssl/tls alert handshake failure ... SSL alert number 40`. Server log: `tls_choose_sigalg:no suitable signature algorithm` |

| Size (DER) | ML-DSA-65 (step 3) | RSA-3072 (step 4) | Composite (step 5) |
|---|---|---|---|
| server cert | 5,588 | 1,119 | 6,373 |

## What I learned

- A composite cert is really one cert with two keys and two signatures inside. `asn1parse` shows the same OID `1.3.6.1.5.5.7.6.41` three times, a 2,351-byte public key (1,952 bytes of ML-DSA-65 + 399 bytes of RSA) and a 3,694-byte signature (3,309 ML-DSA + 384 RSA + 1 padding byte).
- Size: 6,373 bytes for the leaf, against 5,588 for pure ML-DSA-65 and 1,119 for RSA-3072. The RSA half costs only about 14% on top of ML-DSA, because ML-DSA dominates.
- AND semantics proven: damaging only the RSA half (B) or only the ML-DSA half (C) both give `certificate signature failure`. The provider's error says which half failed (`classical component` vs `PQ component`). So an attacker has to break both algorithms.
- Stock OpenSSL fails even earlier than expected (D): it cannot decode the composite public key at all, so it cannot tell that the root is self-signed and reports `error 20: unable to get local issuer certificate`, not a signature error. A misleading message to watch for when triaging a real client failure.
- It is not a migration bridge for old clients. A normal OpenSSL 3.5.5 client without the provider did not offer the composite signature scheme, so the server found `no suitable signature algorithm` and sent alert 40. Unlike the dual-cert server in step 4, there is no RSA fallback.
- Pick dual cert when you must keep classical-only clients working; pick composite when every client is upgraded and you want protection even if ML-DSA turns out to be weak.
- Composites are standard in X.509 (RFC 10073) but not yet in TLS: the provider uses a private code point, so this handshake only works between peers running the same provider.
- Tooling moves fast: oqs-provider, the tool named in the original plan, had already dropped composites. Check the current state before you plan.

## Limitations and honesty notes

- Composite support is from an experimental, unaudited, AI-generated provider built from a pinned main-branch commit. A bug in it would not show up here because both ends use the same code. Interop against a second implementation (for example wolfSSL or Bouncy Castle, both of which announce composite ML-DSA) is a step 6 candidate.
- The X.509 format follows RFC 10073; the TLS code point is private-use, so the TLS result is not interoperable with anything else.
- Only one combination tested (ML-DSA-65 + RSA-3072-PSS). The script lets you switch with `COMP_ALG=mldsa65_ecdsa_p256`, but that one has no TLS code point in the provider, so its TLS checks would fail.
- The script's first end-to-end run on OpenSSL 3.5.5 (ubuntu:26.04 container, provider `0f126b9`, the same setup as the CI job) found a bug in the script, not in the provider: `openssl verify` treats everything after the first file name as more files, so `-CAfile` and `-untrusted` placed after the cert were read as file names and the tamper checks failed for the wrong reason. Fixed by putting the options before the cert. My hand-run commands had the right order, so the results above are unaffected. Since step 8 the script runs in CI on every push.
